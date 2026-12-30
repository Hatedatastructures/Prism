/**
 * @file TcpAdmission.cpp
 * @brief TCP 监听器的连接准入、会话启动与背压投递实现。
 */
#include <Prism/Runtime/Network/TcpListenState.hpp>

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Infra/Support/EntityId.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Runtime/Control/AdmissionOwner.hpp>
#include <Prism/Runtime/Detail/TcpData.hpp>
#include <Prism/Runtime/Session/Trace/Ring.hpp>

#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <chrono>
#include <cstdint>
#include <exception>
#include <memory>
#include <mutex>
#include <string>
#include <system_error>
#include <utility>

namespace Prism::Runtime
{
    namespace
    {
        /**
         * @brief 格式化会话准入时的来源地址。
         * @param Peer listener 保存的来源地址。
         * @return 未知来源返回 Unknown，其余地址按原值返回。
         */
        [[nodiscard]] auto FormatAdmissionPeer(const std::string& Peer)
            -> std::string
        {
            if (Peer == "unknown")
            {
                return "Unknown";
            }
            return Peer;
        }

        /**
         * @brief 读取会话服务对应的入口槽位编号。
         * @param Owner 已构造的会话对象。
         * @return 存在服务时返回入口槽位，否则返回零。
         */
        [[nodiscard]] auto ListenerSlot(const Session& Owner) noexcept
            -> std::uint64_t
        {
            if (const auto& Services = Owner.Services())
            {
                return Services->IngressSlot;
            }
            return 0U;
        }
    } // namespace

    namespace Detail
    {
        namespace
        {
            /**
             * @brief 投递会话错误并等待控制对象的交付回执。
             * @param Control 非空控制对象的共享句柄引用；须保持有效直至协程结束。
             * @param Failure 待报告的失败。
             * @return 等待交付结束；成功无值，交付失败或异常映射为错误。
             * @note 等待期间禁用协程取消。
             */
            [[nodiscard]] auto ReportListenerFailure(const std::shared_ptr<SessionControl>& Control,
                const Prism::Fault::Failure Failure)
                -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
            {
                try
                {
                    co_await Net::this_coro::throw_if_cancelled(false);
                    co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
                    Control->ReportError(Control->CurrentIdentity(), Failure);
                    co_return co_await Control->AwaitDelivery();
                }
                catch (...)
                {
                    co_return std::unexpected(
                        Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
                }
            }
        } // namespace

        auto RunListenerSession(ListenerSessionRunRequest Input)
            -> Net::awaitable<Prism::Fault::Failure>
        {
            const auto Control = Input.SessionOwner->Control();
            Prism::Fault::Failure ExceptionFailure;
            bool CaughtException = false;
            try
            {
                co_await Net::this_coro::throw_if_cancelled(false);
                if (Input.Drain)
                {
                    Input.Drain->RetainSession(Input.SessionOwner);
                    Input.Drain->MarkSessionStarted();
                }
                const auto Result = co_await Input.SessionOwner->Run(Input.Transport);
                if (Input.Drain && !Input.SessionOwner->IsDrained() &&
                    Input.SessionOwner->HasRetryableDrain())
                {
                    Input.Drain->MarkSessionRetryableFailure(Result);
                    co_return Prism::Fault::Failure{};
                }
                std::expected<void, Prism::Fault::Failure> Delivered;
                if (Result.Failed())
                {
                    Delivered = co_await ReportListenerFailure(Control, Result);
                }
                else
                {
                    co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
                    Delivered = co_await Control->AwaitDelivery();
                }
                if (!Delivered)
                {
                    if (Input.Drain)
                        Input.Drain->MarkSessionTerminalFailure(Delivered.error());
                    co_return Delivered.error();
                }
                if (!Input.SessionOwner->IsDrained())
                {
                    auto Failure = Result;
                    if (!Failure.Failed())
                    {
                        Failure = Prism::Fault::Failure{Prism::Fault::Code::Blocked};
                        const auto FailureDelivery = co_await ReportListenerFailure(Control, Failure);
                        if (!FailureDelivery)
                            Failure = FailureDelivery.error();
                    }
                    if (Input.Drain)
                        Input.Drain->MarkSessionTerminalFailure(Failure);
                    co_return Failure;
                }
                if (Input.Drain)
                    Input.Drain->MarkSessionDrained();
                const auto Identity = Control->CurrentIdentity();
                const auto Services = Input.SessionOwner->Services();
                Input.SessionOwner.reset();
                if (Services && Services->Traffic && Identity.SessionId.Value() != 0U)
                {
                    const auto TrafficRetirement = co_await Prism::Foundation::RetireTraffic(
                        Services->Traffic,
                        Prism::Foundation::TrafficRetirement{
                            Prism::Foundation::SessionTrafficOwner{Identity.WorkerId, Identity.SessionId}});
                    if (!TrafficRetirement)
                    {
                        const auto FailureDelivery =
                            co_await ReportListenerFailure(Control, TrafficRetirement.error());
                        if (!FailureDelivery)
                            co_return FailureDelivery.error();
                        if (Result.Failed())
                            co_return Result;
                        co_return TrafficRetirement.error();
                    }
                }
                co_return Result;
            }
            catch (const std::system_error& Error)
            {
                ExceptionFailure = Prism::Fault::FromNative(Error.code());
                CaughtException = true;
            }
            catch (...)
            {
                ExceptionFailure = Prism::Fault::Failure{Prism::Fault::Code::IoError};
                CaughtException = true;
            }
            if (!CaughtException)
                co_return Prism::Fault::Failure{Prism::Fault::Code::Blocked};
            if (Input.Drain)
                Input.Drain->MarkSessionTerminalFailure(ExceptionFailure);
            std::expected<void, Prism::Fault::Failure> FailureDelivery;
            try
            {
                FailureDelivery = co_await ReportListenerFailure(Control, ExceptionFailure);
            }
            catch (...)
            {
                FailureDelivery = std::unexpected(
                    Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
            }
            if (!FailureDelivery)
            {
                if (Input.Drain)
                    Input.Drain->MarkSessionTerminalFailure(FailureDelivery.error());
                co_return FailureDelivery.error();
            }
            co_return ExceptionFailure;
        }
    } // namespace Detail

    TcpListen::AdmissionRequest::AdmissionRequest(Options Input)
        : Transport(std::move(Input.Transport)), ConnectionSlot(std::move(Input.ConnectionSlot)),
          RejectionDrain(std::move(Input.RejectionDrain)), Factory(Input.State->Factory),
          State(std::move(Input.State)), Info(std::move(Input.Info)), Worker(Input.Worker),
          GenerationPin(std::move(Input.GenerationPin)), TraceTiming(Input.TraceTiming),
          SourceAddress(std::move(Input.SourceAddress))
    {
    }

    TcpListen::AdmissionRequest::~AdmissionRequest() noexcept
    {
        Reject();
    }

    auto TcpListen::AdmissionRequest::Reject() noexcept
        -> void
    {
        if (Pending.exchange(false, std::memory_order_acq_rel))
            RejectUntransferred();
    }

    auto TcpListen::AdmissionRequest::RejectUntransferred() noexcept
        -> void
    {
        RejectOwnedTransport();
    }

    auto TcpListen::AdmissionRequest::RejectTransferred(Prism::SharedIoTransport RejectedTransport) noexcept
        -> void
    {
        Transport = std::move(RejectedTransport);
        RejectOwnedTransport();
    }

    auto TcpListen::AdmissionRequest::TakeTransport() noexcept
        -> Prism::SharedIoTransport
    {
        Pending.store(false, std::memory_order_release);
        return std::move(Transport);
    }

    auto TcpListen::AdmissionRequest::RejectOwnedTransport() noexcept
        -> void
    {
        if (RejectionDrain)
        {
            if (ConnectionSlot)
                ConnectionSlot->ReleaseTransport();
            RejectionDrain->Start();
            Transport.reset();
            return;
        }
        if (ConnectionSlot)
        {
            ConnectionSlot->AdoptTransport(std::move(Transport));
            ConnectionSlot->RequestRetirement();
        }
    }

    auto TcpListen::AdmissionRequest::Generation() const noexcept
        -> Prism::GenerationId
    {
        if (GenerationPin)
        {
            return GenerationPin->Id();
        }
        return {};
    }

    auto TcpListen::AdmissionRequest::Make(Options Input) noexcept
        -> std::shared_ptr<AdmissionRequest>
    {
        const auto StableSlot = Input.ConnectionSlot;
        const auto StableDrain = Input.RejectionDrain;
        try
        {
            return std::make_shared<AdmissionRequest>(std::move(Input));
        }
        catch (...)
        {
            if (StableDrain)
            {
                if (StableSlot)
                    StableSlot->ReleaseTransport();
                StableDrain->Start();
            }
            else if (StableSlot)
            {
                StableSlot->RequestRetirement();
            }
            return {};
        }
    }

    auto TcpListen::RejectAdmission(const std::shared_ptr<AdmissionRequest>& Request,
        const std::shared_ptr<Session>& SessionOwner) noexcept
        -> void
    {
        if (SessionOwner)
            SessionOwner->SetDeferredCleanup({});
        if (Request)
            Request->RejectTransferred({});
    }

    auto TcpListen::StartSession(const std::shared_ptr<AdmissionRequest>& Request)
        -> void
    {
        if (!Request || !Request->State)
            return;
        Worker* WorkerValue = nullptr;
        if (Request->State->Workers)
        {
            WorkerValue = Request->State->Workers->Find(Request->Worker);
        }
        auto Trace = Detail::MakeListenerSessionTraceWriter(*Request, WorkerValue);
        if (Trace)
            Trace->Record(SessionTraceStage::SessionAdmissionStarted);
        if (Request->State->Workers && (!WorkerValue || !WorkerValue->IsAccepting()))
            return;
        if (!Request->GenerationPin || Request->GenerationPin->Id() != Request->Info.Generation)
        {
            RejectAdmission(Request, {});
            NotifyFailure(Request->State, Prism::Fault::Code::Blocked);
            return;
        }
        const auto SessionId = Request->Info.Id;
        auto Transport = Request->TakeTransport();
        auto Drain = Request->RejectionDrain;
        std::shared_ptr<Session> SessionOwner;
        try
        {
            SessionAdmissionResult SessionValue{};
            if (Request->Factory)
            {
                SessionValue = Request->Factory(SessionAdmission{Transport, Request->Worker,
                    FormatAdmissionPeer(Request->Info.peer), Request->GenerationPin,
                    Request->ConnectionSlot && Request->ConnectionSlot->HasGenerationUse(),
                    Request->SourceAddress});
            }
            if (!SessionValue)
            {
                RejectAdmission(Request, {});
                if (SessionValue.error().Code != Prism::Fault::Code::ResourceUnavailable)
                    NotifyFailure(Request->State, SessionValue.error().Code);
                return;
            }
            SessionOwner = std::move(*SessionValue);
            if (!SessionOwner)
            {
                RejectAdmission(Request, {});
                NotifyFailure(Request->State, Prism::Fault::Code::Blocked);
                return;
            }
            SessionOwner->SetTraceWriter(Trace);
            SessionOwner->SetIngressGuard(Request->State->Ingress);
            auto InitialState = std::make_shared<Detail::SessionAdmissionState>();
            auto Control = SessionOwner->Control();
            if (!Control)
            {
                RejectAdmission(Request, SessionOwner);
                return;
            }
            auto StandaloneRoot =
                Detail::CopyStandaloneTasks(Request->State->Workers, Request->State->StandaloneTasks);
            auto* SessionRoot = StandaloneRoot.get();
            if (WorkerValue)
            {
                SessionRoot = &WorkerValue->TaskRegistry();
            }
            bool Bound = false;
            if (WorkerValue)
            {
                Bound = Control->Bind(WorkerValue->Executor(), *SessionRoot);
            }
            else if (SessionRoot)
            {
                Bound = Control->Bind(Request->State->Ex, *SessionRoot);
            }
            if (!Bound)
            {
                RejectAdmission(Request, SessionOwner);
                return;
            }
            Request->Info.IngressSlot = ListenerSlot(*SessionOwner);
            auto Registration =
                Request->State->Resources->Registry().Register(std::move(Request->Info), Control);
            if (!Registration)
            {
                RejectAdmission(Request, SessionOwner);
                return;
            }
            SessionOwner->SetRegistration(std::move(Registration));
            Prism::Lifecycle::TaskRequest TaskRequest;
            TaskRequest.Context.SessionId = Prism::SessionId{SessionId};
            TaskRequest.Context.WorkerId = Request->Worker;
            TaskRequest.Context.Generation = Request->Generation();
            if (!Drain)
            {
                RejectAdmission(Request, SessionOwner);
                return;
            }
            Drain->ConfigureSession({}, InitialState);
            SessionOwner->SetDeferredCleanup(Drain);
            if (Request->ConnectionSlot)
                Request->ConnectionSlot->ReleaseTransport();
            TaskRequest.Cancel = [Drain, Owner = SessionOwner]
            {
                (void)Owner;
                Drain->Start();
            };
            const auto Started = Control->StartSession(*SessionRoot, std::move(TaskRequest),
                Detail::RunListenerSession(
                    Detail::ListenerSessionRunRequest{SessionOwner, Transport, Drain}));
            if (!Started)
                RejectAdmission(Request, SessionOwner);
        }
        catch (...)
        {
            const auto Failure =
                Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
            RejectAdmission(Request, SessionOwner);
            NotifyFailure(Request->State, Failure.Code);
        }
    }

    auto TcpListen::DispatchWithBackpressure(std::shared_ptr<AdmissionRequest> Request)
        -> Net::awaitable<WorkerDispatchResult>
    {
        const auto State = Request->State;
        while (!State->Stopped.load(std::memory_order_acquire))
        {
            std::shared_ptr<Worker::DispatchSignal> Signal;
            try
            {
                Signal = std::make_shared<Worker::DispatchSignal>(State->Ex, 1U);
            }
            catch (...)
            {
                co_return WorkerDispatchResult::WorkerUnavailable;
            }
            {
                std::lock_guard Lock(State->PendingDispatchMutex);
                State->PendingDispatchSignals.push_back(Signal);
            }
            auto EraseSignal = [&]
            {
                std::lock_guard Lock(State->PendingDispatchMutex);
                std::erase(State->PendingDispatchSignals, Signal);
            };
            if (State->Stopped.load(std::memory_order_acquire))
                (void)Signal->try_send(boost::system::error_code{});
            {
                auto* WorkerValue = State->Workers->Find(Request->Worker);
                if (!WorkerValue || !WorkerValue->NotifyWhenDispatchAvailable(Signal))
                {
                    EraseSignal();
                    co_return WorkerDispatchResult::WorkerUnavailable;
                }
            }
            boost::system::error_code Error;
            co_await Signal->async_receive(Net::redirect_error(Net::use_awaitable, Error));
            EraseSignal();
            if (Error || State->Stopped.load(std::memory_order_acquire))
                co_return WorkerDispatchResult::WorkerUnavailable;
            Request->TraceTiming.DispatchMonotonic = std::chrono::steady_clock::now();
            Request->TraceTiming.DispatchWall = std::chrono::system_clock::now();
            const auto Result = State->Workers->Dispatch(Request->Worker, Request->Generation(),
                [Request] { StartSession(Request); });
            if (Result != WorkerDispatchResult::Full)
                co_return Result;
        }
        co_return WorkerDispatchResult::WorkerUnavailable;
    }

    auto TcpListen::Lifetime::PrepareAndMakeRequest(AcceptedSocketPacket& Item,
        const bool RecordDispatchTiming)
        -> std::shared_ptr<TcpListen::AdmissionRequest>
    {
        auto& ListenerState = Item.State;
        auto Prepared = Detail::AdmitOwner::Prepare(std::move(Item.Socket),
            {ListenerState->Ex, ListenerState->ConnectionQuota, ListenerState->Workers,
                ListenerState->Publication, &ListenerState->AcquireGenerationUse, Item.Worker,
                Item.PeerAddress});
        if (!Prepared)
            return {};
        Prepared->ConnectionSlot->AdoptIngressLease(std::move(Item.IpLease));
        auto [Transport, ConnectionSlot, RejectionDrain, Peer, WorkerValue, Pin, ResolvedPeer] =
            std::move(*Prepared);
        if (!ListenerState->Factory || ListenerState->Stopped.load(std::memory_order_acquire))
        {
            ConnectionSlot->ReleaseTransport();
            RejectionDrain->Start();
            return {};
        }
        const auto SessionId = Prism::Foundation::Identifier::ReserveSessionId();
        if (!SessionId)
        {
            ConnectionSlot->ReleaseTransport();
            RejectionDrain->Start();
            return {};
        }
        SessionInfo Info;
        Info.Id = SessionId.Value();
        Info.peer = std::move(Peer);
        Info.Worker = WorkerValue;
        Info.Generation = Pin->Id();
        Info.StartedAt = static_cast<std::uint64_t>(Item.AcceptedMonotonic.time_since_epoch().count());
        const auto StartedAt = std::chrono::duration_cast<std::chrono::milliseconds>(
            Item.AcceptedWall.time_since_epoch())
                                   .count();
        if (StartedAt > 0)
            Info.StartedAtUnixMilliseconds = static_cast<std::uint64_t>(StartedAt);
        Detail::ListenerSessionTraceTiming Timing{Item.AcceptedWall, Item.AcceptedMonotonic};
        if (RecordDispatchTiming)
        {
            Timing.DispatchWall = Item.AcceptedWall;
            Timing.DispatchMonotonic = Item.AcceptedMonotonic;
        }
        return TcpListen::AdmissionRequest::Make(TcpListen::AdmissionRequest::Options{std::move(Transport),
            std::move(ConnectionSlot), std::move(RejectionDrain), ListenerState, std::move(Info),
            WorkerValue, std::move(Pin), Timing, std::move(ResolvedPeer)});
    }

    auto TcpListen::Lifetime::CompleteAcceptedOnWorker(const std::shared_ptr<PendingWorkerAccept>& Pending)
        -> void
    {
        if (!Pending || !Pending->Packet.State)
            return;
        const auto& ListenerState = Pending->Packet.State;
        if (ListenerState->Stopped.load(std::memory_order_acquire) || !ListenerState->Factory)
            return;
        Pending->Consumed = true;
        if (auto Request = PrepareAndMakeRequest(Pending->Packet, true))
            TcpListen::StartSession(Request);
    }

    auto TcpListen::Lifetime::DispatchWorkerAcceptWithBackpressure(
        const std::shared_ptr<TcpListen::Lifetime>& State, const Prism::WorkerId TargetWorkerId,
        const std::shared_ptr<PendingWorkerAccept>& Pending)
        -> Net::awaitable<WorkerDispatchResult>
    {
        const auto GenId = Pending->Packet.GenerationPin->Id();
        auto CompleteOnWorker = [Pending]() { CompleteAcceptedOnWorker(Pending); };
        auto Result = WorkerDispatchResult::WorkerUnavailable;
        try
        {
            Result = State->Workers->Dispatch(TargetWorkerId, GenId, CompleteOnWorker);
            while (Result == WorkerDispatchResult::Full &&
                !State->Stopped.load(std::memory_order_acquire))
            {
                std::shared_ptr<Worker::DispatchSignal> Signal;
                try
                {
                    Signal = std::make_shared<Worker::DispatchSignal>(State->Ex, 1U);
                }
                catch (...)
                {
                    co_return WorkerDispatchResult::WorkerUnavailable;
                }
                {
                    std::lock_guard Lock(State->PendingDispatchMutex);
                    State->PendingDispatchSignals.push_back(Signal);
                }
                auto EraseSignal = [&]
                {
                    std::lock_guard Lock(State->PendingDispatchMutex);
                    std::erase(State->PendingDispatchSignals, Signal);
                };
                if (State->Stopped.load(std::memory_order_acquire))
                    (void)Signal->try_send(boost::system::error_code{});
                auto* TargetWorker = State->Workers->Find(TargetWorkerId);
                if (!TargetWorker || !TargetWorker->NotifyWhenDispatchAvailable(Signal))
                {
                    EraseSignal();
                    co_return WorkerDispatchResult::WorkerUnavailable;
                }
                boost::system::error_code WaitError;
                co_await Signal->async_receive(Net::redirect_error(Net::use_awaitable, WaitError));
                EraseSignal();
                if (WaitError || State->Stopped.load(std::memory_order_acquire))
                    co_return WorkerDispatchResult::WorkerUnavailable;
                Result = State->Workers->Dispatch(TargetWorkerId, GenId, CompleteOnWorker);
            }
        }
        catch (...)
        {
            Result = WorkerDispatchResult::WorkerUnavailable;
        }
        co_return Result;
    }
} // namespace Prism::Runtime
