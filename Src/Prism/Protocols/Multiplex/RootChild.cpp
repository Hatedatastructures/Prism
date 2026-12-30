/**
 * @file RootChild.cpp
 * @brief Mux root 子流拨号、中继和退休 owner 实现。
 */

#include <Prism/Contracts/Plane/StreamCatalog.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Network/Relay.hpp>
#include <Prism/Protocols/Multiplex/ChildOwner.hpp>
#include <Prism/Protocols/Multiplex/Root/Child.hpp>
#include <Prism/Protocols/Multiplex/Root/State.hpp>
#include <Prism/Protocols/Multiplex/SingMux/ServerStream.hpp>
#include <Prism/Telemetry/Diagnostic/Logger.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <cstddef>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <utility>

#include "Wire/Sing.hpp"

namespace Prism::Mux::Detail
{
    /** @brief 持有并管理子流重置任务。 */
    class StreamResetTaskOwner final : public Prism::Contract::Ingress::StreamResetOwner
    {
    public:
        StreamResetTaskOwner(Prism::Lifecycle::TaskHandle Task,
            std::shared_ptr<Prism::Fault::FailState> ControlFailure,
            Prism::Contract::Ingress::StreamResetRequest Scope)
            : Task_(std::move(Task)), ControlFailure_(std::move(ControlFailure)), Scope_(Scope)
        {
        }

        [[nodiscard]] auto ResetAndDrain(Prism::Contract::Ingress::StreamResetRequest Request)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            using Failure = Prism::Fault::Failure;
            if (Request != Scope_)
            {
                co_return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
            }
            if (!Task_.IsCompleted())
                (void)Task_.RequestCancel();
            const auto Observation = Task_.Observation();
            if (Observation.DrainBlocked)
            {
                const auto ControlFailure = ControlFailure_->Load();
                if (ControlFailure.Failed())
                    co_return std::unexpected(ControlFailure);
                if (Observation.Result.Outcome == Prism::Lifecycle::TaskOutcome::Failed ||
                    Observation.Result.Outcome == Prism::Lifecycle::TaskOutcome::Quarantined)
                {
                    if (Observation.Result.Failure.Failed())
                        co_return std::unexpected(Observation.Result.Failure);
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                }
                const auto Failure = [&Observation]() -> Prism::Fault::Failure
                {
                    if (Observation.DrainFailure.Failed())
                    {
                        return Observation.DrainFailure;
                    }
                    return {Prism::Fault::Code::Blocked};
                }();
                co_return std::unexpected(Failure);
            }
            const auto Retired = co_await Task_.WaitForRetirementAsync();
            if (!Retired)
                co_return std::unexpected(Retired.error());
            const auto ControlFailure = ControlFailure_->Load();
            if (ControlFailure.Failed())
                co_return std::unexpected(ControlFailure);
            const auto Result = Task_.Result();
            if (Result.Outcome == Prism::Lifecycle::TaskOutcome::Failed ||
                Result.Outcome == Prism::Lifecycle::TaskOutcome::Quarantined)
            {
                if (Result.Failure.Failed())
                    co_return std::unexpected(Result.Failure);
                co_return std::unexpected(Failure{Prism::Fault::Code::Blocked});
            }
            co_return std::expected<void, Failure>{};
        }

    private:
        Prism::Lifecycle::TaskHandle Task_;
        std::shared_ptr<Prism::Fault::FailState> ControlFailure_;
        Prism::Contract::Ingress::StreamResetRequest Scope_;
    };

    auto CreateStreamResetTaskOwner(Prism::Lifecycle::TaskHandle Task,
        std::shared_ptr<Prism::Fault::FailState> ControlFailure,
        Prism::Contract::Ingress::StreamResetRequest Scope)
        -> std::shared_ptr<Prism::Contract::Ingress::StreamResetOwner>
    {
        return std::make_shared<StreamResetTaskOwner>(std::move(Task), std::move(ControlFailure), Scope);
    }

    inline auto RecordCloseFailure(std::expected<void, Prism::Fault::Failure> Result,
        std::exception_ptr& Failure, const std::shared_ptr<RootState>& Root)
        -> void
    {
        if (Result)
            return;
        if (!(Root->IsClosingNormally() && Result.error().Code == Prism::Fault::Code::Canceled))
            Root->RecordTerminalFailure(Result.error());
        if (Failure)
            return;
        try
        {
            throw std::system_error(Prism::Fault::ToNative(Result.error()));
        }
        catch (...)
        {
            Failure = std::current_exception();
        }
    }

    inline auto RecordCloseException(const std::exception_ptr& Exception,
        const std::shared_ptr<RootState>& Root) noexcept
        -> void
    {
        const auto Failure = ControlFailureFromException(Exception);
        if (!(Root->IsClosingNormally() && Failure.Code == Prism::Fault::Code::Canceled))
            Root->RecordTerminalFailure(Failure);
    }

    inline auto RejectChild(std::shared_ptr<ChildState> Child)
        -> Net::awaitable<void>
    {
        const std::array<std::byte, 1> ErrorStatus{std::byte{1}};
        (void)co_await Child->Inbound->WriteSome(std::span<const std::byte>(ErrorStatus));
        if (Child->Reject)
            Child->Reject();
        else
            (void)Child->Inbound->Close();
    }

    inline auto RelayChild(std::shared_ptr<ChildState> Child,
        Prism::Foundation::TrafficObservation Observation)
        -> Net::awaitable<Prism::Network::Relay::Result>
    {
        using Prism::Fault::Code;
        if (!Child->Admitted)
        {
            (void)Prism::Diagnose::Warn(Child->Root->Metadata.Trace,
                "MuxChildAdmissionRejected Wire={} Stream={} Session={}",
                Prism::Mux::ModeName(Child->Root->SelectedWire), Child->Identity.StreamId.Value(),
                Child->Root->Metadata.TaskIdentity.SessionId.Value());
            co_await RejectChild(Child);
            co_return Prism::Network::Relay::Result{.Failure = {Code::Streamcap}};
        }
        const auto RequestRead = co_await Prism::Mux::Detail::SingMux::ReadStreamRequest(Child->Inbound);
        if (!RequestRead && Child->NormalCloseCancellation.load(std::memory_order_acquire) &&
            RequestRead.error().Code == Code::Canceled)
            co_return Prism::Network::Relay::Result{.Failure = {Code::Canceled}};
        if (!RequestRead)
        {
            const auto ErrorCode = RequestRead.error().Code;
            const bool BenignClose = ErrorCode == Code::ConnectionAborted || ErrorCode == Code::Canceled ||
                ErrorCode == Code::Eof;
            if (BenignClose)
            {
                (void)Prism::Diagnose::Debug(Child->Root->Metadata.Trace,
                    "MuxChildRequestReadFailed Wire={} Stream={} Session={} FaultCode={} Native={}/{}",
                    Prism::Mux::ModeName(Child->Root->SelectedWire), Child->Identity.StreamId.Value(),
                    Child->Root->Metadata.TaskIdentity.SessionId.Value(),
                    Prism::Fault::Describe(ErrorCode), RequestRead.error().Native.category().name(),
                    RequestRead.error().Native.value());
            }
            else
            {
                (void)Prism::Diagnose::Warn(Child->Root->Metadata.Trace,
                    "MuxChildRequestReadFailed Wire={} Stream={} Session={} FaultCode={} Native={}/{}",
                    Prism::Mux::ModeName(Child->Root->SelectedWire), Child->Identity.StreamId.Value(),
                    Child->Root->Metadata.TaskIdentity.SessionId.Value(),
                    Prism::Fault::Describe(ErrorCode), RequestRead.error().Native.category().name(),
                    RequestRead.error().Native.value());
            }
            co_await RejectChild(Child);
            co_return Prism::Network::Relay::Result{.Failure = RequestRead.error()};
        }
        const auto& Request = RequestRead->Request;
        if (Request.Udp || Request.PacketAddress || Request.Target.Host.Empty())
        {
            (void)Prism::Diagnose::Warn(Child->Root->Metadata.Trace,
                "MuxChildRequestRejected Wire={} Stream={} Session={} Udp={} PacketAddress={} "
                "EmptyHost={}",
                Prism::Mux::ModeName(Child->Root->SelectedWire), Child->Identity.StreamId.Value(),
                Child->Root->Metadata.TaskIdentity.SessionId.Value(), Request.Udp, Request.PacketAddress,
                Request.Target.Host.Empty());
            co_await RejectChild(Child);
            co_return Prism::Network::Relay::Result{.Failure = {Code::NotSupported}};
        }
        Child->Target = Request.Target;
        if (Child->Root->Stopping.load())
            co_return Prism::Network::Relay::Result{.Failure = {Code::Canceled}};
        if (!Child->Root->Options.Services.Egress)
        {
            co_await RejectChild(Child);
            co_return Prism::Network::Relay::Result{.Failure = {Code::NotSupported}};
        }
        if (Child->Root->SelectedWire == Mode::H2Mux)
        {
            (void)Prism::Diagnose::Trace(Child->Root->Metadata.Trace, "H2MuxChildDialStarted Stream={}",
                Child->Identity.StreamId.Value());
        }
        const auto Egress = Child->Root->Options.Services.Egress;
        auto Dialed = co_await Net::co_spawn(Child->Inbound->Executor(), Egress->Connect(Child->Target),
            Net::use_awaitable);
        if (!Dialed)
        {
            const auto& Failure = Dialed.error();
            const auto Wire = Prism::Mux::ModeName(Child->Root->SelectedWire);
            const auto Session = Child->Root->Metadata.TaskIdentity.SessionId.Value();
            if (Failure.Code == Code::Forbidden && !Failure.Native)
            {
                (void)Prism::Diagnose::Warn(Child->Root->Metadata.Trace,
                    "MuxChildDialFailed Wire={} Stream={} Session={} FaultCode=forbidden "
                    "Reason=OutboundPolicyDenied",
                    Wire, Child->Identity.StreamId.Value(), Session);
            }
            else
            {
                (void)Prism::Diagnose::Warn(Child->Root->Metadata.Trace,
                    "MuxChildDialFailed Wire={} Stream={} Session={} FaultCode={} Native={}/{}",
                    Wire, Child->Identity.StreamId.Value(), Session, Prism::Fault::Describe(Failure.Code),
                    Failure.Native.category().name(), Failure.Native.value());
            }
            co_await RejectChild(Child);
            co_return Prism::Network::Relay::Result{.Failure = Dialed.error()};
        }
        Child->Outbound = std::move(*Dialed);
        Child->Inbound = std::make_shared<Prism::Mux::SingMux::SrvStream>(Child->Inbound, Child->Target,
            RequestRead->Terminal);
        const auto& Services = Child->Root->Options.Services;
        Prism::Network::Relay::Request Relay{Child->Inbound, Child->Outbound, Services.BufferSize,
            Services.IdleTimeout, Observation, Services.Bytes};
        Relay.Budget = Prism::Account::TransferFor(Child->Lease.Binding());
        auto Result = co_await Prism::Network::Relay::Run(std::move(Relay));
        (void)Prism::Diagnose::Trace(Child->Root->Metadata.Trace,
            "MuxChildRelayCompleted Stream={} UploadBytes={} DownloadBytes={} FaultCode={} UploadFault={} "
            "DownloadFault={}",
            Child->Identity.StreamId.Value(), Result.Total[0], Result.Total[1],
            static_cast<unsigned>(Result.Failure.Code),
            static_cast<unsigned>(Result.DirectionFailure[0].Code),
            static_cast<unsigned>(Result.DirectionFailure[1].Code));
        co_return Result;
    }

    /** @brief 保存子流完成处理所需的状态和流量观察对象。 */
    struct ChildCompletion final
    {
        ChildCompletion(std::shared_ptr<ChildState> Value,
            Prism::Foundation::TrafficObservation ObservationValue)
            : Child(std::move(Value)), Observation(std::move(ObservationValue))
        {
        }

        std::shared_ptr<ChildState> Child;
        Prism::Network::Relay::Result Result;
        Prism::Foundation::TrafficObservation Observation;
        std::exception_ptr Failure;
        Prism::Fault::Failure FinishFailure;
        bool FinishCompleted{false};
    };

    inline auto CompleteChild(ChildCompletion Completion)
        -> Net::awaitable<void>;

    /** @brief 唯一实际 child completion 报告；异常观察不改业务 fault，根不重复累计这些 bytes。 */
    inline auto RunChild(std::shared_ptr<ChildState> Child)
        -> Net::awaitable<void>
    {
        const auto StartGate = Child->StartGate;
        if (StartGate)
        {
            boost::system::error_code GateError;
            co_await StartGate->async_receive(Net::redirect_error(Net::use_awaitable, GateError));
            // 关闭 gate 表示该 child 未完成 catalog 登记，只能结束，不能进入数据面。
            if (GateError)
            {
                Prism::AccountId Account{};
                if (Child->Root->Admission.Binding())
                {
                    Account = Child->Root->Admission.Binding()->AccountId();
                }
                ChildCompletion Completion{Child,
                    Prism::Foundation::TrafficObservation{Child->Root->Options.Services.Traffic,
                        Prism::Foundation::TrafficEvent{.Generation =
                                                            Child->Root->Metadata.TaskIdentity.Generation,
                            .Worker = Child->Root->Metadata.TaskIdentity.WorkerId,
                            .Session = Child->Root->Metadata.TaskIdentity.SessionId,
                            .Stream = Child->Identity.StreamId,
                            .Task = Child->Identity.TaskId,
                            .Account = Account}}};
                Completion.Result.Failure = {Prism::Fault::Code::Canceled};
                co_await CompleteChild(std::move(Completion));
                co_return;
            }
        }
        const auto Binding = Child->Root->Admission.Binding();
        Prism::Foundation::TrafficObservation Observation{Child->Root->Options.Services.Traffic,
            Prism::Foundation::TrafficEvent{.Generation = Child->Root->Metadata.TaskIdentity.Generation,
                .Worker = Child->Root->Metadata.TaskIdentity.WorkerId,
                .Session = Child->Root->Metadata.TaskIdentity.SessionId,
                .Stream = Child->Identity.StreamId,
                .Task = Child->Identity.TaskId,
                .Account = [&Binding]() -> Prism::AccountId
                {
                    if (Binding)
                    {
                        return Binding->AccountId();
                    }
                    return {};
                }()}};
        ChildCompletion Completion{Child, std::move(Observation)};
        try
        {
            Completion.Result =
                co_await Net::co_spawn(Child->Root->Executor, RelayChild(Child, Completion.Observation),
                    Net::bind_cancellation_slot(Child->Cancellation.slot(), Net::use_awaitable));
        }
        catch (...)
        {
            Completion.Failure = std::current_exception();
            Completion.Result.Failure = ControlFailureFromException(Completion.Failure);
        }
        co_await CompleteChild(std::move(Completion));
    }

    /**
     * @brief 等待子流协议终止阶段并保留首因。
     * @param[in,out] Completion 由调用协程保活的完成状态。
     * @return 等待终止操作退栈；失败写入完成状态。
     */
    inline auto DrainChildFinish(ChildCompletion& Completion)
        -> Net::awaitable<void>
    {
        const auto Child = Completion.Child;
        if (!Child->Finish)
        {
            Completion.FinishCompleted = true;
            co_return;
        }
        try
        {
            const auto Finished = co_await Child->Finish();
            Completion.FinishCompleted = true;
            if (!Finished)
            {
                Completion.FinishFailure = Finished.error();
                if (!Completion.Result.Failure.Failed())
                    Completion.Result.Failure = Finished.error();
            }
        }
        catch (...)
        {
            Completion.FinishCompleted = true;
            Completion.FinishFailure = ControlFailureFromException(std::current_exception());
            if (!Completion.Failure)
            {
                Completion.Failure = std::current_exception();
            }
        }
    }

    inline auto DrainRetainedActivity(const std::shared_ptr<RootState>& Root,
        const Prism::SharedIoTransport& Transport, Prism::Fault::Failure& Failure)
        -> Net::awaitable<bool>;

    /** @brief 记录子流活动是否退休及排空失败。 */
    struct ChildActivityDrainReceipt final
    {
        bool Retired{true};
        Prism::Fault::Failure Failure;
    };

    inline auto DrainChildActivities(std::shared_ptr<ChildState> Child)
        -> Net::awaitable<ChildActivityDrainReceipt>
    {
        Prism::Fault::Failure Failure;
        const bool InboundRetired = co_await DrainRetainedActivity(Child->Root, Child->Inbound, Failure);
        bool OutboundRetired = InboundRetired;
        if (Child->Outbound != Child->Inbound)
        {
            OutboundRetired = co_await DrainRetainedActivity(Child->Root, Child->Outbound, Failure);
        }
        co_return ChildActivityDrainReceipt{InboundRetired && OutboundRetired, Failure};
    }

    inline auto CloseChildTransports(ChildCompletion& Completion)
        -> Net::awaitable<void>
    {
        const auto Child = Completion.Child;
        const auto Root = Child->Root;
        auto& Failure = Completion.Failure;
        if (Child->RetirementSlot && Root->StreamCatalogOwner)
        {
            const Prism::Contract::Ingress::StreamIdentity Identity{Root->Metadata.TaskIdentity.SessionId,
                Root->Metadata.TaskIdentity.WorkerId, Root->Metadata.TaskIdentity.Generation,
                Child->Identity.StreamId};
            if (!Root->StreamCatalogOwner->MarkDraining(Identity))
                Root->StreamCatalogOwner->Disable();
        }
        try
        {
            if (Child->Inbound)
                RecordCloseFailure(Child->Inbound->Close(), Failure, Root);
        }
        catch (...)
        {
            if (!Failure)
            {
                Failure = std::current_exception();
                RecordCloseException(Failure, Root);
            }
        }
        try
        {
            if (Child->Outbound)
                RecordCloseFailure(Child->Outbound->Close(), Failure, Root);
        }
        catch (...)
        {
            if (!Failure)
            {
                Failure = std::current_exception();
                RecordCloseException(Failure, Root);
            }
        }
        co_await DrainChildFinish(Completion);
    }

    inline auto UpdateChildStreamCatalog(const std::shared_ptr<ChildState>& Child, bool ChildRetired)
        -> void
    {
        const auto Root = Child->Root;
        if (!Child->RetirementSlot || !Root->StreamCatalogOwner)
            return;
        const Prism::Contract::Ingress::StreamIdentity Identity{Root->Metadata.TaskIdentity.SessionId,
            Root->Metadata.TaskIdentity.WorkerId, Root->Metadata.TaskIdentity.Generation,
            Child->Identity.StreamId};
        if (ChildRetired && Root->StreamCatalogOwner->IsAvailable() &&
            !Root->StreamCatalogOwner->Retire(Identity))
        {
            Root->StreamCatalogOwner->Disable();
        }
    }

    enum class ChildRetirementKind : std::uint8_t
    {
        None,
        Completed,
        Normal,
        Canceled
    };

    /** @brief 历史取消与物理退休分开判断；只有活动、终止和两端都已真实退栈才算退休。 */
    inline auto ClassifyChildRetirement(const ChildCompletion& Completion,
        const ChildActivityDrainReceipt& ActivityDrain)
        -> ChildRetirementKind
    {
        const auto& Root = Completion.Child->Root;
        const auto& Result = Completion.Result;
        const auto IsClearOrCanceled = [](Prism::Fault::Failure Value)
        { return !Value.Failed() || Value.Code == Prism::Fault::Code::Canceled; };
        const bool PhysicalRetirement = ActivityDrain.Retired && Completion.FinishCompleted;
        if (!PhysicalRetirement)
            return ChildRetirementKind::None;
        const bool RelayCompleted = IsClearOrCanceled(Result.Failure) &&
            IsClearOrCanceled(Result.DirectionFailure[0]) && IsClearOrCanceled(Result.DirectionFailure[1]);
        const bool IsNormalCloseRequested =
            Completion.Child->NormalCloseCancellation.load(std::memory_order_acquire) &&
            Root->IsClosingNormally();
        const bool IsExplicitCancellationRequested =
            Completion.Child->ExplicitCancellation.load(std::memory_order_acquire) ||
            Root->IsExplicitlyCanceled();
        if (RelayCompleted)
        {
            if (IsNormalCloseRequested)
                return ChildRetirementKind::Normal;
            if (IsExplicitCancellationRequested)
                return ChildRetirementKind::Canceled;
        }
        return ChildRetirementKind::Completed;
    }

    inline auto RecordChildRetirementFailure(const std::shared_ptr<RootState>& Root,
        const ChildCompletion& Completion, const ChildActivityDrainReceipt& ActivityDrain)
        -> void
    {
        if (Completion.FinishFailure.Failed() &&
            !Root->IsExpectedRetirementCancellation(Completion.FinishFailure, ActivityDrain.Retired))
            Root->RecordTerminalFailure(Completion.FinishFailure);
        if (ActivityDrain.Failure.Failed() &&
            !Root->IsExpectedRetirementCancellation(ActivityDrain.Failure, ActivityDrain.Retired))
            Root->RecordTerminalFailure(ActivityDrain.Failure);
        if (Completion.Failure)
        {
            const auto Failure = ControlFailureFromException(Completion.Failure);
            if (!Root->IsExpectedRetirementCancellation(Failure, ActivityDrain.Retired))
                Root->RecordTerminalFailure(Failure);
        }
        if (Completion.Child->ControlFailure)
        {
            const auto ControlFailure = Completion.Child->ControlFailure->Load();
            if (ControlFailure.Failed() &&
                !Root->IsExpectedRetirementCancellation(ControlFailure, ActivityDrain.Retired))
                Root->RecordTerminalFailure(ControlFailure);
        }
    }

    inline auto CompleteChild(ChildCompletion Completion)
        -> Net::awaitable<void>
    {
        const auto Child = Completion.Child;
        const auto Root = Child->Root;
        auto& Result = Completion.Result;
        auto& Failure = Completion.Failure;
        auto& Observation = Completion.Observation;
        try
        {
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        }
        catch (...)
        {
            if (!Failure)
            {
                Failure = std::current_exception();
            }
        }
        co_await CloseChildTransports(Completion);
        const auto ActivityDrain = co_await DrainChildActivities(Child);
        Prism::Fault::Failure ControlFailure;
        if (Child->ControlFailure)
        {
            ControlFailure = Child->ControlFailure->Load();
            if (ControlFailure.Failed())
            {
                if (!Result.Failure.Failed())
                    Result.Failure = ControlFailure;
                if (!Failure)
                {
                    try
                    {
                        throw std::system_error(Prism::Fault::ToNative(ControlFailure));
                    }
                    catch (...)
                    {
                        Failure = std::current_exception();
                    }
                }
            }
        }
        if (Failure && !Result.Failure.Failed())
            Result.Failure = ControlFailureFromException(Failure);
        const auto ExceptionFailure = [&Failure]() -> Prism::Fault::Failure
        {
            if (Failure)
            {
                return ControlFailureFromException(Failure);
            }
            return {};
        }();
        const auto Retirement = ClassifyChildRetirement(Completion, ActivityDrain);
        const bool NormalCloseRetired = Retirement == ChildRetirementKind::Normal;
        const bool CancellationRetired = Retirement == ChildRetirementKind::Canceled;
        const bool ChildRetired = Retirement != ChildRetirementKind::None;
        if (Root->SelectedWire == Mode::H2Mux)
        {
            (void)Prism::Diagnose::Trace(Root->Metadata.Trace,
                "H2MuxChildRetirement Stream={} ActivityRetired={} FinishCompleted={} SlotHeld={} Retired={} "
                "RelayFault={} FinishFault={} ActivityFault={}",
                Child->Identity.StreamId.Value(), ActivityDrain.Retired, Completion.FinishCompleted,
                Child->RetirementSlot.has_value(), ChildRetired, static_cast<unsigned>(Result.Failure.Code),
                static_cast<unsigned>(Completion.FinishFailure.Code),
                static_cast<unsigned>(ActivityDrain.Failure.Code));
        }
        RecordChildRetirementFailure(Root, Completion, ActivityDrain);
        if (NormalCloseRetired)
        {
            Result = {};
            Failure = nullptr;
            ControlFailure = {};
        }
        else
        {
            // 取消引起的异常不是任务失败；保留 Result 中的 Canceled 事实后让任务正常退休。
            if (CancellationRetired && ExceptionFailure.Code == Prism::Fault::Code::Canceled)
                Failure = nullptr;
        }
        Observation.Complete();
        try
        {
            if (Root->Options.Observe)
                Root->Options.Observe({Child->Identity, Child->Target, Result});
        }
        catch (...)
        {
        }
        if (!Failure && Root->Options.Services.Traffic && Child->Identity.StreamId.Value() != 0U)
        {
            const auto Retired = co_await Prism::Foundation::RetireTraffic(Root->Options.Services.Traffic,
                Prism::Foundation::TrafficRetirement{Prism::Foundation::StreamTrafficOwner{
                    Child->Identity.WorkerId, Child->Identity.SessionId, Child->Identity.StreamId}});
            (void)Retired;
        }
        Root->StreamResetOwners.erase(Child->Identity.TaskId.Value());
        if (ChildRetired)
            Child->Retired.store(true, std::memory_order_release);
        UpdateChildStreamCatalog(Child, ChildRetired);
        if (Child->RetirementSlot)
        {
            const auto Slot = *Child->RetirementSlot;
            if (ChildRetired)
            {
                Child->Lease.Release();
                Root->ReleaseChildRetirementSlot(Slot);
                Child->RetirementSlot.reset();
            }
            else
            {
                Root->RetainChildUntilRootRetired(std::move(Completion.Child));
            }
        }
        if (Failure)
        {
            const auto Cause = ControlFailureFromException(Failure);
            Root->RecordTerminalFailure(Cause);
            Root->ExitStatus.store(Cause.Code);
            std::rethrow_exception(Failure);
        }
    }

    auto PreserveChildDrainFailure(Prism::Fault::Failure& Primary, const Prism::Fault::Failure& Next) noexcept
        -> void
    {
        if (Next.Failed() &&
            (!Primary.Failed() ||
                (Primary.Code == Prism::Fault::Code::Canceled && Next.Code != Prism::Fault::Code::Canceled)))
        {
            Primary = Next;
        }
    }

    inline auto DrainRetainedActivity(const std::shared_ptr<RootState>& Root,
        const Prism::SharedIoTransport& Transport, Prism::Fault::Failure& Failure)
        -> Net::awaitable<bool>
    {
        if (!Transport)
            co_return true;
        bool Retired = true;
        for (auto* Layer = Transport.get(); Layer; Layer = Layer->NextLayer())
        {
            const auto Activity = Layer->Activity();
            if (!Activity)
            {
                Retired = false;
                PreserveChildDrainFailure(Failure, Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                continue;
            }
            Activity->Seal();
            auto LayerFailure = Prism::Fault::Failure{};
            try
            {
                const auto Drained = co_await Activity->Drain();
                if (!Drained)
                    LayerFailure = Drained.error();
            }
            catch (...)
            {
                LayerFailure = ControlFailureFromException(std::current_exception());
            }
            const bool LayerRetired = Activity->IsRetired();
            if (!Root->IsExpectedRetirementCancellation(LayerFailure, LayerRetired))
                PreserveChildDrainFailure(Failure, LayerFailure);
            Retired = LayerRetired && Retired;
            if (!LayerRetired && !Failure.Failed())
                PreserveChildDrainFailure(Failure, Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        co_return Retired;
    }

    /** @brief 仅用同 engine 的物理回执和 child 两端 Activity drain 释放 retained owner。 */
    auto DrainRetainedChildren(const std::shared_ptr<RootState>& Root, bool EngineRetired)
        -> Net::awaitable<RetainedChildDrainReceipt>
    {
        RetainedChildDrainReceipt Receipt;
        Prism::Fault::Failure FirstFailure;
        if ((!EngineRetired || !Root->EngineControl) && Root->HasOutstandingChildRetirement())
        {
            Receipt.Retired = false;
            Receipt.Failure = {Prism::Fault::Code::Blocked};
            co_return Receipt;
        }
        for (std::size_t Index = 0; Index < Root->ChildRetirementSlots.size(); ++Index)
        {
            const auto Child = Root->ChildRetirementSlots[Index].Retained;
            if (!Child)
            {
                if (Root->ChildRetirementSlots[Index].Reserved)
                {
                    Receipt.Retired = false;
                    PreserveChildDrainFailure(FirstFailure,
                        Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                }
                continue;
            }
            const auto Inbound = co_await DrainRetainedActivity(Root, Child->Inbound, FirstFailure);
            bool Outbound = Inbound;
            if (Child->Outbound != Child->Inbound)
                Outbound = co_await DrainRetainedActivity(Root, Child->Outbound, FirstFailure);
            if (!Inbound || !Outbound)
            {
                Receipt.Retired = false;
                continue;
            }
            Child->Retired.store(true, std::memory_order_release);
            if (Root->StreamCatalogOwner && Root->StreamCatalogOwner->IsAvailable())
            {
                const Prism::Contract::Ingress::StreamIdentity Identity{Root->Metadata.TaskIdentity.SessionId,
                    Root->Metadata.TaskIdentity.WorkerId, Root->Metadata.TaskIdentity.Generation,
                    Child->Identity.StreamId};
                if (!Root->StreamCatalogOwner->Retire(Identity))
                    Root->StreamCatalogOwner->Disable();
            }
            Child->Lease.Release();
            Child->Inbound.reset();
            Child->Outbound.reset();
            Child->Finish = {};
            Child->Reset = {};
            Child->Reject = {};
            Root->ReleaseChildRetirementSlot(Index);
        }
        if (Root->HasOutstandingChildRetirement())
        {
            Receipt.Retired = false;
            PreserveChildDrainFailure(FirstFailure, Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        Receipt.Failure = FirstFailure;
        co_return Receipt;
    }

    /** @brief 每个真正 wire child 申请 StreamLease、派生父身份，取消 hook 弱持 child。 */
    auto StartChild(std::shared_ptr<RootState> Root, std::shared_ptr<ChildState> Child, const bool DeferStart)
        -> bool
    {
        Child->Root = Root;
        if (DeferStart)
        {
            Child->StartGate = std::make_shared<ChildState::StartSignal>(Root->Executor, 1);
        }
        const auto RetirementSlot = Root->ReserveChildRetirementSlot();
        if (RetirementSlot)
            Child->RetirementSlot = *RetirementSlot;
        else
            Child->Admitted = false;
        if (Root->SelectedWire == Mode::H2Mux)
        {
            (void)Prism::Diagnose::Trace(Root->Metadata.Trace,
                "H2MuxChildSlotReserved Stream={} Available={}", Child->Identity.StreamId.Value(),
                RetirementSlot.has_value());
        }
        if (!Child->ControlFailure)
        {
            Child->ControlFailure = std::make_shared<Prism::Fault::FailState>();
        }
        if (Child->Admitted && Root->Admission)
        {
            auto Lease = Root->Admission.Acquire();
            Child->Admitted = bool(Lease);
            if (Lease)
                Child->Lease = std::move(*Lease);
        }
        auto Identity = Root->Metadata.TaskIdentity;
        Identity.StreamId = Child->Identity.StreamId;
        Prism::Lifecycle::TaskRequest Request{.Context = Prism::Lifecycle::FromParent(Identity),
            .StartOnSubmit = true};
        const auto Weak = std::weak_ptr<ChildState>(Child);
        Request.Cancel = [Weak]
        {
            if (const auto Owner = Weak.lock())
                Owner->Cancel();
        };
        const auto Task = Root->Children->SpawnTracked(std::move(Request), RunChild(Child));
        if (!Task)
        {
            if (Root->SelectedWire == Mode::H2Mux)
            {
                (void)Prism::Diagnose::Trace(Root->Metadata.Trace,
                    "H2MuxChildTaskRejected Stream={} FaultCode={}", Child->Identity.StreamId.Value(),
                    static_cast<unsigned>(Task.error().Code));
            }
            if (Root->StreamCatalogOwner)
                Root->StreamCatalogOwner->Disable();
            Child->Cancel();
            if (Child->RetirementSlot)
                Root->RetainChildUntilRootRetired(std::move(Child));
            return false;
        }
        Child->Identity = Task->Identity();
        if (Child->RetirementSlot && Root->StreamCatalogOwner && Root->StreamCatalogOwner->IsAvailable())
        {
            const auto Binding = Root->Admission.Binding();
            Prism::AccountId Account;
            if (Binding)
            {
                Account = Binding->AccountId();
            }
            std::optional<Prism::Contract::Ingress::StreamProtocol> Protocol;
            switch (Root->SelectedWire)
            {
            case Mode::Smux:
                Protocol = Prism::Contract::Ingress::StreamProtocol::Smux;
                break;
            case Mode::Yamux:
                Protocol = Prism::Contract::Ingress::StreamProtocol::Yamux;
                break;
            case Mode::H2Mux:
                Protocol = Prism::Contract::Ingress::StreamProtocol::H2Mux;
                break;
            case Mode::Auto:
            default:
                Root->StreamCatalogOwner->Disable();
                return true;
            }
            const Prism::Contract::Ingress::StreamDescriptor Descriptor{
                .Identity = {Root->Metadata.TaskIdentity.SessionId, Root->Metadata.TaskIdentity.WorkerId,
                    Root->Metadata.TaskIdentity.Generation, Child->Identity.StreamId},
                .Task = Child->Identity.TaskId,
                .ParentTask = Child->Identity.ParentTaskId,
                .Account = Account,
                .Protocol = *Protocol,
                .State = Prism::Contract::Ingress::StreamState::Active};
            const Prism::Contract::Ingress::StreamResetRequest Scope{Descriptor.Identity,
                Child->Identity.TaskId, Child->Identity.ParentTaskId};
            auto ResetOwner = CreateStreamResetTaskOwner(*Task, Child->ControlFailure, Scope);
            Root->StreamResetOwners.emplace(Child->Identity.TaskId.Value(), ResetOwner);
            const auto Registered = Root->StreamCatalogOwner->Register(Descriptor,
                Prism::Contract::Ingress::StreamResetBinding{ResetOwner});
            if (!Registered)
            {
                (void)Prism::Diagnose::Trace(Root->Metadata.Trace,
                    "H2MuxChildCatalogRejected Stream={} FaultCode={}", Child->Identity.StreamId.Value(),
                    static_cast<unsigned>(Registered.error().Code));
                Root->StreamCatalogOwner->Disable();
                if (Child->StartGate)
                    Child->StartGate->close();
                Child->Cancel();
                return false;
            }
        }
        return true;
    }

    auto OpenChildStart(const std::shared_ptr<ChildState>& Child) noexcept
        -> void
    {
        if (!Child || !Child->StartGate)
            return;
        (void)Child->StartGate->try_send(boost::system::error_code{});
    }
} // namespace Prism::Mux::Detail
