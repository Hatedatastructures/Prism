/**
 * @file RootLife.cpp
 * @brief Mux root 会话运行、引擎接入与资源排空生命周期实现。
 */
#include <Prism/Protocols/Multiplex/Root/Session.hpp>

#include <Prism/Protocols/Multiplex/Root/Child.hpp>
#include <Prism/Protocols/Multiplex/Root/Retirement.hpp>
#include <Prism/Protocols/Multiplex/Root/State.hpp>
#include <Prism/Telemetry/Diagnostic/Logger.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <system_error>
#include <utility>

#include "Wire/Sing.hpp"

namespace Prism::Mux::Detail
{
    namespace
    {
        /**
         * @brief 已退休 root 的重复 Drain 只复核最终化并返回持久首因。
         * @param State 按值持有的根会话状态。
         * @return 等待复核结束，存在持久首因时返回对应错误。
         */
        [[nodiscard]] auto DrainRetiredRootResources(std::shared_ptr<RootState> State)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            try
            {
                if (!State->ReleaseResources())
                {
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                }
            }
            catch (...)
            {
                const auto Failure = RootState::FailureFromException(std::current_exception());
                State->RecordTerminalFailure(Failure);
                co_return std::unexpected(Failure);
            }
            const auto Historical = State->TerminalFailure.Load();
            if (Historical.Failed())
                co_return std::unexpected(Historical);
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
    } // namespace

    RootSession::RootActivity::RootActivity(std::shared_ptr<RootState> Value) : State_(std::move(Value))
    {
    }

    auto RootSession::RootActivity::Seal() noexcept
        -> void
    {
        State_->Lifetime.Seal();
        State_->Children->Seal();
    }

    [[nodiscard]] auto RootSession::RootActivity::Executor() const
        -> Net::any_io_executor
    {
        return State_->Executor;
    }

    [[nodiscard]] auto RootSession::RootActivity::IsRetired() const noexcept
        -> bool
    {
        return State_->ResourcesRetired.load(std::memory_order_acquire);
    }

    [[nodiscard]] auto RootSession::RootActivity::Drain()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        Seal();
        State_->Stop();
        co_await Net::dispatch(State_->Executor, Net::use_awaitable);
        const auto Run = co_await State_->Lifetime.Drain();
        if (!Run)
            State_->RecordTerminalFailure(Run.error());
        const auto Resources = co_await DrainResources(State_);
        if (State_->ResourcesRetired.load(std::memory_order_acquire))
        {
            const auto Failure = State_->TerminalFailure.Load();
            if (Failure.Failed() && Failure.Code != Prism::Fault::Code::Canceled)
                co_return std::unexpected(Failure);
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
        if (!Resources)
            co_return std::unexpected(Resources.error());
        if (!Run)
            co_return std::unexpected(Run.error());
        co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
    }

    [[nodiscard]] auto RootSession::Create(Prism::Contract::MuxRootTicket& Request, const RootOpts& Options)
        -> std::expected<std::shared_ptr<RootSession>, Prism::Fault::Failure>
    {
        if (!Request.BeginSessionCreation())
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        const auto Inbound = Request.Inbound();
        if (!Inbound || !Request.GenerationUseState() ||
            Request.GenerationUseState() != Options.GenerationUseState)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        auto RegistrationNode = std::make_shared<RootRegistryNode>();
        auto State = std::make_shared<RootState>(Inbound, Options);
        auto Root =
            std::shared_ptr<RootSession>(new RootSession(std::move(State), std::move(RegistrationNode)));
        Request.AttachSession(Root);
        Root->State_->ParentStreamLease = Request.TakeParentStreamLease();
        Root->State_->GenerationLease = Request.TakeGenerationUseLease();
        Root->State_->CreateOwner = Request.CreateOwner();
        Root->CreateCommitted_ = true;
        return Root;
    }

    RootSession::~RootSession()
    {
        if (CreateCommitted_)
            Close();
    }

    auto RootSession::SetRetirementOwner(const std::shared_ptr<RootRetirementOwner>& Owner) noexcept
        -> void
    {
        State_->RetirementOwner = Owner;
    }

    [[nodiscard]] auto RootSession::HistoricalFailure() const noexcept
        -> Prism::Fault::Failure
    {
        return State_->TerminalFailure.Load();
    }

    [[nodiscard]] auto RootSession::WasStarted() const noexcept
        -> bool
    {
        return State_->Started.load(std::memory_order_acquire);
    }

    [[nodiscard]] auto RootSession::IsStopping() const noexcept
        -> bool
    {
        return State_->Stopping.load(std::memory_order_acquire);
    }

    [[nodiscard]] auto RootSession::IsRetired() const noexcept
        -> bool
    {
        return State_->ResourcesRetired.load(std::memory_order_acquire);
    }

    auto RootSession::Run(Prism::Contract::MuxRootRequest Request)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const auto State = State_;
        if (State->Started.exchange(true))
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        if (!State->Lifetime.Enter())
        {
            State->Stop();
            // 已注册但未真正进入 Run 的 root 仍持有 generation/parent lease；
            // 失败路径必须走同一条资源最终化，不能只停 传输 就返回。
            const auto Drained = co_await DrainResources(State);
            if (!Drained)
            {
                State->RecordTerminalFailure(Drained.error());
                co_return std::unexpected(Drained.error());
            }
            if (State->Stopping.load(std::memory_order_acquire) &&
                State->Phase.load(std::memory_order_acquire) != RootState::RunPhase::CancellationRequested)
            {
                co_return std::expected<void, Prism::Fault::Failure>{};
            }
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        Prism::Lifecycle::DrainReservation Lifetime(State->Lifetime);
        State->Lease = std::move(Request.Lease);
        if (State->Lease)
        {
            State->Admission = State->Lease.Streams();
        }
        else
        {
            State->Admission = State->Options.Admission;
        }
        State->Metadata = std::move(Request.Metadata);
        State->StreamCatalogOwner = std::move(Request.StreamCatalogOwner);

        std::expected<void, Prism::Fault::Failure> Result;
        std::exception_ptr Fatal;
        if (!Request.GenerationUseState || Request.GenerationUseState != State->Options.GenerationUseState)
        {
            Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            State->RecordTerminalFailure(Result.error());
        }
        else if (!State->GenerationLease)
        {
            Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            State->RecordTerminalFailure(Result.error());
        }
        if (Result)
        {
            try
            {
                Result = co_await Net::co_spawn(State->Executor, Serve(State), Net::use_awaitable);
            }
            catch (const boost::system::system_error& Error)
            {
                const auto Native = static_cast<std::error_code>(Error.code());
                Result = std::unexpected(Prism::Fault::FromNative(Native));
                if (Error.code() != Net::error::operation_aborted)
                {
                    Fatal = std::current_exception();
                }
            }
            catch (const std::system_error& Error)
            {
                Result = std::unexpected(Prism::Fault::FromNative(Error.code()));
                Fatal = std::current_exception();
            }
            catch (...)
            {
                Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
                Fatal = std::current_exception();
            }
        }
        const bool ClosedDuringRun = IsExpectedRootRunCancellation(State, Result);
        if (ClosedDuringRun)
            Result = {};
        else if (!Result)
            State->RecordTerminalFailure(Result.error());
        if (State->PublishRunOutcome())
        {
            State->ExitStatus.store(Prism::Fault::Code::Canceled);
            State->RecordTerminalFailure(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }

        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        State->Stop();
        const auto Drained = co_await DrainResources(State);
        if (!Drained)
        {
            State->RecordTerminalFailure(Drained.error());
            if (Result)
                Result = std::unexpected(Drained.error());
        }
        if (Fatal)
        {
            const auto Context = Prism::Executor::IoContextOwner::Find(State->Executor);
            if (Context && Context->Fatal)
                Context->Fatal->Publish(Fatal);
            State->RecordTerminalFailure(RootState::FailureFromException(Fatal));
            if (Result)
                Result = std::unexpected(RootState::FailureFromException(Fatal));
        }
        if (State->ExitStatus.load() == Prism::Fault::Code::Canceled && Result)
        {
            State->RecordTerminalFailure(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        const auto TerminalFailure = State->TerminalFailure.Load();
        if (TerminalFailure.Failed())
            Result = std::unexpected(TerminalFailure);
        Lifetime.Transfer();
        State->Lifetime.Leave();
        co_return co_await FinalizeRootRunResources(State, std::move(Result));
    }

    [[nodiscard]] auto RootSession::Activity() const
        -> std::shared_ptr<Prism::Contract::TransportAction>
    {
        return Activity_;
    }

    auto RootSession::Cancel() noexcept
        -> void
    {
        Activity_->Seal();
        State_->RequestCancel();
    }

    auto RootSession::Close() noexcept
        -> void
    {
        Activity_->Seal();
        State_->Stop();
    }

    [[nodiscard]] auto RootSession::Drain()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_return co_await Activity_->Drain();
    }

    RootSession::RootSession(std::shared_ptr<RootState> State,
        std::shared_ptr<RootRegistryNode> RegistrationNode)
        : State_(std::move(State)), Activity_(std::make_shared<RootActivity>(State_)),
          RegistrationNode_(std::move(RegistrationNode))
    {
    }

    auto RootSession::RunHttp2(std::shared_ptr<RootState> State, std::shared_ptr<H2Mux::Http2Server> Server)
        -> Net::awaitable<void>
    {
        try
        {
            const auto Result = co_await Server->Run();
            if (!Result)
            {
                RecordHttp2RunFailure(State, Result.error());
            }
            else
            {
                const auto Terminal = Server->ConnectionTerminal();
                if (Terminal.Code == Prism::Fault::Code::ConnectionReset)
                {
                    State->PeerReadFailure.Record(Terminal);
                }
            }
        }
        catch (const boost::system::system_error& Error)
        {
            RecordHttp2RunFailure(State,
                Prism::Fault::FromNative(static_cast<std::error_code>(Error.code())));
            throw;
        }
        catch (const std::system_error& Error)
        {
            RecordHttp2RunFailure(State, Prism::Fault::FromNative(Error.code()));
            throw;
        }
        catch (...)
        {
            State->RecordTerminalFailure(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            throw;
        }
    }

    auto RootSession::ServeHttp2(std::shared_ptr<RootState> State)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        auto Server = std::make_shared<H2Mux::Http2Server>(State->Inbound, State->Options.MaxStreams, true);
        if (!State->EngineControl)
            State->EngineControl = std::make_shared<EngineCloseOwner<H2Mux::Http2Server>>(Server, State);
        Server->BindIdentity(State->Metadata.TaskIdentity);
        if (State->StreamCatalogOwner && !State->StreamCatalogOwner->Enable(State->Options.MaxStreams))
        {
            State->StreamCatalogOwner->Disable();
        }
        Prism::Lifecycle::TaskRequest Request{.Context =
                                                  Prism::Lifecycle::FromParent(State->Metadata.TaskIdentity),
            .StartOnSubmit = true};
        const auto Weak = std::weak_ptr<H2Mux::Http2Server>(Server);
        Request.Cancel = [Weak]
        {
            if (const auto Owner = Weak.lock())
                Owner->Cancel();
        };
        if (!State->Loops->SpawnTracked(std::move(Request), RunHttp2(State, Server)))
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        while (!State->Stopping.load())
        {
            const auto Stream = co_await Server->AcceptStream();
            if (!Stream)
                break;
            (void)Prism::Diagnose::Trace(State->Metadata.Trace, "H2MuxStreamAccepted Stream={}",
                Stream->StreamId());
            auto Child = std::make_shared<ChildState>();
            Child->Inbound = Stream;
            Child->Identity.StreamId = Prism::StreamId{static_cast<std::uint64_t>(Stream->StreamId())};
            Child->Reject = [WeakStream = std::weak_ptr<H2Mux::Http2Stream>(Stream)]
            {
                if (const auto Owner = WeakStream.lock())
                    (void)Owner->Close();
            };
            Child->Reset = [WeakStream = std::weak_ptr<H2Mux::Http2Stream>(
                                Stream)]() -> std::expected<void, Prism::Fault::Failure>
            {
                if (const auto Owner = WeakStream.lock())
                {
                    return Owner->Cancel();
                }
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            };
            Child->Finish = [Stream] { return Stream->DrainTerminations(); };
            if (!StartChild(State, Child, true))
            {
                // 单个 child 的准入/登记失败只拒绝该流，不能让兄弟流和根一起终止。
                (void)Prism::Diagnose::Trace(State->Metadata.Trace, "H2MuxChildStartRejected Stream={}",
                    Stream->StreamId());
                (void)Stream->Close();
                continue;
            }
            const auto Accepted = co_await Stream->AcceptRequest();
            if (!Accepted)
            {
                (void)Prism::Diagnose::Trace(State->Metadata.Trace,
                    "H2MuxRequestAcceptFailed Stream={} FaultCode={}", Stream->StreamId(),
                    static_cast<unsigned>(Accepted.error().Code));
                State->RecordTerminalFailure(Accepted.error());
                Child->Cancel();
                (void)Stream->Close();
                continue;
            }
            (void)Prism::Diagnose::Trace(State->Metadata.Trace, "H2MuxRequestAccepted Stream={}",
                Stream->StreamId());
            OpenChildStart(Child);
        }
        State->Stop();
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto RootSession::Serve(std::shared_ptr<RootState> State)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (State->Stopping.load())
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        const auto Envelope = co_await Prism::Mux::Detail::SingMux::ReadSessionRequest(State->Inbound);
        if (!Envelope)
        {
            const auto ErrorCode = Envelope.error().Code;
            auto Level = Prism::Diagnose::LogLevel::Warn;
            if (ErrorCode == Prism::Fault::Code::Eof || ErrorCode == Prism::Fault::Code::Canceled)
            {
                Level = Prism::Diagnose::LogLevel::Debug;
            }
            (void)Prism::Diagnose::Detail::SubmitFormatted(
                Prism::Diagnose::Detail::SubmitRequest{Level, &State->Metadata.Trace, {},
                    Prism::Diagnose::SubmissionKind::Ordinary},
                "MuxRootRequestReadFailed Session={} FaultCode={} Native={}/{}",
                State->Metadata.TaskIdentity.SessionId.Value(), Prism::Fault::Describe(ErrorCode),
                Envelope.error().Native.category().name(), Envelope.error().Native.value());
            co_return std::unexpected(Envelope.error());
        }
        const auto Selected = Envelope->Request.Wire;
        if (Envelope->Terminal)
        {
            const auto TerminalCode = Envelope->Terminal->Code;
            auto Level = Prism::Diagnose::LogLevel::Warn;
            if (TerminalCode == Prism::Fault::Code::Eof || TerminalCode == Prism::Fault::Code::Canceled)
            {
                Level = Prism::Diagnose::LogLevel::Debug;
            }
            (void)Prism::Diagnose::Detail::SubmitFormatted(
                Prism::Diagnose::Detail::SubmitRequest{Level, &State->Metadata.Trace, {},
                    Prism::Diagnose::SubmissionKind::Ordinary},
                "MuxRootRequestTerminal Wire={} Session={} FaultCode={} Native={}/{}",
                Prism::Mux::ModeName(Selected), State->Metadata.TaskIdentity.SessionId.Value(),
                Prism::Fault::Describe(TerminalCode), Envelope->Terminal->Native.category().name(),
                Envelope->Terminal->Native.value());
            co_return std::unexpected(*Envelope->Terminal);
        }
        if (State->Options.Wire != Mode::Auto && State->Options.Wire != Selected)
        {
            (void)Prism::Diagnose::Warn(State->Metadata.Trace,
                "MuxRootWireRejected Selected={} Configured={} Session={}", Prism::Mux::ModeName(Selected),
                Prism::Mux::ModeName(State->Options.Wire), State->Metadata.TaskIdentity.SessionId.Value());
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
        }
        State->SelectedWire = Selected;
        (void)Prism::Diagnose::Trace(State->Metadata.Trace, "MuxRootWireSelected Wire={}",
            Prism::Mux::ModeName(Selected));
        switch (Selected)
        {
        case Mode::Smux:
            co_return co_await ServeEngine<Smux::Server<>>(State);
        case Mode::Yamux:
            co_return co_await ServeEngine<Yamux::Server<>>(State);
        case Mode::H2Mux:
            co_return co_await ServeHttp2(State);
        case Mode::Auto:
        default:
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::BadMessage});
        }
    }

    [[nodiscard]] auto RootSession::DrainResources(std::shared_ptr<RootState> State)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        boost::system::error_code GateError;
        co_await State->DrainGate->async_receive(Net::redirect_error(Net::use_awaitable, GateError));

        /** @brief 离开作用域时归还根会话排空门控。 */
        struct DrainRelease final
        {
            /** @brief 持有待归还的根排空门控通道。 */
            std::shared_ptr<Net::experimental::concurrent_channel<void(boost::system::error_code)>> Gate;

            /** @brief 归还根排空门控令牌。 */
            ~DrainRelease() noexcept
            {
                if (Gate)
                    (void)Gate->try_send(boost::system::error_code{});
            }
        } Release{State->DrainGate};

        if (GateError)
        {
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(GateError)));
        }
        if (State->ResourcesRetired.load())
            co_return co_await DrainRetiredRootResources(std::move(State));
        State->ResourcesReadyForFinalization.store(false, std::memory_order_release);
        try
        {
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            co_await Net::dispatch(State->Executor, Net::use_awaitable);
        }
        catch (...)
        {
            const auto Failure = RootState::FailureFromException(std::current_exception());
            State->RecordTerminalFailure(Failure);
            co_return std::unexpected(Failure);
        }
        bool ScopesRetired = true;
        try
        {
            const auto Children = co_await State->DrainTaskScope(State->Children);
            if (!Children)
                ScopesRetired = false;
        }
        catch (...)
        {
            ScopesRetired = false;
            State->RecordTerminalFailure(RootState::FailureFromException(std::current_exception()));
        }
        State->Loops->Seal();
        try
        {
            const auto Loops = co_await State->DrainTaskScope(State->Loops);
            if (!Loops)
                ScopesRetired = false;
        }
        catch (...)
        {
            ScopesRetired = false;
            State->RecordTerminalFailure(RootState::FailureFromException(std::current_exception()));
        }
        const auto Engine = co_await DrainRootEngine(State);
        const auto Carrier = co_await DrainRootCarrier(State, Engine.H2Retired);
        if (Carrier.Failure.Failed())
            State->RecordTerminalFailure(Carrier.Failure);
        co_await Net::dispatch(State->Executor, Net::use_awaitable);
        const auto RetainedChildren = co_await DrainRetainedChildren(State, Engine.Retired);
        if (RetainedChildren.Failure.Failed())
            State->RecordTerminalFailure(RetainedChildren.Failure);
        if (!RetainedChildren.Retired)
        {
            auto Failure = State->TerminalFailure.Load();
            if (!Failure.Failed())
                Failure = {Prism::Fault::Code::Blocked};
            co_return std::unexpected(Failure);
        }
        if (!ScopesRetired || !Engine.Retired || !Carrier.Retired)
        {
            auto Failure = State->TerminalFailure.Load();
            if (!Failure.Failed())
                Failure = {Prism::Fault::Code::Blocked};
            State->RecordTerminalFailure(Failure);
            co_return std::unexpected(Failure);
        }
        if (State->Lifetime.Active() != 0U && !State->Lifetime.IsBlocked())
        {
            State->ResourcesReadyForFinalization.store(true, std::memory_order_release);
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
        if (State->Lifetime.Active() != 0U || State->Lifetime.IsBlocked())
        {
            const Prism::Fault::Failure Failure{Prism::Fault::Code::Blocked};
            State->RecordTerminalFailure(Failure);
            co_return std::unexpected(Failure);
        }
        try
        {
            if (!State->ReleaseResources())
            {
                const Prism::Fault::Failure Failure{Prism::Fault::Code::Blocked};
                State->RecordTerminalFailure(Failure);
                co_return std::unexpected(Failure);
            }
        }
        catch (...)
        {
            const auto Failure = RootState::FailureFromException(std::current_exception());
            State->RecordTerminalFailure(Failure);
            co_return std::unexpected(Failure);
        }
        const auto Historical = State->TerminalFailure.Load();
        if (Historical.Failed())
            co_return std::unexpected(Historical);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }
} // namespace Prism::Mux::Detail
