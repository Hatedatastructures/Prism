/**
 * @file Server.cpp
 * @brief XHTTP Stream-one 服务端接入与驱动实现。
 */
#include <Prism/Protocols/Xhttp/H2Read.hpp>
#include <Prism/Protocols/Xhttp/Stream/Server.hpp>
#include <Prism/Protocols/Xhttp/StreamIo/DataWriter.hpp>

namespace Prism::Xhttp::Detail
{
    auto ServerState::CloseAndDrain()
        -> Net::awaitable<FactoryRetirementReceipt>
    {
        return Detail::CloseAndDrainState(*this);
    }

    auto CloseServerOwnerOnExecutor(const std::shared_ptr<ServerState>& State) noexcept
        -> Prism::Fault::Failure
    {
        State->Closing.store(true, std::memory_order_release);
        auto FirstFailure = SealStreamWrites(State->Session);
        const auto Record = [&FirstFailure](Prism::IoTransport::ControlResult Result) noexcept
        {
            if (!Result && FirstFailure.Succeeded())
                FirstFailure = Result.error();
        };
        if (State->Transport && !State->Transport->DrainTerminalPending())
            Record(State->Transport->Close());
        if (State->Encrypted)
        {
            try
            {
                Record(State->Encrypted->Cancel());
            }
            catch (...)
            {
                if (FirstFailure.Succeeded())
                    FirstFailure =
                        Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
            }
        }
        if (State->Wire)
            State->Wire->Close();
        if (State->Encrypted)
        {
            try
            {
                Record(State->Encrypted->Close());
            }
            catch (...)
            {
                if (FirstFailure.Succeeded())
                    FirstFailure =
                        Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception());
            }
        }
        if (Detail::IsLocalCloseCancellation(true, FirstFailure))
            FirstFailure = {};
        if (State->Transport)
        {
            State->Transport->RecordCloseFailure(FirstFailure);
            if (FirstFailure.Failed())
                State->Transport->NotifyError(Prism::Fault::ToNative(FirstFailure));
        }
        return FirstFailure;
    }

    auto CloseServerOwner(const std::weak_ptr<ServerState>& WeakState) noexcept
        -> Prism::Fault::Failure
    {
        const auto State = WeakState.lock();
        if (!State)
        {
            return {};
        }
        if (State->Closing.exchange(true))
        {
            return State->CloseFailureValue();
        }
        return CloseServerOwnerOnExecutor(State);
    }

    auto HandleServerWireFailure(const std::weak_ptr<ServerState>& WeakState,
        const Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (const auto State = WeakState.lock(); State && State->Transport)
        {
            State->Transport->HandleOutputFailure(Failure,
                [&WeakState] { (void)CloseServerOwner(WeakState); });
            return;
        }
        (void)CloseServerOwner(WeakState);
    }

    auto FailServerControl(const std::shared_ptr<ServerState>& State, Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (!Failure.Failed())
        {
            Failure = {Prism::Fault::Code::ProtocolError};
        }
        State->Transport->RecordCloseFailure(Failure);
        State->Transport->NotifyError(Prism::Fault::ToNative(Failure));
        const auto Closed = CloseServerOwner(std::weak_ptr<ServerState>(State));
        if (Closed.Failed())
        {
            State->Transport->RecordCloseFailure(Closed);
        }
    }

    auto FinishServerStream(const std::weak_ptr<ServerState>& WeakState, const std::int32_t StreamId)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const auto State = WeakState.lock();
        if (!State)
        {
            co_return std::unexpected(Prism::Fault::FromNative(std::make_error_code(std::errc::broken_pipe)));
        }
        co_return co_await State->Wire->Finish(StreamId);
    }

    auto HandleServerHeaders(const std::weak_ptr<ServerState>& WeakState, const ServerHeadersEvent& Event)
        -> void
    {
        const auto State = WeakState.lock();
        if (!State)
        {
            return;
        }
        if (State->Transport->StreamId_ >= 0)
        {
            if (Event.StreamId != State->Transport->StreamId_)
            {
                const auto Reset = State->Session->ResetStream(Event.StreamId, h2::ErrorRefusedStream);
                if (!Reset)
                    FailServerControl(State, Reset.error());
            }
            return;
        }
        bool IsPost = false;
        bool HostOk = State->Host.empty();
        std::string_view Path;
        for (const auto& Header : Event.Headers)
        {
            if (Header.Name == ":method" && Header.Value == "POST")
            {
                IsPost = true;
            }
            else if (Header.Name == ":path")
            {
                Path = Header.Value;
            }
            else if (Header.Name == ":authority")
            {
                HostOk = State->Host.empty() || Header.Value == State->Host;
            }
        }
        const std::string_view Base(State->Path.data(), State->Path.size());
        bool PathOk = Path.rfind(Base, 0) == 0;
        if (Base == "/")
        {
            PathOk = Path.rfind('/', 0) == 0;
        }
        if (!IsPost || !PathOk || !HostOk)
        {
            const auto Reset = State->Session->ResetStream(Event.StreamId, 1);
            if (!Reset)
            {
                FailServerControl(State, Reset.error());
                return;
            }
            State->Transport->NotifyError(std::make_error_code(std::errc::protocol_error));
            return;
        }
        State->Transport->BindStream(Event.StreamId);
        const auto Headers = State->Session->SubmitHeaders(Event.StreamId,
            {{":status", "200"}, {"content-type", "text/event-stream"}}, false);
        if (!Headers)
        {
            FailServerControl(State, Headers.error());
            return;
        }
        if (Event.EndStream)
        {
            State->Transport->NotifyEof();
        }
    }

    auto HandleServerData(const std::weak_ptr<ServerState>& WeakState, const std::int32_t StreamId,
        std::span<const std::byte> Data)
        -> void
    {
        if (const auto State = WeakState.lock(); State && StreamId == State->Transport->StreamId_)
        {
            State->Transport->Push(Data);
        }
    }

    auto HandleServerClose(const std::weak_ptr<ServerState>& WeakState,
        const h2::StreamReceiveClosure& Closure)
        -> void
    {
        if (const auto State = WeakState.lock(); State && Closure.StreamId == State->Transport->StreamId_)
        {
            if (Closure.Kind == h2::StreamReceiveClosureKind::EndStream)
            {
                State->Transport->NotifyEof();
            }
            else
            {
                auto Code = Prism::Fault::Code::ProtocolError;
                /** @brief 取消和无错误的关闭均按连接复位交付。 */
                const bool IsResetNotification =
                    Closure.ErrorCode == h2::ErrorCancel || Closure.ErrorCode == h2::ErrorNoError;
                if (IsResetNotification)
                {
                    Code = Prism::Fault::Code::ConnectionReset;
                }
                std::error_code Native;
                if (Code == Prism::Fault::Code::ProtocolError)
                {
                    Native = std::make_error_code(std::errc::protocol_error);
                }
                State->Transport->NotifyReadTerminal({Code, Native});
            }
        }
    }

    /**
     * @brief 尝试在预算内同步读取 XHTTP 数据面，避免就绪路径协程分配。
     * @param Plane 借用的数据面指针；为空时返回 IoError。
     * @param Buffer 借用的读取缓冲。
     * @param[in,out] SyncReads 连续同步读取计数。
     * @return 同步取得结果或数据面缺失时返回值，否则返回空。
     */
    [[nodiscard]] auto TryReadServerPlaneSync(Prism::Transport::ByteStream* Plane,
        std::span<std::byte> Buffer, std::size_t& SyncReads) noexcept
        -> std::optional<Prism::IoResult>
    {
        if (!Plane)
            return Prism::IoResult{0U, {Prism::Fault::Code::IoError}};
        if (SyncReads < 4U)
        {
            if (const auto Sync = Plane->TryReadSomeSync(Buffer))
            {
                ++SyncReads;
                return Sync;
            }
        }
        SyncReads = 0U;
        return std::nullopt;
    }

    [[nodiscard]] auto DriveServerSession(const std::shared_ptr<ServerState>& State,
        std::span<std::byte> Buffer, ServerDriverOutcome& Outcome)
        -> Net::awaitable<void>
    {
        bool CleanEof = false;
        std::size_t SyncReads = 0U;
        while (true)
        {
            Prism::Transport::ByteStream* Plane = nullptr;
            if (State->Wire)
                Plane = State->Wire->Plane();
            auto SyncPart = TryReadServerPlaneSync(Plane, Buffer, SyncReads);
            Prism::IoResult Part;
            if (SyncPart)
                Part = *SyncPart;
            else
                Part = co_await Plane->ReadSome(Buffer);
            const auto Read = Part.Bytes;
            if (Read != 0U && Part.Failure.Code == Prism::Fault::Code::Eof)
                State->Transport->PreserveAcceptedDataForOutputFailure();
            const auto Step = ProcessHttp2ReadCompletion(*State->Session, Buffer, Part);
            const auto ReadFailure = Step.Failure;
            CleanEof =
                Step.ReadTerminal && (!ReadFailure.Failed() || ReadFailure.Code == Prism::Fault::Code::Eof);
            if (CleanEof && State->Wire)
                State->Wire->NotifyInputClosed(ReadFailure);
            if (Read > Buffer.size())
            {
                Outcome.Failed = true;
                Outcome.Failure = {Prism::Fault::Code::InvalidArgument};
                break;
            }
            if (ReadFailure.Failed() && !CleanEof)
            {
                const bool LocalClose = Detail::IsLocalCloseCancellation(
                    State->Closing.load(std::memory_order_acquire), ReadFailure);
                if (LocalClose)
                {
                    Outcome.Failure = {};
                    if (Step.ReadTerminal)
                        State->Transport->NotifyReadTerminal({Prism::Fault::Code::Eof});
                    break;
                }
                Outcome.Failed = true;
                Outcome.Failure = ReadFailure;
                if (Step.ReadTerminal)
                    State->Transport->NotifyReadTerminal(ReadFailure);
                else
                    State->Transport->NotifyError(Prism::Fault::ToNative(ReadFailure));
                break;
            }
            if (Read == 0)
            {
                if (Step.ReadTerminal)
                {
                    const bool LocalClose = Detail::IsLocalCloseCancellation(
                        State->Closing.load(std::memory_order_acquire), ReadFailure);
                    if (LocalClose)
                    {
                        State->Transport->NotifyReadTerminal({Prism::Fault::Code::Eof});
                        break;
                    }
                    if (ReadFailure.Failed())
                    {
                        Outcome.Failure = ReadFailure;
                    }
                    else
                    {
                        Outcome.Failure = {Prism::Fault::Code::Eof};
                    }
                    CleanEof = Outcome.Failure.Code == Prism::Fault::Code::Eof;
                    Outcome.Failed = !CleanEof;
                    if (CleanEof)
                        State->Transport->NotifyEof();
                    else
                        State->Transport->NotifyReadTerminal(Outcome.Failure);
                }
                else
                {
                    Outcome.Failure = {Prism::Fault::Code::WouldBlock};
                    Outcome.Failed = true;
                }
                break;
            }
            if (State->Session->PendingOutputBytes() != 0)
            {
                const auto Written = State->Wire->PostControl();
                if (!Written)
                {
                    Outcome.Failed = true;
                    Outcome.Failure = Written.error();
                    NotifyHttp2OutputFailure(*State->Transport, Step, Written.error());
                    break;
                }
            }
            if (CleanEof)
            {
                if (Step.ReadTerminal)
                    State->Transport->NotifyEof();
                Outcome.Failure = ReadFailure;
                break;
            }
            if (Step.ReadTerminal)
            {
                State->Transport->NotifyReadTerminal(ReadFailure);
                Outcome.Failure = ReadFailure;
                CleanEof = Outcome.Failure.Succeeded();
                Outcome.Failed = !CleanEof;
                break;
            }
            if (State->HasCloseFailure())
            {
                Outcome.Failed = true;
                Outcome.Failure = State->CloseFailureValue();
                break;
            }
        }
    }

    auto RunServerDriver(std::shared_ptr<ServerState> State)
        -> Net::awaitable<void>
    {
        std::vector<std::byte> Buffer(65536U);
        ServerDriverOutcome Outcome;
        co_await DriveServerSession(State, Buffer, Outcome);
        if (State->Transport->DrainTerminalPending())
        {
            const auto CloseFailure = CloseServerOwner(std::weak_ptr<ServerState>(State));
            if (Outcome.Failure.Succeeded() && CloseFailure.Failed())
                Outcome.Failure = CloseFailure;
        }
        if (Outcome.Failed || State->HasCloseFailure())
        {
            const auto CloseFailure = CloseServerOwner(std::weak_ptr<ServerState>(State));
            if (Outcome.Failure.Succeeded() && CloseFailure.Failed())
                Outcome.Failure = CloseFailure;
            if (Outcome.Failure.Succeeded())
                Outcome.Failure = {Prism::Fault::Code::IoError};
            State->DriverFailure = Outcome.Failure;
            if (State->Transport && !State->Transport->DrainTerminalPending())
                State->Transport->NotifyError(Prism::Fault::ToNative(Outcome.Failure));
        }
        else
        {
            // 干净 EOF 会保留终止码，但不构成失败；此处只发布成功回执。
            State->DriverFailure = {};
            if (!State->Transport->DrainTerminalPending())
                State->Transport->NotifyEof();
        }
    }

    auto CompleteServerDriver(const std::shared_ptr<ServerState>& State, std::exception_ptr Exception)
        -> void
    {
        if (Exception)
        {
            State->DriverFailure = FailureFromException(std::move(Exception));
            if (State->Transport)
                State->Transport->NotifyError(Prism::Fault::ToNative(State->DriverFailure));
            const auto Closed = CloseServerOwner(std::weak_ptr<ServerState>(State));
            if (State->DriverFailure.Succeeded() && Closed.Failed())
                State->DriverFailure = Closed;
        }
        (void)State->DriverDone->try_send(boost::system::error_code{}, State->DriverFailure);
    }

    auto StartServerDriver(const std::shared_ptr<ServerState>& State)
        -> void
    {
        Net::co_spawn(State->Encrypted->Executor(), RunServerDriver(State),
            [State](std::exception_ptr Exception) { CompleteServerDriver(State, std::move(Exception)); });
        State->DriverStarted = true;
    }

    [[nodiscard]] auto XhttpAccept::Run(Prism::Contract::InboundAdmission& Admission)
        -> Net::awaitable<ServerAcceptResult>
    {
        std::shared_ptr<RetireCtrl<ServerState>> Retirement;
        std::optional<ServerAcceptResult> Outcome;
        std::exception_ptr Fatal;
        try
        {
            Retirement = RetireCtrl<ServerState>::Prepare(Raw_->Executor());
            Outcome = co_await RunCore(Admission, *Retirement);
        }
        catch (...)
        {
            Fatal = std::current_exception();
        }
        if (Fatal)
        {
            auto Cause = FailureFromException(std::move(Fatal));
            const auto InboundFailure = co_await Admission.Retire(Cause);
            if (Cause.Succeeded() && InboundFailure.Failed())
                Cause = InboundFailure;
            if (Retirement)
            {
                const auto OwnerFailure = co_await Retirement->Retire(Cause);
                if (Cause.Succeeded() && OwnerFailure.Failed())
                    Cause = OwnerFailure;
            }
            co_return std::unexpected(Cause);
        }
        co_return std::move(*Outcome);
    }

    XhttpAccept::XhttpAccept(XhttpAcceptRequest Request)
        : Raw_(std::move(Request.Raw)), SslCtx_(Request.SslContext), Cfg_(std::move(Request.Configuration))
    {
    }

    [[nodiscard]] auto XhttpAccept::RunCore(Prism::Contract::InboundAdmission& Admission,
        RetireCtrl<ServerState>& Retirement)
        -> Net::awaitable<ServerAcceptResult>
    {
        if (!Raw_)
        {
            co_return std::unexpected(
                co_await Admission.Retire(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument}));
        }
        if (!Cfg_.Enabled() || Cfg_.IsSplit())
            co_return std::unexpected(
                co_await Admission.Retire(Prism::Fault::Failure{Prism::Fault::Code::NotSupported}));
        auto Handshake = co_await Prism::Transport::Encrypted::SslHandshake({std::move(Raw_), SslCtx_,
            std::chrono::steady_clock::now() + Prism::Transport::Encrypted::DefaultHandshakeTimeout});
        if (Handshake.Failure.Code != Prism::Fault::Code::Success || !Handshake.Stream)
        {
            auto Failure = Handshake.Failure;
            if (Failure.Succeeded())
                Failure = {Prism::Fault::Code::TlsHsfail};
            if (Handshake.Recovered)
            {
                const auto Tracked = Admission.Track(Handshake.Recovered);
                if (!Tracked && Failure.Succeeded())
                    Failure = Tracked.error();
            }
            if (Handshake.Stream)
            {
                auto TlsOwner = std::make_shared<Prism::Transport::Encrypted>(std::move(Handshake.Stream));
                auto Child = std::static_pointer_cast<Prism::IoTransport>(TlsOwner);
                const auto Tracked = Admission.Track(Child);
                if (!Tracked)
                {
                    Prism::Contract::ProtocolDataPlane Plane;
                    Plane.Root = Prism::Contract::StreamDataPlane{Child, {}};
                    const auto Rejected = co_await Admission.Reject(std::move(Plane), Failure);
                    const auto Retired = co_await Retirement.Retire(Rejected.error());
                    co_return std::unexpected(Retired);
                }
            }
            co_return std::unexpected(co_await Admission.Retire(Failure));
        }
        auto State = std::make_shared<ServerState>();
        State->Encrypted = std::make_shared<Prism::Transport::Encrypted>(std::move(Handshake.Stream));
        Retirement.Attach(State);
        Admission.Release();
        auto Endpoint = co_await Prism::Transport::Encrypted::Activate(State->Encrypted);
        if (!Endpoint)
            co_return std::unexpected(co_await Retirement.Retire(Endpoint.error()));
        State->Session = std::make_shared<h2::Session>(State->Encrypted->Executor(), true,
            h2::ReceiveCreditPolicy::Deferred);
        State->Session->SendSettings(WideDataSettings);
        State->Path = Cfg_.Path;
        State->Host = Cfg_.Host;
        State->Wire = std::make_shared<h2detail::WirePump>(std::move(*Endpoint), State->Session,
            [WeakState = std::weak_ptr<ServerState>(State)](const Prism::Fault::Failure Failure)
            { HandleServerWireFailure(WeakState, Failure); });
        State->DriverDone = std::make_shared<DriverCompletionChannel>(State->Encrypted->Executor(), 1);
        const std::weak_ptr<ServerState> WeakState = State;
        State->Transport = std::make_shared<StreamIo>(StreamIo::Options{.Executor =
                                                                            State->Encrypted->Executor(),
            .Write = [WeakState](std::int32_t StreamId, std::span<const std::byte> Data)
            { return SubmitStreamData(WeakState.lock(), StreamDataWrite{StreamId, Data}); },
            .Finish = [WeakState](std::int32_t StreamId) { return FinishServerStream(WeakState, StreamId); },
            .CloseOwner = [WeakState]() -> Prism::Fault::Failure { return CloseServerOwner(WeakState); },
            .Consume = [WeakState](std::size_t Bytes)
            { return ReturnStreamCredit(WeakState.lock(), Bytes); }});
        State->Session->OnHeaders =
            [WeakState](std::int32_t StreamId, const h2::HeaderList& Headers, bool EndStream)
        { HandleServerHeaders(WeakState, ServerHeadersEvent{StreamId, Headers, EndStream}); };
        State->Session->OnData = [WeakState](std::int32_t StreamId, std::span<const std::byte> Data)
        { HandleServerData(WeakState, StreamId, Data); };
        State->Session->OnStreamClose = [WeakState](const h2::StreamReceiveClosure& Closure)
        { HandleServerClose(WeakState, Closure); };

        StartServerDriver(State);
        auto Accepted =
            std::make_shared<AcceptLink<ServerState>>(Retirement.shared_from_this(), State->Transport);
        co_return ServerAcceptance{Prism::SharedIoTransport{std::move(Accepted)},
            std::move(Handshake.Negotiated)};
    }

} // namespace Prism::Xhttp::Detail
