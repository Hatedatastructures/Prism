/**
 * @file Client.cpp
 * @brief XHTTP Stream-one 客户端连接与驱动实现。
 */
#include <Prism/Protocols/Xhttp/Detail/Http2/H2Read.hpp>
#include <Prism/Protocols/Xhttp/Detail/Stream/DataWriter.hpp>
#include <Prism/Protocols/Xhttp/Detail/Stream/Client.hpp>

namespace Prism::Xhttp::Detail
{
    auto CloseClientOwnerOnExecutor(const std::shared_ptr<CliState>& State) noexcept
        -> Prism::Fault::Failure
    {
        State->Closing.store(true, std::memory_order_release);
        auto FirstFailure = SealStreamWrites(State->Session);
        const auto Record = [&FirstFailure](Prism::IoCarrier::ControlResult Result) noexcept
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
                        Prism::Contract::InboundAdm::ExceptionFailure(std::current_exception());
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
                        Prism::Contract::InboundAdm::ExceptionFailure(std::current_exception());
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

    auto CloseClientOwner(const std::weak_ptr<CliState>& WeakState) noexcept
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
        return CloseClientOwnerOnExecutor(State);
    }

    auto HandleClientWireFailure(const std::weak_ptr<CliState>& WeakState,
                                 const Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (const auto State = WeakState.lock(); State && State->Transport)
        {
            State->Transport->HandleOutputFailure(Failure,
                                                  [&WeakState] { (void)CloseClientOwner(WeakState); });
            return;
        }
        (void)CloseClientOwner(WeakState);
    }

    [[nodiscard]] auto FlushClientFrames(const std::shared_ptr<CliState>& State)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_return co_await State->Wire->FlushControl();
    }

    auto FinishClientStream(const std::weak_ptr<CliState>& WeakState, const std::int32_t StreamId)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const auto State = WeakState.lock();
        if (!State)
        {
            co_return std::unexpected(Prism::Fault::FromNative(std::make_error_code(std::errc::broken_pipe)));
        }
        co_return co_await State->Wire->Finish(StreamId);
    }

    auto HandleClientHeaders(const std::weak_ptr<CliState>& WeakState, const ClientHeadersEvent& Event)
        -> void
    {
        const auto State = WeakState.lock();
        if (!State || Event.StreamId != State->Transport->StreamId_)
        {
            return;
        }
        bool StatusOk = false;
        for (const auto& Header : Event.Headers)
        {
            if (Header.Name == ":status" && Header.Value == "200")
            {
                StatusOk = true;
            }
        }
        // Stream-one 使用响应流传输数据；这里只检查状态码，不限制 Content-Type。
        const bool Accepted = StatusOk;
        Prism::Fault::Failure Failure;
        if (!Accepted)
        {
            Failure = {Prism::Fault::Code::ProtocolError};
        }
        (void)State->Response->try_send(boost::system::error_code{}, Failure, Accepted);
        if (Event.EndStream)
        {
            State->Transport->NotifyEof();
        }
    }

    auto HandleClientData(const std::weak_ptr<CliState>& WeakState, const std::int32_t StreamId,
                          std::span<const std::byte> Data)
        -> void
    {
        if (const auto State = WeakState.lock(); State && StreamId == State->Transport->StreamId_)
        {
            State->Transport->Push(Data);
        }
    }

    auto HandleClientClose(const std::weak_ptr<CliState>& WeakState,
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
                if (State->Wire)
                    State->Wire->Close();
            }
        }
    }

    /**
     * @brief 保留已有的读取失败，或为无错误终态补充 EOF。
     * @param ReadFailure 读取完成时得到的失败值。
     * @return 已有失败或新的 EOF 值。
     */
    [[nodiscard]] static auto TerminalReadFailure(const Prism::Fault::Failure& ReadFailure) noexcept
        -> Prism::Fault::Failure
    {
        if (ReadFailure.Failed())
        {
            return ReadFailure;
        }
        return {Prism::Fault::Code::Eof};
    }

    [[nodiscard]] auto DriveClientSession(const std::shared_ptr<CliState>& State,
                                          std::span<std::byte> Buffer, ClientDriverOutcome& Outcome)
        -> Net::awaitable<void>
    {
        bool CleanEof = false;
        while (true)
        {
            Prism::IoResult Part;
            Prism::Transport::ByteStream* Plane = nullptr;
            if (State->Wire)
            {
                Plane = State->Wire->Plane();
            }
            if (Plane)
            {
                Part = co_await Plane->ReadSome(Buffer);
            }
            else
            {
                Part.Failure = {Prism::Fault::Code::IoError};
            }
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
                    Outcome.LocalCloseCompletion = true;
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
                        Outcome.LocalCloseCompletion = true;
                        State->Transport->NotifyReadTerminal({Prism::Fault::Code::Eof});
                        break;
                    }
                    Outcome.Failure = TerminalReadFailure(ReadFailure);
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
                const auto Written = co_await State->Wire->FlushControl();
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

    auto RunClientDriver(std::shared_ptr<CliState> State)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 16384> Buffer{};
        ClientDriverOutcome Outcome;
        co_await DriveClientSession(State, Buffer, Outcome);
        if (State->Transport->DrainTerminalPending())
        {
            const auto CloseFailure = CloseClientOwner(std::weak_ptr<CliState>(State));
            if (Outcome.Failure.Succeeded() && CloseFailure.Failed())
                Outcome.Failure = CloseFailure;
        }
        if (Outcome.Failed || State->HasCloseFailure())
        {
            auto NotifyFailure = Outcome.Failure;
            if (NotifyFailure.Succeeded())
            {
                NotifyFailure = {Prism::Fault::Code::IoError};
            }
            if (!State->Transport->DrainTerminalPending())
                State->Transport->NotifyError(Prism::Fault::ToNative(NotifyFailure));
            const auto CloseFailure = CloseClientOwner(std::weak_ptr<CliState>(State));
            if (Outcome.Failure.Succeeded() && CloseFailure.Failed())
                Outcome.Failure = CloseFailure;
            if (Outcome.Failure.Succeeded())
                Outcome.Failure = {Prism::Fault::Code::IoError};
        }
        else
        {
            if (!State->Transport->DrainTerminalPending())
                State->Transport->NotifyEof();
            if (Outcome.LocalCloseCompletion)
                Outcome.Failure = {};
            else if (Outcome.Failure.Succeeded())
                Outcome.Failure = {Prism::Fault::Code::Eof};
        }
        (void)State->Response->try_send(boost::system::error_code{}, Outcome.Failure, false);
    }

    [[nodiscard]] auto MakeClientState(std::shared_ptr<Prism::Transport::Encrypted> Encrypted,
                                       std::shared_ptr<Prism::Transport::ByteStream> Endpoint)
        -> std::shared_ptr<CliState>
    {
        auto State = std::make_shared<CliState>();
        State->Encrypted = std::move(Encrypted);
        State->Session = std::make_shared<h2::Session>(State->Encrypted->Executor(), false,
                                                       h2::ReceiveCreditPolicy::Deferred);
        State->Wire = std::make_shared<h2detail::WirePump>(
            std::move(Endpoint), State->Session,
            [WeakState = std::weak_ptr<CliState>(State)](const Prism::Fault::Failure Failure)
            { HandleClientWireFailure(WeakState, Failure); });
        const std::weak_ptr<CliState> WeakState = State;
        State->Transport = std::make_shared<StreamIo>(StreamIo::Options{
            .Executor = State->Encrypted->Executor(),
            .Write = [WeakState](std::int32_t StreamId, std::span<const std::byte> Data)
            { return SubmitStreamData(WeakState.lock(), StreamDataWrite{StreamId, Data}); },
            .Finish = [WeakState](std::int32_t StreamId) { return FinishClientStream(WeakState, StreamId); },
            .CloseOwner = [WeakState]() -> Prism::Fault::Failure { return CloseClientOwner(WeakState); },
            .Consume = [WeakState](std::size_t Count)
            { return ReturnStreamCredit(WeakState.lock(), Count); }});

        State->Response = std::make_shared<ResponseChannel>(State->Encrypted->Executor(), 1);
        State->DriverDone = std::make_shared<DriverCompletionChannel>(State->Encrypted->Executor(), 1);
        State->Session->OnHeaders =
            [WeakState](std::int32_t StreamId, const h2::HeaderList& Headers, bool EndStream)
        { HandleClientHeaders(WeakState, ClientHeadersEvent{StreamId, Headers, EndStream}); };
        State->Session->OnData = [WeakState](std::int32_t StreamId, std::span<const std::byte> Data)
        { HandleClientData(WeakState, StreamId, Data); };
        State->Session->OnStreamClose = [WeakState](const h2::StreamReceiveClosure& Closure)
        { HandleClientClose(WeakState, Closure); };
        return State;
    }

    [[nodiscard]] auto RetireClientState(RetireCtrl<CliState>& Retirement,
                                         Prism::Fault::Failure Cause)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        co_return co_await Retirement.Retire(Cause);
    }

    auto CompleteClientDriver(const std::shared_ptr<CliState>& State, std::exception_ptr Exception)
        -> void
    {
        Prism::Fault::Failure Failure;
        if (Exception)
        {
            Failure = FailureFromException(std::move(Exception));
        }
        if (Failure.Failed())
        {
            State->Transport->NotifyError(Prism::Fault::ToNative(Failure));
            (void)CloseClientOwner(std::weak_ptr<CliState>(State));
            (void)State->Response->try_send(boost::system::error_code{}, Failure, false);
        }
        (void)State->DriverDone->try_send(boost::system::error_code{}, Failure);
    }

    auto StartClientDriver(const std::shared_ptr<CliState>& State)
        -> void
    {
        Net::co_spawn(State->Encrypted->Executor(), RunClientDriver(State),
                      [State](std::exception_ptr Exception)
                      { CompleteClientDriver(State, std::move(Exception)); });
        State->DriverStarted = true;
    }

    [[nodiscard]] auto OpenClientStream(const std::shared_ptr<CliState>& State, const Config& Cfg,
                                        std::string_view Host)
        -> std::expected<void, Prism::Fault::Failure>
    {
        State->Session->SendSettings(WideDataSettings);
        const auto StreamId = State->Session->OpenStream({{":method", "POST"},
                                                          {":path", Cfg.Path},
                                                          {":scheme", "https"},
                                                          {":authority", std::string(Host)},
                                                          {"content-type", "text/event-stream"}},
                                                         false);
        if (!StreamId)
        {
            return std::unexpected(StreamId.error());
        }
        State->Transport->BindStream(*StreamId);
        return {};
    }

    [[nodiscard]] auto WaitClientResponse(const std::shared_ptr<CliState>& State,
                                          RetireCtrl<CliState>& Retirement)
        -> Net::awaitable<FactoryResult>
    {
        boost::system::error_code ResponseEc;
        Net::steady_timer Deadline(State->Encrypted->Executor());
        Deadline.expires_after(std::chrono::seconds(30));
        auto Receive = State->Response->async_receive(Net::redirect_error(Net::use_awaitable, ResponseEc));
        const auto Result = co_await (std::move(Receive) || Deadline.async_wait(Net::use_awaitable));
        if (Result.index() == 1)
        {
            co_return std::unexpected(
                co_await RetireClientState(Retirement, Prism::Fault::Failure{Prism::Fault::Code::Timeout}));
        }
        if (ResponseEc)
        {
            co_return std::unexpected(co_await RetireClientState(
                Retirement, Prism::Fault::FromNative(static_cast<std::error_code>(ResponseEc))));
        }
        const auto [Failure, ResponseAccepted] = std::get<0>(Result);
        if (!ResponseAccepted)
        {
            auto Rejection = Failure;
            if (Rejection.Succeeded())
                Rejection = {Prism::Fault::Code::ProtocolError};
            co_return std::unexpected(co_await RetireClientState(Retirement, Rejection));
        }
        auto AcceptedTransportOwner =
            std::make_shared<AcceptLink<CliState>>(Retirement.shared_from_this(), State->Transport);
        co_return Prism::SharedIoCarrier{std::move(AcceptedTransportOwner)};
    }

    [[nodiscard]] auto ConnectStream(ClientConnectRequest Request)
        -> Net::awaitable<FactoryResult>
    {
        auto Prepared = co_await Prism::Contract::InboundAdm::Prepare(Request.Raw);
        if (!Prepared)
            co_return std::unexpected(Prepared.error());
        auto Admission = std::move(*Prepared);
        std::shared_ptr<RetireCtrl<CliState>> Retirement;
        std::optional<FactoryResult> Outcome;
        std::exception_ptr Fatal;
        try
        {
            Retirement = RetireCtrl<CliState>::Prepare(Request.Raw->Executor());
            Outcome = co_await ConnectStreamCore(std::move(Request), Admission, *Retirement);
        }
        catch (...)
        {
            Fatal = std::current_exception();
        }
        if (Fatal)
        {
            auto Cause = FailureFromException(Fatal);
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

    [[nodiscard]] auto ConnectStreamCore(ClientConnectRequest Request,
                                         Prism::Contract::InboundAdm& Admission,
                                         RetireCtrl<CliState>& Retirement)
        -> Net::awaitable<FactoryResult>
    {
        if (!Request.SslContext)
        {
            co_return std::unexpected(
                co_await Admission.Retire(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument}));
        }
        auto Tls = co_await ConnectTls(
            ClientTlsRequest{std::move(Request.Raw), *Request.SslContext, Request.Host},
            Admission);
        if (!Tls)
        {
            co_return std::unexpected(Tls.error());
        }
        auto Stream = std::move(*Tls);
        if (!Request.Configuration.Enabled())
        {
            co_return std::unexpected(co_await RetireClientTlsFailure(
                Admission, std::move(Stream), Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument}));
        }
        auto Encrypted = std::make_shared<Prism::Transport::Encrypted>(std::move(Stream));
        auto Endpoint = co_await Prism::Transport::Encrypted::Activate(Encrypted);
        if (!Endpoint)
            co_return std::unexpected(co_await Admission.Retire(Endpoint.error()));
        auto State = MakeClientState(std::move(Encrypted), std::move(*Endpoint));
        Retirement.Attach(State);
        Admission.Release();
        StartClientDriver(State);
        const auto Opened = OpenClientStream(State, Request.Configuration, Request.Host);
        if (!Opened)
        {
            co_return std::unexpected(co_await RetireClientState(Retirement, Opened.error()));
        }
        const auto Flush = co_await FlushClientFrames(State);
        if (!Flush)
            co_return std::unexpected(co_await RetireClientState(Retirement, Flush.error()));
        co_return co_await WaitClientResponse(State, Retirement);
    }

} // namespace Prism::Xhttp::Detail
