/**
 * @file IoPerf.cpp
 * @brief 构造传输对比端点并检查取消与 EOF。
 */

#include <Prism/Network/Transport/IoTransport.hpp>

#include "../Tls/XferPerf.hpp"

namespace TransferPerf
{
    [[nodiscard]] auto ExceptionError(const std::exception_ptr& Exception)
        -> boost::system::error_code
    {
        if (Exception)
        {
            return boost::system::errc::make_error_code(boost::system::errc::io_error);
        }
        return {};
    }

    [[nodiscard]] auto CaseName(const bool CancelClient)
        -> const char*
    {
        if (CancelClient)
        {
            return "cancel";
        }
        return "error";
    }

    [[nodiscard]] auto ModeName(const IoMode Mode)
        -> const char*
    {
        switch (Mode)
        {
        case IoMode::Direct:
            return "direct-handler";
        case IoMode::AwaitableBridge:
            return "awaitable-bridge";
        case IoMode::ScatterGather:
            return "connector-scatter";
        }
        return "unknown";
    }

    /** @brief 将可靠传输的等待式操作接入载体前门以供基准比较。 */
    class AwaitableBridge final : public Prism::IoTransport
    {
    public:
        explicit AwaitableBridge(Prism::SharedIoTransport Inner)
            : Prism::IoTransport(Inner->Executor()), Inner_(std::move(Inner))
        {
        }

        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            return Inner_->Executor();
        }

        auto StartRead(std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(ReadWork{}, Executor()), Handler,
                ReadInput{std::static_pointer_cast<AwaitableBridge>(Prism::IoTransport::shared_from_this()),
                    Buffer});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(WriteWork{}, Executor()), Handler,
                WriteInput{std::static_pointer_cast<AwaitableBridge>(Prism::IoTransport::shared_from_this()),
                    Buffer});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            if (auto* Inner = NextLayer())
            {
                Inner->WriteShutdown(std::move(Handler));
                return;
            }
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            (void)Inner_->Close();
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            (void)Inner_->Cancel();
            return {};
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Inner_->IsOpen();
        }

        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport* override
        {
            return Inner_.get();
        }

    private:
        /** @brief 持有读取适配器并借用接收缓冲。 */
        struct ReadInput final
        {
            std::shared_ptr<AwaitableBridge> Owner;
            std::span<std::byte> Buffer;
        };

        /** @brief 持有写入适配器并借用发送缓冲。 */
        struct WriteInput final
        {
            std::shared_ptr<AwaitableBridge> Owner;
            std::span<const std::byte> Buffer;
        };

        /** @brief 原协程体原位保留，新前门一次性映射正式结果。 */
        struct ReadWork final
        {
            template <class State>
            auto operator()(State Operation, ReadInput Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                const auto Result = co_await Input.Owner->Inner_->ReadSome(Input.Buffer, Net::deferred);
                co_return std::tuple{Result};
            }
        };

        /** @brief 转发等待式写入并交付原始传输结果。 */
        struct WriteWork final
        {
            template <class State>
            auto operator()(State Operation, WriteInput Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                const auto Result = co_await Input.Owner->Inner_->WriteSome(Input.Buffer, Net::deferred);
                co_return std::tuple{Result};
            }
        };

        [[nodiscard]] auto ReadPartial(std::span<std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t>
        {
            const auto Read = co_await Inner_->ReadSome(Buffer);
            ErrorCode = Prism::Fault::ToNative(Read.Failure);
            co_return Read.Bytes;
        }

        [[nodiscard]] auto WritePartial(std::span<const std::byte> Buffer, std::error_code& ErrorCode)
            -> Net::awaitable<std::size_t>
        {
            const auto Write = co_await Inner_->WriteSome(Buffer);
            ErrorCode = Prism::Fault::ToNative(Write.Failure);
            co_return Write.Bytes;
        }

        Prism::SharedIoTransport Inner_;
    };

    [[nodiscard]] auto MakeEndpoint(const IoMode Mode, Prism::SharedIoTransport Carrier)
        -> IoEndpoint
    {
        IoEndpoint Result;
        Result.Carrier = std::move(Carrier);
        if (Mode == IoMode::AwaitableBridge)
        {
            Result.Bridge = std::make_shared<AwaitableBridge>(Result.Carrier);
        }
        else if (Mode == IoMode::ScatterGather)
        {
            Result.Scatter = std::make_unique<Prism::Transport::Connector>(Result.Carrier);
        }
        return Result;
    }

    [[nodiscard]] auto AwaitBridgeWrite(const std::shared_ptr<AwaitableBridge>& Bridge,
        std::span<const std::byte> Buffer)
        -> Net::awaitable<std::pair<boost::system::error_code, std::size_t>>
    {
        const auto Executor = co_await Net::this_coro::executor;
        const auto Completion = std::make_shared<IoCallback>(Executor, 1);
        static_cast<Prism::IoTransport&>(*Bridge).WriteSome(Buffer,
            [Completion](Prism::IoResult Result)
            {
                (void)Completion->try_send(Prism::Transport::Detail::ToAsioFailure(Result.Failure),
                    Result.Bytes);
            });
        boost::system::error_code CompletionError;
        const auto Count =
            co_await Completion->async_receive(Net::redirect_error(Net::use_awaitable, CompletionError));
        co_return std::pair{CompletionError, Count};
    }

    [[nodiscard]] auto AwaitBridgeRead(const std::shared_ptr<AwaitableBridge>& Bridge,
        std::span<std::byte> Buffer)
        -> Net::awaitable<std::pair<boost::system::error_code, std::size_t>>
    {
        const auto Executor = co_await Net::this_coro::executor;
        const auto Completion = std::make_shared<IoCallback>(Executor, 1);
        static_cast<Prism::IoTransport&>(*Bridge).ReadSome(Buffer,
            [Completion](Prism::IoResult Result)
            {
                (void)Completion->try_send(Prism::Transport::Detail::ToAsioFailure(Result.Failure),
                    Result.Bytes);
            });
        boost::system::error_code CompletionError;
        const auto Count =
            co_await Completion->async_receive(Net::redirect_error(Net::use_awaitable, CompletionError));
        co_return std::pair{CompletionError, Count};
    }

    [[nodiscard]] auto AwaitDirectWrite(const Prism::SharedIoTransport& Carrier,
        std::span<const std::byte> Buffer)
        -> Net::awaitable<std::pair<boost::system::error_code, std::size_t>>
    {
        const auto Executor = co_await Net::this_coro::executor;
        const auto Completion = std::make_shared<IoCallback>(Executor, 1);
        Carrier->WriteSome(Buffer,
            [Completion](Prism::IoResult Result)
            {
                (void)Completion->try_send(Prism::Transport::Detail::ToAsioFailure(Result.Failure),
                    Result.Bytes);
            });
        boost::system::error_code CompletionError;
        const auto Count =
            co_await Completion->async_receive(Net::redirect_error(Net::use_awaitable, CompletionError));
        co_return std::pair{CompletionError, Count};
    }

    [[nodiscard]] auto AwaitDirectRead(const Prism::SharedIoTransport& Carrier, std::span<std::byte> Buffer)
        -> Net::awaitable<std::pair<boost::system::error_code, std::size_t>>
    {
        const auto Executor = co_await Net::this_coro::executor;
        const auto Completion = std::make_shared<IoCallback>(Executor, 1);
        Carrier->ReadSome(Buffer,
            [Completion](Prism::IoResult Result)
            {
                (void)Completion->try_send(Prism::Transport::Detail::ToAsioFailure(Result.Failure),
                    Result.Bytes);
            });
        boost::system::error_code CompletionError;
        const auto Count =
            co_await Completion->async_receive(Net::redirect_error(Net::use_awaitable, CompletionError));
        co_return std::pair{CompletionError, Count};
    }

    [[nodiscard]] auto ToTransferError(const boost::system::error_code ErrorCode,
        ErrorProjection* Diagnostic = nullptr)
        -> std::error_code
    {
        if (!ErrorCode)
        {
            return {};
        }
        const auto FaultCode = Prism::Fault::ToCode(ErrorCode);
        if (Diagnostic)
        {
            Diagnostic->RawCategory = ErrorCode.category().name();
            Diagnostic->RawMessage = ErrorCode.message();
            Diagnostic->RawValue = ErrorCode.value();
        }
        return Prism::Fault::MakeErrorCode(FaultCode);
    }

    [[nodiscard]] auto EndpointWrite(IoEndpoint& Endpoint, const IoMode Mode,
        std::span<const std::byte> Buffer)
        -> Net::awaitable<std::pair<std::error_code, std::size_t>>
    {
        const auto FragmentSize = (std::min)(Endpoint.FragmentBytes, Buffer.size());
        const auto Fragment = Buffer.first(FragmentSize);
        if (Mode == IoMode::Direct)
        {
            const auto [ErrorCode, Count] = co_await AwaitDirectWrite(Endpoint.Carrier, Fragment);
            co_return std::pair{ToTransferError(ErrorCode), Count};
        }
        if (Mode == IoMode::AwaitableBridge)
        {
            const auto [ErrorCode, Count] = co_await AwaitBridgeWrite(Endpoint.Bridge, Fragment);
            co_return std::pair{ToTransferError(ErrorCode), Count};
        }
        const auto Split = Fragment.size() / 2;
        const std::array<Net::const_buffer, 2> Buffers{Net::buffer(Fragment.data(), Split),
            Net::buffer(Fragment.data() + Split, Fragment.size() - Split)};
        boost::system::error_code ErrorCode;
        const auto Count = co_await Endpoint.Scatter->async_write_some(Buffers,
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        co_return std::pair{ToTransferError(ErrorCode), Count};
    }

    [[nodiscard]] auto EndpointRead(EndpointReadRequest Request)
        -> Net::awaitable<std::pair<std::error_code, std::size_t>>
    {
        const auto FragmentSize = (std::min)(Request.Endpoint.FragmentBytes, Request.Buffer.size());
        auto Fragment = Request.Buffer.first(FragmentSize);
        if (Request.Mode == IoMode::Direct)
        {
            const auto [ErrorCode, Count] = co_await AwaitDirectRead(Request.Endpoint.Carrier, Fragment);
            co_return std::pair{ToTransferError(ErrorCode, Request.Diagnostic), Count};
        }
        if (Request.Mode == IoMode::AwaitableBridge)
        {
            const auto [ErrorCode, Count] = co_await AwaitBridgeRead(Request.Endpoint.Bridge, Fragment);
            co_return std::pair{ToTransferError(ErrorCode, Request.Diagnostic), Count};
        }
        const auto Split = Fragment.size() / 2;
        const std::array<Net::mutable_buffer, 2> Buffers{Net::buffer(Fragment.data(), Split),
            Net::buffer(Fragment.data() + Split, Fragment.size() - Split)};
        boost::system::error_code ErrorCode;
        const auto Count = co_await Request.Endpoint.Scatter->async_read_some(Buffers,
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        co_return std::pair{ToTransferError(ErrorCode, Request.Diagnostic), Count};
    }

    namespace
    {
        /** @brief 在真实 TCP 读提交后唤醒预检控制协程。 */
        class ReadProbe final : public Prism::IoTransport
        {
        public:
            /**
             * @brief 将读提交通知绑定到叶载体所在的 strand。
             * @param Leaf 执行本次预检的 TCP 载体。
             * @param Submitted 接收本次读提交通知的通道。
             */
            ReadProbe(std::shared_ptr<Transport::Reliable> Leaf, std::shared_ptr<GateChannel> Submitted)
                : IoTransport(Leaf->Executor()), Leaf_(std::move(Leaf)), Submitted_(std::move(Submitted))
            {
            }

        private:
            auto StartRead(std::span<std::byte> Buffer, Completion Handler)
                -> void override
            {
                Leaf_->ReadSome(Buffer, std::move(Handler));
                // ReadSome 已在同一 strand 投递 StartRead，后投递的通知排在 socket 读之后。
                Net::post(Leaf_->Executor(),
                    [Submitted = Submitted_] { (void)Submitted->try_send(boost::system::error_code{}); });
            }

            auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
                -> void override
            {
                Leaf_->WriteSome(Buffer, std::move(Handler));
            }

            auto StartWriteShutdown(Completion Handler)
                -> void override
            {
                Leaf_->WriteShutdown(std::move(Handler));
            }

            [[nodiscard]] auto OnClose()
                -> ControlResult override
            {
                return Leaf_->Close();
            }

            [[nodiscard]] auto OnCancel()
                -> ControlResult override
            {
                return Leaf_->Cancel();
            }

            std::shared_ptr<Transport::Reliable> Leaf_;
            std::shared_ptr<GateChannel> Submitted_;
        };
    } // namespace

    /** @brief 保存预检读取的原生错误、字节数和错误投影。 */
    struct PreflightReadResult final
    {
        std::error_code Error;
        std::size_t Count{0};
        ErrorProjection Projection;
    };

    [[nodiscard]] auto IsCancellationError(const std::error_code& ErrorCode)
        -> bool
    {
        return ErrorCode == std::make_error_code(std::errc::operation_canceled) ||
            Prism::Fault::ToCode(ErrorCode) == Prism::Fault::Code::Canceled ||
            ErrorCode.value() == boost::asio::error::operation_aborted;
    }

    [[nodiscard]] auto IsEofError(const std::error_code& ErrorCode)
        -> bool
    {
        return Prism::Fault::ToCode(ErrorCode) == Prism::Fault::Code::Eof ||
            ErrorCode.value() == boost::asio::error::eof;
    }

    using PreflightEndpointChannel =
        Net::experimental::channel<void(boost::system::error_code, std::shared_ptr<IoEndpoint>)>;
    using PreflightServerExitChannel = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 保活预检读借用的端点、缓冲和诊断结果，直至读任务退出。 */
    struct PreflightReadState final
    {
        IoEndpoint Endpoint;
        IoMode Mode;
        PreflightReadResult Result{};
        std::array<std::byte, 8> Buffer{};
    };

    /** @brief 保存预检服务端的监听器、运行模式和阶段通知。 */
    struct PreflightServerRequest final
    {
        std::shared_ptr<Net::ip::tcp::acceptor> Acceptor;
        std::shared_ptr<PreflightEndpointChannel> Ready;
        std::shared_ptr<PreflightServerExitChannel> Exited;
        IoMode Mode{IoMode::Direct};
    };

    auto RunPreflightServer(PreflightServerRequest Request)
        -> Net::awaitable<void>
    {
        try
        {
            Net::ip::tcp::socket Socket(Request.Acceptor->get_executor());
            boost::system::error_code AcceptError;
            co_await Request.Acceptor->async_accept(Socket,
                Net::redirect_error(Net::use_awaitable, AcceptError));
            if (AcceptError)
            {
                (void)Request.Ready->try_send(AcceptError, std::shared_ptr<IoEndpoint>{});
            }
            else
            {
                auto Endpoint = std::make_shared<IoEndpoint>(MakeEndpoint(Request.Mode,
                    std::make_shared<Prism::Transport::Reliable>(std::move(Socket))));
                (void)Request.Ready->try_send(boost::system::error_code{}, std::move(Endpoint));
            }
        }
        catch (...)
        {
            (void)Request.Ready->try_send(boost::system::errc::make_error_code(boost::system::errc::io_error),
                std::shared_ptr<IoEndpoint>{});
        }
        (void)Request.Exited->try_send(boost::system::error_code{});
    }

    auto RunPreflightRead(std::shared_ptr<PreflightReadState> State)
        -> Net::awaitable<void>
    {
        try
        {
            const auto [Error, Count] = co_await EndpointRead(
                EndpointReadRequest{State->Endpoint, State->Mode, State->Buffer, &State->Result.Projection});
            State->Result.Error = Error;
            State->Result.Count = Count;
        }
        catch (...)
        {
            State->Result.Error = std::make_error_code(std::errc::io_error);
            State->Result.Count = 0;
            throw;
        }
    }

    [[nodiscard]] auto RunPreflightCase(const IoMode Mode, const bool CancelClient)
        -> Net::awaitable<bool>
    {
        const auto Executor = co_await Net::this_coro::executor;
        const auto Acceptor =
            std::make_shared<Net::ip::tcp::acceptor>(Executor, Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        const auto Port = Acceptor->local_endpoint().port();
        const auto ServerReady = std::make_shared<PreflightEndpointChannel>(Executor, 1);
        const auto ServerExited = std::make_shared<PreflightServerExitChannel>(Executor, 1);
        Net::co_spawn(Executor,
            RunPreflightServer(PreflightServerRequest{Acceptor, ServerReady, ServerExited, Mode}),
            Net::detached);

        auto ClientReliable = std::make_shared<Prism::Transport::Reliable>(Executor);
        const auto ConnectError =
            co_await ClientReliable->Connect(Net::ip::tcp::endpoint(Net::ip::address_v4::loopback(), Port));
        if (!ConnectError)
        {
            boost::system::error_code CloseError;
            Acceptor->close(CloseError);
            (void)co_await ServerExited->async_receive(Net::use_awaitable);
            co_return false;
        }
        boost::system::error_code ServerReadyError;
        auto ServerEndpoint =
            co_await ServerReady->async_receive(Net::redirect_error(Net::use_awaitable, ServerReadyError));
        if (ServerReadyError || !ServerEndpoint)
        {
            (void)ClientReliable->Close();
            boost::system::error_code CloseError;
            Acceptor->close(CloseError);
            (void)co_await ServerExited->async_receive(Net::use_awaitable);
            co_return false;
        }
        const auto ReadStarted = std::make_shared<GateChannel>(Executor, 1);
        const auto ReadDone = std::make_shared<GateChannel>(Executor, 1);
        const auto Probe = std::make_shared<ReadProbe>(ClientReliable, ReadStarted);
        const auto ReadState =
            std::make_shared<PreflightReadState>(PreflightReadState{MakeEndpoint(Mode, Probe), Mode});
        try
        {
            Net::co_spawn(Executor, RunPreflightRead(ReadState),
                [ReadStarted, ReadDone](std::exception_ptr Exception)
                {
                    // 读在到达叶载体前返回或抛异常也要唤醒等待方。
                    ReadStarted->close();
                    const auto Error = ExceptionError(Exception);
                    (void)ReadDone->try_send(Error);
                });
        }
        catch (...)
        {
            const auto Error = boost::system::errc::make_error_code(boost::system::errc::io_error);
            (void)ReadStarted->try_send(Error);
            (void)ReadDone->try_send(Error);
        }
        boost::system::error_code ReadStartedError;
        co_await ReadStarted->async_receive(Net::redirect_error(Net::use_awaitable, ReadStartedError));
        bool Interrupted = false;
        if (ReadStartedError || ReadDone->ready())
        {
            std::printf("io-preflight %-18s case=%s stage=read-start-error\n", ModeName(Mode),
                CaseName(CancelClient));
        }
        else
        {
            std::printf("io-preflight %-18s case=%s stage=read-started\n", ModeName(Mode),
                CaseName(CancelClient));
            if (CancelClient)
            {
                Interrupted = ClientReliable->Cancel().has_value();
            }
            else
            {
                Interrupted = ServerEndpoint->Carrier->Close().has_value();
            }
        }
        if (!Interrupted)
        {
            (void)ClientReliable->Close();
            (void)ServerEndpoint->Carrier->Close();
        }
        boost::system::error_code ReadDoneError;
        co_await ReadDone->async_receive(Net::redirect_error(Net::use_awaitable, ReadDoneError));
        const auto& ReadResult = ReadState->Result;
        std::printf("io-preflight %-18s case=%s stage=read-done count=%zu "
                    "raw-category=%s raw-value=%d raw-message=%s "
                    "projected-category=%s projected-value=%d projected-message=%s\n",
            ModeName(Mode), CaseName(CancelClient), ReadResult.Count,
            ReadResult.Projection.RawCategory.c_str(), ReadResult.Projection.RawValue,
            ReadResult.Projection.RawMessage.c_str(), ReadResult.Error.category().name(),
            ReadResult.Error.value(), ReadResult.Error.message().c_str());
        (void)ClientReliable->Close();
        (void)ServerEndpoint->Carrier->Close();
        boost::system::error_code CloseError;
        Acceptor->close(CloseError);
        (void)co_await ServerExited->async_receive(Net::use_awaitable);
        bool ExpectedError;
        if (CancelClient)
        {
            ExpectedError = IsCancellationError(ReadResult.Error);
        }
        else
        {
            ExpectedError = IsEofError(ReadResult.Error);
        }
        co_return Interrupted && !ReadDoneError && ReadResult.Count == 0 && ExpectedError;
    }

    auto RunIoPreflightSequence(const IoMode Mode, bool& CancelOk, bool& ErrorOk)
        -> Net::awaitable<void>
    {
        std::printf("io-preflight %-18s stage=cancel-start\n", ModeName(Mode));
        CancelOk = co_await RunPreflightCase(Mode, true);
        std::printf("io-preflight %-18s stage=cancel-done result=%s\n", ModeName(Mode),
            Detail::PreflightResultText(CancelOk));
        std::printf("io-preflight %-18s stage=error-start\n", ModeName(Mode));
        ErrorOk = co_await RunPreflightCase(Mode, false);
        std::printf("io-preflight %-18s stage=error-done result=%s\n", ModeName(Mode),
            Detail::PreflightResultText(ErrorOk));
    }

    [[nodiscard]] auto RunIoPreflight(const IoMode Mode)
        -> bool
    {
        Net::io_context IoContext;
        bool CancelOk = false;
        bool ErrorOk = false;
        RunCoroutine(IoContext,
            Net::co_spawn(Net::make_strand(IoContext), RunIoPreflightSequence(Mode, CancelOk, ErrorOk),
                Net::use_awaitable));
        std::printf("io-preflight %-18s cancel=%s error=%s\n", ModeName(Mode),
            Detail::PreflightResultText(CancelOk), Detail::PreflightResultText(ErrorOk));
        return CancelOk && ErrorOk;
    }

} // namespace TransferPerf
