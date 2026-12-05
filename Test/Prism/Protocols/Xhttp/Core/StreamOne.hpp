/**
 * @file StreamOne.hpp
 * @brief XHTTP Stream-one 客户端、服务端和分离场景协程。
 */
#pragma once

#include "Echo.hpp"

namespace
{
    /**
     * @brief 完成 TLS 和 HTTP/2 建连，发送数据并检查回显。
     * @param Request 持有客户端资源、负载、可选窗口和结果位置。
     * @return 等待客户端场景结束，结果写入 Request.Succeeded。
     */
    auto RunHttp2Client(EchoRequest Request)
        -> Net::awaitable<void>
    {
        *Request.Succeeded = false;
        Prism::Transport::Connector Connector(std::move(Request.Raw));
        auto Stream = std::make_shared<SSL::stream<Prism::Transport::Connector>>(std::move(Connector),
                                                                                 *Request.Context);

        boost::system::error_code HandshakeError;
        auto HandshakeOperation = Stream->async_handshake(
            SSL::stream_base::client, Net::redirect_error(Net::use_awaitable, HandshakeError));
        co_await std::move(HandshakeOperation);
        if (HandshakeError)
        {
            co_return;
        }

        auto Session = std::make_shared<Http2::Session>(Stream->get_executor(), false);
        if (Request.ReceiveWindow)
        {
            const Http2::SettingsEntry Window{Http2::SettingsInitialWindowSize, *Request.ReceiveWindow};
            Session->SendSettings(std::span{&Window, 1U});
        }
        else
        {
            Session->SendSettings();
        }

        Http2::HeaderList Headers = {
            {":method", "POST"},
            {":path", "/"},
            {":scheme", "https"},
            {":authority", "example.com"},
        };
        const auto StreamId = Session->OpenStream(Headers, false);
        if (!StreamId)
        {
            co_return;
        }
        const auto Http2StreamId = *StreamId;

        const auto PayloadBytes = std::span<const std::byte>(
            reinterpret_cast<const std::byte*>(Request.Payload.data()), Request.Payload.size());
        if (Session->SubmitData(Http2StreamId, PayloadBytes, true) !=
            Prism::Http2::SubmitDataStatus::Accepted)
        {
            co_return;
        }

        std::vector<std::byte> Wire;
        (void)Session->Collect(Wire);
        auto HeadersValid = std::make_shared<bool>(false);
        auto Received = std::make_shared<std::vector<std::byte>>();
        Session->OnHeaders = XhttpResponseHeaderValidator{HeadersValid};
        Session->OnData = [Received](std::int32_t, std::span<const std::byte> Data)
        { Received->insert(Received->end(), Data.begin(), Data.end()); };

        boost::system::error_code WriteError;
        auto InitialWrite = WriteHttp2Wire(*Stream, Wire, WriteError);
        const auto InitialWriteSucceeded = co_await std::move(InitialWrite);
        if (!InitialWriteSucceeded)
        {
            co_return;
        }

        std::array<std::byte, 8192> Buffer{};
        boost::system::error_code ReadError;
        const auto Deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (Received->size() < Request.Payload.size() && std::chrono::steady_clock::now() < Deadline)
        {
            const auto ReadBuffer = Net::buffer(Buffer.data(), Buffer.size());
            auto ReadOperation =
                Stream->async_read_some(ReadBuffer, Net::redirect_error(Net::use_awaitable, ReadError));
            const auto BytesRead = co_await std::move(ReadOperation);
            if (ReadError || BytesRead == 0)
            {
                break;
            }

            std::error_code FeedError;
            const auto InputSpan = std::span<const std::byte>(Buffer.data(), BytesRead);
            if (!Session->Feed(InputSpan, FeedError))
            {
                break;
            }
            if (Session->Collect(Wire))
            {
                WriteError.clear();
                auto ResponseWrite = WriteHttp2Wire(*Stream, Wire, WriteError);
                const auto ResponseWriteSucceeded = co_await std::move(ResponseWrite);
                if (!ResponseWriteSucceeded)
                {
                    break;
                }
            }
        }

        const auto ReceivedBytes = std::span<const std::byte>(*Received);
        *Request.Succeeded = *HeadersValid && ReceivedBytes.size() == Request.Payload.size() &&
            HasPayload(ReceivedBytes, Request.Payload);
        co_return;
    }

    /**
     * @brief 接受 XHTTP 流并回显收到的数据。
     * @param Request 持有服务端资源、期望负载和结果位置。
     * @return 等待服务端场景结束，结果写入 Request.Succeeded。
     */
    auto RunXhttpServer(EchoRequest Request)
        -> Net::awaitable<void>
    {
        *Request.Succeeded = false;
        Xhttp::Config Config;
        auto Accepted = co_await Xhttp::Accept(
            Xhttp::AcceptRequest{std::move(Request.Raw), *Request.Context, Config});
        if (!Accepted)
        {
            co_return;
        }
        auto Transport = std::move(Accepted->Transport);

        std::array<std::byte, 4096> Buffer{};
        std::error_code ReadError;
        std::size_t Total = 0;
        while (true)
        {
            auto ReadOperation = Transport->ReadSome(Buffer);
            Net::steady_timer Watchdog(Transport->Executor());
            Watchdog.expires_after(std::chrono::seconds(2));
            auto WatchdogOperation = Watchdog.async_wait(Net::use_awaitable);
            auto ReadRace = co_await (std::move(ReadOperation) || std::move(WatchdogOperation));
            if (ReadRace.index() == 1)
            {
                const auto Retirement = co_await CloseAndDrainXhttp(Transport);
                if (!Retirement)
                    *Request.Succeeded = false;
                co_return;
            }

            const auto Read = std::get<0>(std::move(ReadRace));
            ReadError = Prism::Fault::ToNative(Read.Failure);
            const auto BytesRead = Read.Bytes;
            if (ReadError || BytesRead == 0)
            {
                break;
            }
            Total += BytesRead;

            std::error_code WriteError;
            const auto EchoSpan = std::span<const std::byte>(Buffer.data(), BytesRead);
            const auto Write = co_await Transport->WriteExact(EchoSpan);
            WriteError = Prism::Fault::ToNative(Write.Failure);
            const auto BytesWritten = Write.Bytes;
            if (WriteError || BytesWritten != EchoSpan.size())
            {
                const auto Retirement = co_await CloseAndDrainXhttp(Transport);
                if (!Retirement)
                    *Request.Succeeded = false;
                co_return;
            }
            if (Total >= Request.Payload.size())
            {
                break;
            }
        }

        *Request.Succeeded = Total >= Request.Payload.size();
        const auto Retirement = co_await CloseAndDrainXhttp(Transport);
        *Request.Succeeded = *Request.Succeeded && Retirement.has_value();
        co_return;
    }

    /**
     * @brief 在指定超时后记录 watchdog 到期。
     * @param Executor 计时器等待使用的执行器。
     * @param Timeout 计时器等待的时长。
     * @param TimedOut 到期时置为 true 的共享结果。
     * @return 等待计时器结束；未发生错误时写入 TimedOut。
     */
    auto RunWatchdog(Net::any_io_executor Executor, std::chrono::seconds Timeout,
                     const std::shared_ptr<bool>& TimedOut)
        -> Net::awaitable<void>
    {
        Net::steady_timer Timer(Executor);
        Timer.expires_after(Timeout);
        boost::system::error_code ErrorCode;
        auto WaitOperation = Timer.async_wait(Net::redirect_error(Net::use_awaitable, ErrorCode));
        co_await std::move(WaitOperation);
        if (!ErrorCode)
        {
            *TimedOut = true;
        }
        co_return;
    }

    /**
     * @brief 并行运行 Stream-one 客户端和服务端。
     * @param Request 两端请求、执行器和 watchdog 结果。
     * @return 等待客户端与服务端协程均结束。
     */
    auto RunStreamOnePair(StreamOneScenarioRequest Request)
        -> Net::awaitable<void>
    {
        auto ClientOperation =
            Net::co_spawn(Request.Executor, RunHttp2Client(Request.Client), Net::use_awaitable);
        auto ServerOperation =
            Net::co_spawn(Request.Executor, RunXhttpServer(Request.Server), Net::use_awaitable);
        co_await (std::move(ClientOperation) && std::move(ServerOperation));
        co_return;
    }

    /**
     * @brief 运行 Stream-one 场景并与五秒 watchdog 竞争。
     * @param Request 两端请求、执行器和 watchdog 结果。
     * @return 等待片内完成或 watchdog 先到期，并执行仍存活载体的关闭排空。
     */
    auto RunStreamOneScenario(StreamOneScenarioRequest Request)
        -> Net::awaitable<void>
    {
        auto PairOperation = Net::co_spawn(Request.Executor, RunStreamOnePair(Request), Net::use_awaitable);
        auto WatchdogOperation = Net::co_spawn(
            Request.Executor, RunWatchdog(Request.Executor, std::chrono::seconds(5), Request.TimedOut),
            Net::use_awaitable);
        try
        {
            auto RaceResult = co_await (std::move(PairOperation) || std::move(WatchdogOperation));
            (void)RaceResult;
        }
        catch (...)
        {
            *Request.Client.Succeeded = false;
            *Request.Server.Succeeded = false;
        }
        if (Request.Client.Raw)
        {
            const auto Retirement = co_await CloseAndDrainXhttp(Request.Client.Raw);
            if (!Retirement)
                *Request.Client.Succeeded = false;
        }
        if (Request.Server.Raw)
        {
            const auto Retirement = co_await CloseAndDrainXhttp(Request.Server.Raw);
            if (!Retirement)
                *Request.Server.Succeeded = false;
        }
        co_return;
    }

    /**
     * @brief 校验客户端回显，并返回仍打开的载体。
     * @param Request 客户端资源、负载、配置和结果位置。
     * @return 等待客户端流程结束；成功时返回待场景关闭的载体，否则返回空载体。
     */
    auto RunSplitClient(FactoryScenarioRequest Request)
        -> Net::awaitable<SharedIoCarrier>
    {
        *Request.ClientSucceeded = false;
        if (Request.Trace)
            Request.Trace->ClientStage = "connect:start";
        auto Connected = co_await Xhttp::Connect(
            Xhttp::ClientConnectRequest{std::move(Request.ClientRaw), Request.ClientContext.get(),
                                        Request.Config, "example.com"});
        if (!Connected)
        {
            if (Request.Trace)
                Request.Trace->ClientStage = "connect:null";
            co_return SharedIoCarrier{};
        }
        auto Transport = std::move(*Connected);
        if (Request.Trace)
            Request.Trace->ClientStage = "connect:ok";
        const auto PayloadBytes = std::span<const std::byte>(
            reinterpret_cast<const std::byte*>(Request.Payload.data()), Request.Payload.size());
        std::error_code WriteError;
        if (Request.Trace)
            Request.Trace->ClientStage = "write:start";
        const auto Write = co_await Transport->WriteExact(PayloadBytes);
        WriteError = Prism::Fault::ToNative(Write.Failure);
        const auto Written = Write.Bytes;
        if (Request.Trace)
        {
            Request.Trace->ClientBytes = Written;
            Request.Trace->ClientError = ErrorText(WriteError);
        }
        if (WriteError || Written != PayloadBytes.size())
        {
            if (Request.Trace)
                Request.Trace->ClientStage = "write:fail";
            const auto Retirement = co_await CloseAndDrainXhttp(Transport);
            if (!Retirement)
                *Request.ClientSucceeded = false;
            co_return SharedIoCarrier{};
        }
        if (Request.Trace)
            Request.Trace->ClientStage = "write:ok";
        std::vector<std::byte> Received(Request.Payload.size());
        std::error_code ReadError;
        if (Request.Trace)
            Request.Trace->ClientStage = "read:start";
        const auto ReadResult = co_await Transport->ReadExact(Received);
        ReadError = Prism::Fault::ToNative(ReadResult.Failure);
        const auto Read = ReadResult.Bytes;
        if (Request.Trace)
        {
            Request.Trace->ClientBytes = Read;
            Request.Trace->ClientError = ErrorText(ReadError);
            HashBytes(Request.Trace->ClientHash,
                      std::span<const std::byte>(Received).first((std::min)(Read, Received.size())));
        }
        *Request.ClientSucceeded = !ReadError && Read == Received.size() &&
            std::equal(Received.begin(), Received.end(), PayloadBytes.begin());
        if (Request.Trace)
        {
            const char *ClientStage = "read:fail";
            if (*Request.ClientSucceeded)
            {
                ClientStage = "read:ok";
            }
            Request.Trace->ClientStage = ClientStage;
        }
        if (!*Request.ClientSucceeded)
        {
            (void)co_await CloseAndDrainXhttp(Transport);
            co_return SharedIoCarrier{};
        }
        co_return Transport;
    }

    /**
     * @brief 等到服务端回显的写回执，再返回待关闭载体。
     * @param Request 服务端资源、配置、负载和结果位置。
     * @return 等待服务端流程结束；成功时返回待场景关闭的载体，否则返回空载体。
     */
    auto RunSplitServer(FactoryScenarioRequest Request)
        -> Net::awaitable<SharedIoCarrier>
    {
        *Request.ServerSucceeded = false;
        if (Request.Trace)
            Request.Trace->ServerStage = "accept:start";
        auto Accepted = co_await Xhttp::Accept(Xhttp::AcceptRequest{
            std::move(Request.ServerRaw), *Request.ServerContext, Request.Config});
        if (!Accepted)
        {
            if (Request.Trace)
                Request.Trace->ServerStage = "accept:null";
            co_return SharedIoCarrier{};
        }
        auto Transport = std::move(Accepted->Transport);
        if (Request.Trace)
            Request.Trace->ServerStage = "accept:ok";
        std::vector<std::byte> Received(Request.Payload.size());
        std::error_code ReadError;
        if (Request.Trace)
            Request.Trace->ServerStage = "read:start";
        const auto ReadResult = co_await Transport->ReadExact(Received);
        ReadError = Prism::Fault::ToNative(ReadResult.Failure);
        const auto Read = ReadResult.Bytes;
        if (Request.Trace)
        {
            Request.Trace->ServerBytes = Read;
            Request.Trace->ServerError = ErrorText(ReadError);
            HashBytes(Request.Trace->ServerHash,
                      std::span<const std::byte>(Received).first((std::min)(Read, Received.size())));
        }
        if (ReadError || Read != Received.size())
        {
            if (Request.Trace)
                Request.Trace->ServerStage = "read:fail";
            const auto Retirement = co_await CloseAndDrainXhttp(Transport);
            if (!Retirement)
                *Request.ServerSucceeded = false;
            co_return SharedIoCarrier{};
        }
        std::error_code WriteError;
        if (Request.Trace)
            Request.Trace->ServerStage = "write:start";
        const auto Write = co_await Transport->WriteExact(Received);
        WriteError = Prism::Fault::ToNative(Write.Failure);
        const auto Written = Write.Bytes;
        if (Request.Trace)
        {
            Request.Trace->ServerBytes = Written;
            Request.Trace->ServerError = ErrorText(WriteError);
        }
        *Request.ServerSucceeded = !WriteError && Written == Received.size();
        if (Request.Trace)
        {
            const char *ServerStage = "write:fail";
            if (*Request.ServerSucceeded)
            {
                ServerStage = "write:ok";
            }
            Request.Trace->ServerStage = ServerStage;
        }
        if (!*Request.ServerSucceeded)
        {
            const auto Retirement = co_await CloseAndDrainXhttp(Transport);
            if (Request.Trace && !Retirement)
                Request.Trace->ServerRetirementError = ErrorText(Prism::Fault::ToNative(Retirement.error()));
            co_return SharedIoCarrier{};
        }
        co_return Transport;
    }

    /**
     * @brief 等待两端 I/O 回执，提交关闭并分别确认物理退休。
     * @param Request 两端资源、执行器、配置和结果位置。
     * @return 等待两端关闭请求和排空完成后更新两端结果。
     */
    auto RunSplitPair(FactoryScenarioRequest Request)
        -> Net::awaitable<void>
    {
        auto ClientOperation = Net::co_spawn(Request.Executor, RunSplitClient(Request), Net::use_awaitable);
        auto ServerOperation = Net::co_spawn(Request.Executor, RunSplitServer(Request), Net::use_awaitable);
        auto [Client, Server] = co_await (std::move(ClientOperation) && std::move(ServerOperation));
        const auto ServerClose = CloseIfPresent(Server);
        const auto ClientClose = CloseIfPresent(Client);
        const auto [ClientRetirement, ServerRetirement] =
            co_await (CloseAndDrainXhttp(std::move(Client)) && CloseAndDrainXhttp(std::move(Server)));
        *Request.ClientSucceeded = *Request.ClientSucceeded && ClientClose && ClientRetirement;
        *Request.ServerSucceeded = *Request.ServerSucceeded && ServerClose && ServerRetirement;
        if (Request.Trace && !ServerClose)
            Request.Trace->ServerRetirementError = ErrorText(Prism::Fault::ToNative(ServerClose.error()));
        else if (Request.Trace && !ServerRetirement)
            Request.Trace->ServerRetirementError =
                ErrorText(Prism::Fault::ToNative(ServerRetirement.error()));
    }

    /**
     * @brief 运行分离场景并与五秒 watchdog 竞争。
     * @param Request 两端资源、执行器、配置和 watchdog 结果。
     * @return 等待片内完成或 watchdog 先到期，并执行仍存活载体的关闭排空。
     */
    auto RunSplitScenario(FactoryScenarioRequest Request)
        -> Net::awaitable<void>
    {
        auto PairOperation = Net::co_spawn(Request.Executor, RunSplitPair(Request), Net::use_awaitable);
        auto WatchdogOperation = Net::co_spawn(
            Request.Executor, RunWatchdog(Request.Executor, std::chrono::seconds(5), Request.TimedOut),
            Net::use_awaitable);
        try
        {
            auto RaceResult = co_await (std::move(PairOperation) || std::move(WatchdogOperation));
            (void)RaceResult;
        }
        catch (...)
        {
            *Request.ClientSucceeded = false;
            *Request.ServerSucceeded = false;
            if (Request.Trace)
                Request.Trace->Exception = "pair:exception";
        }
        if (Request.ClientRaw)
        {
            const auto Retirement = co_await CloseAndDrainXhttp(Request.ClientRaw);
            if (!Retirement)
                *Request.ClientSucceeded = false;
        }
        if (Request.ServerRaw)
        {
            const auto Retirement = co_await CloseAndDrainXhttp(Request.ServerRaw);
            if (!Retirement)
                *Request.ServerSucceeded = false;
        }
        co_return;
    }

    /**
     * @brief 在指定上下文中启动一个协程并驱动至结束。
     * @tparam Awaitable 可交给 co_spawn 执行的协程返回类型。
     * @param IoContext 要重启并运行至无就绪工作的上下文。
     * @param Coroutine 交由 co_spawn 启动并移走的协程。
     */
    template <typename Awaitable>
    auto RunCoroutine(const std::shared_ptr<Net::io_context>& IoContext, Awaitable Coroutine)
        -> void
    {
        IoContext->restart();
        auto Exception = std::make_shared<std::exception_ptr>();
        auto Completion = [Exception](std::exception_ptr Error) -> void { *Exception = Error; };
        Net::co_spawn(*IoContext, std::move(Coroutine), std::move(Completion));
        IoContext->run();
        if (*Exception)
        {
            std::rethrow_exception(*Exception);
        }
    }
} // namespace
