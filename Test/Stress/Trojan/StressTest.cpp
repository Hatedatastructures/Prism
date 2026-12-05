/**
 * @file StressTest.cpp
 * @brief 检查 Trojan 重复握手、并发连接和分块传输。
 * @details 记录每条协程的完成事件和异常。
 * @note 客户端发送带 SHA-224 凭据的 Trojan 请求头。
 */

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

#include <gtest/gtest.h>
#include <Prism/Protocols/Trojan/Trojan.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>

namespace Net = boost::asio;

namespace
{
    namespace Trojan = Prism::Trojan;

    using Address = Trojan::Address;
    using AddressType = Trojan::AddressType;
    using Error = Prism::Error;
    using ExecutorType = Net::any_io_executor;
    using MemStream = Prism::MemStream;
    using SharedMemoryStream = std::shared_ptr<MemStream>;
    using CompletionChannel = Net::experimental::channel<void(boost::system::error_code, bool)>;

    /// 测试密码（Sha224 哈希后作为凭据）
    constexpr const char* Password = "pw123456";

    /**
     * @brief 在启动协程前将内存传输对交给共享 owner。
     * @param Executor 按值接收并交给内存流对的执行器。
     * @return 持有客户端和服务端内存流的共享句柄对。
     */
    [[nodiscard]] auto MakeOwnedMemoryPair(ExecutorType Executor)
        -> std::pair<SharedMemoryStream, SharedMemoryStream>
    {
        auto [Client, Server] = Prism::MakeMemoryPair(std::move(Executor));
        return {std::make_shared<MemStream>(std::move(Client)),
                std::make_shared<MemStream>(std::move(Server))};
    }

    /** @brief 保存 Trojan 压力测试服务端的流和载荷参数。 */
    struct ServerOptions
    {
        /** @brief 服务端持有的内存流。 */
        SharedMemoryStream Stream;
        /** @brief 预期读取的负载总字节数。 */
        std::size_t TotalBytes;
        /** @brief 服务端读取缓冲大小。 */
        std::size_t BlockSize;
        /** @brief 是否将收到的负载写回客户端。 */
        bool Echo;
    };

    /** @brief 保存创建 Trojan 压力会话的双端流和载荷参数。 */
    struct SessionOptions final
    {
        /** @brief 客户端内存流共享句柄。 */
        SharedMemoryStream ClientStream;
        /** @brief 服务端内存流共享句柄。 */
        SharedMemoryStream ServerStream;
        /** @brief 客户端循环发送的负载。 */
        std::vector<std::uint8_t> Payload;
        /** @brief 预期发送的总字节数。 */
        std::size_t TotalBytes;
        /** @brief 收发缓冲和客户端让出执行的块大小。 */
        std::size_t BlockSize;
        /** @brief 是否回显并校验负载。 */
        bool Echo;
    };

    /** @brief 保存单个 Trojan 压力会话的执行环境、流和载荷。 */
    struct SessionState
    {
        /** @brief 借用的事件循环，须保持至使用该状态的任务结束。 */
        Net::io_context& IoContext;
        /** @brief 服务端任务与客户端让出操作使用的执行器。 */
        ExecutorType Executor;
        /** @brief 客户端持有的内存流。 */
        SharedMemoryStream ClientStream;
        /** @brief 待转交给服务端的内存流。 */
        SharedMemoryStream ServerStream;
        /** @brief 客户端循环发送的负载。 */
        std::vector<std::uint8_t> Payload;
        /** @brief 预期发送和接收的总字节数。 */
        std::size_t TotalBytes;
        /** @brief 收发缓冲和客户端让出执行的块大小。 */
        std::size_t BlockSize;
        /** @brief 是否回显并校验负载。 */
        bool Echo;
    };

    /**
     * @brief 驱动根协程，完成时停止事件循环并重抛异常。
     * @tparam Awaitable 根协程对象类型。
     * @param IoContext 借用并驱动的事件循环。
     * @param Coroutine 按值接收的根协程。
     */
    template <typename Awaitable>
    auto RunCoroutine(Net::io_context& IoContext, Awaitable Coroutine)
        -> void
    {
        std::exception_ptr Exception;
        auto Completion = [&Exception, &IoContext](std::exception_ptr ErrorValue) -> void
        {
            Exception = ErrorValue;
            IoContext.stop();
        };
        Net::co_spawn(IoContext, std::move(Coroutine), std::move(Completion));
        IoContext.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    /**
     * @brief 构造压力请求的目标地址。
     * @param Type 目标地址类型。
     * @param Host 按值接收的主机文本。
     * @param Port 目标端口。
     * @return 填入地址类型、主机和端口的值。
     */
    [[nodiscard]] auto MakeAddress(const AddressType Type, std::string Host, const std::uint16_t Port)
        -> Address
    {
        Address Result;
        Result.Type = Type;
        Result.Host = std::move(Host);
        Result.Port = Port;
        return Result;
    }

    /**
     * @brief 使用测试密码生成 CONNECT 请求字节。
     * @param Target 同步借用的目标地址。
     * @return 使用测试凭据和目标构造的请求字节。
     */
    [[nodiscard]] auto BuildRawRequest(const Address& Target)
        -> std::vector<std::uint8_t>
    {
        const auto Credential = Trojan::Credential(Password);
        return Trojan::BuildRequest(Credential, Trojan::Command::Connect, Target);
    }

    /**
     * @brief 将文本复制为压力负载字节。
     * @param Text 同步借用的文本视图。
     * @return 按原顺序复制的字节向量。
     */
    [[nodiscard]] auto MakePayload(std::string_view Text)
        -> std::vector<std::uint8_t>
    {
        return {reinterpret_cast<const std::uint8_t*>(Text.data()),
                reinterpret_cast<const std::uint8_t*>(Text.data()) + Text.size()};
    }

    /**
     * @brief 接受 Trojan 请求，读取并按需回显，再关闭和排空。
     * @param Options 按值接收的服务端流和传输参数。
     * @return 读取目标字节且连接与底层流均关闭、排空成功时为 true，否则为 false。
     */
    auto RunServer(ServerOptions Options)
        -> Net::awaitable<bool>
    {
        const auto AcceptResult = co_await Trojan::Accept(Options.Stream, Trojan::ServerConfig{Password});
        EXPECT_TRUE(AcceptResult);
        if (AcceptResult)
            EXPECT_TRUE(AcceptResult->Connection);
        if (!AcceptResult || !AcceptResult->Connection)
        {
            const auto StreamClose = Options.Stream->Close();
            const auto StreamDrain = co_await Options.Stream->Activity()->Drain();
            EXPECT_TRUE(StreamClose);
            EXPECT_TRUE(StreamDrain);
            co_return false;
        }
        const auto& Connection = AcceptResult->Connection;

        std::vector<std::byte> Buffer(Options.BlockSize);
        std::size_t Received = 0;
        while (Received < Options.TotalBytes)
        {
            const auto ReadSize = std::min(Options.BlockSize, Options.TotalBytes - Received);
            auto ReadWindow = std::span<std::byte>(Buffer.data(), ReadSize);
            const auto Read = co_await Connection->ReadSome(ReadWindow);
            if (Read.Failure.Failed() || Read.Bytes == 0 || Read.Bytes > ReadSize)
            {
                break;
            }
            if (Options.Echo)
            {
                auto WriteWindow = std::span<const std::byte>(Buffer.data(), Read.Bytes);
                const auto Written = co_await Connection->WriteExact(WriteWindow);
                if (Written.Failure.Failed() || Written.Bytes != Read.Bytes)
                {
                    break;
                }
            }
            Received += Read.Bytes;
        }

        const auto Close = Connection->Close();
        const auto Drain = co_await Connection->Activity()->Drain();
        const auto StreamClose = Options.Stream->Close();
        const auto StreamDrain = co_await Options.Stream->Activity()->Drain();
        const bool Completed = Received == Options.TotalBytes;
        if (!Close || !Drain || !StreamClose || !StreamDrain)
        {
            co_return false;
        }
        co_return Completed;
    }

    /**
     * @brief 发送请求和负载，写半关闭并按需校验回显。
     * @param[in,out] State 借用的会话状态，须保持至协程结束。
     * @return 请求、传输及适用的半关闭和回显检查成功时为 true，否则为 false。
     */
    [[nodiscard]] auto RunClientTransfer(SessionState& State)
        -> Net::awaitable<bool>
    {
        const auto Target = MakeAddress(AddressType::Domain, "example.com", 443);
        const auto Header = BuildRawRequest(Target);
        const auto HeaderBytes = std::span<const std::uint8_t>(Header);
        const auto HeaderBuffer = Prism::AsBytes(HeaderBytes);
        const auto HeaderWritten = co_await State.ClientStream->WriteExact(HeaderBuffer);
        bool ClientCompleted = !HeaderWritten.Failure.Failed() && HeaderWritten.Bytes == Header.size();

        if (State.Payload.empty() && State.TotalBytes > 0)
        {
            ClientCompleted = false;
        }

        std::size_t Sent = 0;
        while (ClientCompleted && Sent < State.TotalBytes)
        {
            const auto PayloadOffset = Sent % State.Payload.size();
            const auto RemainingPayload = State.Payload.size() - PayloadOffset;
            const auto WriteSize = std::min(RemainingPayload, State.TotalBytes - Sent);
            const auto PayloadBytes =
                std::span<const std::uint8_t>(State.Payload.data() + PayloadOffset, WriteSize);
            const auto PayloadBuffer = Prism::AsBytes(PayloadBytes);
            const auto Written = co_await State.ClientStream->WriteSome(PayloadBuffer);
            if (Written.Failure.Failed() || Written.Bytes == 0 || Written.Bytes > WriteSize)
            {
                ClientCompleted = false;
                break;
            }
            Sent += Written.Bytes;
            if (State.BlockSize > 0 && ((Sent / State.BlockSize) & 0x0F) == 0)
            {
                const auto PostToken = Net::use_awaitable;
                co_await Net::post(State.Executor, PostToken);
            }
        }
        if (Sent != State.TotalBytes)
        {
            ClientCompleted = false;
        }

        if (ClientCompleted)
        {
            const auto Shutdown = co_await State.ClientStream->WriteShutdown();
            if (!Shutdown)
            {
                ClientCompleted = false;
            }
        }

        if (ClientCompleted && State.Echo)
        {
            std::vector<std::byte> EchoBuffer(State.BlockSize);
            std::size_t Received = 0;
            while (Received < State.TotalBytes)
            {
                const auto ReadSize = std::min(EchoBuffer.size(), State.TotalBytes - Received);
                auto ReadWindow = std::span<std::byte>(EchoBuffer.data(), ReadSize);
                const auto Read = co_await State.ClientStream->ReadSome(ReadWindow);
                if (Read.Failure.Failed() || Read.Bytes == 0 || Read.Bytes > ReadSize)
                {
                    ClientCompleted = false;
                    break;
                }
                for (std::size_t Index = 0; Index < Read.Bytes; ++Index)
                {
                    const auto Expected = State.Payload[(Received + Index) % State.Payload.size()];
                    if (EchoBuffer[Index] != static_cast<std::byte>(Expected))
                    {
                        ClientCompleted = false;
                        break;
                    }
                }
                if (!ClientCompleted)
                {
                    break;
                }
                Received += Read.Bytes;
            }
            if (Received != State.TotalBytes)
            {
                ClientCompleted = false;
            }
        }
        co_return ClientCompleted;
    }

    /**
     * @brief 并发驱动服务端和客户端，等待服务端结果并退休客户端。
     * @param State 按值接收的会话状态；其中事件循环引用须保持至协程结束。
     * @return 两端完成且客户端关闭、排空成功时为 true，否则为 false。
     */
    [[nodiscard]] auto RunSession(SessionState State)
        -> Net::awaitable<bool>
    {
        const auto Completion = std::make_shared<CompletionChannel>(State.Executor, 1);
        ServerOptions ServerState{std::move(State.ServerStream), State.TotalBytes, State.BlockSize,
                                  State.Echo};
        auto ServerCompletion = [Completion](std::exception_ptr Exception, const bool Completed) -> void
        { (void)Completion->try_send(boost::system::error_code{}, Exception == nullptr && Completed); };
        Net::co_spawn(State.Executor, RunServer(std::move(ServerState)), std::move(ServerCompletion));

        bool ClientCompleted = false;
        try
        {
            ClientCompleted = co_await RunClientTransfer(State);
        }
        catch (...)
        {
            ClientCompleted = false;
        }
        if (!ClientCompleted)
        {
            const auto Shutdown = co_await State.ClientStream->WriteShutdown();
            if (!Shutdown)
            {
                const auto ClientClose = State.ClientStream->Close();
                (void)ClientClose;
            }
        }
        const auto ServerCompleted = co_await Completion->async_receive(Net::use_awaitable);
        const auto ClientClose = State.ClientStream->Close();
        const auto ClientDrain = co_await State.ClientStream->Activity()->Drain();
        if (!ClientClose || !ClientDrain)
        {
            co_return false;
        }
        const bool Completed = ClientCompleted && ServerCompleted;
        co_return Completed;
    }

    /**
     * @brief 运行会话并将异常转换为失败结果。
     * @param State 按值接收的会话状态；其中事件循环引用须保持至协程结束。
     * @return 会话布尔结果；会话抛异常时为 false。
     */
    auto RunSessionAndReport(SessionState State)
        -> Net::awaitable<bool>
    {
        try
        {
            co_return co_await RunSession(std::move(State));
        }
        catch (...)
        {
            co_return false;
        }
    }

    /**
     * @brief 通过事件循环驱动一次会话。
     * @param State 按值接收的会话状态；其中事件循环须在驱动期间有效。
     * @return 会话完成结果；根协程异常由驱动器重抛。
     */
    [[nodiscard]] auto RunSingle(SessionState State)
        -> bool
    {
        auto& IoContext = State.IoContext;
        bool Completed = false;
        auto Coroutine = [&Completed, State = std::move(State)]() mutable -> Net::awaitable<void>
        { Completed = co_await RunSession(std::move(State)); };
        RunCoroutine(IoContext, std::move(Coroutine));
        return Completed;
    }

    /**
     * @brief 将选项组合为绑定事件循环的会话状态。
     * @param IoContext 借用的事件循环，须保持至状态使用结束。
     * @param Options 按值接收的两端流和传输参数。
     * @return 持有两端流及负载、借用事件循环的新状态。
     */
    [[nodiscard]] auto MakeSessionState(Net::io_context& IoContext, SessionOptions Options)
        -> SessionState
    {
        return SessionState{IoContext,
                            IoContext.get_executor(),
                            std::move(Options.ClientStream),
                            std::move(Options.ServerStream),
                            std::move(Options.Payload),
                            Options.TotalBytes,
                            Options.BlockSize,
                            Options.Echo};
    }

    /** @brief 保存并发 Trojan 会话的执行环境、载荷和结果通道。 */
    struct ConcurrentSessionsRequest final
    {
        /** @brief 借用的事件循环，须保持至并发会话结束。 */
        Net::io_context& IoContext;
        /** @brief 启动各会话的执行器。 */
        ExecutorType Executor;
        /** @brief 复制给各会话的负载。 */
        std::vector<std::uint8_t> Payload;
        /** @brief 接收各会话完成结果的共享通道。 */
        std::shared_ptr<CompletionChannel> Results;
    };

    /**
     * @brief 启动并等待固定数量的独立 Trojan 会话。
     * @param Request 按值接收的并发场景参数；事件循环引用须保持至协程结束。
     * @return 收到全部会话结果并检查成功数后完成。
     */
    auto RunConcurrentSessions(ConcurrentSessionsRequest Request)
        -> Net::awaitable<void>
    {
        constexpr std::size_t ConnectionCount = 16;
        for (std::size_t Index = 0; Index < ConnectionCount; ++Index)
        {
            auto [ClientStream, ServerStream] = MakeOwnedMemoryPair(Request.Executor);
            auto State =
                MakeSessionState(Request.IoContext,
                                 SessionOptions{std::move(ClientStream), std::move(ServerStream),
                                                Request.Payload, Request.Payload.size(), 4096, true});
            auto CompletionHandler = [Results = Request.Results](std::exception_ptr Exception,
                                                                 const bool Completed) -> void
            { (void)Results->try_send(boost::system::error_code{}, Exception == nullptr && Completed); };
            Net::co_spawn(Request.Executor, RunSessionAndReport(std::move(State)),
                          std::move(CompletionHandler));
        }
        std::size_t SuccessfulConnections = 0;
        for (std::size_t Index = 0; Index < ConnectionCount; ++Index)
        {
            if (co_await Request.Results->async_receive(Net::use_awaitable))
            {
                ++SuccessfulConnections;
            }
        }
        EXPECT_EQ(SuccessfulConnections, ConnectionCount);
    }

    TEST(TrojanStress, ConnectLoopNoLeak)
    {
        constexpr int Rounds = 200;
        const auto Payload = MakePayload("stress-payload");
        int SuccessfulRounds = 0;
        for (int Round = 0; Round < Rounds; ++Round)
        {
            Net::io_context IoContext;
            auto [ClientStream, ServerStream] = MakeOwnedMemoryPair(IoContext.get_executor());
            auto State = MakeSessionState(IoContext,
                                          SessionOptions{std::move(ClientStream), std::move(ServerStream),
                                                         Payload, Payload.size(), 4096, true});
            if (RunSingle(std::move(State)))
            {
                ++SuccessfulRounds;
            }
        }
        EXPECT_EQ(SuccessfulRounds, Rounds);
    }

    TEST(TrojanStress, Concurrent16)
    {
        constexpr std::size_t ConnectionCount = 16;
        Net::io_context IoContext;
        const auto Executor = IoContext.get_executor();
        const auto Payload = MakePayload("concurrent-payload");
        const auto ResultChannel = std::make_shared<CompletionChannel>(Executor, ConnectionCount);
        RunCoroutine(
            IoContext,
            RunConcurrentSessions(ConcurrentSessionsRequest{IoContext, Executor, Payload, ResultChannel}));
    }

    TEST(TrojanStress, Transfer2MB)
    {
        constexpr std::size_t TotalBytes = 2 * 1024 * 1024;
        constexpr std::size_t BlockSize = 64 * 1024;
        Net::io_context IoContext;
        auto [ClientStream, ServerStream] = MakeOwnedMemoryPair(IoContext.get_executor());
        const std::vector<std::uint8_t> Payload(BlockSize, 0xAB);
        auto State = MakeSessionState(IoContext,
                                      SessionOptions{std::move(ClientStream), std::move(ServerStream),
                                                     Payload, TotalBytes, BlockSize, false});
        EXPECT_TRUE(RunSingle(std::move(State)));
    }
} // namespace
