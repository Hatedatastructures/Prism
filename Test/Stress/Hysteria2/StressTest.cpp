/**
 * @file StressTest.cpp
 * @brief 检查简化连接的重复握手、并发连接和分块传输。
 * @note 当前测试不覆盖真实 QUIC 与 HTTP/3 认证入口。
 */

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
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
#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Protocols/Hysteria2/Hysteria2.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>

namespace Net = boost::asio;

namespace
{
    namespace Hysteria2 = Prism::Hysteria2;

    /** @brief 报告压力会话完成布尔值的异步通道类型。 */
    using CompletionChannel = Net::experimental::channel<void(boost::system::error_code, bool)>;
    /** @brief Hysteria2 测试使用的协议错误类型。 */
    using Error = Prism::Error;
    /** @brief 压力任务使用的类型擦除执行器。 */
    using ExecutorType = Net::any_io_executor;
    /** @brief 压力场景使用的内存流类型。 */
    using MemStream = Prism::MemStream;

    constexpr std::string_view Password = "stress-pw";
    constexpr std::size_t ConcurrentConnectionCount = 16;

    /** @brief 保存服务端压力会话所需的传输和完成通道。 */
    struct ServerOptions
    {
        /** @brief 按值转交给服务端的内存传输。 */
        MemStream Stream;
        /** @brief 循环发送的预期字节。 */
        std::vector<std::byte> Payload;
        /** @brief 预期接收的总字节数。 */
        std::size_t TotalBytes;
        /** @brief 服务端读取缓冲的字节数。 */
        std::size_t BlockSize;
        /** @brief 是否回写收到的数据。 */
        bool Echo;
    };

    /** @brief 保存一次客户端和服务端压力会话的输入。 */
    struct SessionState
    {
        /** @brief 驱动服务端任务的执行器。 */
        ExecutorType Executor;
        /** @brief 客户端使用的内存传输。 */
        MemStream ClientStream;
        /** @brief 服务端使用的内存传输。 */
        MemStream ServerStream;
        /** @brief 客户端反复发送的字节。 */
        std::vector<std::byte> Payload;
        /** @brief 客户端预期发送的总字节数。 */
        std::size_t TotalBytes;
        /** @brief 收发缓冲的字节数。 */
        std::size_t BlockSize;
        /** @brief 是否要求服务端回写和客户端读取。 */
        bool Echo;
    };

    /**
     * @brief 驱动根协程，在其完成后停止事件循环并重抛异常。
     * @tparam Awaitable 根协程对象的类型。
     * @param IoContext 驱动协程的事件循环。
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
     * @brief 构造域名类型的 Hysteria2 目标地址。
     * @param Host 目标主机名。
     * @param Port 目标端口。
     * @return 按给定主机和端口构造的地址。
     */
    [[nodiscard]] auto MakeAddress(std::string_view Host, const std::uint16_t Port)
        -> Hysteria2::Address
    {
        Hysteria2::Address AddressValue{};
        AddressValue.Type = Hysteria2::AddressType::Domain;
        AddressValue.Host = Host;
        AddressValue.Port = Port;
        return AddressValue;
    }

    /**
     * @brief 将文本字节复制为压力输入。
     * @param Text 要复制的文本。
     * @return 按原顺序排列的字节向量。
     */
    [[nodiscard]] auto MakePayload(std::string_view Text)
        -> std::vector<std::byte>
    {
        const auto* Begin = reinterpret_cast<const std::byte*>(Text.data());
        return {Begin, Begin + Text.size()};
    }

    /**
     * @brief 检查分块数据是否与循环载荷一致。
     * @param Expected 循环载荷。
     * @param Data 待检查的分块。
     * @param Offset 分块在完整载荷中的起始字节位置。
     * @return 内容一致时返回 true，否则返回 false。
     */
    [[nodiscard]] auto MatchesPayload(
        const std::vector<std::byte>& Expected, std::span<const std::byte> Data, std::size_t Offset)
        -> bool
    {
        if (Expected.empty())
        {
            return Data.empty();
        }
        for (std::size_t Index = 0; Index < Data.size(); ++Index)
        {
            if (Data[Index] != Expected[(Offset + Index) % Expected.size()])
            {
                return false;
            }
        }
        return true;
    }

    /**
     * @brief 关闭载体并等待关闭派发和活动排空。
     * @param Carrier 按值持有至排空结束的载体。
     * @return 关闭、派发和排空均成功时为 true，否则为 false。
     */
    [[nodiscard]] auto CloseAndDrain(Prism::SharedIoCarrier Carrier)
        -> Net::awaitable<bool>
    {
        if (!Carrier)
        {
            co_return false;
        }
        const auto Closed = Carrier->Close();
        if (!Closed)
        {
            co_return false;
        }
        const auto Dispatched = co_await Carrier->AwaitCloseDispatch();
        if (!Dispatched)
        {
            co_return false;
        }
        const auto Activity = Carrier->Activity();
        if (!Activity)
        {
            co_return false;
        }
        const auto Drained = co_await Activity->Drain();
        co_return Drained.has_value() && Activity->IsRetired();
    }

    /**
     * @brief 接受服务端会话，按需回显并核对接收结果。
     * @param Options 按值接收的服务端流、载荷、字节量和缓冲参数。
     * @return 收到完整载荷且关闭排空成功时为 true；异常由完成回调处理。
     */
    auto RunServer(ServerOptions Options)
        -> Net::awaitable<bool>
    {
        const auto Stream = std::make_shared<MemStream>(std::move(Options.Stream));
        const auto AcceptResult =
            co_await Hysteria2::Accept(Stream, Hysteria2::ServerConfig{std::string(Password)});
        const auto HandshakeError = std::get<0>(AcceptResult);
        const auto& Request = std::get<1>(AcceptResult);
        const auto& Connection = std::get<2>(AcceptResult);
        (void)Request;
        if (HandshakeError != Error::None || !Connection)
        {
            const auto Closed = co_await CloseAndDrain(Stream);
            EXPECT_TRUE(Closed);
            co_return false;
        }

        std::vector<std::byte> Buffer(Options.BlockSize);
        std::size_t Received = 0;
        while (Received < Options.TotalBytes)
        {
            const auto ReadSize = std::min(Options.BlockSize, Options.TotalBytes - Received);
            const auto ReadWindow = std::span<std::byte>(Buffer.data(), ReadSize);
            const auto Read = co_await Connection->ReadSome(ReadWindow);
            if (Read.Failure.Failed() || Read.Bytes == 0 || Read.Bytes > ReadSize)
            {
                break;
            }
            if (!MatchesPayload(Options.Payload, ReadWindow.first(Read.Bytes), Received))
            {
                break;
            }
            if (Options.Echo)
            {
                const auto WriteWindow = std::span<const std::byte>(Buffer.data(), Read.Bytes);
                const auto Written = co_await Connection->WriteExact(WriteWindow);
                if (Written.Failure.Failed() || Written.Bytes != Read.Bytes)
                {
                    break;
                }
            }
            Received += Read.Bytes;
        }

        const auto ConnectionClosed = co_await CloseAndDrain(Connection);
        const auto StreamClosed = co_await CloseAndDrain(Stream);
        const bool Completed = Received == Options.TotalBytes && ConnectionClosed && StreamClosed;
        co_return Completed;
    }

    /**
     * @brief 启动服务端并运行客户端握手、发送和可选回读。
     * @param State 按值接收的两端流和传输参数。
     * @return 等待服务端报告后返回两端是否均完成；客户端异常记为失败。
     */
    [[nodiscard]] auto RunSession(SessionState State)
        -> Net::awaitable<bool>
    {
        const auto Completion = std::make_shared<CompletionChannel>(State.Executor, 1);
        ServerOptions ServerState{std::move(State.ServerStream), State.Payload, State.TotalBytes,
                                  State.BlockSize, State.Echo};
        auto ServerCompletion = [Completion](std::exception_ptr Exception, bool Completed) -> void
        {
            (void)Completion->try_send(boost::system::error_code{}, Exception == nullptr && Completed);
        };
        Net::co_spawn(State.Executor, RunServer(std::move(ServerState)), std::move(ServerCompletion));

        bool ClientCompleted = false;
        const auto ClientStream = std::make_shared<MemStream>(std::move(State.ClientStream));
        Hysteria2::SharedConn Client;
        try
        {
            const auto ConnectResult = co_await Hysteria2::Connect(
                ClientStream, Hysteria2::ClientConfig{std::string(Password)},
                MakeAddress("example.com", 443));
            const auto HandshakeError = std::get<0>(ConnectResult);
            Client = std::get<1>(ConnectResult);
            ClientCompleted = HandshakeError == Error::None && Client != nullptr;
            if (ClientCompleted)
            {
                std::size_t Sent = 0;
                while (Sent < State.TotalBytes)
                {
                    if (State.Payload.empty())
                    {
                        ClientCompleted = false;
                        break;
                    }
                    const auto Offset = Sent % State.Payload.size();
                    const auto WriteSize = std::min(State.Payload.size() - Offset, State.TotalBytes - Sent);
                    const auto WriteWindow = std::span<const std::byte>(State.Payload).subspan(Offset, WriteSize);
                    const auto Written = co_await Client->WriteSome(WriteWindow);
                    if (Written.Failure.Failed() || Written.Bytes == 0 || Written.Bytes > WriteSize)
                    {
                        ClientCompleted = false;
                        break;
                    }
                    Sent += Written.Bytes;
                }
                if (Sent != State.TotalBytes)
                {
                    ClientCompleted = false;
                }

                if (ClientCompleted && State.Echo)
                {
                    std::vector<std::byte> EchoBuffer(State.BlockSize);
                    std::size_t Received = 0;
                    while (Received < State.TotalBytes)
                    {
                        const auto ReadSize = std::min(EchoBuffer.size(), State.TotalBytes - Received);
                        const auto ReadWindow = std::span<std::byte>(EchoBuffer.data(), ReadSize);
                        const auto Read = co_await Client->ReadSome(ReadWindow);
                        if (Read.Failure.Failed() || Read.Bytes == 0 || Read.Bytes > ReadSize)
                        {
                            ClientCompleted = false;
                            break;
                        }
                        if (!MatchesPayload(State.Payload, ReadWindow.first(Read.Bytes), Received))
                        {
                            ClientCompleted = false;
                            break;
                        }
                        Received += Read.Bytes;
                    }
                    if (Received != State.TotalBytes)
                    {
                        ClientCompleted = false;
                    }
                }
            }
        }
        catch (...)
        {
            ClientCompleted = false;
        }

        if (Client)
        {
            const auto Closed = co_await CloseAndDrain(Client);
            ClientCompleted = ClientCompleted && Closed;
        }
        const auto StreamClosed = co_await CloseAndDrain(ClientStream);
        const auto ServerCompleted = co_await Completion->async_receive(Net::use_awaitable);
        co_return ClientCompleted && StreamClosed && ServerCompleted;
    }

    /**
     * @brief 在事件循环中同步驱动一次压力会话。
     * @param IoContext 借用并驱动的事件循环。
     * @param State 按值接收的会话输入。
     * @return 客户端和服务端是否均报告完成；根协程异常由驱动器重抛。
     */
    [[nodiscard]] auto RunSingle(Net::io_context& IoContext, SessionState State)
        -> bool
    {
        bool Completed = false;
        auto Coroutine = [&Completed, State = std::move(State)]() mutable -> Net::awaitable<void>
        { Completed = co_await RunSession(std::move(State)); };
        RunCoroutine(IoContext, std::move(Coroutine));
        return Completed;
    }

    /**
     * @brief 启动固定数量的并发内存会话并汇总完成数。
     * @param IoContext 借用的事件循环，须保持至协程结束。
     * @param Executor 按值接收的子任务和通道执行器。
     * @param Payload 借用并复制给各会话的输入，须保持至协程结束。
     * @return 收到全部会话报告后返回成功会话数；子任务异常按失败报告。
     */
    [[nodiscard]] auto RunConcurrent(Net::io_context& IoContext, ExecutorType Executor,
                                     const std::vector<std::byte>& Payload)
        -> Net::awaitable<std::size_t>
    {
        const auto ResultChannel = std::make_shared<CompletionChannel>(Executor, ConcurrentConnectionCount);
        for (std::size_t Index = 0; Index < ConcurrentConnectionCount; ++Index)
        {
            auto [ClientStream, ServerStream] = Prism::MakeMemoryPair(Executor);
            auto State = SessionState{IoContext.get_executor(),
                                      std::move(ClientStream),
                                      std::move(ServerStream),
                                      Payload,
                                      Payload.size(),
                                      128,
                                      true};
            auto SessionCompletion = [ResultChannel](std::exception_ptr Exception, bool Completed) -> void
            {
                (void)ResultChannel->try_send(boost::system::error_code{}, Exception == nullptr && Completed);
            };
            Net::co_spawn(Executor, RunSession(std::move(State)), std::move(SessionCompletion));
        }

        std::size_t SuccessfulConnections = 0;
        for (std::size_t Index = 0; Index < ConcurrentConnectionCount; ++Index)
        {
            const auto Completed = co_await ResultChannel->async_receive(Net::use_awaitable);
            if (Completed)
            {
                ++SuccessfulConnections;
            }
        }
        co_return SuccessfulConnections;
    }

    TEST(Hysteria2Stress, ConnectLoop)
    {
        constexpr int Rounds = 200;
        const auto Payload = MakePayload("hysteria2-stress");
        int SuccessfulRounds = 0;
        for (int Round = 0; Round < Rounds; ++Round)
        {
            Net::io_context IoContext;
            auto [ClientStream, ServerStream] = Prism::MakeMemoryPair(IoContext.get_executor());
            auto State = SessionState{IoContext.get_executor(),
                                            std::move(ClientStream),
                                            std::move(ServerStream),
                                            Payload,
                                            Payload.size(),
                                            4096,
                                            true};
            if (RunSingle(IoContext, std::move(State)))
            {
                ++SuccessfulRounds;
            }
        }
        EXPECT_EQ(SuccessfulRounds, Rounds);
    }

    TEST(Hysteria2Stress, Concurrent16)
    {
        Net::io_context IoContext;
        const auto Executor = IoContext.get_executor();
        const auto Payload = MakePayload("concurrent-h2");
        std::size_t SuccessfulConnections = 0;
        auto Coroutine = [&]() -> Net::awaitable<void>
        { SuccessfulConnections = co_await RunConcurrent(IoContext, Executor, Payload); };
        RunCoroutine(IoContext, std::move(Coroutine));
        EXPECT_EQ(SuccessfulConnections, ConcurrentConnectionCount);
    }

    TEST(Hysteria2Stress, Transfer2MB)
    {
        constexpr std::size_t TotalBytes = 2 * 1024 * 1024;
        constexpr std::size_t BlockSize = 64 * 1024;
        Net::io_context IoContext;
        auto [ClientStream, ServerStream] = Prism::MakeMemoryPair(IoContext.get_executor());
        const std::vector<std::byte> Payload(BlockSize, std::byte{0xAB});
        auto State = SessionState{IoContext.get_executor(),
                                        std::move(ClientStream),
                                        std::move(ServerStream),
                                        Payload,
                                        TotalBytes,
                                        BlockSize,
                                        false};
        EXPECT_TRUE(RunSingle(IoContext, std::move(State)));
    }
} // namespace
