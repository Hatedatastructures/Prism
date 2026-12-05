/**
 * @file StressTest.cpp
 * @brief 检查 VMess 重复握手、并发连接和分块传输。
 * @details 记录每条协程的完成事件和异常。
 */

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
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
#include <variant>
#include <vector>

#include <gtest/gtest.h>
#include <Prism/Protocols/Vmess/Vmess.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>

namespace Net = boost::asio;

namespace
{
    namespace Vmess = Prism::Vmess;

    using Address = Vmess::Address;
    using AddressType = Vmess::AddressType;
    using ClientConfig = Vmess::ClientConfig;
    using Error = Prism::Error;
    using ExecutorType = Net::any_io_executor;
    using MemStream = Prism::MemStream;
    using ServerConfig = Vmess::ServerConfig;
    using CompletionChannel = Net::experimental::channel<void(boost::system::error_code, bool)>;

    /** @brief 保存 VMess 压力测试服务端的流、载荷规模和完成通知。 */
    struct ServerOptions
    {
        /** @brief 保存在服务端选项中的执行器。 */
        ExecutorType Executor;
        /** @brief 转交给服务端接纳操作的内存流。 */
        MemStream Stream;
        /** @brief 预期读取的总字节数。 */
        std::size_t TotalBytes;
        /** @brief 服务端读取缓冲大小。 */
        std::size_t BlockSize;
        /** @brief 是否回写收到的负载。 */
        bool Echo;
        /** @brief 接收服务端完成结果的通道。 */
        std::shared_ptr<CompletionChannel> Completion;
    };

    /** @brief 保存单个 VMess 压力会话的执行环境、流和载荷。 */
    struct SessionState
    {
        /** @brief 借用的事件循环，须保持至会话结束。 */
        Net::io_context& IoContext;
        /** @brief 启动服务端和让出客户端任务的执行器。 */
        ExecutorType Executor;
        /** @brief 待交给客户端连接的内存流。 */
        MemStream ClientStream;
        /** @brief 待交给服务端接纳操作的内存流。 */
        MemStream ServerStream;
        /** @brief 客户端循环发送和回显校验使用的负载。 */
        std::vector<std::uint8_t> Payload;
        /** @brief 预期发送和接收的总字节数。 */
        std::size_t TotalBytes;
        /** @brief 缓冲和让出计算使用的块大小；须非零。 */
        std::size_t BlockSize;
        /** @brief 是否要求服务端回显并由客户端校验。 */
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
     * @brief 生成压力测试使用的固定 UUID。
     * @return 按索引递增填充的 16 字节数组。
     */
    [[nodiscard]] auto MakeUuid()
        -> std::array<std::uint8_t, 16>
    {
        std::array<std::uint8_t, 16> Uuid{};
        for (std::size_t Index = 0; Index < Uuid.size(); ++Index)
        {
            Uuid[Index] = static_cast<std::uint8_t>(0x20 + Index);
        }
        return Uuid;
    }

    /**
     * @brief 构造压力请求的目标地址。
     * @param Type 地址类型。
     * @param Host 按值接收的主机文本。
     * @param Port 目标端口。
     * @return 填入类型、主机和端口的地址。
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
     * @brief 接纳服务端连接，读取并按需回显后报告结果。
     * @param Options 按值接收的内存流、传输参数及完成通道。
     * @return 接纳失败并报告 false，或请求关闭连接并报告读取结果后完成。
     * @note 接纳到数据报时先关闭并排空数据报载体及底层流。
     */
    auto RunServer(ServerOptions Options)
        -> Net::awaitable<void>
    {
        ServerConfig Config;
        Config.uuid = MakeUuid();
        const auto AcceptResult =
            co_await Vmess::AcceptSession(std::make_shared<MemStream>(std::move(Options.Stream)), Config);
        EXPECT_TRUE(AcceptResult);
        const Vmess::AcceptedConnection* Accepted = nullptr;
        if (AcceptResult)
        {
            Accepted = std::get_if<Vmess::AcceptedConnection>(&*AcceptResult);
        }
        if (AcceptResult)
            EXPECT_NE(Accepted, nullptr);
        if (!AcceptResult || !Accepted || !Accepted->Connection)
        {
            if (AcceptResult)
            {
                if (auto* Datagram = std::get_if<Vmess::AcceptedDatagram>(&*AcceptResult))
                {
                    auto Carrier = Datagram->Connection;
                    auto Stream = Carrier->Stream();
                    (void)Carrier->Close();
                    (void)Stream->Close();
                    (void)co_await Carrier->Activity()->Drain();
                    (void)co_await Stream->Activity()->Drain();
                }
            }
            (void)Options.Completion->try_send(boost::system::error_code{}, false);
            co_return;
        }
        const auto& Connection = Accepted->Connection;

        std::vector<std::byte> Buffer(Options.BlockSize);
        std::size_t Received = 0;
        bool Failed = false;
        while (Received < Options.TotalBytes)
        {
            const auto ReadSize = std::min(Options.BlockSize, Options.TotalBytes - Received);
            auto ReadWindow = std::span<std::byte>(Buffer.data(), ReadSize);
            const auto ReadResult = co_await Connection->ReadSome(ReadWindow);
            const auto Count = ReadResult.Bytes;
            if (Count > ReadSize)
            {
                Failed = true;
                break;
            }
            Received += Count;
            if (Options.Echo && Count > 0)
            {
                auto WriteWindow = std::span<const std::byte>(Buffer.data(), Count);
                std::size_t Written = 0;
                while (Written < Count)
                {
                    const auto Remaining = WriteWindow.subspan(Written);
                    const auto WriteResult = co_await Connection->WriteSome(Remaining);
                    if (WriteResult.Bytes > Remaining.size())
                    {
                        Failed = true;
                        break;
                    }
                    Written += WriteResult.Bytes;
                    if (WriteResult.Failure.Failed() || WriteResult.Bytes == 0)
                    {
                        Failed = true;
                        break;
                    }
                }
                if (Failed || Written != Count)
                {
                    Failed = true;
                    break;
                }
            }
            if (ReadResult.Failure.Failed() || Count == 0)
            {
                Failed = true;
                break;
            }
        }

        (void)Connection->Close();
        const bool Completed = !Failed && Received == Options.TotalBytes;
        (void)Options.Completion->try_send(boost::system::error_code{}, Completed);
    }

    /**
     * @brief 发送压力输入并保留每次部分写的字节进度与首个 Failure。
     * @param Client 按值持有的客户端连接。
     * @param State 借用的会话状态，须保持至协程结束；块大小须非零。
     * @return 已写字节及失败值；空负载或长度异常为 InvalidArgument，无进展为 WouldBlock。
     */
    [[nodiscard]] auto SendVmessStressPayload(Prism::Vmess::SharedConn Client, const SessionState& State)
        -> Net::awaitable<Prism::IoResult>
    {
        Prism::IoResult Progress{};
        while (Progress.Bytes < State.TotalBytes)
        {
            const auto WriteSize = std::min(State.Payload.size(), State.TotalBytes - Progress.Bytes);
            if (WriteSize == 0)
            {
                Progress.Failure = {Prism::Fault::Code::InvalidArgument};
                co_return Progress;
            }
            const auto WriteWindow = std::span<const std::byte>(
                reinterpret_cast<const std::byte*>(State.Payload.data()), WriteSize);
            std::size_t BlockWritten = 0;
            while (BlockWritten < WriteSize)
            {
                const auto Remaining = WriteWindow.subspan(BlockWritten);
                const auto WriteResult = co_await Client->WriteSome(Remaining);
                if (WriteResult.Bytes > Remaining.size())
                {
                    Progress.Failure = {Prism::Fault::Code::InvalidArgument, WriteResult.Failure.Native};
                    co_return Progress;
                }
                BlockWritten += WriteResult.Bytes;
                Progress.Bytes += WriteResult.Bytes;
                Progress.Failure = WriteResult.Failure;
                if (Progress.Failure.Failed())
                {
                    co_return Progress;
                }
                if (WriteResult.Bytes == 0)
                {
                    Progress.Failure = {Prism::Fault::Code::WouldBlock};
                    co_return Progress;
                }
            }
            if (((Progress.Bytes / State.BlockSize) & 0x0F) == 0)
            {
                co_await Net::post(State.Executor, Net::use_awaitable);
            }
        }
        co_return Progress;
    }

    /**
     * @brief 启动服务端并执行客户端连接、发送和可选回显检查。
     * @param State 按值接收的会话状态；事件循环引用须保持至协程结束。
     * @return 收到服务端结果后返回两端是否均完成；客户端连接成功后会请求关闭。
     */
    [[nodiscard]] auto RunSession(SessionState State)
        -> Net::awaitable<bool>
    {
        const auto Completion = std::make_shared<CompletionChannel>(State.Executor, 1);
        ServerOptions ServerState{State.Executor,   std::move(State.ServerStream),
                                  State.TotalBytes, State.BlockSize,
                                  State.Echo,       Completion};
        auto ServerCompletion = [Completion](std::exception_ptr Exception) -> void
        {
            if (Exception)
            {
                (void)Completion->try_send(boost::system::error_code{}, false);
            }
        };
        Net::co_spawn(State.Executor, RunServer(std::move(ServerState)), std::move(ServerCompletion));

        ClientConfig Config;
        Config.uuid = MakeUuid();
        const auto Target = MakeAddress(AddressType::Domain, "example.com", 443);
        auto ClientResult = co_await Vmess::Connect(Vmess::ConnectParameters{
            std::make_shared<MemStream>(std::move(State.ClientStream)), Config, Target});
        EXPECT_TRUE(ClientResult);
        if (ClientResult)
            EXPECT_TRUE(*ClientResult);
        bool ClientCompleted = ClientResult.has_value() && static_cast<bool>(*ClientResult);
        Vmess::SharedConn Client;
        if (ClientResult && *ClientResult)
            Client = std::move(*ClientResult);
        if (ClientCompleted)
        {
            const auto Sent = co_await SendVmessStressPayload(Client, State);
            const bool SendCompleted = !Sent.Failure.Failed() && Sent.Bytes == State.TotalBytes;
            bool EchoCompleted = true;
            if (State.Echo && Sent.Bytes > 0)
            {
                std::vector<std::byte> EchoBuffer(State.BlockSize);
                std::size_t Received = 0;
                while (Received < Sent.Bytes)
                {
                    const auto ReadSize = std::min(EchoBuffer.size(), Sent.Bytes - Received);
                    auto ReadWindow = std::span<std::byte>(EchoBuffer.data(), ReadSize);
                    const auto ReadResult = co_await Client->ReadSome(ReadWindow);
                    const auto Count = ReadResult.Bytes;
                    if (Count > ReadSize)
                    {
                        EchoCompleted = false;
                        break;
                    }
                    const auto ReceivedBeforeRead = Received;
                    Received += Count;
                    for (std::size_t Index = 0; Index < Count; ++Index)
                    {
                        const auto Expected =
                            State.Payload[(ReceivedBeforeRead + Index) % State.Payload.size()];
                        if (EchoBuffer[Index] != static_cast<std::byte>(Expected))
                        {
                            EchoCompleted = false;
                            break;
                        }
                    }
                    if (!EchoCompleted || ReadResult.Failure.Failed() || Count == 0)
                    {
                        EchoCompleted = false;
                        break;
                    }
                }
                EchoCompleted = EchoCompleted && Received == Sent.Bytes;
            }
            ClientCompleted = SendCompleted && EchoCompleted;
            (void)Client->Close();
        }

        const auto ServerCompleted = co_await Completion->async_receive(Net::use_awaitable);
        co_return ClientCompleted&& ServerCompleted;
    }

    /**
     * @brief 运行会话并向通道报告结果。
     * @param State 按值接收的会话状态；事件循环引用须保持至协程结束。
     * @param ResultChannel 借用的共享句柄本身须保持至协程结束。
     * @return 会话结束或异常转为 false 并尝试发送结果后完成。
     */
    auto RunSessionAndReport(SessionState State, const std::shared_ptr<CompletionChannel>& ResultChannel)
        -> Net::awaitable<void>
    {
        bool Completed = false;
        try
        {
            Completed = co_await RunSession(std::move(State));
        }
        catch (...)
        {
            Completed = false;
        }
        (void)ResultChannel->try_send(boost::system::error_code{}, Completed);
    }

    /**
     * @brief 通过事件循环驱动单次会话。
     * @param State 按值接收的会话状态；事件循环须在驱动期间有效。
     * @return 会话是否完成；根协程异常由驱动器重抛。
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

    /** @brief 保存创建 VMess 压力会话所需的双端流和载荷参数。 */
    struct VmessSessionInput final
    {
        /** @brief 待转交的客户端内存流。 */
        MemStream ClientStream;
        /** @brief 待转交的服务端内存流。 */
        MemStream ServerStream;
        /** @brief 待转交的测试负载。 */
        std::vector<std::uint8_t> Payload;
        /** @brief 预期传输的总字节数。 */
        std::size_t TotalBytes{0};
        /** @brief 缓冲和让出计算使用的块大小；运行时须非零。 */
        std::size_t BlockSize{0};
        /** @brief 是否要求回显和校验。 */
        bool Echo{false};
    };

    /** @brief 保存并发 VMess 会话的载荷、连接数和结果通道。 */
    struct VmessConcurrentRequest final
    {
        /** @brief 接收会话完成结果的通道。 */
        std::shared_ptr<CompletionChannel> Results;
        /** @brief 复制给各会话的负载。 */
        std::vector<std::uint8_t> Payload;
        /** @brief 并发会话数量。 */
        std::size_t Connections{0};
    };

    /**
     * @brief 将输入组合为绑定事件循环的会话状态。
     * @param IoContext 借用的事件循环，须保持至状态使用结束。
     * @param Input 按值接收的两端流和负载参数。
     * @return 持有两端流及负载、借用事件循环的状态。
     */
    [[nodiscard]] auto MakeSessionState(Net::io_context& IoContext, VmessSessionInput Input)
        -> SessionState
    {
        return SessionState{IoContext,
                            IoContext.get_executor(),
                            std::move(Input.ClientStream),
                            std::move(Input.ServerStream),
                            std::move(Input.Payload),
                            Input.TotalBytes,
                            Input.BlockSize,
                            Input.Echo};
    }

    TEST(VmessStress, ConnectLoopNoLeak)
    {
        constexpr int Rounds = 200;
        const auto Payload = MakePayload("stress-payload");
        int SuccessfulRounds = 0;
        for (int Round = 0; Round < Rounds; ++Round)
        {
            Net::io_context IoContext;
            auto [ClientStream, ServerStream] = Prism::MakeMemoryPair(IoContext.get_executor());
            auto State = MakeSessionState(IoContext,
                                          VmessSessionInput{std::move(ClientStream), std::move(ServerStream),
                                                            Payload, Payload.size(), 4096, true});
            if (RunSingle(std::move(State)))
            {
                ++SuccessfulRounds;
            }
        }
        EXPECT_EQ(SuccessfulRounds, Rounds);
    }

    /**
     * @brief 启动多个会话并汇总成功结果。
     * @param IoContext 借用的事件循环，须保持至协程结束。
     * @param Request 按值接收的并发数量、负载和结果通道。
     * @return 收到全部会话报告后返回成功数量。
     */
    [[nodiscard]] auto RunConcurrentVmessSessions(Net::io_context& IoContext, VmessConcurrentRequest Request)
        -> Net::awaitable<std::size_t>
    {
        const auto Executor = IoContext.get_executor();
        std::size_t SuccessfulConnections = 0;
        for (std::size_t Index = 0; Index < Request.Connections; ++Index)
        {
            auto [ClientStream, ServerStream] = Prism::MakeMemoryPair(Executor);
            auto State =
                MakeSessionState(IoContext,
                                 VmessSessionInput{std::move(ClientStream), std::move(ServerStream),
                                                   Request.Payload, Request.Payload.size(), 4096, true});
            const auto Results = Request.Results;
            auto SessionCompletion = [Results](std::exception_ptr Exception) -> void
            {
                if (Exception)
                {
                    (void)Results->try_send(boost::system::error_code{}, false);
                }
            };
            Net::co_spawn(Executor, RunSessionAndReport(std::move(State), Results),
                          std::move(SessionCompletion));
        }
        for (std::size_t Index = 0; Index < Request.Connections; ++Index)
        {
            const auto Completed = co_await Request.Results->async_receive(Net::use_awaitable);
            if (Completed)
            {
                ++SuccessfulConnections;
            }
        }
        co_return SuccessfulConnections;
    }

    TEST(VmessStress, Concurrent16)
    {
        constexpr std::size_t ConnectionCount = 16;
        Net::io_context IoContext;
        VmessConcurrentRequest Request{
            std::make_shared<CompletionChannel>(IoContext.get_executor(), ConnectionCount),
            MakePayload("concurrent-payload"), ConnectionCount};
        std::size_t SuccessfulConnections = 0;
        RunCoroutine(
            IoContext, [&]() -> Net::awaitable<void>
            { SuccessfulConnections = co_await RunConcurrentVmessSessions(IoContext, std::move(Request)); });
        EXPECT_EQ(SuccessfulConnections, ConnectionCount);
    }

    TEST(VmessStress, Transfer2MB)
    {
        constexpr std::size_t TotalBytes = 2 * 1024 * 1024;
        constexpr std::size_t BlockSize = 64 * 1024;
        Net::io_context IoContext;
        auto [ClientStream, ServerStream] = Prism::MakeMemoryPair(IoContext.get_executor());
        const std::vector<std::uint8_t> Payload(BlockSize, 0xAB);
        auto State = MakeSessionState(IoContext,
                                      VmessSessionInput{std::move(ClientStream), std::move(ServerStream),
                                                        Payload, TotalBytes, BlockSize, false});
        EXPECT_TRUE(RunSingle(std::move(State)));
    }
} // namespace
