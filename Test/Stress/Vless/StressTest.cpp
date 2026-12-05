/**
 * @file StressTest.cpp
 * @brief 检查 VLESS 重复握手、并发连接和分块传输。
 * @details 使用真实请求与响应，等待协程完成。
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
#include <vector>

#include <gtest/gtest.h>
#include <Prism/Protocols/Vless/Vless.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>

namespace Net = boost::asio;

namespace
{
    namespace Vless = Prism::Vless;

    using Address = Vless::Address;
    using AddressType = Vless::AddressType;
    using Command = Vless::Command;
    using Error = Prism::Error;
    using ExecutorType = Net::any_io_executor;
    using MemStream = Prism::MemStream;
    using CompletionChannel = Net::experimental::channel<void(boost::system::error_code, bool)>;

    /** @brief 保存压力服务端的执行器、流、载荷规模和完成信号。 */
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

    /** @brief 持有单个压力会话的执行环境、双端流和载荷。 */
    struct SessionState
    {
        /** @brief 借用的事件循环，须保持至会话结束。 */
        Net::io_context& IoContext;
        /** @brief 启动服务端和让出客户端任务的执行器。 */
        ExecutorType Executor;
        /** @brief 客户端内存流。 */
        MemStream ClientStream;
        /** @brief 待交给服务端的内存流。 */
        MemStream ServerStream;
        /** @brief 客户端写入和回显校验使用的负载。 */
        std::vector<std::uint8_t> Payload;
        /** @brief 预期发送和接收的总字节数。 */
        std::size_t TotalBytes;
        /** @brief 缓冲和让出计算使用的块大小；须非零。 */
        std::size_t BlockSize;
        /** @brief 是否要求服务端回显并由客户端校验。 */
        bool Echo;
    };

    /** @brief 保存建立单个压力会话所需的流与载荷参数。 */
    struct SessionRequest final
    {
        /** @brief 借用的事件循环，须保持至会话结束。 */
        Net::io_context& IoContext;
        /** @brief 待转交的客户端内存流。 */
        MemStream ClientStream;
        /** @brief 待转交的服务端内存流。 */
        MemStream ServerStream;
        /** @brief 待转交的测试负载。 */
        std::vector<std::uint8_t> Payload;
        /** @brief 预期传输的总字节数。 */
        std::size_t TotalBytes;
        /** @brief 缓冲和让出计算使用的块大小；须非零。 */
        std::size_t BlockSize;
        /** @brief 是否要求回显和校验。 */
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
     * @return 按索引递增填充的 UUID 字节数组。
     */
    [[nodiscard]] auto TestUuid()
        -> std::array<std::uint8_t, Vless::UuidLen>
    {
        std::array<std::uint8_t, Vless::UuidLen> Uuid{};
        for (std::size_t Index = 0; Index < Uuid.size(); ++Index)
        {
            Uuid[Index] = static_cast<std::uint8_t>(0x10 + Index);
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
     * @brief 按测试格式拼接 VLESS 请求头。
     * @param Uuid 同步借用的用户标识字节。
     * @param CommandValue 要编码的命令。
     * @param Target 同步借用的目标地址。
     * @return 包含版本、用户、命令和目标的请求字节；地址解析异常可传播。
     */
    [[nodiscard]] auto BuildRawRequest(const std::array<std::uint8_t, Vless::UuidLen>& Uuid,
                                       const Command CommandValue, const Address& Target)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Wire;
        Wire.push_back(Vless::ProtocolVersion);
        Wire.insert(Wire.end(), Uuid.begin(), Uuid.end());
        Wire.push_back(0x00);
        Wire.push_back(static_cast<std::uint8_t>(CommandValue));
        Wire.push_back(static_cast<std::uint8_t>(Target.Port >> 8));
        Wire.push_back(static_cast<std::uint8_t>(Target.Port & 0xFF));
        Wire.push_back(static_cast<std::uint8_t>(Target.Type));
        if (Target.Type == AddressType::Domain)
        {
            Wire.push_back(static_cast<std::uint8_t>(Target.Host.size()));
            Wire.insert(Wire.end(), Target.Host.begin(), Target.Host.end());
        }
        else if (Target.Type == AddressType::Ipv4)
        {
            const auto AddressValue = Net::ip::make_address_v4(Target.Host);
            const auto Bytes = AddressValue.to_bytes();
            Wire.insert(Wire.end(), Bytes.begin(), Bytes.end());
        }
        else
        {
            const auto AddressValue = Net::ip::make_address_v6(Target.Host);
            const auto Bytes = AddressValue.to_bytes();
            Wire.insert(Wire.end(), Bytes.begin(), Bytes.end());
        }
        return Wire;
    }

    /**
     * @brief 接纳服务端连接，读取并按需回显后报告结果。
     * @param Options 按值接收的内存流、传输参数及完成通道。
     * @return 接纳失败并报告 false，或请求关闭连接并报告读取结果后完成。
     */
    auto RunServer(ServerOptions Options)
        -> Net::awaitable<void>
    {
        Vless::ServerConfig Config;
        Config.uuid = TestUuid();
        const auto AcceptResult =
            co_await Vless::Accept(std::make_shared<MemStream>(std::move(Options.Stream)), Config);
        EXPECT_TRUE(AcceptResult);
        if (AcceptResult)
            EXPECT_TRUE(AcceptResult->Connection);
        if (!AcceptResult || !AcceptResult->Connection)
        {
            (void)Options.Completion->try_send(boost::system::error_code{}, false);
            co_return;
        }
        const auto& Connection = AcceptResult->Connection;

        std::vector<std::byte> Buffer(Options.BlockSize);
        std::error_code ReadError;
        std::size_t Received = 0;
        while (Received < Options.TotalBytes)
        {
            const auto ReadSize = std::min(Options.BlockSize, Options.TotalBytes - Received);
            auto ReadWindow = std::span<std::byte>(Buffer.data(), ReadSize);
            const auto Read = co_await Connection->ReadSome(ReadWindow);
            ReadError = Prism::Fault::ToNative(Read.Failure);
            const auto Count = Read.Bytes;
            if (ReadError || Count == 0 || Count > ReadSize)
            {
                break;
            }
            if (Options.Echo)
            {
                std::error_code WriteError;
                auto WriteWindow = std::span<const std::byte>(Buffer.data(), Count);
                const auto Write = co_await Connection->WriteSome(WriteWindow);
                WriteError = Prism::Fault::ToNative(Write.Failure);
                const auto Written = Write.Bytes;
                if (WriteError || Written != Count)
                {
                    break;
                }
            }
            Received += Count;
        }
        (void)Connection->Close();
        const bool Completed = Received == Options.TotalBytes;
        (void)Options.Completion->try_send(boost::system::error_code{}, Completed);
    }

    /**
     * @brief 写入请求头并读取、检查固定长度响应的版本字节。
     * @param State 借用的会话状态，须保持至协程结束。
     * @return 请求头写完整且读取到预期版本响应时为 true，否则为 false。
     */
    [[nodiscard]] auto SendHandshake(SessionState& State)
        -> Net::awaitable<bool>
    {
        const auto Target = MakeAddress(AddressType::Domain, "example.com", 443);
        const auto Header = BuildRawRequest(TestUuid(), Command::Tcp, Target);
        std::error_code WriteError;
        auto HeaderBytes = std::span<const std::uint8_t>(Header);
        auto HeaderBuffer = Prism::AsBytes(HeaderBytes);
        const auto HeaderWrite = co_await State.ClientStream.WriteSome(HeaderBuffer);
        WriteError = Prism::Fault::ToNative(HeaderWrite.Failure);
        const auto HeaderWritten = HeaderWrite.Bytes;
        bool ClientCompleted = !WriteError && HeaderWritten == Header.size();

        std::array<std::uint8_t, 2> Response{};
        std::size_t ResponseSize = 0;
        while (ClientCompleted && ResponseSize < Response.size())
        {
            auto ResponseBytes = std::span<std::uint8_t>(Response).subspan(ResponseSize);
            auto ResponseBuffer = Prism::AsBytes(ResponseBytes);
            const auto Read = co_await State.ClientStream.ReadSome(ResponseBuffer);
            WriteError = Prism::Fault::ToNative(Read.Failure);
            const auto Count = Read.Bytes;
            if (WriteError || Count == 0 || Count > ResponseBytes.size())
            {
                ClientCompleted = false;
                break;
            }
            ResponseSize += Count;
        }
        if (ClientCompleted && (ResponseSize != Response.size() || Response[0] != Vless::ProtocolVersion))
        {
            ClientCompleted = false;
        }
        co_return ClientCompleted;
    }

    /**
     * @brief 写入指定总量的压力负载并按块让出执行。
     * @param State 借用的会话状态，须保持至协程结束；块大小须非零。
     * @return 达到目标字节数时为 true；写入失败、无进展或长度异常时为 false。
     */
    [[nodiscard]] auto SendPayload(SessionState& State)
        -> Net::awaitable<bool>
    {
        bool ClientCompleted = true;
        std::error_code WriteError;
        std::size_t Sent = 0;
        while (ClientCompleted && Sent < State.TotalBytes)
        {
            const auto WriteSize = std::min(State.Payload.size(), State.TotalBytes - Sent);
            auto PayloadBytes = std::span<const std::uint8_t>(State.Payload.data(), WriteSize);
            auto PayloadBuffer = Prism::AsBytes(PayloadBytes);
            const auto Write = co_await State.ClientStream.WriteSome(PayloadBuffer);
            WriteError = Prism::Fault::ToNative(Write.Failure);
            const auto Written = Write.Bytes;
            if (WriteError || Written == 0 || Written > WriteSize)
            {
                ClientCompleted = false;
                break;
            }
            Sent += Written;
            if (((Sent / State.BlockSize) & 0x0F) == 0)
            {
                const auto PostToken = Net::use_awaitable;
                co_await Net::post(State.Executor, PostToken);
            }
        }
        if (Sent != State.TotalBytes)
        {
            ClientCompleted = false;
        }
        co_return ClientCompleted;
    }

    /**
     * @brief 读取回显并按循环负载检查每个字节。
     * @param State 借用的会话状态，须保持至协程结束；有数据时负载须非空。
     * @return 读到目标字节且全部匹配时为 true，否则为 false。
     */
    [[nodiscard]] auto ReceiveAndVerifyEcho(SessionState& State)
        -> Net::awaitable<bool>
    {
        bool ClientCompleted = true;
        std::vector<std::byte> EchoBuffer(State.BlockSize);
        std::error_code ReadError;
        std::size_t Received = 0;
        while (Received < State.TotalBytes)
        {
            const auto ReadSize = std::min(EchoBuffer.size(), State.TotalBytes - Received);
            const auto ReadWindow = std::span<std::byte>(EchoBuffer.data(), ReadSize);
            const auto Read = co_await State.ClientStream.ReadSome(ReadWindow);
            ReadError = Prism::Fault::ToNative(Read.Failure);
            const auto Count = Read.Bytes;
            if (ReadError || Count == 0 || Count > ReadSize)
            {
                ClientCompleted = false;
                break;
            }
            for (std::size_t Index = 0; Index < Count; ++Index)
            {
                const auto Expected = State.Payload[(Received + Index) % State.Payload.size()];
                if (EchoBuffer[Index] != static_cast<std::byte>(Expected))
                {
                    ClientCompleted = false;
                    break;
                }
            }
            if (!ClientCompleted)
                break;
            Received += Count;
        }
        if (Received != State.TotalBytes)
            ClientCompleted = false;
        co_return ClientCompleted;
    }

    /**
     * @brief 启动服务端并执行客户端握手、发送和可选回显检查。
     * @param State 按值接收的会话状态；事件循环引用须保持至协程结束。
     * @return 请求关闭客户端并收到服务端结果后，返回两端是否均完成。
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

        bool ClientCompleted = co_await SendHandshake(State);
        if (ClientCompleted)
            ClientCompleted = co_await SendPayload(State);
        if (ClientCompleted && State.Echo)
        {
            ClientCompleted = co_await ReceiveAndVerifyEcho(State);
        }

        (void)State.ClientStream.Close();
        const auto ServerCompleted = co_await Completion->async_receive(Net::use_awaitable);
        co_return ClientCompleted&& ServerCompleted;
    }

    /**
     * @brief 运行会话并向通道报告结果。
     * @param State 按值接收的会话状态；事件循环引用须保持至协程结束。
     * @param ResultChannel 按值持有的结果通道。
     * @return 会话结束或异常转为 false 并尝试发送结果后完成。
     */
    auto RunSessionAndReport(SessionState State, std::shared_ptr<CompletionChannel> ResultChannel)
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

    /** @brief 记录并发会话的完成通道和成功连接数。 */
    struct ConcurrentSessionState final
    {
        /** @brief 接收并发会话结果的通道。 */
        std::shared_ptr<CompletionChannel> ResultChannel;
        /** @brief 汇总得到的成功会话数。 */
        std::size_t SuccessfulConnections{0};
    };

    /** @brief 保存并发会话运行所需的上下文、状态和载荷。 */
    struct ConcurrentSessionRequest final
    {
        /** @brief 借用的事件循环，须保持至并发任务结束。 */
        Net::io_context& IoContext;
        /** @brief 并发任务共享的结果状态。 */
        std::shared_ptr<ConcurrentSessionState> State;
        /** @brief 复制给各会话的负载。 */
        std::vector<std::uint8_t> Payload;
    };

    /**
     * @brief 将会话请求组合为绑定事件循环的状态。
     * @param Request 按值接收的请求；其中事件循环引用须保持至状态使用结束。
     * @return 持有双端流和负载、借用事件循环的状态。
     */
    [[nodiscard]] auto MakeSessionState(SessionRequest Request)
        -> SessionState;

    /** @brief 在会话异常退出时向结果通道报告失败。 */
    struct SessionCompletionHandler final
    {
        /** @brief 异常时报告失败的结果通道。 */
        std::shared_ptr<CompletionChannel> ResultChannel;

        /**
         * @brief 任务异常退出时尝试报告失败。
         * @param Exception 协程完成时提供的异常；为空时不发送。
         */
        auto operator()(std::exception_ptr Exception) const
            -> void
        {
            if (Exception)
            {
                (void)ResultChannel->try_send(boost::system::error_code{}, false);
            }
        }
    };

    /**
     * @brief 启动 16 个会话并汇总通道中的成功结果。
     * @param Request 按值接收的场景参数；事件循环引用须保持至协程结束。
     * @return 收到全部结果并写入共享成功计数后完成。
     */
    auto RunConcurrentSessions(ConcurrentSessionRequest Request)
        -> Net::awaitable<void>
    {
        constexpr std::size_t ConnectionCount = 16;
        const auto Executor = Request.IoContext.get_executor();
        std::size_t SuccessfulConnections = 0;
        for (std::size_t Index = 0; Index < ConnectionCount; ++Index)
        {
            auto [ClientStream, ServerStream] = Prism::MakeMemoryPair(Executor);
            auto State = MakeSessionState(SessionRequest{Request.IoContext, std::move(ClientStream),
                                                         std::move(ServerStream), Request.Payload,
                                                         Request.Payload.size(), 4096, true});
            const auto Completion = SessionCompletionHandler{Request.State->ResultChannel};
            Net::co_spawn(Executor, RunSessionAndReport(std::move(State), Request.State->ResultChannel),
                          Completion);
        }
        for (std::size_t Index = 0; Index < ConnectionCount; ++Index)
        {
            const auto Completed = co_await Request.State->ResultChannel->async_receive(Net::use_awaitable);
            if (Completed)
            {
                ++SuccessfulConnections;
            }
        }
        Request.State->SuccessfulConnections = SuccessfulConnections;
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

    [[nodiscard]] auto MakeSessionState(SessionRequest Request)
        -> SessionState
    {
        return SessionState{Request.IoContext,
                            Request.IoContext.get_executor(),
                            std::move(Request.ClientStream),
                            std::move(Request.ServerStream),
                            std::move(Request.Payload),
                            Request.TotalBytes,
                            Request.BlockSize,
                            Request.Echo};
    }

    TEST(VlessStress, ConnectLoopNoLeak)
    {
        constexpr int Rounds = 200;
        const auto Payload = MakePayload("stress-payload");
        int SuccessfulRounds = 0;
        for (int Round = 0; Round < Rounds; ++Round)
        {
            Net::io_context IoContext;
            auto [ClientStream, ServerStream] = Prism::MakeMemoryPair(IoContext.get_executor());
            auto State =
                MakeSessionState(SessionRequest{IoContext, std::move(ClientStream), std::move(ServerStream),
                                                Payload, Payload.size(), 4096, true});
            if (RunSingle(std::move(State)))
            {
                ++SuccessfulRounds;
            }
        }
        EXPECT_EQ(SuccessfulRounds, Rounds);
    }

    TEST(VlessStress, Concurrent16)
    {
        constexpr std::size_t ConnectionCount = 16;
        Net::io_context IoContext;
        const auto Executor = IoContext.get_executor();
        const auto Payload = MakePayload("concurrent-payload");
        auto State = std::make_shared<ConcurrentSessionState>();
        State->ResultChannel = std::make_shared<CompletionChannel>(Executor, ConnectionCount);
        RunCoroutine(IoContext, RunConcurrentSessions(ConcurrentSessionRequest{IoContext, State, Payload}));
        EXPECT_EQ(State->SuccessfulConnections, ConnectionCount);
    }

    TEST(VlessStress, Transfer2MB)
    {
        constexpr std::size_t TotalBytes = 2 * 1024 * 1024;
        constexpr std::size_t BlockSize = 64 * 1024;
        Net::io_context IoContext;
        auto [ClientStream, ServerStream] = Prism::MakeMemoryPair(IoContext.get_executor());
        const std::vector<std::uint8_t> Payload(BlockSize, 0xAB);
        auto State =
            MakeSessionState(SessionRequest{IoContext, std::move(ClientStream), std::move(ServerStream),
                                            Payload, TotalBytes, BlockSize, false});
        EXPECT_TRUE(RunSingle(std::move(State)));
    }
} // namespace
