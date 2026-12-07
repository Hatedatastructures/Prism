/**
 * @file Direct.cpp
 * @brief 验证 VMess 快速中继在真实回环连接上的行为。
 * @details 覆盖多记录收发、半关闭与取消。
 */

#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Proxy/Vmess/Session/Session.hpp>
#include <Prism/Protocols/Proxy/Vmess/Vmess.hpp>
#include <Prism/Runtime/Network/TcpListener.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <Test/Prism/Runtime/Session/Control/AdmitHelp.hpp>
#include <TestSupport/Fixtures/Runtime/RunHelp.hpp>
#include <utility>
#include <vector>

#include "TcpHelp.hpp"

namespace
{

    namespace Net = boost::asio;
    namespace Runtime = Prism::Runtime;
    namespace Vmess = Prism::Vmess;
    namespace VmessSupport = Prism::Testing::VmessTcpE2E;
    namespace Fault = Prism::Fault;
    using Prism::IoResult;
    using VmessSupport::DialVmessListener;
    using VmessSupport::FinishVmessTcpFlow;
    using VmessSupport::StartVmessListener;
    using VmessSupport::StartVmessTcpEcho;
    using VmessSupport::TestUuid;
    using VmessSupport::VmessChain;
    using VmessSupport::VmessSessionFactory;
    using VmessSupport::VmessTcpEchoOwner;

    using FastStream = std::unique_ptr<Prism::Transport::ByteStream>;
    using Proxy = std::shared_ptr<Vmess::Conn<>>;

    inline constexpr std::size_t PayloadSize = 65537U;

    [[nodiscard]] auto SelectTerminalFailure(const Fault::Failure& Terminal)
        -> Fault::Failure
    {
        if (Terminal.Failed())
        {
            return Terminal;
        }
        return Fault::Failure{Fault::Code::IoError};
    }

    [[nodiscard]] auto MakePayload()
        -> std::vector<std::byte>
    {
        std::vector<std::byte> Payload(PayloadSize);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
        {
            Payload[Index] = static_cast<std::byte>((Index % 251U) + 1U);
        }
        return Payload;
    }

    auto RecordFailure(Fault::Failure& First, const Fault::Failure Next)
        -> void
    {
        if (First.Succeeded() && Next.Failed())
        {
            First = Next;
        }
    }

    /** @brief 保存代理连接及其建立结果。 */
    struct ProxyConnection final
    {
        Fault::Failure Failure{};
        Proxy Connection;
    };

    /**
     * @brief 通过真实监听器建立客户端 VMess 连接。
     * @param Io 驱动拨号的事件循环，须保持至协程结束。
     * @param Listener 测试监听器，须保持至协程结束。
     * @return 等待启动、拨号和握手，返回连接或相应失败。
     */
    auto OpenProxy(Net::io_context& Io, Runtime::TcpListen& Listener)
        -> Net::awaitable<ProxyConnection>
    {
        ProxyConnection Result;
        if (!co_await StartVmessListener(Listener))
        {
            Result.Failure = {Fault::Code::IoError};
            co_return Result;
        }
        auto Raw = co_await DialVmessListener(Io, Listener);
        if (!Raw)
        {
            Result.Failure = Raw.error();
            co_return Result;
        }
        const Vmess::Address Target{Vmess::AddressType::Domain, "example.com", 80};
        auto Connected = co_await Vmess::Connect(Vmess::ConnectParameters{std::move(*Raw),
            Vmess::ClientConfig{TestUuid()}, Target, Vmess::Command::Tcp});
        if (!Connected)
        {
            Result.Failure = Connected.error();
        }
        else if (!*Connected)
        {
            Result.Failure = {Fault::Code::InvalidArgument};
        }
        else
        {
            Result.Connection = std::move(*Connected);
        }
        co_return Result;
    }

    /** @brief 记录写入字节、错误和半关闭交付状态。 */
    struct WriteOutcome final
    {
        Fault::Failure Failure{};
        std::size_t Bytes{0};
        bool ShutdownDelivered{false};
    };

    /**
     * @brief 写入载荷，完成后半关闭写方向。
     * @param Connection 借用的连接句柄，须保持至协程结束。
     * @param Fast 借用的快速流，须保持至协程结束。
     * @param Payload 借用的待写数据，须保持至协程结束。
     * @return 等待写入及可能的半关闭，返回字节数、失败和半关闭结果。
     * @details 失败时请求取消连接。
     */
    auto WriteAllAndShutdown(const Proxy& Connection, Prism::Transport::ByteStream& Fast,
        std::span<const std::byte> Payload)
        -> Net::awaitable<WriteOutcome>
    {
        WriteOutcome Result;
        while (Result.Bytes < Payload.size())
        {
            const auto Part = co_await Fast.WriteSome(Payload.subspan(Result.Bytes));
            if (Part.Bytes > Payload.size() - Result.Bytes)
            {
                Result.Failure = {Fault::Code::InvalidArgument, Part.Failure.Native};
                break;
            }
            Result.Bytes += Part.Bytes;
            if (Part.Failure.Failed())
            {
                Result.Failure = Part.Failure;
                break;
            }
            if (Part.Bytes == 0U)
            {
                Result.Failure = {Fault::Code::WouldBlock};
                break;
            }
        }
        if (Result.Bytes != Payload.size() && Result.Failure.Succeeded())
        {
            Result.Failure = {Fault::Code::IoError};
        }
        if (Result.Failure.Succeeded())
        {
            const auto Shutdown = co_await Fast.ShutdownWrite();
            Result.ShutdownDelivered = Shutdown.has_value();
            if (!Shutdown)
            {
                Result.Failure = Shutdown.error();
            }
        }
        if (Result.Failure.Failed())
        {
            (void)Connection->Cancel();
        }
        co_return Result;
    }

    /** @brief 记录读取字节、错误和 EOF 状态。 */
    struct ReadOutcome final
    {
        Fault::Failure Failure{};
        std::size_t Bytes{0};
        bool CleanEof{false};
    };

    /**
     * @brief 读取回显并检查尾随读取是否为协议 EOF。
     * @param Connection 借用的连接句柄，须保持至协程结束。
     * @param Fast 借用的快速流，须保持至协程结束。
     * @param Output 接收回显的缓冲，须保持至协程结束。
     * @return 等待读取结束，返回字节数、失败及 EOF 观察结果。
     * @details 失败时请求取消连接。
     */
    auto ReadAllToEof(const Proxy& Connection, Prism::Transport::ByteStream& Fast,
        std::span<std::byte> Output)
        -> Net::awaitable<ReadOutcome>
    {
        ReadOutcome Result;
        while (Result.Bytes < Output.size())
        {
            const auto Part = co_await Fast.ReadSome(Output.subspan(Result.Bytes));
            if (Part.Bytes > Output.size() - Result.Bytes)
            {
                Result.Failure = {Fault::Code::InvalidArgument, Part.Failure.Native};
                break;
            }
            Result.Bytes += Part.Bytes;
            if (Part.Failure.Code == Fault::Code::Eof && Result.Bytes == Output.size())
            {
                Result.CleanEof = true;
                break;
            }
            if (Part.Failure.Failed())
            {
                Result.Failure = Part.Failure;
                break;
            }
            if (Part.Bytes == 0U)
            {
                Result.Failure = {Fault::Code::WouldBlock};
                break;
            }
        }
        if (Result.Bytes != Output.size() && Result.Failure.Succeeded())
        {
            Result.Failure = {Fault::Code::Eof};
        }
        if (Result.Failure.Succeeded() && !Result.CleanEof)
        {
            std::array<std::byte, 1> Tail{};
            const auto Terminal = co_await Fast.ReadSome(Tail);
            Result.CleanEof = Terminal.Bytes == 0U && Terminal.Failure.Code == Fault::Code::Eof;
            if (!Result.CleanEof)
            {
                Result.Failure = SelectTerminalFailure(Terminal.Failure);
            }
        }
        if (Result.Failure.Failed())
        {
            (void)Connection->Cancel();
        }
        co_return Result;
    }

    /** @brief 记录适配器释放、关闭受理和实际退休结果。 */
    struct CleanupOutcome final
    {
        Fault::Failure Failure{};
        bool AdapterReleased{false};
        bool CloseAccepted{false};
        bool CloseDispatched{false};
        bool Drained{false};
        bool Retired{false};
    };

    /**
     * @brief 释放快速流，尝试关闭连接并排空活动。
     * @param Connection 借用的连接句柄，须保持至协程结束；为空时只释放快速流。
     * @param Fast 要重置的快速流，引用须保持至协程结束。
     * @return 返回释放、关闭、分派、排空、退休及失败观察结果。
     * @details 先释放快速流避免等待自身预约。
     */
    auto CloseAfterReleasingFast(Proxy& Connection, FastStream& Fast)
        -> Net::awaitable<CleanupOutcome>
    {
        CleanupOutcome Result;
        Fast.reset();
        Result.AdapterReleased = !Fast;
        if (!Connection)
        {
            co_return Result;
        }
        try
        {
            const auto Closed = Connection->Close();
            Result.CloseAccepted = Closed.has_value();
            if (!Closed)
            {
                Result.Failure = Closed.error();
            }
            else
            {
                const auto Dispatched = co_await Connection->AwaitCloseDispatch();
                Result.CloseDispatched = Dispatched.has_value();
                if (!Dispatched)
                {
                    Result.Failure = Dispatched.error();
                }
            }
            if (!Result.CloseAccepted || !Result.CloseDispatched)
            {
                co_return Result;
            }
            const auto Activity = Connection->Activity();
            if (!Activity)
            {
                RecordFailure(Result.Failure, {Fault::Code::Blocked});
                co_return Result;
            }
            const auto Drained = co_await Activity->Drain();
            Result.Drained = Drained.has_value();
            if (!Drained)
            {
                RecordFailure(Result.Failure, Drained.error());
            }
            Result.Retired = Activity->IsRetired();
        }
        catch (...)
        {
            RecordFailure(Result.Failure, {Fault::Code::IoError});
        }
        co_return Result;
    }

    /** @brief 记录数据收发、执行器和关闭验证的结果。 */
    struct DataScenarioResult final
    {
        Fault::Failure Failure{};
        std::vector<std::byte> Sent;
        std::vector<std::byte> Received;
        bool Acquired{false};
        bool SameExecutor{false};
        bool DuplicateRejected{false};
        bool ConcurrentReadRejected{false};
        bool ShutdownDelivered{false};
        bool CleanEof{false};
        CleanupOutcome Cleanup;
    };

    /** @brief 组织直接转发场景；借用对象须保持至协程结束。 */
    struct DataScenario final
    {
        Net::io_context& Io;
        Runtime::TcpListen& Listener;
        VmessTcpEchoOwner& Echo;
        DataScenarioResult& Result;
    };

    /** @brief 驱动跨多个 record 的双向真实 socket 交换。 */
    auto RunDataScenario(DataScenario Scenario)
        -> Net::awaitable<void>
    {
        std::exception_ptr FirstFailure;
        Proxy Connection;
        FastStream Fast;
        try
        {
            auto Opened = co_await OpenProxy(Scenario.Io, Scenario.Listener);
            Scenario.Result.Failure = Opened.Failure;
            Connection = std::move(Opened.Connection);
            if (Connection)
            {
                Fast = Connection->AcquireRelayStream();
                Scenario.Result.Acquired = Fast != nullptr;
                if (Fast)
                {
                    Scenario.Result.SameExecutor = Fast->Executor() == Connection->Executor();
                    Scenario.Result.DuplicateRejected = !Connection->AcquireRelayStream();
                    std::array<std::byte, 1> Probe{};
                    const auto Conflict = co_await Connection->ReadSome(Probe);
                    Scenario.Result.ConcurrentReadRejected =
                        Conflict.Bytes == 0U && Conflict.Failure.Code == Fault::Code::WouldBlock;
                    Scenario.Result.Received.resize(Scenario.Result.Sent.size());
                    using Net::experimental::awaitable_operators::operator&&;
                    auto [Write, Read] =
                        co_await (WriteAllAndShutdown(Connection, *Fast, Scenario.Result.Sent) &&
                            ReadAllToEof(Connection, *Fast, Scenario.Result.Received));
                    Scenario.Result.ShutdownDelivered = Write.ShutdownDelivered;
                    Scenario.Result.CleanEof = Read.CleanEof;
                    if (Write.Failure.Failed())
                    {
                        Scenario.Result.Failure = Write.Failure;
                    }
                    else if (Write.Bytes != Scenario.Result.Sent.size())
                    {
                        Scenario.Result.Failure = {Fault::Code::IoError};
                    }
                    else if (Read.Failure.Failed())
                    {
                        Scenario.Result.Failure = Read.Failure;
                    }
                    else if (Read.Bytes != Scenario.Result.Received.size())
                    {
                        Scenario.Result.Failure = {Fault::Code::Eof};
                    }
                }
            }
        }
        catch (...)
        {
            FirstFailure = std::current_exception();
        }
        Scenario.Result.Cleanup = co_await CloseAfterReleasingFast(Connection, Fast);
        co_await FinishVmessTcpFlow(Scenario.Echo, Scenario.Listener, FirstFailure);
    }

    using Gate = Net::experimental::channel<void(boost::system::error_code)>;
    using Completion = Net::experimental::channel<void(boost::system::error_code, IoResult)>;

    /** @brief 持有挂起读取的同步信号、缓冲和完成结果。 */
    struct PendingReadState final
    {
        explicit PendingReadState(Net::any_io_executor Executor) : Started(Executor, 1), Done(Executor, 1)
        {
        }

        Gate Started;
        Completion Done;
        std::array<std::byte, 8> Buffer{};
        IoResult Result{};
        std::exception_ptr Exception;
        bool SignalDelivered{false};
        bool CompletionDelivered{false};
    };

    /**
     * @brief 通知读取即将开始，再从快速流读取。
     * @param Fast 借用的快速流，须保持至协程结束。
     * @param State 借用的状态句柄，引用及对象须保持至协程结束。
     * @return 等待读取完成后返回字节数及结果。
     * @details 通知本身不表示读取已完成。
     */
    auto RunPendingRead(Prism::Transport::ByteStream& Fast, const std::shared_ptr<PendingReadState>& State)
        -> Net::awaitable<IoResult>
    {
        State->SignalDelivered = State->Started.try_send(boost::system::error_code{});
        co_return co_await Fast.ReadSome(State->Buffer);
    }

    /** @brief 记录挂起读取取消、回调和清理结果。 */
    struct CancelScenarioResult final
    {
        Fault::Failure Failure{};
        bool Acquired{false};
        bool SameExecutor{false};
        bool SignalDelivered{false};
        bool CancelAccepted{false};
        bool CompletionDelivered{false};
        bool CleanCanceledRead{false};
        CleanupOutcome Cleanup;
    };

    /** @brief 组织读取取消场景；借用对象须保持至协程结束。 */
    struct CancelScenario final
    {
        Net::io_context& Io;
        Runtime::TcpListen& Listener;
        VmessTcpEchoOwner& Echo;
        CancelScenarioResult& Result;
    };

    /** @brief 在真实读取挂起时取消根连接，并等待读取与活动真实退栈。 */
    auto RunCancelScenario(CancelScenario Scenario)
        -> Net::awaitable<void>
    {
        std::exception_ptr FirstFailure;
        Proxy Connection;
        FastStream Fast;
        try
        {
            auto Opened = co_await OpenProxy(Scenario.Io, Scenario.Listener);
            Scenario.Result.Failure = Opened.Failure;
            Connection = std::move(Opened.Connection);
            if (Connection)
            {
                Fast = Connection->AcquireRelayStream();
                Scenario.Result.Acquired = Fast != nullptr;
                if (Fast)
                {
                    Scenario.Result.SameExecutor = Fast->Executor() == Connection->Executor();
                    auto Pending = std::make_shared<PendingReadState>(Connection->Executor());
                    Net::co_spawn(Connection->Executor(), RunPendingRead(*Fast, Pending),
                        [Pending](std::exception_ptr Error, IoResult Result)
                        {
                            Pending->Exception = std::move(Error);
                            Pending->Result = Result;
                            Pending->CompletionDelivered =
                                Pending->Done.try_send(boost::system::error_code{}, Result);
                        });
                    co_await Pending->Started.async_receive(Net::use_awaitable);
                    Scenario.Result.SignalDelivered = Pending->SignalDelivered;
                    const auto Canceled = Connection->Cancel();
                    Scenario.Result.CancelAccepted = Canceled.has_value();
                    if (!Canceled)
                    {
                        Scenario.Result.Failure = Canceled.error();
                        (void)Connection->Close();
                    }
                    co_await Pending->Done.async_receive(Net::use_awaitable);
                    Scenario.Result.CompletionDelivered = Pending->CompletionDelivered;
                    Scenario.Result.CleanCanceledRead = Pending->Exception == nullptr &&
                        Pending->Result.Bytes == 0U && Pending->Result.Failure.Code == Fault::Code::Canceled;
                }
            }
        }
        catch (...)
        {
            FirstFailure = std::current_exception();
        }
        Scenario.Result.Cleanup = co_await CloseAfterReleasingFast(Connection, Fast);
        co_await FinishVmessTcpFlow(Scenario.Echo, Scenario.Listener, FirstFailure);
    }

    /** @brief 为每个真实 socket 场景创建独立 VMess listener。 */
    [[nodiscard]] auto MakeListener(Net::io_context& Io, const std::shared_ptr<VmessChain>& Chain,
        const Prism::GenerationId Generation)
        -> std::unique_ptr<Runtime::TcpListen>
    {
        return std::make_unique<Runtime::TcpListen>(Runtime::TcpListen::Options{.Executor = Io.get_executor(),
            .Factory = VmessSessionFactory{Chain, Vmess::ServerConfig{TestUuid()}},
            .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(Generation)});
    }

} // namespace

TEST(VmessDirectRelay, AcquiredStreamTransfersMultipleRecordsAndHalfCloses)
{
    Net::io_context Io;
    auto Echo = StartVmessTcpEcho(Io);
    auto Chain =
        std::make_shared<VmessChain>(VmessChain{Io.get_executor(), Echo.Acceptor->local_endpoint().port()});
    auto Listener = MakeListener(Io, Chain, Prism::GenerationId{5});

    DataScenarioResult Result;
    Result.Sent = MakePayload();
    Prism::Testing::RunCoro(Io, RunDataScenario(DataScenario{Io, *Listener, Echo, Result}));

    ASSERT_FALSE(*Echo.Failure);
    EXPECT_TRUE(Result.Failure.Succeeded()) << Fault::Describe(Result.Failure.Code);
    EXPECT_TRUE(Result.Acquired);
    EXPECT_TRUE(Result.SameExecutor);
    EXPECT_TRUE(Result.DuplicateRejected);
    EXPECT_TRUE(Result.ConcurrentReadRejected);
    EXPECT_TRUE(Result.ShutdownDelivered);
    EXPECT_TRUE(Result.CleanEof);
    EXPECT_EQ(Result.Sent.size(), PayloadSize);
    ASSERT_EQ(Result.Received.size(), PayloadSize);
    EXPECT_TRUE(Result.Received == Result.Sent);
    EXPECT_TRUE(Result.Cleanup.Failure.Succeeded()) << Fault::Describe(Result.Cleanup.Failure.Code);
    EXPECT_TRUE(Result.Cleanup.AdapterReleased);
    EXPECT_TRUE(Result.Cleanup.CloseAccepted);
    EXPECT_TRUE(Result.Cleanup.CloseDispatched);
    EXPECT_TRUE(Result.Cleanup.Drained);
    EXPECT_TRUE(Result.Cleanup.Retired);
}

TEST(VmessDirectRelay, PendingReadCancelRetractsBeforeCloseAndDrain)
{
    Net::io_context Io;
    auto Echo = StartVmessTcpEcho(Io);
    auto Chain =
        std::make_shared<VmessChain>(VmessChain{Io.get_executor(), Echo.Acceptor->local_endpoint().port()});
    auto Listener = MakeListener(Io, Chain, Prism::GenerationId{6});

    CancelScenarioResult Result;
    Prism::Testing::RunCoro(Io, RunCancelScenario(CancelScenario{Io, *Listener, Echo, Result}));

    ASSERT_FALSE(*Echo.Failure);
    EXPECT_TRUE(Result.Failure.Succeeded()) << Fault::Describe(Result.Failure.Code);
    EXPECT_TRUE(Result.Acquired);
    EXPECT_TRUE(Result.SameExecutor);
    EXPECT_TRUE(Result.SignalDelivered);
    EXPECT_TRUE(Result.CancelAccepted);
    EXPECT_TRUE(Result.CompletionDelivered);
    EXPECT_TRUE(Result.CleanCanceledRead);
    EXPECT_TRUE(Result.Cleanup.Failure.Succeeded()) << Fault::Describe(Result.Cleanup.Failure.Code);
    EXPECT_TRUE(Result.Cleanup.AdapterReleased);
    EXPECT_TRUE(Result.Cleanup.CloseAccepted);
    EXPECT_TRUE(Result.Cleanup.CloseDispatched);
    EXPECT_TRUE(Result.Cleanup.Drained);
    EXPECT_TRUE(Result.Cleanup.Retired);
}
