/**
 * @file Direct.cpp
 * @brief SS2022 连接级快速 relay adapter 的真实 loopback socket 回归。
 * @details 覆盖多 record、半关闭与取消排空。
 */

#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Dialer/Egress.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Session/Session.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Shadowsocks2022.hpp>
#include <Prism/Runtime/Network/TcpListener.hpp>
#include <Prism/Runtime/Session.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <span>
#include <Test/Prism/Runtime/Session/Control/AdmitHelp.hpp>
#include <TestSupport/Fixtures/Runtime/RunHelp.hpp>
#include <TestSupport/Prism/Provider/ProvBind.hpp>
#include <utility>
#include <vector>

namespace
{

    namespace Net = boost::asio;
    namespace Runtime = Prism::Runtime;
    namespace Network = Prism::Network;
    namespace SS2022 = Prism::Shadowsocks2022;
    namespace Fault = Prism::Fault;
    using Prism::IoResult;
    using Prism::SharedIoTransport;
    using Tcp = Net::ip::tcp;

    using FastStream = std::unique_ptr<Prism::Transport::ByteStream>;
    using Proxy = SS2022::SharedConn;

    inline constexpr std::array<std::uint8_t, 16> TestPsk{0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
        0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40};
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

    using EchoDone = Net::experimental::channel<void(boost::system::error_code, bool)>;

    /** @brief 持有 TCP 回显监听器、完成信号和异常。 */
    struct EchoOwner final
    {
        std::shared_ptr<Tcp::acceptor> Acceptor;
        std::shared_ptr<EchoDone> Done;
        std::shared_ptr<std::exception_ptr> Failure;
    };

    [[nodiscard]] auto StartEcho(Net::io_context& Io)
        -> EchoOwner
    {
        EchoOwner Owner;
        Owner.Acceptor = std::make_shared<Tcp::acceptor>(Io, Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        Owner.Done = std::make_shared<EchoDone>(Io.get_executor(), 1);
        Owner.Failure = std::make_shared<std::exception_ptr>();
        Net::co_spawn(Io.get_executor(), Prism::Testing::AcceptEchoLoop(*Owner.Acceptor),
            [Owner](const std::exception_ptr& ErrorValue)
            {
                if (ErrorValue && !*Owner.Failure)
                {
                    *Owner.Failure = ErrorValue;
                }
                (void)Owner.Done->try_send(boost::system::error_code{}, true);
            });
        return Owner;
    }

    [[nodiscard]] auto StopEcho(EchoOwner& Owner)
        -> Net::awaitable<void>
    {
        boost::system::error_code CloseError;
        Owner.Acceptor->close(CloseError);
        (void)co_await Owner.Done->async_receive(Net::use_awaitable);
        if (*Owner.Failure)
        {
            std::rethrow_exception(*Owner.Failure);
        }
    }

    /** @brief 按测试链路创建接入 Shadowsocks2022 的会话。 */
    struct SessionFactory final
    {
        std::shared_ptr<Prism::Testing::ChainState> Chain;

        auto operator()(Runtime::SessionAdmission) const
            -> std::shared_ptr<Runtime::Session>
        {
            Runtime::SessionOptions Options;
            Options.Services->Bytes =
                std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8});
            Options.Services->AcceptProtocol =
                Prism::Testing::MakeSs2022Binding(SS2022::ServerConfig{TestPsk});
            const auto ChainValue = Chain;
            Options.Services->Dial = [ChainValue](const Network::Target& Target)
                -> Net::awaitable<std::expected<Prism::Network::DialStream, Fault::Failure>>
            {
                auto Dialed = co_await Prism::Testing::DialUpstream(ChainValue, Target);
                if (!Dialed)
                {
                    co_return std::unexpected(Dialed.error());
                }
                co_return Prism::Network::DialStream{std::move(*Dialed)};
            };
            return std::make_shared<Runtime::Session>(std::move(Options));
        }
    };

    /** @brief 保存代理连接及其建立结果。 */
    struct ProxyConnection final
    {
        Fault::Failure Failure{};
        Proxy Connection;
    };

    [[nodiscard]] auto StartListener(Runtime::TcpListen& Listener)
        -> Net::awaitable<bool>
    {
        const auto Result = co_await Listener.Start(Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        EXPECT_EQ(Result, Fault::Code::Success);
        co_return Result == Fault::Code::Success;
    }

    /** @brief 经真实 listener 完成 SS2022 client 握手。 */
    [[nodiscard]] auto OpenProxy(Runtime::TcpListen& Listener)
        -> Net::awaitable<ProxyConnection>
    {
        ProxyConnection Result;
        if (!co_await StartListener(Listener))
        {
            Result.Failure = {Fault::Code::IoError};
            co_return Result;
        }
        Network::DialEgress Dialer({co_await Net::this_coro::executor, {}, std::chrono::seconds(10)});
        auto Raw =
            co_await Dialer.Connect({*Network::ParseHost("127.0.0.1"), Listener.LocalEndpoint().port()});
        if (!Raw)
        {
            Result.Failure = Raw.error();
            co_return Result;
        }
        auto Connected = co_await SS2022::Connect(std::move(*Raw), SS2022::ClientConfig{TestPsk},
            SS2022::Address{SS2022::AddressType::Domain, "example.com", 80});
        if (!Connected)
        {
            Result.Failure = Connected.error();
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

    [[nodiscard]] auto WriteAllAndShutdown(const Proxy& Connection, Prism::Transport::ByteStream& Fast,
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

    [[nodiscard]] auto ReadAllToEof(const Proxy& Connection, Prism::Transport::ByteStream& Fast,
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

    [[nodiscard]] auto CloseAfterReleasingFast(Proxy& Connection, FastStream& Fast)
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
    struct DataResult final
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
        Runtime::TcpListen& Listener;
        EchoOwner& Echo;
        DataResult& Result;
    };

    [[nodiscard]] auto RunDataScenario(DataScenario Scenario)
        -> Net::awaitable<void>
    {
        std::exception_ptr FirstFailure;
        Proxy Connection;
        FastStream Fast;
        try
        {
            auto Opened = co_await OpenProxy(Scenario.Listener);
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
        try
        {
            co_await StopEcho(Scenario.Echo);
        }
        catch (...)
        {
            if (!FirstFailure)
            {
                FirstFailure = std::current_exception();
            }
        }
        try
        {
            const auto Shutdown = co_await Scenario.Listener.Shutdown();
            if (!Shutdown && !FirstFailure)
            {
                FirstFailure = std::make_exception_ptr(std::runtime_error("listener shutdown failed"));
            }
        }
        catch (...)
        {
            if (!FirstFailure)
            {
                FirstFailure = std::current_exception();
            }
        }
        if (FirstFailure)
        {
            std::rethrow_exception(FirstFailure);
        }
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

    [[nodiscard]] auto RunPendingRead(Prism::Transport::ByteStream& Fast,
        const std::shared_ptr<PendingReadState>& State)
        -> Net::awaitable<IoResult>
    {
        State->SignalDelivered = State->Started.try_send(boost::system::error_code{});
        co_return co_await Fast.ReadSome(State->Buffer);
    }

    /** @brief 记录挂起读取取消、回调和清理结果。 */
    struct CancelResult final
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
        Runtime::TcpListen& Listener;
        EchoOwner& Echo;
        CancelResult& Result;
    };

    [[nodiscard]] auto RunCancelScenario(CancelScenario Scenario)
        -> Net::awaitable<void>
    {
        std::exception_ptr FirstFailure;
        Proxy Connection;
        FastStream Fast;
        try
        {
            auto Opened = co_await OpenProxy(Scenario.Listener);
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
        try
        {
            co_await StopEcho(Scenario.Echo);
        }
        catch (...)
        {
            if (!FirstFailure)
            {
                FirstFailure = std::current_exception();
            }
        }
        try
        {
            const auto Shutdown = co_await Scenario.Listener.Shutdown();
            if (!Shutdown && !FirstFailure)
            {
                FirstFailure = std::make_exception_ptr(std::runtime_error("listener shutdown failed"));
            }
        }
        catch (...)
        {
            if (!FirstFailure)
            {
                FirstFailure = std::current_exception();
            }
        }
        if (FirstFailure)
        {
            std::rethrow_exception(FirstFailure);
        }
    }

    [[nodiscard]] auto MakeListener(Net::io_context& Io,
        const std::shared_ptr<Prism::Testing::ChainState>& Chain, const Prism::GenerationId Generation)
        -> std::unique_ptr<Runtime::TcpListen>
    {
        return std::make_unique<Runtime::TcpListen>(Runtime::TcpListen::Options{.Executor = Io.get_executor(),
            .Factory = SessionFactory{Chain},
            .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(Generation)});
    }

} // namespace

TEST(Ss2022DirectRelay, AcquiredStreamTransfersMultipleRecordsAndHalfCloses)
{
    Net::io_context Io;
    auto Echo = StartEcho(Io);
    auto Chain = std::make_shared<Prism::Testing::ChainState>(
        Prism::Testing::ChainState{Io.get_executor(), Echo.Acceptor->local_endpoint().port()});
    auto Listener = MakeListener(Io, Chain, Prism::GenerationId{7});

    DataResult Result;
    Result.Sent = MakePayload();
    Prism::Testing::RunCoro(Io, RunDataScenario(DataScenario{*Listener, Echo, Result}));

    ASSERT_FALSE(*Echo.Failure);
    EXPECT_TRUE(Result.Failure.Succeeded()) << Fault::Describe(Result.Failure.Code);
    EXPECT_TRUE(Result.Acquired);
    EXPECT_TRUE(Result.SameExecutor);
    EXPECT_TRUE(Result.DuplicateRejected);
    EXPECT_TRUE(Result.ConcurrentReadRejected);
    EXPECT_TRUE(Result.ShutdownDelivered);
    EXPECT_TRUE(Result.CleanEof);
    EXPECT_EQ(Result.Received, Result.Sent);
    EXPECT_TRUE(Result.Cleanup.Failure.Succeeded()) << Fault::Describe(Result.Cleanup.Failure.Code);
    EXPECT_TRUE(Result.Cleanup.AdapterReleased);
    EXPECT_TRUE(Result.Cleanup.CloseAccepted);
    EXPECT_TRUE(Result.Cleanup.CloseDispatched);
    EXPECT_TRUE(Result.Cleanup.Drained);
    EXPECT_TRUE(Result.Cleanup.Retired);
}

TEST(Ss2022DirectRelay, PendingReadCancelRetractsBeforeCloseAndDrain)
{
    Net::io_context Io;
    auto Echo = StartEcho(Io);
    auto Chain = std::make_shared<Prism::Testing::ChainState>(
        Prism::Testing::ChainState{Io.get_executor(), Echo.Acceptor->local_endpoint().port()});
    auto Listener = MakeListener(Io, Chain, Prism::GenerationId{8});

    CancelResult Result;
    Prism::Testing::RunCoro(Io, RunCancelScenario(CancelScenario{*Listener, Echo, Result}));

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
