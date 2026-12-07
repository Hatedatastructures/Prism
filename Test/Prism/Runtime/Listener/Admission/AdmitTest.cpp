/**
 * @file AdmitTest.cpp
 * @brief 按功能拆分的 GoogleTest 行为契约。
 */

#include <Prism/Network/Dialer/Egress.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Runtime/Control/AdmissionOwner.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/redirect_error.hpp>

#include <chrono>
#include <exception>
#include <expected>
#include <optional>
#include <variant>

#include "../Lifecycle/ListenHelp.hpp"

namespace
{
    /** @brief 记录监听器完整准入链的调用、选项和回显结果。 */
    struct FullChainState final
    {
        Net::any_io_executor Executor;
        std::uint16_t EchoPort{0};
        std::atomic<bool> FactoryCalled{false};
        std::atomic<bool> PrepareCalled{false};
        std::atomic<bool> DialCalled{false};
        std::atomic<bool> InboundNoDelayRead{false};
        std::atomic<bool> InboundNoDelayEnabled{false};
        std::string EchoBack;
    };

    auto RunEchoAcceptor(std::shared_ptr<Tcp::acceptor> Acceptor, Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        while (true)
        {
            boost::system::error_code Error;
            auto Socket = co_await Acceptor->async_accept(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                co_return;
            }
            Net::co_spawn(Executor, TcpEchoServer(std::move(Socket)), Net::detached);
        }
    }

    auto AcceptFullChain(std::shared_ptr<FullChainState> State, Prism::Contract::StreamAcceptInput Input)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        const Prism::Transport::Reliable* Reliable = nullptr;
        if (Input.Inbound)
        {
            Reliable = Input.Inbound->lowest_layer<Prism::Transport::Reliable>();
        }
        if (Reliable)
        {
            Tcp::no_delay NoDelay(false);
            boost::system::error_code Error;
            Reliable->NativeSocket().get_option(NoDelay, Error);
            State->InboundNoDelayRead.store(!Error, std::memory_order_release);
            State->InboundNoDelayEnabled.store(!Error && NoDelay.value(), std::memory_order_release);
        }
        Prism::Contract::ProtocolDataPlane Plane;
        Plane.Root = Prism::Contract::StreamDataPlane{std::move(Input.Inbound)};
        State->PrepareCalled.store(true, std::memory_order_release);
        Plane.Target.Route = Prism::Network::RouteKind::Forward;
        Plane.Target.Host = *Prism::Network::ParseHost("127.0.0.1");
        Plane.Target.Port = 0;
        co_return Plane;
    }

    auto DialFullChain(std::shared_ptr<FullChainState> State, const Prism::Network::Target&)
        -> Net::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>
    {
        State->DialCalled.store(true, std::memory_order_release);
        std::error_code Error;
        Prism::Network::DialEgress Dialer({State->Executor, {}, std::chrono::seconds(10)});
        auto Dialed = co_await Dialer.Connect({*Prism::Network::ParseHost("127.0.0.1"), State->EchoPort});
        Prism::SharedIoTransport Connection;
        if (Dialed)
        {
            Connection = std::move(*Dialed);
            Error.clear();
        }
        else
        {
            Error = Prism::Fault::ToNative(Dialed.error());
        }
        if (Error)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Unreachable});
        }
        co_return std::move(Connection);
    }

    /** @brief 为完整准入链测试转发入站接受操作。 */
    struct FullChainAcceptFactory final
    {
        std::shared_ptr<FullChainState> State;

        auto operator()(Prism::Contract::StreamAcceptInput Input) const
            -> Net::awaitable<Prism::Contract::AcceptOutcome>
        {
            return AcceptFullChain(State, std::move(Input));
        }
    };

    /** @brief 为完整准入链测试转发出站拨号操作。 */
    struct FullChainDialFactory final
    {
        std::shared_ptr<FullChainState> State;

        auto operator()(const Prism::Network::Target& Target) const
            -> Net::awaitable<std::expected<Prism::Network::DialStream, Prism::Fault::Failure>>
        {
            auto Dialed = co_await DialFullChain(State, Target);
            if (!Dialed)
                co_return std::unexpected(Dialed.error());
            co_return Prism::Network::DialStream{std::move(*Dialed)};
        }
    };

    auto MakeFullChainSession(const std::shared_ptr<FullChainState>& State,
        Prism::Runtime::WorkGroup* Workers, const std::size_t WorkerIndex)
        -> std::shared_ptr<Prism::Runtime::Session>
    {
        State->FactoryCalled.store(true, std::memory_order_release);
        auto Options = MakeListenerWorkerSessionOptions(Workers, WorkerIndex);
        Options.Services->RelayIdleTimeout = std::chrono::milliseconds(200);
        Options.Services->AcceptProtocol =
            std::make_shared<Prism::Testing::StreamFact>(FullChainAcceptFactory{State});
        Options.Services->Dial = FullChainDialFactory{State};
        return std::make_shared<Prism::Runtime::Session>(std::move(Options));
    }

    /** @brief 为完整准入链测试创建工作线程会话。 */
    struct FullChainSessionFactory final
    {
        std::shared_ptr<FullChainState> State;
        Prism::Runtime::WorkGroup* Workers;

        auto operator()(Prism::Runtime::SessionAdmission Admission) const
            -> std::shared_ptr<Prism::Runtime::Session>
        {
            return MakeFullChainSession(State, Workers,
                static_cast<std::size_t>(Admission.Worker.Value() - 1U));
        }
    };

    /** @brief 持有完整准入链探测所需的监听器、回显端和状态。 */
    struct FullChainProbeRequest final
    {
        Net::any_io_executor Executor;
        std::shared_ptr<Prism::Runtime::TcpListen> Listener;
        std::shared_ptr<Tcp::acceptor> EchoAcceptor;
        std::shared_ptr<FullChainState> State;
    };

    auto RunFullChainProbe(FullChainProbeRequest Request)
        -> Net::awaitable<void>
    {
        const auto StartResult =
            co_await Request.Listener->Start(Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        EXPECT_EQ(StartResult, Prism::Fault::Code::Success);
        if (StartResult != Prism::Fault::Code::Success)
        {
            co_return;
        }

        std::error_code Error;
        Prism::Network::DialEgress Dialer({Request.Executor, {}, std::chrono::seconds(10)});
        auto Dialed = co_await Dialer.Connect(
            {*Prism::Network::ParseHost("127.0.0.1"), Request.Listener->LocalEndpoint().port()});
        Prism::SharedIoTransport Connection;
        if (Dialed)
        {
            Connection = std::move(*Dialed);
            Error.clear();
        }
        else
        {
            Error = Prism::Fault::ToNative(Dialed.error());
        }
        if (Error || !Connection)
        {
            co_await Request.Listener->Shutdown();
            boost::system::error_code CloseError;
            Request.EchoAcceptor->close(CloseError);
            co_return;
        }

        const auto Payload = Socks5Greeting();
        const auto Write = co_await Connection->WriteSome(
            std::span<const std::byte>(reinterpret_cast<const std::byte*>(Payload.data()), Payload.size()));
        Error = Prism::Fault::ToNative(Write.Failure);
        std::array<std::byte, 64> Buffer{};
        const auto TailResult = co_await Prism::Testing::TailReadOutcomeGuarded(Connection, Buffer);
        const auto BytesRead = TailResult.Result.Bytes;
        Request.State->EchoBack.assign(reinterpret_cast<const char*>(Buffer.data()), BytesRead);
        (void)Connection->Close();
        co_await Request.Listener->Shutdown();
        boost::system::error_code CloseError;
        Request.EchoAcceptor->close(CloseError);
    }

    using HeldAdmissionEvents = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

    /** @brief 记录连接上限测试的准入事件和工厂调用。 */
    struct MaxConnectionsState final
    {
        explicit MaxConnectionsState(Net::any_io_executor Executor)
            : Entered(std::make_shared<HeldAdmissionEvents>(std::move(Executor), 1))
        {
        }

        std::shared_ptr<HeldAdmissionEvents> Entered;
        Prism::Fault::Code StartResult{Prism::Fault::Code::GenericError};
        std::atomic<std::size_t> FactoryCalls{0};
    };

    /** @brief 创建保持在途的入站准入操作。 */
    struct HeldAdmissionFactory final
    {
        std::shared_ptr<HeldAdmissionEvents> Entered;

        auto operator()(Prism::Contract::StreamAcceptInput Input) const
            -> Net::awaitable<Prism::Contract::AcceptOutcome>
        {
            return AwaitHeldAdmission(std::move(Input.Inbound), Entered);
        }
    };

    /** @brief 为连接上限测试创建带保持准入操作的会话。 */
    struct MaxConnectionsSessionFactory final
    {
        std::shared_ptr<MaxConnectionsState> State;
        Prism::Runtime::WorkGroup* Workers;

        auto operator()(Prism::Runtime::SessionAdmission Admission) const
            -> std::shared_ptr<Prism::Runtime::Session>
        {
            State->FactoryCalls.fetch_add(1, std::memory_order_relaxed);
            auto Options = MakeListenerWorkerSessionOptions(Workers,
                static_cast<std::size_t>(Admission.Worker.Value() - 1U));
            Options.Services->AcceptProtocol =
                std::make_shared<Prism::Testing::StreamFact>(HeldAdmissionFactory{State->Entered});
            return std::make_shared<Prism::Runtime::Session>(std::move(Options));
        }
    };

    /** @brief 持有连接上限探测所需的监听器和状态。 */
    struct MaxConnectionsProbeRequest final
    {
        Net::any_io_executor Executor;
        std::shared_ptr<Prism::Runtime::TcpListen> Listener;
        std::shared_ptr<MaxConnectionsState> State;
    };

    auto RunMaxConnectionsProbe(MaxConnectionsProbeRequest Request)
        -> Net::awaitable<void>
    {
        Request.State->StartResult =
            co_await Request.Listener->Start(Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        EXPECT_EQ(Request.State->StartResult, Prism::Fault::Code::Success);
        if (Request.State->StartResult != Prism::Fault::Code::Success)
        {
            co_return;
        }

        const auto Port = Request.Listener->LocalEndpoint().port();
        std::error_code Error;
        Prism::Network::DialEgress Dialer({Request.Executor, {}, std::chrono::seconds(10)});
        auto FirstDialed = co_await Dialer.Connect({*Prism::Network::ParseHost("127.0.0.1"), Port});
        Prism::SharedIoTransport First;
        if (FirstDialed)
        {
            First = std::move(*FirstDialed);
            Error.clear();
        }
        else
        {
            Error = Prism::Fault::ToNative(FirstDialed.error());
        }
        EXPECT_FALSE(Error);
        EXPECT_NE(First, nullptr);
        if (Error || !First)
        {
            Request.Listener->Stop();
            co_return;
        }

        co_await Request.State->Entered->async_receive(Net::use_awaitable);
        EXPECT_EQ(Request.State->FactoryCalls.load(std::memory_order_acquire), std::size_t{1});

        auto SecondDialed = co_await Dialer.Connect({*Prism::Network::ParseHost("127.0.0.1"), Port});
        Prism::SharedIoTransport Second;
        if (SecondDialed)
        {
            Second = std::move(*SecondDialed);
            Error.clear();
        }
        else
        {
            Error = Prism::Fault::ToNative(SecondDialed.error());
        }
        EXPECT_FALSE(Error);
        if (Second)
        {
            std::array<std::byte, 1> Byte{};
            Net::steady_timer Rejected(Request.Executor);
            Rejected.expires_after(std::chrono::seconds(1));
            auto ReadIntoSocket = [&]() -> Net::awaitable<std::size_t>
            {
                const auto Read = co_await Second->ReadSome(Byte);
                Error = Prism::Fault::ToNative(Read.Failure);
                co_return Read.Bytes;
            };
            using Net::experimental::awaitable_operators::operator||;
            auto Closed = co_await (ReadIntoSocket() || Rejected.async_wait(Net::use_awaitable));
            EXPECT_EQ(Closed.index(), 0U);
            if (Closed.index() == 0)
            {
                EXPECT_TRUE(std::get<0>(Closed) == 0U || Error);
            }
            (void)Second->Close();
        }
        EXPECT_EQ(Request.State->FactoryCalls.load(std::memory_order_acquire), std::size_t{1});

        (void)First->Close();
        co_await Request.Listener->Shutdown();
    }

    struct FactoryRejectState final
    {
        std::shared_ptr<HeldAdmissionEvents> Entered;
        std::shared_ptr<Prism::Foundation::GenerationUseState> Use;
        Prism::Fault::Code Rejection{};
        std::size_t Rejects{0};
        std::atomic<std::size_t> FactoryCalls{0};
        std::atomic<Prism::SharedIoTransport> Accepted{};
    };

    struct FactoryRejectSessionFactory final
    {
        std::shared_ptr<FactoryRejectState> State;
        Prism::Runtime::WorkGroup* Workers;

        auto operator()(Prism::Runtime::SessionAdmission Admission) const
            -> Prism::Runtime::SessionAdmissionResult
        {
            if (State->FactoryCalls.fetch_add(1U) < State->Rejects)
            {
                State->Accepted.store(std::move(Admission.Inbound));
                return std::unexpected(Prism::Fault::Failure{State->Rejection});
            }
            auto Options = MakeListenerWorkerSessionOptions(Workers, Admission.Worker.Value() - 1U);
            Options.Services->AcceptProtocol =
                std::make_shared<Prism::Testing::StreamFact>(HeldAdmissionFactory{State->Entered});
            return std::make_shared<Prism::Runtime::Session>(std::move(Options));
        }
    };

    auto ReadPeerClose(Net::ip::tcp::socket& Client)
        -> Net::awaitable<bool>
    {
        std::array<std::byte, 1> Byte{};
        boost::system::error_code Error;
        const auto Count = co_await Client.async_read_some(Net::buffer(Byte),
            Net::redirect_error(Net::use_awaitable, Error));
        co_return Count == 0 && (Error == Net::error::eof || Error == Net::error::connection_reset);
    }

    auto RunFactoryRejectProbe(std::shared_ptr<Prism::Runtime::TcpListen> Listener,
        std::shared_ptr<FactoryRejectState> State)
        -> Net::awaitable<void>
    {
        using Net::experimental::awaitable_operators::operator||;
        const auto Started = co_await Listener->Start({Net::ip::address_v4::loopback(), 0});
        EXPECT_EQ(Started, Prism::Fault::Code::Success);
        if (Started != Prism::Fault::Code::Success)
            co_return;
        const auto Executor = co_await Net::this_coro::executor;
        for (std::size_t Index = 0; Index <= State->Rejects; ++Index)
        {
            Net::ip::tcp::socket Client(Executor);
            boost::system::error_code Error;
            co_await Client.async_connect(Listener->LocalEndpoint(),
                Net::redirect_error(Net::use_awaitable, Error));
            EXPECT_FALSE(Error);
            if (Error)
                break;
            Net::steady_timer Deadline(Executor, std::chrono::seconds(2));
            if (Index == State->Rejects)
            {
                const auto Entered = co_await (
                    ReceiveListenerTestEvent(*State->Entered) || ExpireListenerTestWatchdog(Deadline));
                EXPECT_TRUE(Entered.index() == 0U && std::get<0>(Entered));
                break;
            }
            const auto Closed = co_await (ReadPeerClose(Client) || ExpireListenerTestWatchdog(Deadline));
            EXPECT_TRUE(Closed.index() == 0U && std::get<0>(Closed));
            Net::steady_timer Tick(Executor);
            while (State->Use->Outstanding() != 0U && std::chrono::steady_clock::now() < Deadline.expiry())
            {
                Tick.expires_after(std::chrono::milliseconds(1));
                co_await Tick.async_wait(Net::use_awaitable);
            }
            EXPECT_EQ(State->Use->Outstanding(), 0U);
            const auto Inbound = State->Accepted.exchange({});
            EXPECT_TRUE(Inbound && !Inbound->IsOpen());
            EXPECT_EQ(State->FactoryCalls.load(), Index + 1U);
            if (State->Rejection != Prism::Fault::Code::ResourceUnavailable || !Inbound)
                break;
            EXPECT_TRUE(Listener->IsReady());
        }
        EXPECT_TRUE(co_await Listener->Shutdown());
        EXPECT_EQ(State->Use->Outstanding(), 0U);
    }

    auto ThrowAcceptFailure(Prism::Contract::StreamAcceptInput)
        -> Net::awaitable<Prism::Contract::AcceptOutcome>
    {
        throw std::runtime_error("accept failure");
        co_return std::unexpected(Prism::Contract::FailureFromProtocolError(Prism::Error::IoError));
    }

    auto MakeExceptionSession()
        -> std::shared_ptr<Prism::Runtime::Session>
    {
        Prism::Runtime::SessionOptions Options;
        Options.Services->Bytes =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8});
        Options.Services->AcceptProtocol = std::make_shared<Prism::Testing::StreamFact>(ThrowAcceptFailure);
        return std::make_shared<Prism::Runtime::Session>(std::move(Options));
    }

    /** @brief 记录会话异常测试的入站载体和工厂调用次数。 */
    struct ExceptionSessionState final
    {
        Prism::Fault::Code StartResult{Prism::Fault::Code::GenericError};
        std::atomic<Prism::SharedIoTransport> Accepted{nullptr};
        std::atomic<std::size_t> FactoryCalls{0};
    };

    /** @brief 为会话异常测试创建会话并记录入站载体。 */
    struct ExceptionSessionFactory final
    {
        std::shared_ptr<ExceptionSessionState> State;

        auto operator()(Prism::Runtime::SessionAdmission Admission) const
            -> std::shared_ptr<Prism::Runtime::Session>
        {
            State->FactoryCalls.fetch_add(1, std::memory_order_relaxed);
            State->Accepted.store(Admission.Inbound, std::memory_order_release);
            return MakeExceptionSession();
        }
    };

    /** @brief 在固定上限内等待异步状态成立，避免并行测试下依赖固定 sleep。 */
    template <typename Predicate>
    auto WaitForAdmissionCondition(Net::any_io_executor Executor, Predicate Condition,
        std::chrono::steady_clock::duration Timeout)
        -> Net::awaitable<bool>
    {
        const auto Deadline = std::chrono::steady_clock::now() + Timeout;
        Net::steady_timer Poll(Executor);
        while (!Condition())
        {
            if (std::chrono::steady_clock::now() >= Deadline)
            {
                co_return false;
            }
            Poll.expires_after(std::chrono::milliseconds(1));
            co_await Poll.async_wait(Net::use_awaitable);
        }
        co_return true;
    }

    /** @brief 持有会话异常探测所需的监听器和状态。 */
    struct ExceptionProbeRequest final
    {
        Net::any_io_executor Executor;
        std::shared_ptr<Prism::Runtime::TcpListen> Listener;
        std::shared_ptr<ExceptionSessionState> State;
    };

    auto RunExceptionProbe(ExceptionProbeRequest Request)
        -> Net::awaitable<void>
    {
        Request.State->StartResult =
            co_await Request.Listener->Start(Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        EXPECT_EQ(Request.State->StartResult, Prism::Fault::Code::Success);
        if (Request.State->StartResult != Prism::Fault::Code::Success)
        {
            co_return;
        }

        std::error_code Error;
        Prism::Network::DialEgress Dialer({Request.Executor, {}, std::chrono::seconds(10)});
        auto Dialed = co_await Dialer.Connect(
            {*Prism::Network::ParseHost("127.0.0.1"), Request.Listener->LocalEndpoint().port()});
        Prism::SharedIoTransport Client;
        if (Dialed)
        {
            Client = std::move(*Dialed);
            Error.clear();
        }
        else
        {
            Error = Prism::Fault::ToNative(Dialed.error());
        }
        EXPECT_FALSE(Error);
        EXPECT_NE(Client, nullptr);
        if (Error || !Client)
        {
            co_return;
        }

        const auto Greeting = Socks5Greeting();
        const auto Write = co_await Client->WriteSome(
            std::span<const std::byte>(reinterpret_cast<const std::byte*>(Greeting.data()), Greeting.size()));
        Error = Prism::Fault::ToNative(Write.Failure);
        const auto Closed = co_await WaitForAdmissionCondition(
            Request.Executor,
            [State = Request.State]
            {
                const auto Accepted = State->Accepted.load(std::memory_order_acquire);
                return Accepted && !Accepted->IsOpen();
            },
            std::chrono::seconds(5));
        const auto AcceptedTransport = Request.State->Accepted.load(std::memory_order_acquire);
        EXPECT_TRUE(Closed);
        EXPECT_NE(AcceptedTransport, nullptr);
        if (AcceptedTransport)
        {
            EXPECT_FALSE(AcceptedTransport->IsOpen());
        }
        (void)Client->Close();

        auto SecondDialed = co_await Dialer.Connect(
            {*Prism::Network::ParseHost("127.0.0.1"), Request.Listener->LocalEndpoint().port()});
        Prism::SharedIoTransport Second;
        if (SecondDialed)
        {
            Second = std::move(*SecondDialed);
            Error.clear();
        }
        else
        {
            Error = Prism::Fault::ToNative(SecondDialed.error());
        }
        EXPECT_FALSE(Error);
        EXPECT_NE(Second, nullptr);
        if (Second)
        {
            const auto SecondWrite = co_await Second->WriteSome(std::span<const std::byte>(
                reinterpret_cast<const std::byte*>(Greeting.data()), Greeting.size()));
            EXPECT_FALSE(Prism::Fault::ToNative(SecondWrite.Failure));
            const auto SecondAdmitted = co_await WaitForAdmissionCondition(
                Request.Executor, [State = Request.State]
                { return State->FactoryCalls.load(std::memory_order_acquire) == std::size_t{2}; },
                std::chrono::seconds(5));
            EXPECT_TRUE(SecondAdmitted);
            (void)Second->Close();
        }
        EXPECT_EQ(Request.State->FactoryCalls.load(std::memory_order_acquire), std::size_t{2});
        co_await Request.Listener->Shutdown();
    }

} // namespace

TEST(AffinityBalancer, RoundRobinAndUniform)
{
    Prism::Runtime::AffinityBalancer Balancer(4);
    std::array<std::size_t, 4> Buckets{};
    for (std::uint16_t Port = 20000; Port < 20064; ++Port)
    {
        ++Buckets[Balancer.Select()];
    }
    for (const auto Bucket : Buckets)
    {
        EXPECT_EQ(Bucket, std::size_t{16});
    }
    Prism::Runtime::AffinityBalancer Single(1);
    EXPECT_EQ(Single.Select(), std::size_t{0});
}

TEST(TcpListener, FullChainE2E)
{
    Net::io_context Ioc;

    // 真实 echo 上游
    auto EchoAcceptor = std::make_shared<Tcp::acceptor>(Ioc, Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
    auto State = std::make_shared<FullChainState>();
    State->Executor = Ioc.get_executor();
    State->EchoPort = EchoAcceptor->local_endpoint().port();
    Net::co_spawn(Ioc, RunEchoAcceptor(EchoAcceptor, State->Executor), Net::detached);

    Prism::Runtime::Process::Options ProcessOptions;
    ProcessOptions.Id = Prism::ProcessId{11};
    ProcessOptions.Generation = Prism::GenerationId{21};
    ProcessOptions.Publication =
        Prism::Testing::Runtime::MakeListenerTestPublication(ProcessOptions.Generation);
    ProcessOptions.WorkerCount = 2;
    Prism::Runtime::Process ProcessValue(ProcessOptions);
    WorkerGroupRunner WorkerRunner(ProcessValue.Workers());

    // listener：会话（识别 socks5 + Dial 到 echo 上游）
    Prism::Runtime::TcpListen::Options ListenerOptions;
    ListenerOptions.Executor = Ioc.get_executor();
    ListenerOptions.Workers = &ProcessValue.Workers();
    ListenerOptions.Publication = ProcessOptions.Publication;
    ListenerOptions.Factory = FullChainSessionFactory{State, &ProcessValue.Workers()};
    auto Listener = std::make_shared<Prism::Runtime::TcpListen>(std::move(ListenerOptions));

    // RunCoro 完整等待场景协程，Listener 和 State 可安全借用于请求期间。
    RunCoro(Ioc, RunFullChainProbe(FullChainProbeRequest{Ioc.get_executor(), Listener, EchoAcceptor, State}));
    EXPECT_TRUE(State->FactoryCalled.load(std::memory_order_acquire));
    EXPECT_TRUE(State->PrepareCalled.load(std::memory_order_acquire));
    EXPECT_TRUE(State->DialCalled.load(std::memory_order_acquire));
    EXPECT_TRUE(State->InboundNoDelayRead.load(std::memory_order_acquire));
    EXPECT_TRUE(State->InboundNoDelayEnabled.load(std::memory_order_acquire));
    EXPECT_EQ(State->EchoBack, Socks5Greeting());
}

TEST(TcpListener, MaxConnectionsRejectsAdditionalSessions)
{
    Net::io_context Ioc;
    auto State = std::make_shared<MaxConnectionsState>(Ioc.get_executor());
    Prism::Runtime::Process::Options ProcessOptions;
    ProcessOptions.Id = Prism::ProcessId{13};
    ProcessOptions.Generation = Prism::GenerationId{23};
    ProcessOptions.Publication =
        Prism::Testing::Runtime::MakeListenerTestPublication(ProcessOptions.Generation);
    ProcessOptions.WorkerCount = 1;
    Prism::Runtime::Process ProcessValue(ProcessOptions);
    WorkerGroupRunner WorkerRunner(ProcessValue.Workers());

    Prism::Runtime::TcpListen::Options ListenerOptions;
    ListenerOptions.Executor = Ioc.get_executor();
    ListenerOptions.Workers = &ProcessValue.Workers();
    ListenerOptions.Publication = ProcessOptions.Publication;
    ListenerOptions.MaxConnections = 1;
    ListenerOptions.Factory = MaxConnectionsSessionFactory{State, &ProcessValue.Workers()};
    auto Listener = std::make_shared<Prism::Runtime::TcpListen>(std::move(ListenerOptions));

    RunCoro(Ioc, RunMaxConnectionsProbe(MaxConnectionsProbeRequest{Ioc.get_executor(), Listener, State}));
    EXPECT_EQ(State->StartResult, Prism::Fault::Code::Success);
}

namespace
{
    auto CheckFactoryRejection(const Prism::Fault::Code Code, const std::size_t Rejects)
        -> void
    {
        SCOPED_TRACE(::testing::Message() << "code=" << static_cast<int>(Code) << " rejects=" << Rejects);
        Net::io_context Ioc;
        const auto State = std::make_shared<FactoryRejectState>();
        State->Entered = std::make_shared<HeldAdmissionEvents>(Ioc.get_executor(), 1);
        State->Use = std::make_shared<Prism::Foundation::GenerationUseState>();
        State->Rejection = Code;
        State->Rejects = Rejects;
        Prism::Runtime::Process::Options ProcessOptions;
        ProcessOptions.Id = Prism::ProcessId{14};
        ProcessOptions.Generation = Prism::GenerationId{24};
        ProcessOptions.Publication =
            Prism::Testing::Runtime::MakeListenerTestPublication(ProcessOptions.Generation);
        Prism::Runtime::Process ProcessValue(ProcessOptions);
        WorkerGroupRunner WorkerRunner(ProcessValue.Workers());
        std::atomic<std::size_t> ListenerFailures{0};
        std::atomic<Prism::Fault::Code> LastFailure{};
        Prism::Runtime::TcpListen::Options Options;
        Options.Executor = Ioc.get_executor();
        Options.Workers = &ProcessValue.Workers();
        Options.Publication = ProcessOptions.Publication;
        Options.MaxConnections = 1;
        Options.Factory = FactoryRejectSessionFactory{State, &ProcessValue.Workers()};
        Options.AcquireGenerationUse = [State](const Prism::Foundation::GenerationPin&)
        { return State->Use->Acquire(); };
        Options.OnFailure = [&](const Prism::Fault::Code Failure)
        {
            LastFailure = Failure;
            ++ListenerFailures;
        };
        auto Listener = std::make_shared<Prism::Runtime::TcpListen>(std::move(Options));
        RunCoro(Ioc, RunFactoryRejectProbe(Listener, State));
        if (Code == Prism::Fault::Code::ResourceUnavailable)
        {
            EXPECT_EQ(ListenerFailures.load(), 0U);
            EXPECT_EQ(State->FactoryCalls.load(), Rejects + 1U);
        }
        else
        {
            EXPECT_EQ(ListenerFailures.load(), 1U);
            EXPECT_EQ(LastFailure.load(), Code);
        }
    }
} // namespace

TEST(TcpListener, FactoryRejectClosesAcceptedTransport)
{
    for (const auto Rejects : {1U, 2U, 4U})
        CheckFactoryRejection(Prism::Fault::Code::ResourceUnavailable, Rejects);
}

TEST(TcpListener, FactoryFaultReachesFailureHandler)
{
    for (const auto Code : {Prism::Fault::Code::InvalidArgument, Prism::Fault::Code::GenericError})
        CheckFactoryRejection(Code, 1U);
}

TEST(TcpListener, SessionExceptionClosesAcceptedTransport)
{
    Net::io_context Ioc;
    auto State = std::make_shared<ExceptionSessionState>();
    Prism::Runtime::Process::Options ProcessOptions;
    ProcessOptions.Id = Prism::ProcessId{15};
    ProcessOptions.Generation = Prism::GenerationId{25};
    ProcessOptions.Publication =
        Prism::Testing::Runtime::MakeListenerTestPublication(ProcessOptions.Generation);
    Prism::Runtime::Process ProcessValue(ProcessOptions);
    WorkerGroupRunner WorkerRunner(ProcessValue.Workers());

    Prism::Runtime::TcpListen::Options ListenerOptions;
    ListenerOptions.Executor = Ioc.get_executor();
    ListenerOptions.Workers = &ProcessValue.Workers();
    ListenerOptions.Publication = ProcessOptions.Publication;
    ListenerOptions.MaxConnections = 1;
    ListenerOptions.Factory = ExceptionSessionFactory{State};
    auto Listener = std::make_shared<Prism::Runtime::TcpListen>(std::move(ListenerOptions));

    RunCoro(Ioc, RunExceptionProbe(ExceptionProbeRequest{Ioc.get_executor(), Listener, State}));
    EXPECT_EQ(State->StartResult, Prism::Fault::Code::Success);
}
