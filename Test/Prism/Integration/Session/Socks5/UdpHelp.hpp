/**
 * @file UdpHelp.hpp
 * @brief SOCKS5 UDP 端到端场景与绑定竞争测试辅助。
 */
#pragma once

#include <gtest/gtest.h>
#include "UdpBase.hpp"

namespace Socks5UdpTestSupport
{
    /** @brief 组织 UDP 地址族场景；借用结果须保持至协程结束。 */
    struct Socks5UdpFamilyFlow final
    {
        /** @brief 监听、拨号和 UDP socket 使用的事件循环。 */
        Net::io_context &Io;

        /** @brief SOCKS5 listener 的绑定端点。 */
        Tcp::endpoint ListenEndpoint;

        /** @brief DialEgress 连接 listener 时使用的主机文本。 */
        std::string DialHost;

        /** @brief 测试客户端 UDP socket 的本地绑定端点。 */
        Udp::endpoint ClientEndpoint;

        /** @brief 上游回显服务绑定的 UDP 端点。 */
        Udp::endpoint EchoEndpoint;

        /** @brief UDP_ASSOCIATE 应答预期地址类型。 */
        Socks5::AddressType ExpectedType;

        /** @brief UDP_ASSOCIATE 应答预期地址文本。 */
        std::string ExpectedHost;

        /** @brief 观察会话上报的可选流量记录器。 */
        std::shared_ptr<TrafficRecorder> Recorder;

        /** @brief 接收第一次往返文本的输出引用。 */
        std::string &EchoOne;

        /** @brief 接收第二次往返文本的输出引用。 */
        std::string &EchoTwo;

        /** @brief 接收 SOCKS5 握手成功状态的输出引用。 */
        bool &HandshakeOk;
    };

    /**
     * @brief 驱动 SOCKS5 UDP_ASSOCIATE 的真实双报文往返和 BND family 合同。
     * @param Flow 按值持有端点、输出引用和观察设置的场景输入。
     * @return 等待握手、两次往返、连接关闭和 listener 停机结束。
     */
    auto RunSocks5UdpFamilyFlow(Socks5UdpFamilyFlow Flow)
        -> Net::awaitable<void>
    {
        Udp::socket EchoSocket(Flow.Io.get_executor());
        boost::system::error_code ErrorCode;
        EchoSocket.open(Flow.EchoEndpoint.protocol(), ErrorCode);
        if (ErrorCode)
        {
            co_return;
        }
        EchoSocket.bind(Flow.EchoEndpoint, ErrorCode);
        if (ErrorCode)
        {
            co_return;
        }
        EXPECT_FALSE(ErrorCode);
        const auto EchoPort = EchoSocket.local_endpoint().port();
        auto UpstreamFailure = std::make_shared<std::exception_ptr>();
        Net::co_spawn(Flow.Io.get_executor(), Prism::Testing::UdpEchoServer(
            std::move(EchoSocket)),
            [UpstreamFailure](const std::exception_ptr &Failure)
            { if (Failure) *UpstreamFailure = Failure; });
        const auto Echo = Flow.EchoEndpoint.address();
        auto Resolver = [Echo, EchoPort](Prism::Network::Target)
            -> Net::awaitable<std::expected<Udp::endpoint, Prism::Fault::Failure>>
        { co_return Udp::endpoint(Echo, EchoPort); };
        Runtime::TcpListen Listener(
            Runtime::TcpListen::Options{
            .Executor = Flow.Io.get_executor(),
            .Factory = Socks5UdpSessionFactory{0, std::chrono::seconds(5), Flow.Recorder,
                                                std::move(Resolver)},
            .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(
                Prism::GenerationId{1})});
        const auto StartResult = co_await Listener.Start(Flow.ListenEndpoint);
        EXPECT_EQ(StartResult, Fault::Code::Success);
        if (StartResult != Fault::Code::Success)
        {
            co_await Listener.Shutdown();
            co_return;
        }
        Network::DialEgress Dialer({Flow.Io.get_executor(), {}, std::chrono::seconds(10)});
        auto Dialed = co_await Dialer.Connect({Prism::Network::ParseHost(Flow.DialHost).value_or(Prism::Network::Host{}), Listener.LocalEndpoint().port()});
        Prism::SharedIoCarrier Raw;
        if (Dialed)
        {
            Raw = std::move(*Dialed);
        }
        if (!Raw)
        {
            co_await Listener.Shutdown();
            co_return;
        }
        auto ConnectResult = co_await Socks5::Connect({
            std::move(Raw), Socks5::ClientConfig{},
            Socks5::Address{Socks5::AddressType::Ipv4, "127.0.0.1", 0},
            Socks5::Command::UdpAssociate});
        Flow.HandshakeOk = ConnectResult.has_value() &&
            static_cast<bool>(*ConnectResult);
        if (!Flow.HandshakeOk)
        {
            co_await Listener.Shutdown();
            co_return;
        }
        auto Connection = std::move(*ConnectResult);
        const auto Bind = Connection->BindEndpoint();
        EXPECT_EQ(Bind.Type, Flow.ExpectedType);
        Net::ip::address BindAddress;
        if (Bind.Type == Socks5::AddressType::Ipv6 && Bind.Host.size() == 16U)
        {
            Net::ip::address_v6::bytes_type Bytes{};
            std::copy(Bind.Host.begin(), Bind.Host.end(), Bytes.begin());
            BindAddress = Net::ip::address_v6(Bytes);
        }
        else
        {
            BindAddress = Net::ip::make_address(Bind.Host);
        }
        const Udp::endpoint BindEndpoint(BindAddress, Bind.Port);
        EXPECT_EQ(BindEndpoint.address(), Net::ip::make_address(Flow.ExpectedHost));
        Udp::socket ClientSocket(Flow.Io.get_executor());
        boost::system::error_code SocketError;
        ClientSocket.open(Flow.ClientEndpoint.protocol(), SocketError);
        ClientSocket.bind(Flow.ClientEndpoint, SocketError);
        EXPECT_FALSE(SocketError);
        const auto FirstFrame = MakeFrame(
            Socks5::Address{Socks5::AddressType::Domain, "example.com", 53},
            "udp payload one");
        const auto FirstResult = co_await RunUdpRoundtrip(
            ClientSocket, BindEndpoint, FirstFrame);
        EXPECT_TRUE(FirstResult.Ok);
        Flow.EchoOne = FirstResult.Echo;
        const auto SecondFrame = MakeFrame(
            Socks5::Address{Socks5::AddressType::Ipv4, "8.8.8.8", 443},
            "udp payload two");
        const auto SecondResult = co_await RunUdpRoundtrip(
            ClientSocket, BindEndpoint, SecondFrame);
        EXPECT_TRUE(SecondResult.Ok);
        Flow.EchoTwo = SecondResult.Echo;
        ClientSocket.close();
        (void)Connection->Close();
        Net::steady_timer Drain(Flow.Io.get_executor());
        const auto Deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (Flow.Recorder && Flow.Recorder->Calls == 0 &&
               std::chrono::steady_clock::now() < Deadline)
        {
            Drain.expires_after(std::chrono::milliseconds(5));
            co_await Drain.async_wait(Net::use_awaitable);
        }
        co_await Listener.Shutdown();
        EXPECT_FALSE(*UpstreamFailure);
    }

    /** @brief 组织 UDP 对端过滤场景；借用对象须保持至协程结束。 */
    struct Socks5UdpPeerFlow final
    {
        /** @brief listener 和拨号使用的事件循环。 */
        Net::io_context &Io;

        /** @brief 由场景启动和停止的 Runtime listener。 */
        Runtime::TcpListen &Listener;

        /** @brief 接收非控制来源是否得到回复的标志。 */
        bool &RogueAccepted;

        /** @brief 接收合法控制来源往返是否成功的标志。 */
        bool &ControlAccepted;
    };

    /**
     * @brief 观察非控制来源过滤和合法控制来源的 UDP 往返。
     * @param Flow 按值持有事件循环、listener 和结果引用。
     * @return 等待拨号、握手、探测、往返及 listener 停机结束。
     */
    auto RunSocks5UdpPeerFlow(Socks5UdpPeerFlow Flow)
        -> Net::awaitable<void>
    {
        co_await Flow.Listener.Start(Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        Network::DialEgress Dialer({Flow.Io.get_executor(), {}, std::chrono::seconds(10)});
        auto Dialed = co_await Dialer.Connect({*Prism::Network::ParseHost("127.0.0.1"), Flow.Listener.LocalEndpoint().port()});
        Prism::SharedIoCarrier Raw;
        if (Dialed)
        {
            Raw = std::move(*Dialed);
        }
        if (!Raw)
        {
            co_await Flow.Listener.Shutdown();
            co_return;
        }
        auto ConnectResult = co_await Socks5::Connect({
            std::move(Raw), Socks5::ClientConfig{},
            Socks5::Address{Socks5::AddressType::Ipv4, "127.0.0.1", 0},
            Socks5::Command::UdpAssociate});
        if (!ConnectResult || !*ConnectResult)
        {
            co_await Flow.Listener.Shutdown();
            co_return;
        }
        auto Connection = std::move(*ConnectResult);
        const auto Bind = Connection->BindEndpoint();
        const Udp::endpoint BindEndpoint(Net::ip::make_address(Bind.Host), Bind.Port);
        boost::system::error_code SocketError;
        Udp::socket Rogue(Flow.Io.get_executor());
        Rogue.open(Udp::v4(), SocketError);
        Rogue.bind(Udp::endpoint(Net::ip::make_address("127.0.0.2"), 0), SocketError);
        const auto Frame = MakeFrame(
            Socks5::Address{Socks5::AddressType::Domain, "example.com", 53},
            "rogue peer");
        co_await Rogue.async_send_to(
            Net::buffer(Frame), BindEndpoint,
            Net::redirect_error(Net::use_awaitable, SocketError));
        Flow.RogueAccepted = co_await ReceiveUdpWithin(Rogue, std::chrono::milliseconds(150));

        Udp::socket ControlPeer(Flow.Io.get_executor());
        ControlPeer.open(Udp::v4(), SocketError);
        ControlPeer.bind(
            Udp::endpoint(Net::ip::make_address("127.0.0.1"), 0), SocketError);
        const auto Result = co_await RunUdpRoundtrip(ControlPeer, BindEndpoint, Frame);
        Flow.ControlAccepted = Result.Ok && Result.Echo == "rogue peer";
        Rogue.close();
        ControlPeer.close();
        (void)Connection->Close();
        co_await Flow.Listener.Shutdown();
    }

    /** @brief 保存一次 bind、Run 与并发 BindAndReply 的输入、结果和真实完成通知。 */
    struct BindGateRaceState final
    {
        /**
         * @brief 创建绑定门控竞争场景状态和三个容量为一的完成通道。
         * @param Context 真实 TCP、UDP 关联和门控使用的事件循环。
         */
        explicit BindGateRaceState(Net::io_context &Context)
            : Io(Context), FirstDone(Io.get_executor(), 1),
              SecondDone(Io.get_executor(), 1), RunDone(Io.get_executor(), 1)
        {
        }

        /** @brief 场景使用的事件循环。 */
        Net::io_context &Io;

        /** @brief 读取 BND 回复并关闭排空的客户端 Reliable。 */
        std::shared_ptr<Prism::Transport::Reliable> Client;

        /** @brief 服务端真实 Reliable 外层的首个写入门控。 */
        std::shared_ptr<BindGateTransmission> Carrier;

        /** @brief 被测 SOCKS5 UDP 关联。 */
        std::shared_ptr<Socks5::UdpAssoc> Association;

        /** @brief 第一次 BindAndReply 的字节计数和错误结果。 */
        Socks5::ReplyResult<std::size_t> First{std::size_t{0}};

        /** @brief 第二次 BindAndReply 或取消 waiter 的结果。 */
        Socks5::ReplyResult<std::size_t> Second{std::size_t{0}};

        /** @brief 客户端读取 BND 回复使用的固定十字节缓冲。 */
        std::array<std::byte, 10> Wire{};

        /** @brief 客户端实际读取的 BND 回复字节数。 */
        std::size_t ReadBytes{0};

        /** @brief 门控写入累计真实发送的字节数。 */
        std::size_t WrittenBytes{0};

        /** @brief UdpAssoc::Run 的终态结果。 */
        std::expected<void, Fault::Failure> RunResult{
            std::unexpected(Fault::Failure{Fault::Code::GenericError})};

        /** @brief 第一次 BindAndReply 完成回调异常。 */
        std::exception_ptr FirstException;

        /** @brief 第二个 bind 或取消 waiter 的完成回调异常。 */
        std::exception_ptr SecondException;

        /** @brief UdpAssoc::Run 完成回调异常。 */
        std::exception_ptr RunException;

        /** @brief 通知第一次 BindAndReply 已完成。 */
        Net::experimental::channel<void(boost::system::error_code)> FirstDone;

        /** @brief 通知第二个 bind 或取消 waiter 已完成。 */
        Net::experimental::channel<void(boost::system::error_code)> SecondDone;

        /** @brief 通知 UdpAssoc::Run 已完成。 */
        Net::experimental::channel<void(boost::system::error_code)> RunDone;

        /** @brief 第一次 BindAndReply 是否已经启动。 */
        bool FirstStarted{false};

        /** @brief 第二个 bind 或取消 waiter 是否已经启动。 */
        bool SecondStarted{false};

        /** @brief UdpAssoc::Run 是否已经启动。 */
        bool RunStarted{false};

        /** @brief 第一次 BindAndReply 是否已经真实完成。 */
        bool FirstFinished{false};

        /** @brief 第二个 bind 或取消 waiter 是否已经真实完成。 */
        bool SecondFinished{false};

        /** @brief UdpAssoc::Run 是否已经真实完成。 */
        bool RunFinished{false};

        /** @brief Run 在重叠观察窗口内是否保持挂起。 */
        bool RunWaited{false};

        /** @brief 第二个请求在重叠观察窗口内是否保持挂起。 */
        bool SecondWaited{false};

        /** @brief 被取消 waiter 是否报告 Canceled。 */
        bool SecondCanceled{false};

        /** @brief 取消 waiter 后第一次 bind 是否仍未完成。 */
        bool FirstPendingAfterWaiterCancel{false};

        /** @brief 只作用于第二个 bind waiter 的取消信号。 */
        Net::cancellation_signal SecondCancellation;

        /** @brief 等待门控写入启动是否超时。 */
        bool WriteStartTimedOut{false};

        /** @brief 客户端关闭请求是否被受理。 */
        bool ClientCloseAccepted{false};

        /** @brief 客户端 activity 排空结果。 */
        std::expected<void, Fault::Failure> ClientDrain{};

        /** @brief UDP 关联 activity 排空结果。 */
        std::expected<void, Fault::Failure> AssociationDrain{};
    };

    /**
     * @brief 异步建立回环上的真实 TCP 控制通道对。
     * @param Io 接受连接和建立 TCP socket 使用的事件循环。
     * @return 等待连接建立，返回客户端和服务端 Reliable 共享所有者。
     */
    auto MakeBindGateTcpPair(Net::io_context &Io)
        -> Net::awaitable<std::pair<
            std::shared_ptr<Prism::Transport::Reliable>,
            std::shared_ptr<Prism::Transport::Reliable>>>
    {
        Tcp::acceptor Acceptor(
            Io, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        Tcp::socket ClientSocket(Io.get_executor());
        co_await ClientSocket.async_connect(Acceptor.local_endpoint(), Net::use_awaitable);
        auto ServerSocket = co_await Acceptor.async_accept(Net::use_awaitable);
        co_return std::pair{
            std::make_shared<Prism::Transport::Reliable>(std::move(ClientSocket)),
            std::make_shared<Prism::Transport::Reliable>(std::move(ServerSocket))};
    }

    /**
     * @brief 启动首次 BND 绑定写入并保存其真实 completion。
     * @param State 提供关联、结果槽和完成通道的场景状态。
     */
    auto StartFirstBind(const std::shared_ptr<BindGateRaceState> &State)
        -> void
    {
        const auto Owner = State->Association;
        Net::co_spawn(State->Io.get_executor(),
            [Owner, State]() -> Net::awaitable<void>
            {
                State->FirstStarted = true;
                State->First = co_await Owner->BindAndReply();
            },
            [State](std::exception_ptr Exception)
            {
                State->FirstException = std::move(Exception);
                State->FirstFinished = true;
                (void)State->FirstDone.try_send(boost::system::error_code{});
            });
    }

    /**
     * @brief 与已挂起的 BindAndReply 重叠启动 Run 和第二个显式绑定请求。
     * @param State 提供关联、结果槽和完成通道的场景状态。
     */
    auto StartBindGateJoiners(const std::shared_ptr<BindGateRaceState> &State)
        -> void
    {
        const auto Owner = State->Association;
        Net::co_spawn(State->Io.get_executor(),
            [Owner, State]() -> Net::awaitable<void>
            {
                State->RunStarted = true;
                State->RunResult = co_await Owner->Run();
            },
            [State](std::exception_ptr Exception)
            {
                State->RunException = std::move(Exception);
                State->RunFinished = true;
                (void)State->RunDone.try_send(boost::system::error_code{});
            });
        Net::co_spawn(State->Io.get_executor(),
            [Owner, State]() -> Net::awaitable<void>
            {
                State->SecondStarted = true;
                State->Second = co_await Owner->BindAndReply();
            },
            [State](std::exception_ptr Exception)
            {
                State->SecondException = std::move(Exception);
                State->SecondFinished = true;
                (void)State->SecondDone.try_send(boost::system::error_code{});
            });
    }

    /**
     * @brief 用独立取消槽启动第二个 bind waiter 并记录其完成结果。
     * @param State 提供关联、取消信号、结果槽和完成通道的场景状态。
     */
    auto StartCanceledBindGateWaiter(const std::shared_ptr<BindGateRaceState> &State)
        -> void
    {
        const auto Owner = State->Association;
        Net::co_spawn(State->Io.get_executor(), Owner->BindAndReply(),
            Net::bind_cancellation_slot(State->SecondCancellation.slot(),
                [State](std::exception_ptr Exception,
                        Socks5::ReplyResult<std::size_t> Result) mutable
                {
                    State->SecondException = std::move(Exception);
                    State->Second = std::move(Result);
                    State->SecondFinished = true;
                    (void)State->SecondDone.try_send(boost::system::error_code{});
                }));
        State->SecondStarted = true;
    }

    /**
     * @brief 读取 BND 回复，关闭控制连接并等待三个任务。
     * @param State 借用的场景状态句柄，须保持有效直至协程结束。
     * @return 等待关闭及任务结果；任务异常会在等待关联排空前重新抛出。
     */
    auto FinishBindGateRace(const std::shared_ptr<BindGateRaceState> &State)
        -> Net::awaitable<void>
    {
        const auto Reply = co_await State->Client->ReadExact(
            std::span<std::byte>(State->Wire));
        State->ReadBytes = Reply.Bytes;
        State->ClientCloseAccepted = static_cast<bool>(State->Client->Close());
        State->ClientDrain = co_await State->Client->Activity()->Drain();
        (void)co_await State->FirstDone.async_receive(Net::use_awaitable);
        (void)co_await State->SecondDone.async_receive(Net::use_awaitable);
        (void)co_await State->RunDone.async_receive(Net::use_awaitable);
        if (State->FirstException) std::rethrow_exception(State->FirstException);
        if (State->SecondException) std::rethrow_exception(State->SecondException);
        if (State->RunException) std::rethrow_exception(State->RunException);
        State->WrittenBytes = State->Carrier->BytesWritten();
        State->AssociationDrain = co_await State->Association->Activity()->Drain();
    }

    /**
     * @brief 强制 Run 与第二个 BindAndReply 等待同一 pending BND operation。
     * @param Io 真实 TCP、关联和计时器使用的事件循环。
     * @param State 保存任务、观察窗口和排空结果的场景状态。
     * @return 等待启动探测、重叠观察、BND 回复和 activity 排空结束。
     */
    auto RunBindGateRace(Net::io_context &Io,
                         const std::shared_ptr<BindGateRaceState> &State)
        -> Net::awaitable<void>
    {
        auto [Client, Server] = co_await MakeBindGateTcpPair(Io);
        State->Client = std::move(Client);
        State->Carrier = std::make_shared<BindGateTransmission>(std::move(Server));
        auto Connection = std::make_shared<Socks5::Conn<>>(State->Carrier);
        Socks5::UdpAssocOptions Options;
        Options.IdleTimeout = std::chrono::milliseconds(10);
        State->Association = std::make_shared<Socks5::UdpAssoc>(
            Io.get_executor(), std::move(Connection), std::move(Options));
        State->Client->SetTimeout(std::chrono::seconds(2));

        StartFirstBind(State);
        using boost::asio::experimental::awaitable_operators::operator||;
        Net::steady_timer StartWatchdog(Io.get_executor());
        StartWatchdog.expires_after(std::chrono::seconds(2));
        const auto Started = co_await (State->Carrier->WaitForWriteStart() ||
                                       StartWatchdog.async_wait(Net::use_awaitable));
        if (Started.index() != 0U)
        {
            State->WriteStartTimedOut = true;
            State->Association->Close();
            State->AssociationDrain = co_await State->Association->Activity()->Drain();
            (void)co_await State->FirstDone.async_receive(Net::use_awaitable);
            if (State->FirstException) std::rethrow_exception(State->FirstException);
            State->ClientCloseAccepted = static_cast<bool>(State->Client->Close());
            State->ClientDrain = co_await State->Client->Activity()->Drain();
            co_return;
        }
        StartBindGateJoiners(State);
        Net::steady_timer Observation(Io.get_executor());
        Observation.expires_after(std::chrono::milliseconds(20));
        co_await Observation.async_wait(Net::use_awaitable);
        State->RunWaited = State->RunStarted && !State->RunFinished;
        State->SecondWaited = State->SecondStarted && !State->SecondFinished;
        State->Carrier->ReleaseWrite();
        co_await FinishBindGateRace(State);
    }

    /**
     * @brief 验证取消一个等待者不会取消已准入 bind/reply 的另一预约。
     * @param Io 真实 TCP、关联和计时器使用的事件循环。
     * @param State 保存任务、取消结果和排空结果的场景状态。
     * @return 等待启动探测、第二个 waiter 取消、BND 回复和排空结束。
     */
    auto RunBindGateCancellation(Net::io_context &Io,
                                 const std::shared_ptr<BindGateRaceState> &State)
        -> Net::awaitable<void>
    {
        auto [Client, Server] = co_await MakeBindGateTcpPair(Io);
        State->Client = std::move(Client);
        State->Carrier = std::make_shared<BindGateTransmission>(std::move(Server));
        auto Connection = std::make_shared<Socks5::Conn<>>(State->Carrier);
        Socks5::UdpAssocOptions Options;
        Options.IdleTimeout = std::chrono::milliseconds(10);
        State->Association = std::make_shared<Socks5::UdpAssoc>(
            Io.get_executor(), std::move(Connection), std::move(Options));
        State->Client->SetTimeout(std::chrono::seconds(2));

        StartFirstBind(State);
        using boost::asio::experimental::awaitable_operators::operator||;
        Net::steady_timer StartWatchdog(Io.get_executor());
        StartWatchdog.expires_after(std::chrono::seconds(2));
        const auto Started = co_await (State->Carrier->WaitForWriteStart() ||
                                       StartWatchdog.async_wait(Net::use_awaitable));
        if (Started.index() != 0U)
        {
            State->WriteStartTimedOut = true;
            State->Association->Close();
            State->AssociationDrain = co_await State->Association->Activity()->Drain();
            (void)co_await State->FirstDone.async_receive(Net::use_awaitable);
            if (State->FirstException) std::rethrow_exception(State->FirstException);
            State->ClientCloseAccepted = static_cast<bool>(State->Client->Close());
            State->ClientDrain = co_await State->Client->Activity()->Drain();
            co_return;
        }

        StartCanceledBindGateWaiter(State);
        Net::steady_timer Observation(Io.get_executor());
        Observation.expires_after(std::chrono::milliseconds(20));
        co_await Observation.async_wait(Net::use_awaitable);
        State->SecondWaited = State->SecondStarted && !State->SecondFinished;
        State->SecondCancellation.emit(Net::cancellation_type::all);
        (void)co_await State->SecondDone.async_receive(Net::use_awaitable);
        if (State->SecondException) std::rethrow_exception(State->SecondException);
        State->SecondCanceled = !State->Second &&
            State->Second.error().Protocol == Error::Canceled;
        State->FirstPendingAfterWaiterCancel = !State->FirstFinished;
        State->Carrier->ReleaseWrite();

        const auto Reply = co_await State->Client->ReadExact(
            std::span<std::byte>(State->Wire));
        State->ReadBytes = Reply.Bytes;
        State->ClientCloseAccepted = static_cast<bool>(State->Client->Close());
        State->ClientDrain = co_await State->Client->Activity()->Drain();
        (void)co_await State->FirstDone.async_receive(Net::use_awaitable);
        if (State->FirstException) std::rethrow_exception(State->FirstException);
        State->WrittenBytes = State->Carrier->BytesWritten();
        State->AssociationDrain = co_await State->Association->Activity()->Drain();
    }
} // namespace Socks5UdpTestSupport
