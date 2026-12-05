/**
 * @file UdpE2ETest.cpp
 * @brief VLESS UDP 接入和数据报中继测试。
 * @details 覆盖往返、空闲和流 EOF 终止。
 */

#include <gtest/gtest.h>
#include <Prism/Contract/Services/Datagram.hpp>
#include <Test/Prism/Runtime/Session/AdmitHelp.hpp>
#include <TestSupport/Prism/Protocol/Ingress.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <expected>
#include <limits>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Handling.hpp>
#include <Prism/Net/Dialer/Dialer.hpp>
#include <Prism/Protocols/Anytls/Ingress.hpp>
#include <Prism/Protocols/Vless/Ingress.hpp>
#include <Prism/Protocols/Trojan/IngressFac.hpp>
#include <Prism/Protocols/Vmess/IngressFac.hpp>
#include <Prism/Runtime/TcpListen.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Protocols/Vless/Vless.hpp>
#include <TestSupport/Fixtures/RunHelp.hpp>

namespace
{

    namespace Net = boost::asio;
    namespace Runtime = Prism::Runtime;
    namespace Network = Prism::Network;
    namespace Vless = Prism::Vless;
    namespace Fault = Prism::Fault;
    using Prism::Error;
    using Prism::SharedIoCarrier;
    using Tcp = Net::ip::tcp;
    using Udp = Net::ip::udp;

    using UdpEchoDone = Net::experimental::channel<void(boost::system::error_code, bool)>;

    /** @brief 持有 UDP 回显套接字、完成信号及打开或运行错误。 */
    struct VlessUdpEchoOwner final
    {
        std::shared_ptr<Udp::socket> Socket;
        std::shared_ptr<UdpEchoDone> Done;
        std::shared_ptr<std::exception_ptr> Failure;
        boost::system::error_code OpenError;
    };

    /**
     * @brief 回显收到的 UDP 数据报，直至收发出错。
     * @param Owner 借用的上游状态，须存活至协程结束。
     * @return 等待上游协程结束。
     */
    auto RunVlessUdpEchoServer(const VlessUdpEchoOwner &Owner)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 65535> Buffer{};
        while (true)
        {
            Udp::endpoint Source;
            boost::system::error_code ErrorCode;
            const auto Size = co_await Owner.Socket->async_receive_from(
                Net::buffer(Buffer), Source,
                Net::redirect_error(Net::use_awaitable, ErrorCode));
            if (ErrorCode)
            {
                co_return;
            }
            co_await Owner.Socket->async_send_to(
                Net::buffer(Buffer.data(), Size), Source,
                Net::redirect_error(Net::use_awaitable, ErrorCode));
            if (ErrorCode)
            {
                co_return;
            }
        }
    }

    /**
     * @brief 忽略首包，回显第二包两次和第三包一次，并注入伪造来源。
     * @param Owner 借用的上游状态，须存活至协程结束。
     * @return 等待三次接收处理结束；收发出错时提前结束。
     */
    auto RunVlessUdpBurstServer(const VlessUdpEchoOwner &Owner)
        -> Net::awaitable<void>
    {
        Udp::socket Rogue(Owner.Socket->get_executor(),
            Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        std::array<std::byte, 65535> Buffer{};
        for (std::size_t Index = 0; Index < 3U; ++Index)
        {
            Udp::endpoint Source;
            boost::system::error_code ErrorCode;
            const auto Size = co_await Owner.Socket->async_receive_from(
                Net::buffer(Buffer), Source,
                Net::redirect_error(Net::use_awaitable, ErrorCode));
            if (ErrorCode) co_return;
            if (Index == 0U) continue;
            if (Index == 1U)
            {
                const std::array<std::uint8_t, 1> Spoofed{0xFE};
                co_await Rogue.async_send_to(Net::buffer(Spoofed), Source,
                    Net::redirect_error(Net::use_awaitable, ErrorCode));
                if (ErrorCode) co_return;
            }
            co_await Owner.Socket->async_send_to(
                Net::buffer(Buffer.data(), Size), Source,
                Net::redirect_error(Net::use_awaitable, ErrorCode));
            if (ErrorCode) co_return;
            if (Index == 1U)
            {
                co_await Owner.Socket->async_send_to(
                    Net::buffer(Buffer.data(), Size), Source,
                    Net::redirect_error(Net::use_awaitable, ErrorCode));
                if (ErrorCode) co_return;
            }
        }
    }

    /** @brief 启动 VLESS UDP 回环上游并返回其关闭 owner。 */
    auto StartVlessUdpEcho(Net::io_context &Io)
        -> VlessUdpEchoOwner
    {
        VlessUdpEchoOwner Owner;
        Owner.Socket = std::make_shared<Udp::socket>(Io.get_executor());
        Owner.Socket->open(Udp::v4(), Owner.OpenError);
        Owner.Socket->bind(
            Udp::endpoint(Net::ip::make_address("127.0.0.1"), 0),
            Owner.OpenError);
        Owner.Done = std::make_shared<UdpEchoDone>(Io.get_executor(), 1);
        Owner.Failure = std::make_shared<std::exception_ptr>();
        Net::co_spawn(
            Io.get_executor(), RunVlessUdpEchoServer(Owner),
            [Owner](const std::exception_ptr &ErrorValue)
            {
                if (ErrorValue && !*Owner.Failure)
                {
                    *Owner.Failure = ErrorValue;
                }
                (void)Owner.Done->try_send(
                    boost::system::error_code{}, true);
            });
        return Owner;
    }

    /** @brief 启动不按请求一问一答的固定场景 UDP 上游。 */
    auto StartVlessUdpBurstEcho(Net::io_context &Io)
        -> VlessUdpEchoOwner
    {
        VlessUdpEchoOwner Owner;
        Owner.Socket = std::make_shared<Udp::socket>(Io.get_executor());
        Owner.Socket->open(Udp::v4(), Owner.OpenError);
        Owner.Socket->bind(
            Udp::endpoint(Net::ip::make_address("127.0.0.1"), 0),
            Owner.OpenError);
        Owner.Done = std::make_shared<UdpEchoDone>(Io.get_executor(), 1);
        Owner.Failure = std::make_shared<std::exception_ptr>();
        Net::co_spawn(
            Io.get_executor(), RunVlessUdpBurstServer(Owner),
            [Owner](const std::exception_ptr &ErrorValue)
            {
                if (ErrorValue && !*Owner.Failure)
                    *Owner.Failure = ErrorValue;
                (void)Owner.Done->try_send(boost::system::error_code{}, true);
            });
        return Owner;
    }

    /** @brief 关闭 VLESS UDP 回环上游并等待其协程结束。 */
    auto StopVlessUdpEcho(VlessUdpEchoOwner &Owner)
        -> Net::awaitable<void>
    {
        boost::system::error_code ErrorCode;
        Owner.Socket->close(ErrorCode);
        (void)co_await Owner.Done->async_receive(Net::use_awaitable);
        if (*Owner.Failure)
        {
            std::rethrow_exception(*Owner.Failure);
        }
    }

    /**
     * @brief 等待 echo 协程及 listener 的 Shutdown 调用结束。
     * @param Echo 借用的 echo 状态，须存活至等待结束。
     * @param Listener 借用的 listener，须存活至等待结束。
     * @param[in,out] FirstFailure 保存已有或首次捕获的异常。
     * @return 等待两项清理尝试；存在已记录异常时重新抛出。
     */
    auto FinishVlessUdpFlow(
        VlessUdpEchoOwner &Echo, Runtime::TcpListen &Listener,
        std::exception_ptr &FirstFailure)
        -> Net::awaitable<void>
    {
        try
        {
            co_await StopVlessUdpEcho(Echo);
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
            co_await Listener.Shutdown();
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

    /** @brief 启动 VLESS UDP 测试 listener，并统一处理启动结果。 */
    auto StartVlessUdpListener(Runtime::TcpListen &Listener)
        -> Net::awaitable<bool>
    {
        const auto Result = co_await Listener.Start(
            Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        EXPECT_EQ(Result, Fault::Code::Success);
        co_return Result == Fault::Code::Success;
    }

    /**
     * @brief 通过 VLESS UDP listener 建立承载连接。
     * @param Ioc 借用的事件循环，须存活至拨号结束。
     * @param Listener 借用的 listener，须存活至拨号结束。
     * @return 等待拨号完成；成功交付共享连接，失败交付原始错误。
     */
    auto DialVlessUdpListener(
        Net::io_context &Ioc, Runtime::TcpListen &Listener)
        -> Net::awaitable<std::expected<SharedIoCarrier, Fault::Failure>>
    {
        Network::Dialer::Dialer Dialer(Ioc.get_executor());
        auto Dialed = co_await Dialer.Connect(
            {*Prism::Network::ParseHost("127.0.0.1"), Listener.LocalEndpoint().port()});
        if (!Dialed)
        {
            co_return std::unexpected(Dialed.error());
        }
        SharedIoCarrier Connection =
            std::make_shared<Prism::Transport::Reliable>(std::move(*Dialed));
        co_return Connection;
    }

    /** @brief 关闭 VLESS UDP client connection，并保存首个关闭异常。 */
    auto CloseVlessUdpConnection(
        Vless::SharedDgram &Proxy,
        std::exception_ptr &FirstFailure)
        -> void
    {
        try
        {
            if (Proxy)
            {
                Proxy->Close();
            }
        }
        catch (...)
        {
            if (!FirstFailure)
            {
                FirstFailure = std::current_exception();
            }
        }
    }

    /** @brief 导入共享测试工具和流量记录器别名。 */
    using Prism::Testing::MakeUuid;
    using Prism::Testing::RunCoro;
    using TrafficRecorder = Prism::Testing::TrafficRecorder;

    /** @brief 生成固定测试 UUID（Vless::UuidLen == 16）。 */
    inline auto TestUuid()
        -> std::array<std::uint8_t, Vless::UuidLen>
    {
        return MakeUuid();
    }


    /** @brief 构造启用 UDP 数据面的 VLESS 服务端接入工厂。 */
    auto MakeAcceptVlessUdp(Prism::Contract::DatagramServices Datagrams,
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState,
        Net::any_io_executor Executor)
        -> std::shared_ptr<Prism::Contract::StrmFact>
    {
        Vless::ServerConfig Configuration;
        Configuration.uuid = TestUuid();
        Configuration.EnableUdp = true;
        return Prism::Testing::MakeVlessIngress(std::move(Configuration),
            Prism::Testing::ProtocolIngressResources{
                std::move(Datagrams), std::move(UseState), std::move(Executor)},
            Prism::Vless::IngressRoute{});
    }

    /** @brief 构造 VLESS UDP 数据面服务及其回环地址解析器。 */
    auto MakeDatagramServices(std::uint16_t EchoPort, std::chrono::milliseconds IdleTimeout)
        -> Prism::Contract::DatagramServices
    {
        Prism::Contract::DatagramServices Services;
        Services.IdleTimeout = IdleTimeout;
        Services.Resolve = [EchoPort](Prism::Network::Target)
            -> Net::awaitable<std::expected<Udp::endpoint, Prism::Fault::Failure>>
        { co_return Udp::endpoint(Net::ip::address_v4::loopback(), EchoPort); };
        return Services;
    }

    /** @brief 创建使用测试回显端、空闲期限和流量观察的 UDP 会话。 */
    struct VlessUdpSessionFactory final
    {
        std::uint16_t EchoPort;
        std::chrono::milliseconds IdleTimeout;
        std::shared_ptr<TrafficRecorder> Recorder;

        auto operator()(Runtime::SessionAdmission Admission) const
            -> Runtime::SessionAdmissionResult
        {
            auto Inbound = std::move(Admission.Inbound);
            Runtime::SessionOptions Options;
            Options.Services->Bytes = std::make_shared<Prism::Memory::BytePool>(
                Prism::Memory::BytePoolOptions{.BlockCount = 8});
            auto Services = MakeDatagramServices(EchoPort, IdleTimeout);
            Services.Traffic = Recorder;
            auto UseState = Prism::Testing::MakeProtocolIngressUseState();
            Options.Services->GenerationUseState = UseState;
            Options.Services->AcceptProtocol = MakeAcceptVlessUdp(
                std::move(Services), UseState, Inbound->Executor());
            return Runtime::SessionAdmissionResult{
                std::make_shared<Runtime::Session>(std::move(Options))};
        }
    };

    /**
     * @brief 观察流读取是否在看门狗到期前结束或出错。
     * @param Proxy 借用的非空连接引用，须存活至等待结束。
     * @return 读取先完成且字节数为零或有错误时返回 true，否则返回 false。
     */
    auto WaitForStreamRejection(const Vless::SharedDgram &Proxy)
        -> Net::awaitable<bool>
    {
        std::array<std::byte, 64> Buffer{};
        Net::steady_timer Watchdog(Proxy->Executor());
        Watchdog.expires_after(std::chrono::seconds(2));
        bool TimedOut = false;
        Watchdog.async_wait([&Proxy, &TimedOut](const boost::system::error_code &Error)
        {
            if (Error) return;
            TimedOut = true;
            const auto Closed = Proxy->Close();
            (void)Closed;
        });
        const auto Read = co_await Proxy->ReadSome(std::span(Buffer));
        Watchdog.cancel();
        co_return !TimedOut && (Read.Bytes == 0U || Read.Failure.Failed());
    }


    /** @brief 组织 UDP 回显场景；自身和借用对象须保持至协程结束。 */
    struct VlessUdpEchoScenario final
    {
        Net::io_context &Ioc;
        Runtime::TcpListen &Listener;
        VlessUdpEchoOwner &Echo;
        std::uint16_t EchoPort;
        const std::vector<std::uint8_t> &Payload;
        bool &HandshakeOk;
    };

    /** @brief 组织 UDP 数据包交换；借用对象须保持至协程结束。 */
    struct VlessUdpPacketExchange final
    {
        Runtime::TcpListen &Listener;
        Vless::SharedDgram Proxy;
        const std::vector<std::uint8_t> &Payload;
    };

    auto RunVlessUdpPacketExchange(VlessUdpPacketExchange Flow)
        -> Net::awaitable<void>
    {
        const auto Sent = co_await Flow.Proxy->AsyncSendDatagram(
            std::span<const std::uint8_t>(Flow.Payload));
        EXPECT_TRUE(Sent.Succeeded());
        if (!Sent.Succeeded())
        {
            Flow.Proxy->Close();
            co_return;
        }
        std::vector<std::uint8_t> Reply;
        const auto Received = co_await Flow.Proxy->AsyncReceiveDatagram(Reply);
        EXPECT_TRUE(Received.Succeeded());
        if (!Received.Succeeded())
        {
            Flow.Proxy->Close();
            co_return;
        }
        EXPECT_EQ(Reply, Flow.Payload);
        Flow.Proxy->Close();
    }

    auto RunVlessUdpEchoScenario(VlessUdpEchoScenario &Scenario)
        -> Net::awaitable<void>
    {
        std::exception_ptr FirstFailure;
        Vless::SharedDgram Proxy;
        try
        {
            if (co_await StartVlessUdpListener(Scenario.Listener))
            {
                auto Raw = co_await DialVlessUdpListener(
                    Scenario.Ioc, Scenario.Listener);
                if (Raw)
                {
                    Vless::ClientConfig ClientConfig;
                    ClientConfig.uuid = TestUuid();
                    auto ConnectResult = co_await Vless::ConnectPacket(
                        std::move(*Raw), ClientConfig,
                        Vless::Address{Vless::AddressType::Ipv4, "127.0.0.1", Scenario.EchoPort});
                    Scenario.HandshakeOk = static_cast<bool>(ConnectResult) &&
                                           static_cast<bool>(*ConnectResult);
                    if (ConnectResult)
                    {
                        EXPECT_TRUE(*ConnectResult);
                        if (*ConnectResult)
                        {
                            Proxy = std::move(*ConnectResult);
                        }
                        else
                        {
                            ADD_FAILURE() << "VLESS factory returned an empty successful owner";
                        }
                    }
                    else
                    {
                        ADD_FAILURE() << "VLESS UDP handshake failed: "
                            << Prism::Fault::Describe(ConnectResult.error().Code)
                            << " Native=" << ConnectResult.error().Native.category().name()
                            << ":" << ConnectResult.error().Native.value();
                    }
                    if (Proxy)
                    {
                        co_await RunVlessUdpPacketExchange(VlessUdpPacketExchange{
                            Scenario.Listener, Proxy, Scenario.Payload});
                    }
                }
            }
        }
        catch (...)
        {
            FirstFailure = std::current_exception();
        }
        CloseVlessUdpConnection(Proxy, FirstFailure);
        co_await FinishVlessUdpFlow(Scenario.Echo, Scenario.Listener, FirstFailure);
    }
    /** @brief 组织控制流关闭场景；借用对象须保持至协程结束。 */
    struct VlessUdpStreamCloseFlow final
    {
        Net::io_context &Ioc;
        Runtime::TcpListen &Listener;
        VlessUdpEchoOwner &Echo;
        std::uint16_t EchoPort;
        bool &Closed;
        bool SendEof;
    };

    /** @brief 组织 UDP 连续发送场景；借用对象须保持至协程结束。 */
    struct VlessUdpBurstFlow final
    {
        Net::io_context &Ioc;
        Runtime::TcpListen &Listener;
        VlessUdpEchoOwner &Echo;
        std::uint16_t EchoPort;
        std::exception_ptr &FirstFailure;
        bool &Completed;
    };

    /** @brief 不等待请求对应回包地连续发送 VLESS 数据报并验证多回包与来源过滤。 */
    auto RunVlessUdpBurstFlow(VlessUdpBurstFlow Flow)
        -> Net::awaitable<void>
    {
        Flow.Completed = co_await StartVlessUdpListener(Flow.Listener);
        Vless::SharedDgram Proxy;
        if (Flow.Completed)
        {
            auto Raw = co_await DialVlessUdpListener(
                Flow.Ioc, Flow.Listener);
            Flow.Completed = bool(Raw);
            if (Flow.Completed)
            {
                Vless::ClientConfig Config;
                Config.uuid = TestUuid();
                auto Connection = co_await Vless::ConnectPacket(
                    std::move(*Raw), Config,
                    Vless::Address{Vless::AddressType::Ipv4, "127.0.0.1", Flow.EchoPort});
                Flow.Completed = static_cast<bool>(Connection) &&
                                 static_cast<bool>(*Connection);
                if (Connection)
                {
                    EXPECT_TRUE(*Connection);
                    if (*Connection)
                    {
                        Proxy = std::move(*Connection);
                    }
                    else
                    {
                        ADD_FAILURE() << "VLESS factory returned an empty successful owner";
                    }
                }
                else
                {
                    ADD_FAILURE() << "VLESS UDP burst handshake failed: "
                        << Prism::Fault::Describe(Connection.error().Code)
                        << " Native=" << Connection.error().Native.category().name()
                        << ":" << Connection.error().Native.value();
                }
            }
        }

        const std::array<std::vector<std::uint8_t>, 3> Inputs{{{0x11}, {}, {0x22, 0x23}}};
        if (Flow.Completed)
        {
            for (const auto& Input : Inputs)
            {
                const auto Sent = co_await Proxy->AsyncSendDatagram(
                    std::span<const std::uint8_t>(Input));
                if (!Sent.Succeeded())
                {
                    Flow.Completed = false;
                    break;
                }
            }
        }

        std::vector<std::vector<std::uint8_t>> Received;
        if (Flow.Completed)
        {
            for (std::size_t Index = 0; Index < 3U; ++Index)
            {
                std::vector<std::uint8_t> Payload;
                Net::steady_timer Watchdog(Proxy->Executor());
                Watchdog.expires_after(std::chrono::seconds(2));
                bool TimedOut = false;
                Watchdog.async_wait([&Proxy, &TimedOut](const boost::system::error_code &Error)
                {
                    if (Error) return;
                    TimedOut = true;
                    const auto Closed = Proxy->Close();
                    (void)Closed;
                });
                const auto ReceivedResult = co_await Proxy->AsyncReceiveDatagram(Payload);
                Watchdog.cancel();
                if (TimedOut || !ReceivedResult.Succeeded())
                {
                    Flow.Completed = false;
                    break;
                }
                Received.push_back(std::move(Payload));
            }
        }
        const std::vector<std::vector<std::uint8_t>> Expected{{}, {}, {0x22, 0x23}};
        if (Flow.Completed) Flow.Completed = Received == Expected;

        if (Flow.Completed)
        {
            std::vector<std::uint8_t> Unexpected;
            Net::steady_timer ExtraReplyWatchdog(Proxy->Executor());
            ExtraReplyWatchdog.expires_after(std::chrono::milliseconds(100));
            bool TimedOut = false;
            ExtraReplyWatchdog.async_wait([&Proxy, &TimedOut](const boost::system::error_code &Error)
            {
                if (Error) return;
                TimedOut = true;
                const auto Closed = Proxy->Close();
                (void)Closed;
            });
            const auto Extra = co_await Proxy->AsyncReceiveDatagram(Unexpected);
            ExtraReplyWatchdog.cancel();
            Flow.Completed = TimedOut && !Extra.Succeeded();
        }

        CloseVlessUdpConnection(Proxy, Flow.FirstFailure);
        co_await FinishVlessUdpFlow(Flow.Echo, Flow.Listener, Flow.FirstFailure);
    }

    /** @brief 驱动流式 UDP 命令的拒绝/EOF 收口场景。 */
    auto RunVlessUdpStreamCloseFlow(VlessUdpStreamCloseFlow Flow)
        -> Net::awaitable<void>
    {
        std::exception_ptr FirstFailure;
        Vless::SharedDgram Proxy;
        try
        {
            if (co_await StartVlessUdpListener(Flow.Listener))
            {
                auto Raw = co_await DialVlessUdpListener(
                    Flow.Ioc, Flow.Listener);
                if (Raw)
                {
                    Vless::ClientConfig ClientConfig;
                    ClientConfig.uuid = TestUuid();
                    auto ConnectResult = co_await Vless::ConnectPacket(
                        std::move(*Raw), ClientConfig,
                        Vless::Address{Vless::AddressType::Ipv4, "127.0.0.1", Flow.EchoPort});
                    if (!ConnectResult)
                    {
                        ADD_FAILURE() << "VLESS UDP stream-close handshake failed: "
                            << Prism::Fault::Describe(ConnectResult.error().Code)
                            << " Native=" << ConnectResult.error().Native.category().name()
                            << ":" << ConnectResult.error().Native.value();
                    }
                    else if (!*ConnectResult)
                    {
                        ADD_FAILURE() << "VLESS factory returned an empty successful owner";
                    }
                    else
                    {
                        Proxy = std::move(*ConnectResult);
                    }
                    if (Proxy)
                    {
                        if (Flow.SendEof)
                        {
                            const auto Shutdown = co_await Proxy->WriteShutdown();
                            if (!Shutdown)
                            {
                                ADD_FAILURE() << "VLESS UDP stream half-close failed: "
                                    << Prism::Fault::Describe(Shutdown.error().Code)
                                    << " Native=" << Shutdown.error().Native.category().name()
                                    << ':' << Shutdown.error().Native.value();
                            }
                        }
                        Flow.Closed = co_await WaitForStreamRejection(Proxy);
                    }
                }
            }
        }
        catch (...)
        {
            FirstFailure = std::current_exception();
        }
        CloseVlessUdpConnection(Proxy, FirstFailure);
        co_await FinishVlessUdpFlow(Flow.Echo, Flow.Listener, FirstFailure);
    }

    TEST(TcpListener, VlessUdpConnectEcho)
    {
        const std::vector<std::uint8_t> Payload{'v', 'l', 'e', 's', 's'};
        Net::io_context Io;
        auto Echo = StartVlessUdpEcho(Io);
        ASSERT_FALSE(Echo.OpenError);
        const auto EchoPort = Echo.Socket->local_endpoint().port();
        auto UpstreamFailure = Echo.Failure;

        auto Recorder = std::make_shared<Prism::Testing::TrafficRecorder>();
        Runtime::TcpListen Listener(
            Runtime::TcpListen::Options{
            .Executor = Io.get_executor(),
            .Factory = VlessUdpSessionFactory{EchoPort, std::chrono::seconds(5), Recorder},
            .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(
                Prism::GenerationId{7})});

        bool HandshakeOk = false;
        VlessUdpEchoScenario Scenario{
            Io, Listener, Echo, EchoPort, Payload, HandshakeOk};
        RunCoro(Io, RunVlessUdpEchoScenario(Scenario));

        EXPECT_TRUE(HandshakeOk);
        EXPECT_FALSE(*UpstreamFailure);
        EXPECT_EQ(Recorder->Up, Payload.size());
        EXPECT_EQ(Recorder->Down, Payload.size());
        EXPECT_EQ(Recorder->ByteCalls, 2);
        EXPECT_EQ(Recorder->Calls, 1);
    }

    TEST(TcpListener, VlessUdpBurstKeepsSendingAcrossSilenceAndAcceptsEmptyMultiReply)
    {
        Net::io_context Io;
        auto Echo = StartVlessUdpBurstEcho(Io);
        EXPECT_FALSE(Echo.OpenError);
        const auto EchoPort = Echo.Socket->local_endpoint().port();
        auto UpstreamFailure = Echo.Failure;
        auto Recorder = std::make_shared<Prism::Testing::TrafficRecorder>();
        Runtime::TcpListen Listener(Runtime::TcpListen::Options{
            .Executor = Io.get_executor(),
            .Factory = VlessUdpSessionFactory{EchoPort, std::chrono::seconds(2), Recorder},
            .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(
                Prism::GenerationId{8})});
        bool Completed = false;
        std::exception_ptr FirstFailure;
        RunCoro(Io, RunVlessUdpBurstFlow(
            VlessUdpBurstFlow{Io, Listener, Echo, EchoPort, FirstFailure, Completed}));

        EXPECT_TRUE(Completed);
        EXPECT_FALSE(*UpstreamFailure);
        EXPECT_EQ(Recorder->Up, 3U);
        EXPECT_EQ(Recorder->Down, 2U);
    }

    TEST(TcpListener, VlessUdpConnectIdleTimeout)
    {
        Net::io_context Io;
        auto Echo = StartVlessUdpEcho(Io);
        ASSERT_FALSE(Echo.OpenError);
        const auto EchoPort = Echo.Socket->local_endpoint().port();
        auto UpstreamFailure = Echo.Failure;

        Runtime::TcpListen Listener(
            Runtime::TcpListen::Options{
            .Executor = Io.get_executor(),
            .Factory = VlessUdpSessionFactory{EchoPort, std::chrono::milliseconds(120), {}},
            .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(
                Prism::GenerationId{9})});

        bool Closed = false;
        RunCoro(Io, RunVlessUdpStreamCloseFlow(
            VlessUdpStreamCloseFlow{Io, Listener, Echo, EchoPort, Closed, false}));

        EXPECT_TRUE(Closed);
        EXPECT_FALSE(*UpstreamFailure);
    }

    TEST(TcpListener, VlessUdpConnectStreamEofTerminates)
    {
        Net::io_context Io;
        auto Echo = StartVlessUdpEcho(Io);
        ASSERT_FALSE(Echo.OpenError);
        const auto EchoPort = Echo.Socket->local_endpoint().port();
        auto UpstreamFailure = Echo.Failure;

        Runtime::TcpListen Listener(
            Runtime::TcpListen::Options{
            .Executor = Io.get_executor(),
            .Factory = VlessUdpSessionFactory{EchoPort, std::chrono::seconds(5), {}},
            .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(
                Prism::GenerationId{10})});

        bool StreamClosed = false;
        RunCoro(Io, RunVlessUdpStreamCloseFlow(
            VlessUdpStreamCloseFlow{Io, Listener, Echo, EchoPort, StreamClosed, true}));

        EXPECT_TRUE(StreamClosed);
        EXPECT_FALSE(*UpstreamFailure);
    }

} // namespace
