/**
 * @file UdpE2ETest.cpp
 * @brief Trojan UDP 接入和数据报中继测试。
 * @details 覆盖往返、空闲与控制连接关闭。
 */

#include <Prism/Net/Services/DialEgress.hpp>
#include <gtest/gtest.h>
#include <Prism/Contract/Services/Datagram.hpp>
#include <TestSupport/Prism/Protocol/Ingress.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Protocols/Anytls/Ingress.hpp>
#include <Prism/Protocols/Vless/Ingress.hpp>
#include <Prism/Protocols/Trojan/IngressFac.hpp>
#include <Prism/Protocols/Vmess/IngressFac.hpp>
#include <Prism/Runtime/TcpListen.hpp>
#include <Prism/Runtime/Session/SessReg.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Protocols/Trojan/Dgram.hpp>
#include <Prism/Protocols/Trojan/Trojan.hpp>
#include <TestSupport/Fixtures/RunHelp.hpp>
#include <Test/Prism/Runtime/Session/AdmitHelp.hpp>

namespace
{

    namespace Net = boost::asio;
    namespace Runtime = Prism::Runtime;
    namespace Network = Prism::Network;
    namespace Fault = Prism::Fault;
    using Prism::Error;
    using Prism::SharedIoCarrier;
    using Udp = Net::ip::udp;
    using udp = Udp;
    using Tcp = Net::ip::tcp;

    using UdpEchoDone = Net::experimental::channel<void(boost::system::error_code, bool)>;

    /** @brief 持有 UDP 回显套接字、完成信号及打开或运行错误。 */
    struct TrojanUdpEchoOwner final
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
    auto RunTrojanUdpEchoServer(const TrojanUdpEchoOwner &Owner)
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

    auto StartTrojanUdpEcho(Net::io_context &Io)
        -> TrojanUdpEchoOwner
    {
        TrojanUdpEchoOwner Owner;
        Owner.Socket = std::make_shared<Udp::socket>(Io.get_executor());
        Owner.Socket->open(Udp::v4(), Owner.OpenError);
        Owner.Socket->bind(
            Udp::endpoint(Net::ip::make_address("127.0.0.1"), 0),
            Owner.OpenError);
        Owner.Done = std::make_shared<UdpEchoDone>(Io.get_executor(), 1);
        Owner.Failure = std::make_shared<std::exception_ptr>();
        Net::co_spawn(
            Io.get_executor(), RunTrojanUdpEchoServer(Owner),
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

    auto StopTrojanUdpEcho(TrojanUdpEchoOwner &Owner)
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
    auto FinishTrojanUdpFlow(
        TrojanUdpEchoOwner &Echo, Runtime::TcpListen &Listener,
        std::exception_ptr &FirstFailure)
        -> Net::awaitable<void>
    {
        try
        {
            co_await StopTrojanUdpEcho(Echo);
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

    // 公共样板（RunCoro/echo 上游见 <TestSupport/Fixtures/RunHelp.hpp>）
    using Prism::Testing::RunCoro;

    /// Trojan 纵向测试共享状态
    /** @brief 保存 Trojan UDP 会话拨号使用的回显端口。 */
    struct trojan_udp_state
    {
        std::uint16_t EchoPort{0};
    };

    auto MakeDatagramServices(const std::shared_ptr<trojan_udp_state>& State,
                              std::chrono::milliseconds IdleTimeout)
        -> Prism::Contract::DatagramServices
    {
        Prism::Contract::DatagramServices Services;
        Services.IdleTimeout = IdleTimeout;
        Services.Resolve = [Port = State->EchoPort](Prism::Network::Target)
            -> Net::awaitable<std::expected<Udp::endpoint, Prism::Fault::Failure>>
        { co_return Udp::endpoint(Net::ip::address_v4::loopback(), Port); };
        return Services;
    }

    /** @brief 借用事件循环和监听器，提供会话计数等待条件。 */
    struct SessionCountWait final
    {
        Net::io_context &Ioc;
        Runtime::TcpListen &Listener;
        std::size_t Expected;
    };

    /**
     * @brief 等待 listener registry 的数量达到指定值。
     * @param Wait 借用事件循环和 listener，须存活至等待结束。
     * @return 观察到指定数量时返回 true，期限结束仍不匹配时返回 false。
     */
    auto WaitForSessionCount(SessionCountWait Wait)
        -> Net::awaitable<bool>
    {
        const auto Deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        Net::steady_timer Timer(Wait.Ioc.get_executor());
        while (std::chrono::steady_clock::now() < Deadline)
        {
            if (Wait.Listener.Registry().Size() == Wait.Expected)
            {
                co_return true;
            }
            Timer.expires_after(std::chrono::milliseconds(5));
            co_await Timer.async_wait(Net::use_awaitable);
        }
        co_return Wait.Listener.Registry().Size() == Wait.Expected;
    }

    /** @brief 发送并验证真实 Trojan UDP echo，确保后续生命周期检查针对已运行会话。 */
    auto ExchangeTrojanUdpProbe(Prism::Trojan::SharedDgram Dgram, std::string Probe)
        -> Net::awaitable<bool>
    {
        const auto SendResult = co_await Dgram->AsyncSendTo(
            Prism::Trojan::Address{Prism::Trojan::AddressType::Domain, "example.com", 443},
            std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t *>(Probe.data()), Probe.size()));
        if (SendResult.Failure.Failed())
        {
            ADD_FAILURE() << "Trojan UDP probe send failed: "
                          << static_cast<int>(SendResult.Failure.Code);
            co_return false;
        }

        Prism::Trojan::Address Source;
        std::vector<std::uint8_t> Received;
        Net::steady_timer Watchdog(Dgram->Executor());
        Watchdog.expires_after(std::chrono::seconds(2));
        using Net::experimental::awaitable_operators::operator||;
        auto Outcome = co_await (Dgram->AsyncReceiveFrom(Source, Received) ||
                                 Watchdog.async_wait(Net::use_awaitable));
        if (Outcome.index() == 1U)
        {
            ADD_FAILURE() << "Trojan UDP probe echo timed out";
            co_return false;
        }
        const auto ReceiveResult = std::get<0>(std::move(Outcome));
        if (ReceiveResult.Failure.Failed())
        {
            ADD_FAILURE() << "Trojan UDP probe receive failed: "
                          << static_cast<int>(ReceiveResult.Failure.Code);
            co_return false;
        }
        const auto ReceivedText = std::string(Received.begin(), Received.end());
        EXPECT_EQ(ReceivedText, Probe);
        co_return ReceivedText == Probe;
    }

    /** @brief 创建使用测试回显端和空闲期限的 Trojan UDP 会话。 */
    struct TrojanUdpSessionFactory final
    {
        std::shared_ptr<trojan_udp_state> State;
        std::chrono::milliseconds IdleTimeout;

        auto operator()(Runtime::SessionAdmission Admission) const
            -> Runtime::SessionAdmissionResult
        {
            Runtime::SessionOptions Options;
            Options.Services->Bytes = std::make_shared<Prism::Memory::BytePool>(
                Prism::Memory::BytePoolOptions{.BlockCount = 8});
            auto Inbound = std::move(Admission.Inbound);
            Options.SourceIp = std::move(Admission.SourceIp);
            Prism::Trojan::ServerConfig Configuration;
            Configuration.Password = "Secret";
            Configuration.EnableUdp = true;
            auto Datagrams = MakeDatagramServices(State, IdleTimeout);
            auto UseState = Prism::Testing::MakeProtocolIngressUseState();
            Options.Services->GenerationUseState = UseState;
            Options.Services->AcceptProtocol = Prism::Testing::MakeTrojanIngress(
                std::move(Configuration), Prism::Testing::ProtocolIngressResources{
                    std::move(Datagrams), UseState, Inbound->Executor()}, Prism::Trojan::IngressRoute{});
            return Runtime::SessionAdmissionResult{
                std::make_shared<Runtime::Session>(std::move(Options))};
        }
    };

    /** @brief 组织 UDP 回显场景；借用对象须保持至协程结束。 */
    struct TrojanUdpEchoFlow final
    {
        Net::io_context &Ioc;
        Runtime::TcpListen &Listener;
        TrojanUdpEchoOwner &EchoOwner;
        bool &Ok;
        std::string &Echo;
    };

    /** @brief 驱动 Trojan UDP 包往返并等待真实数据面收口。 */
    auto RunTrojanUdpEchoFlow(TrojanUdpEchoFlow Flow)
        -> Net::awaitable<void>
    {
        std::exception_ptr FirstFailure;
        Prism::Trojan::SharedDgram Dgram;
        try
        {
            const auto StartResult = co_await Flow.Listener.Start(
                Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
            EXPECT_EQ(StartResult, Fault::Code::Success);
            if (StartResult == Fault::Code::Success)
            {
                const auto ListenPort = Flow.Listener.LocalEndpoint().port();
                Network::DialEgress Dialer({Flow.Ioc.get_executor(), {}, std::chrono::seconds(10)});
                auto Raw = co_await Dialer.Connect(
                    {*Prism::Network::ParseHost("127.0.0.1"), ListenPort});
                if (Raw && *Raw)
                {
                    auto ConnectResult = co_await Prism::Trojan::ConnectPacket(
                        std::move(*Raw), Prism::Trojan::ClientConfig{"Secret"},
                        Prism::Trojan::Address{Prism::Trojan::AddressType::Domain,
                                                 "example.com", 443});
                    if (ConnectResult) EXPECT_TRUE(*ConnectResult);
                    if (ConnectResult)
                    {
                        if (*ConnectResult)
                        {
                            Dgram = std::move(*ConnectResult);
                        }
                        else
                        {
                            ADD_FAILURE() << "Trojan factory returned an empty successful owner";
                        }
                    }
                    else
                    {
                        ADD_FAILURE() << "Trojan UDP handshake failed: "
                                      << static_cast<int>(ConnectResult.error().Code);
                    }
                    if (Dgram)
                    {
                        const std::string Payload = "trojan udp payload";
                        const auto SendResult = co_await Dgram->AsyncSendTo(
                            Prism::Trojan::Address{Prism::Trojan::AddressType::Domain,
                                                     "example.com", 443},
                            std::span<const std::uint8_t>(
                                reinterpret_cast<const std::uint8_t *>(Payload.data()),
                                Payload.size()));
                        EXPECT_TRUE(SendResult.Failure.Succeeded());
                        Prism::Trojan::Address Source;
                        std::vector<std::uint8_t> Received;
                        Net::steady_timer Watchdog(Dgram->Executor());
                        Watchdog.expires_after(std::chrono::seconds(2));
                        using Net::experimental::awaitable_operators::operator||;
                        auto Result = co_await (Dgram->AsyncReceiveFrom(Source, Received) ||
                                                Watchdog.async_wait(Net::use_awaitable));
                        bool ReceiveSucceeded = false;
                        if (Result.index() != 1)
                        {
                            ReceiveSucceeded =
                                std::get<0>(std::move(Result)).Failure.Succeeded();
                        }
                        if (ReceiveSucceeded)
                        {
                            Flow.Echo.assign(
                                reinterpret_cast<const char *>(Received.data()), Received.size());
                            Flow.Ok = Flow.Echo == Payload;
                        }
                    }
                }
            }
        }
        catch (...)
        {
            FirstFailure = std::current_exception();
        }
        try
        {
            if (Dgram)
            {
                Dgram->Close();
            }
        }
        catch (...)
        {
            if (!FirstFailure)
            {
                FirstFailure = std::current_exception();
            }
        }
        co_await FinishTrojanUdpFlow(Flow.EchoOwner, Flow.Listener, FirstFailure);
    }

    /** @brief 组织 UDP 空闲关闭场景；借用对象须保持至协程结束。 */
    struct TrojanUdpIdleFlow final
    {
        Net::io_context &Ioc;
        Runtime::TcpListen &Listener;
        TrojanUdpEchoOwner &Echo;
        bool &Closed;
    };

    /** @brief 完成一次 UDP 往返后观察空闲会话是否从 registry 移除。 */
    auto RunTrojanUdpIdleFlow(TrojanUdpIdleFlow Flow)
        -> Net::awaitable<void>
    {
        std::exception_ptr FirstFailure;
        Prism::Trojan::SharedDgram Dgram;
        try
        {
            const auto StartResult = co_await Flow.Listener.Start(
                Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
            EXPECT_EQ(StartResult, Fault::Code::Success);
            if (StartResult == Fault::Code::Success)
            {
                const auto ListenPort = Flow.Listener.LocalEndpoint().port();
                Network::DialEgress Dialer({Flow.Ioc.get_executor(), {}, std::chrono::seconds(10)});
                auto Raw = co_await Dialer.Connect(
                    {*Prism::Network::ParseHost("127.0.0.1"), ListenPort});
                if (Raw && *Raw)
                {
                    auto ConnectResult = co_await Prism::Trojan::ConnectPacket(
                        std::move(*Raw), Prism::Trojan::ClientConfig{"Secret"},
                        Prism::Trojan::Address{Prism::Trojan::AddressType::Domain,
                                                 "example.com", 443});
                    if (ConnectResult) EXPECT_TRUE(*ConnectResult);
                    if (ConnectResult)
                    {
                        if (*ConnectResult)
                        {
                            Dgram = std::move(*ConnectResult);
                        }
                        else
                        {
                            ADD_FAILURE() << "Trojan factory returned an empty successful owner";
                        }
                    }
                    else
                    {
                        ADD_FAILURE() << "Trojan UDP handshake failed: "
                                      << static_cast<int>(ConnectResult.error().Code);
                    }
                    if (Dgram)
                    {
                        const auto ProbeSucceeded = co_await ExchangeTrojanUdpProbe(
                            Dgram, "Trojan idle timeout probe");
                        if (ProbeSucceeded)
                        {
                            const auto ActiveSessions = Flow.Listener.Registry().Size();
                            EXPECT_EQ(ActiveSessions, 1U)
                                << "echo completed without an active listener session";
                            if (ActiveSessions == 1U)
                            {
                                Flow.Closed = co_await WaitForSessionCount(
                                    SessionCountWait{Flow.Ioc, Flow.Listener, 0U});
                            }
                        }
                    }
                }
            }
        }
        catch (...)
        {
            FirstFailure = std::current_exception();
        }
        try
        {
            if (Dgram)
            {
                Dgram->Close();
            }
        }
        catch (...)
        {
            if (!FirstFailure)
            {
                FirstFailure = std::current_exception();
            }
        }
        co_await FinishTrojanUdpFlow(Flow.Echo, Flow.Listener, FirstFailure);
    }

    /** @brief 组织 TCP 控制连接关闭场景；借用对象须保持至协程结束。 */
    struct TrojanUdpTcpCloseFlow final
    {
        Net::io_context &Ioc;
        Runtime::TcpListen &Listener;
        TrojanUdpEchoOwner &Echo;
        bool &Closed;
    };

    /** @brief 完成一次 UDP 往返后关闭连接，观察会话是否从 registry 移除。 */
    auto RunTrojanUdpTcpCloseFlow(TrojanUdpTcpCloseFlow Flow)
        -> Net::awaitable<void>
    {
        std::exception_ptr FirstFailure;
        Prism::Trojan::SharedDgram Dgram;
        try
        {
            const auto StartResult = co_await Flow.Listener.Start(
                Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
            EXPECT_EQ(StartResult, Fault::Code::Success);
            if (StartResult == Fault::Code::Success)
            {
                const auto ListenPort = Flow.Listener.LocalEndpoint().port();
                Network::DialEgress Dialer({Flow.Ioc.get_executor(), {}, std::chrono::seconds(10)});
                auto Raw = co_await Dialer.Connect(
                    {*Prism::Network::ParseHost("127.0.0.1"), ListenPort});
                if (Raw && *Raw)
                {
                    auto ConnectResult = co_await Prism::Trojan::ConnectPacket(
                        std::move(*Raw), Prism::Trojan::ClientConfig{"Secret"},
                        Prism::Trojan::Address{Prism::Trojan::AddressType::Domain,
                                                 "example.com", 443});
                    if (ConnectResult) EXPECT_TRUE(*ConnectResult);
                    if (ConnectResult)
                    {
                        if (*ConnectResult)
                        {
                            Dgram = std::move(*ConnectResult);
                        }
                        else
                        {
                            ADD_FAILURE() << "Trojan factory returned an empty successful owner";
                        }
                    }
                    else
                    {
                        ADD_FAILURE() << "Trojan UDP handshake failed: "
                                      << static_cast<int>(ConnectResult.error().Code);
                    }
                    if (Dgram)
                    {
                        const auto ProbeSucceeded = co_await ExchangeTrojanUdpProbe(
                            Dgram, "Tcp-Close Probe");
                        if (ProbeSucceeded)
                        {
                            const auto ActiveSessions = Flow.Listener.Registry().Size();
                            EXPECT_EQ(ActiveSessions, 1U)
                                << "echo completed without an active listener session";
                            if (ActiveSessions == 1U)
                            {
                                Dgram->Close();
                                Flow.Closed = co_await WaitForSessionCount(
                                    SessionCountWait{Flow.Ioc, Flow.Listener, 0U});
                            }
                        }
                    }
                }
            }
        }
        catch (...)
        {
            FirstFailure = std::current_exception();
        }
        try
        {
            if (Dgram)
            {
                Dgram->Close();
            }
        }
        catch (...)
        {
            if (!FirstFailure)
            {
                FirstFailure = std::current_exception();
            }
        }
        co_await FinishTrojanUdpFlow(Flow.Echo, Flow.Listener, FirstFailure);
    }

    TEST(TcpListener, TrojanUdpAssociateEcho)
    {
        Net::io_context IoContext;
        auto EchoOwner = StartTrojanUdpEcho(IoContext);
        ASSERT_FALSE(EchoOwner.OpenError);
        const auto EchoPort = EchoOwner.Socket->local_endpoint().port();
        auto EchoEndpointPointer = EchoOwner.Failure;

        auto State = std::make_shared<trojan_udp_state>(
            trojan_udp_state{EchoPort});

        Runtime::TcpListen Listener(
            Runtime::TcpListen::Options{
            .Executor = IoContext.get_executor(),
            .Factory = TrojanUdpSessionFactory{State, std::chrono::seconds(5)},
            .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(
                Prism::GenerationId{1})});

        bool Ok = false;
        std::string EchoPayload;
        RunCoro(IoContext, RunTrojanUdpEchoFlow(
            TrojanUdpEchoFlow{IoContext, Listener, EchoOwner, Ok, EchoPayload}));
        EXPECT_TRUE(Ok);
        EXPECT_EQ(EchoPayload, "trojan udp payload");
        EXPECT_FALSE(*EchoEndpointPointer);
    }

    TEST(TcpListener, TrojanUdpAssociateIdleTimeout)
    {
        Net::io_context IoContext;
        auto Echo = StartTrojanUdpEcho(IoContext);
        ASSERT_FALSE(Echo.OpenError);
        const auto EchoPort = Echo.Socket->local_endpoint().port();

        auto State = std::make_shared<trojan_udp_state>(
            trojan_udp_state{EchoPort});

        Runtime::TcpListen Listener(
            Runtime::TcpListen::Options{
            .Executor = IoContext.get_executor(),
            .Factory = TrojanUdpSessionFactory{State, std::chrono::milliseconds(150)},
            .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(
                Prism::GenerationId{2})});

        bool Closed = false;
        RunCoro(IoContext, RunTrojanUdpIdleFlow(
            TrojanUdpIdleFlow{IoContext, Listener, Echo, Closed}));
        EXPECT_TRUE(Closed);
        EXPECT_FALSE(*Echo.Failure);
    }

    TEST(TcpListener, TrojanUdpAssociateTcpCloseTerminates)
    {
        Net::io_context IoContext;
        auto Echo = StartTrojanUdpEcho(IoContext);
        ASSERT_FALSE(Echo.OpenError);
        const auto EchoPort = Echo.Socket->local_endpoint().port();

        auto State = std::make_shared<trojan_udp_state>(
            trojan_udp_state{EchoPort});

        Runtime::TcpListen Listener(
            Runtime::TcpListen::Options{
            .Executor = IoContext.get_executor(),
            .Factory = TrojanUdpSessionFactory{State, std::chrono::seconds(30)},
            .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(
                Prism::GenerationId{3})});

        bool Closed = false;
        RunCoro(IoContext, RunTrojanUdpTcpCloseFlow(
            TrojanUdpTcpCloseFlow{IoContext, Listener, Echo, Closed}));
        EXPECT_TRUE(Closed);
        EXPECT_FALSE(*Echo.Failure);
    }

} // namespace
