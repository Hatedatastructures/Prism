/**
 * @file EgressTest.cpp
 * @brief Network::UdpEgress 的真实 UDP 交换、超时进度和来源过滤测试。
 */
#include <Prism/Net/Datagram/UdpEgress.hpp>
#include <Prism/Net/Host.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address_v6.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Udp = Net::ip::udp;

    /**
     * @brief 驱动测试协程，在其完成时停止事件循环并传递异常。
     * @param Io 借用的事件循环，须在调用期间保持有效。
     * @param Operation 要启动的测试协程。
     * @note 此辅助函数不单独等待事件循环中的其他任务。
     */
    auto RunIo(Net::io_context& Io, Net::awaitable<void> Operation)
        -> void
    {
        std::exception_ptr Failure;
        Net::co_spawn(Io, std::move(Operation),
                      [&Failure, &Io](std::exception_ptr Error)
                      {
                          Failure = std::move(Error);
                          Io.stop();
                      });
        Io.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    [[nodiscard]] auto Bytes(const std::string_view Payload)
        -> std::vector<std::uint8_t>
    {
        return {Payload.begin(), Payload.end()};
    }

    [[nodiscard]] auto Request(const std::uint16_t Port, const std::string_view Payload,
                               const std::chrono::milliseconds Timeout)
        -> Prism::Contract::DatagramExchangeRequest
    {
        const auto Parsed = Prism::Network::ParseHost("127.0.0.1");
        if (!Parsed)
        {
            throw std::runtime_error("invalid test host");
        }
        return Prism::Contract::DatagramExchangeRequest{.Target = Prism::Network::Target{*Parsed, Port},
                                                        .Payload = Bytes(Payload),
                                                        .Timeout = Timeout};
    }

    [[nodiscard]] auto RequestIpv6(const std::uint16_t Port, const std::string_view Payload,
                                   const std::chrono::milliseconds Timeout)
        -> Prism::Contract::DatagramExchangeRequest
    {
        const auto Parsed = Prism::Network::ParseHost("::1");
        if (!Parsed)
        {
            throw std::runtime_error("invalid IPv6 test host");
        }
        return Prism::Contract::DatagramExchangeRequest{.Target = Prism::Network::Target{*Parsed, Port},
                                                        .Payload = Bytes(Payload),
                                                        .Timeout = Timeout};
    }

    [[nodiscard]] auto OpenBoundUdpSocket(Net::io_context& Io, const Net::ip::address& Address,
                                          boost::system::error_code& ErrorValue)
        -> Udp::socket
    {
        const Udp::endpoint Endpoint(Address, 0);
        Udp::socket Socket(Io);
        Socket.open(Endpoint.protocol(), ErrorValue);
        if (!ErrorValue)
        {
            Socket.bind(Endpoint, ErrorValue);
        }
        return Socket;
    }

    /** @brief 持有 UDP socket 并按测试脚本收发数据报。 */
    class ScriptedUdpServer final
    {
    public:
        explicit ScriptedUdpServer(Udp::socket Socket) : Socket_(std::move(Socket))
        {
        }

        [[nodiscard]] auto LocalEndpoint() const
            -> Udp::endpoint
        {
            return Socket_.local_endpoint();
        }

        auto Close(boost::system::error_code& ErrorValue)
            -> void
        {
            Socket_.close(ErrorValue);
        }

        /**
         * @brief 接收一个数据报并检查预期内容。
         * @param Expected 借用的预期字节，须存活至协程完成。
         * @return 等待接收后返回来源端点；接收异常向调用方传播。
         * @note 服务端对象须存活至协程完成。
         */
        auto ReceiveExpected(const std::string_view Expected)
            -> Net::awaitable<Udp::endpoint>
        {
            Udp::endpoint Peer;
            const auto Size =
                co_await Socket_.async_receive_from(Net::buffer(ReceiveBuffer_), Peer, Net::use_awaitable);
            EXPECT_EQ(Size, Expected.size());
            if (Size == Expected.size())
            {
                EXPECT_TRUE(std::equal(Expected.begin(), Expected.end(), ReceiveBuffer_.begin()));
            }
            co_return Peer;
        }

        /**
         * @brief 向指定端点发送一个数据报。
         * @param Peer 借用的目的端点，须存活至协程完成。
         * @param Payload 借用的发送字节，须存活且不变至协程完成。
         * @return 等待发送结束；发送异常向调用方传播。
         * @note 服务端对象须存活至协程完成。
         */
        auto Send(const Udp::endpoint& Peer, const std::string_view Payload)
            -> Net::awaitable<void>
        {
            (void)co_await Socket_.async_send_to(Net::buffer(Payload.data(), Payload.size()), Peer,
                                                 Net::use_awaitable);
        }

    private:
        Udp::socket Socket_;
        std::array<std::uint8_t, 65535U> ReceiveBuffer_{};
    };

    auto EchoOnce(Udp::socket& Socket, const std::string_view Expected)
        -> Net::awaitable<void>
    {
        std::array<std::uint8_t, 128> Bytes{};
        Udp::endpoint Peer;
        const auto Size = co_await Socket.async_receive_from(Net::buffer(Bytes), Peer, Net::use_awaitable);
        EXPECT_EQ(Size, Expected.size());
        EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(Bytes.data()), Size), Expected);
        (void)co_await Socket.async_send_to(Net::buffer(Bytes.data(), Size), Peer, Net::use_awaitable);
    }

    auto SendWrongThenEcho(Udp::socket& Socket, Udp::socket& Wrong, const std::string_view Expected)
        -> Net::awaitable<void>
    {
        std::array<std::uint8_t, 128> Bytes{};
        Udp::endpoint Peer;
        const auto Size = co_await Socket.async_receive_from(Net::buffer(Bytes), Peer, Net::use_awaitable);
        EXPECT_EQ(Size, Expected.size());
        constexpr std::string_view WrongPayload = "wrong-source";
        (void)co_await Wrong.async_send_to(Net::buffer(WrongPayload), Peer, Net::use_awaitable);
        (void)co_await Socket.async_send_to(Net::buffer(Bytes.data(), Size), Peer, Net::use_awaitable);
    }

    auto EchoLargeOnce(Udp::socket& Socket, const std::string_view Expected)
        -> Net::awaitable<void>
    {
        std::vector<std::uint8_t> Bytes(Expected.size());
        Udp::endpoint Peer;
        const auto Size = co_await Socket.async_receive_from(Net::buffer(Bytes), Peer, Net::use_awaitable);
        EXPECT_EQ(Size, Expected.size());
        EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(Bytes.data()), Size), Expected);
        (void)co_await Socket.async_send_to(Net::buffer(Bytes.data(), Size), Peer, Net::use_awaitable);
    }

    auto ExpectLargeEcho(const Prism::Contract::DatagramExchangeResult& Result, const std::string& Payload)
        -> void
    {
        EXPECT_FALSE(Result.Failure.Failed());
        EXPECT_EQ(Result.Payload.size(), Payload.size());
        EXPECT_TRUE(std::equal(Result.Payload.begin(), Result.Payload.end(), Payload.begin(), Payload.end()));
        EXPECT_EQ(Result.Uploaded, Payload.size());
    }

    auto ReceiveOnly(Udp::socket& Socket, const std::string_view Expected)
        -> Net::awaitable<void>
    {
        std::array<std::uint8_t, 128> Bytes{};
        Udp::endpoint Peer;
        const auto Size = co_await Socket.async_receive_from(Net::buffer(Bytes), Peer, Net::use_awaitable);
        EXPECT_EQ(Size, Expected.size());
        EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(Bytes.data()), Size), Expected);
    }

    /** @brief 保存跨两次请求的正常及过期回复脚本。 */
    struct StaleReplyScript final
    {
        std::string_view FirstRequest;
        std::string_view FirstReply;
        std::string_view SecondRequest;
        std::string_view StaleReply;
        std::string_view FreshReply;
    };

    auto RunStaleReplyServer(ScriptedUdpServer& Server, const StaleReplyScript& Script)
        -> Net::awaitable<void>
    {
        const auto FirstPeer = co_await Server.ReceiveExpected(Script.FirstRequest);
        co_await Server.Send(FirstPeer, Script.FirstReply);
        const auto SecondPeer = co_await Server.ReceiveExpected(Script.SecondRequest);
        co_await Server.Send(SecondPeer, Script.StaleReply);
        co_await Server.Send(SecondPeer, Script.FreshReply);
    }

    auto RunStaleReplyClient(std::shared_ptr<Prism::Network::UdpEgress> Egress,
                             const Udp::endpoint TargetEndpoint, const StaleReplyScript& Script)
        -> Net::awaitable<void>
    {
        const auto First = co_await Egress->Exchange(
            Request(TargetEndpoint.port(), Script.FirstRequest, std::chrono::seconds(1)));
        EXPECT_FALSE(First.Failure.Failed());
        EXPECT_EQ(First.Source, TargetEndpoint);
        EXPECT_EQ(First.Payload, Bytes(Script.FirstReply));
        EXPECT_EQ(First.Uploaded, Script.FirstRequest.size());

        // 当前实现只核对来源端点，不将响应与请求关联。
        const auto Second = co_await Egress->Exchange(
            Request(TargetEndpoint.port(), Script.SecondRequest, std::chrono::seconds(1)));
        EXPECT_FALSE(Second.Failure.Failed());
        EXPECT_EQ(Second.Source, TargetEndpoint);
        EXPECT_EQ(Second.Payload, Bytes(Script.StaleReply));
        EXPECT_EQ(Second.Uploaded, Script.SecondRequest.size());
    }

    auto RunOversizedIpv6Upload(std::shared_ptr<Prism::Network::UdpEgress> Egress,
                                const Udp::endpoint TargetEndpoint, const std::string Payload)
        -> Net::awaitable<void>
    {
        const auto Result =
            co_await Egress->Exchange(RequestIpv6(TargetEndpoint.port(), Payload, std::chrono::seconds(1)));
        EXPECT_TRUE(Result.Failure.Failed());
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::IoError);
        EXPECT_NE(Result.Failure.Native.value(), 0);
        EXPECT_EQ(Result.Uploaded, 0U);
        EXPECT_TRUE(Result.Payload.empty());
    }

    /** @brief 描述并发数据报交换的目标、请求和回复。 */
    struct ConcurrentExchangeCase final
    {
        Udp::endpoint Target;
        std::string Request;
        std::string Reply;
    };

    /** @brief 记录并发交换及服务端协程的活动和完成数量。 */
    struct ConcurrentExchangeProbe final
    {
        std::atomic<std::size_t> Active{0};
        std::atomic<std::size_t> Completed{0};
        std::atomic<std::size_t> ServerCoroutinesCompleted{0};
    };

    /** @brief 在并发交换作用域内维护活动计数。 */
    class ActiveExchangeGuard final
    {
    public:
        explicit ActiveExchangeGuard(std::atomic<std::size_t>& Active) : Active_(Active)
        {
            Active_.fetch_add(1U, std::memory_order_relaxed);
        }

        ~ActiveExchangeGuard()
        {
            Active_.fetch_sub(1U, std::memory_order_relaxed);
        }

        ActiveExchangeGuard(const ActiveExchangeGuard&) = delete;

        auto operator=(const ActiveExchangeGuard&)
            -> ActiveExchangeGuard& = delete;

    private:
        std::atomic<std::size_t>& Active_;
    };

    auto RunConcurrentExchange(std::shared_ptr<Prism::Network::UdpEgress> Egress,
                               const ConcurrentExchangeCase& Case, ConcurrentExchangeProbe& Probe)
        -> Net::awaitable<void>
    {
        ActiveExchangeGuard Guard(Probe.Active);
        const auto Result =
            co_await Egress->Exchange(Request(Case.Target.port(), Case.Request, std::chrono::seconds(2)));
        EXPECT_FALSE(Result.Failure.Failed());
        EXPECT_EQ(Result.Source, Case.Target);
        EXPECT_EQ(Result.Payload, Bytes(Case.Reply));
        EXPECT_EQ(Result.Uploaded, Case.Request.size());
        Probe.Completed.fetch_add(1U, std::memory_order_relaxed);
    }

    auto RunConcurrentServers(std::vector<ScriptedUdpServer>& Servers,
                              const std::array<ConcurrentExchangeCase, 8U>& Cases,
                              ConcurrentExchangeProbe& Probe)
        -> Net::awaitable<void>
    {
        std::array<Udp::endpoint, 8U> Peers;
        for (std::size_t Index = 0U; Index < Cases.size(); ++Index)
        {
            Peers[Index] = co_await Servers[Index].ReceiveExpected(Cases[Index].Request);
        }
        EXPECT_EQ(Probe.Active.load(std::memory_order_relaxed), 8U);
        EXPECT_EQ(Probe.Completed.load(std::memory_order_relaxed), 0U);
        for (std::size_t Index = Cases.size(); Index > 0U; --Index)
        {
            const auto Position = Index - 1U;
            co_await Servers[Position].Send(Peers[Position], Cases[Position].Reply);
        }
        Probe.ServerCoroutinesCompleted.fetch_add(1U, std::memory_order_relaxed);
    }

    auto RunConcurrentClients(std::shared_ptr<Prism::Network::UdpEgress> Egress,
                              const std::array<ConcurrentExchangeCase, 8U>& Cases,
                              ConcurrentExchangeProbe& Probe)
        -> Net::awaitable<void>
    {
        using Net::experimental::awaitable_operators::operator&&;
        co_await (RunConcurrentExchange(Egress, Cases[0], Probe) &&
                  RunConcurrentExchange(Egress, Cases[1], Probe) &&
                  RunConcurrentExchange(Egress, Cases[2], Probe) &&
                  RunConcurrentExchange(Egress, Cases[3], Probe) &&
                  RunConcurrentExchange(Egress, Cases[4], Probe) &&
                  RunConcurrentExchange(Egress, Cases[5], Probe) &&
                  RunConcurrentExchange(Egress, Cases[6], Probe) &&
                  RunConcurrentExchange(Egress, Cases[7], Probe));
    }

    TEST(DatagramEgress, RealUdpEchoPreservesPayloadAndSource)
    {
        Net::io_context Io;
        Udp::socket Target(Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        const auto TargetEndpoint = Target.local_endpoint();
        auto Egress = std::make_shared<Prism::Network::UdpEgress>(nullptr);
        auto Exchange = [Egress, TargetEndpoint]() -> Net::awaitable<void>
        {
            constexpr std::string_view Payload = "datagram-egress-echo";
            const auto Result =
                co_await Egress->Exchange(Request(TargetEndpoint.port(), Payload, std::chrono::seconds(1)));
            EXPECT_FALSE(Result.Failure.Failed());
            EXPECT_EQ(Result.Source, TargetEndpoint);
            EXPECT_EQ(std::string(Result.Payload.begin(), Result.Payload.end()), Payload);
            EXPECT_EQ(Result.Uploaded, Payload.size());
        };
        using Net::experimental::awaitable_operators::operator&&;
        RunIo(Io, (EchoOnce(Target, "datagram-egress-echo") && Exchange()));
    }

    TEST(DatagramEgress, WrongSourceIsIgnored)
    {
        Net::io_context Io;
        Udp::socket Target(Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        Udp::socket Wrong(Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        const auto TargetEndpoint = Target.local_endpoint();
        auto Egress = std::make_shared<Prism::Network::UdpEgress>(nullptr);
        auto Exchange = [Egress, TargetEndpoint]() -> Net::awaitable<void>
        {
            constexpr std::string_view Payload = "matching-source";
            const auto Result =
                co_await Egress->Exchange(Request(TargetEndpoint.port(), Payload, std::chrono::seconds(1)));
            EXPECT_FALSE(Result.Failure.Failed());
            EXPECT_EQ(Result.Source, TargetEndpoint);
            EXPECT_EQ(std::string(Result.Payload.begin(), Result.Payload.end()), Payload);
        };
        using Net::experimental::awaitable_operators::operator&&;
        RunIo(Io, (SendWrongThenEcho(Target, Wrong, "matching-source") && Exchange()));
    }

    TEST(DatagramEgress, TimeoutRetainsUploadedBytes)
    {
        Net::io_context Io;
        Udp::socket Target(Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        const auto TargetEndpoint = Target.local_endpoint();
        auto Egress = std::make_shared<Prism::Network::UdpEgress>(nullptr);
        auto Exchange = [Egress, TargetEndpoint]() -> Net::awaitable<void>
        {
            constexpr std::string_view Payload = "timeout-progress";
            const auto Result = co_await Egress->Exchange(
                Request(TargetEndpoint.port(), Payload, std::chrono::milliseconds(50)));
            EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::Timeout);
            EXPECT_EQ(Result.Uploaded, Payload.size());
            EXPECT_TRUE(Result.Payload.empty());
        };
        using Net::experimental::awaitable_operators::operator&&;
        RunIo(Io, (ReceiveOnly(Target, "timeout-progress") && Exchange()));
    }

    TEST(DatagramEgress, MaximumIpv4PayloadIsNotTruncated)
    {
        Net::io_context Io;
        Udp::socket Target(Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        const auto TargetEndpoint = Target.local_endpoint();
        auto Egress = std::make_shared<Prism::Network::UdpEgress>(nullptr);
        const std::string Payload(65507U, 'L');
        auto Exchange = [Egress, TargetEndpoint, Payload]() -> Net::awaitable<void>
        {
            const auto Result =
                co_await Egress->Exchange(Request(TargetEndpoint.port(), Payload, std::chrono::seconds(2)));
            EXPECT_EQ(Result.Source, TargetEndpoint);
            ExpectLargeEcho(Result, Payload);
        };
        using Net::experimental::awaitable_operators::operator&&;
        RunIo(Io, (EchoLargeOnce(Target, Payload) && Exchange()));
    }

    TEST(DatagramEgress, KnownBehaviorExactTargetStaleReplyIsAcceptedByNextExchange)
    {
        Net::io_context Io;
        Udp::socket Target(Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        ScriptedUdpServer Server(std::move(Target));
        const auto TargetEndpoint = Server.LocalEndpoint();
        auto Egress = std::make_shared<Prism::Network::UdpEgress>(nullptr);
        constexpr std::string_view FirstRequest = "first-request";
        constexpr std::string_view FirstReply = "first-reply";
        constexpr std::string_view SecondRequest = "second-request";
        constexpr std::string_view StaleReply = "stale-reply";
        constexpr std::string_view FreshReply = "fresh-reply";
        const StaleReplyScript Script{FirstRequest, FirstReply, SecondRequest, StaleReply, FreshReply};
        using Net::experimental::awaitable_operators::operator&&;
        RunIo(Io,
              (RunStaleReplyServer(Server, Script) && RunStaleReplyClient(Egress, TargetEndpoint, Script)));
    }

    TEST(DatagramEgress, StaleReplyFromWrongSourceIsIgnored)
    {
        Net::io_context Io;
        Udp::socket Target(Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        Udp::socket Wrong(Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        ScriptedUdpServer Server(std::move(Target));
        const auto TargetEndpoint = Server.LocalEndpoint();
        auto Egress = std::make_shared<Prism::Network::UdpEgress>(nullptr);
        constexpr std::string_view RequestPayload = "wrong-source-request";
        constexpr std::string_view StalePayload = "stale-from-wrong-source";
        constexpr std::string_view ReplyPayload = "target-source-reply";

        auto ServerScript = [&Server, &Wrong, RequestPayload, StalePayload,
                             ReplyPayload]() -> Net::awaitable<void>
        {
            const auto Peer = co_await Server.ReceiveExpected(RequestPayload);
            (void)co_await Wrong.async_send_to(Net::buffer(StalePayload.data(), StalePayload.size()), Peer,
                                               Net::use_awaitable);
            co_await Server.Send(Peer, ReplyPayload);
        };
        auto ClientScript = [Egress, TargetEndpoint, RequestPayload, ReplyPayload]() -> Net::awaitable<void>
        {
            const auto Result = co_await Egress->Exchange(
                Request(TargetEndpoint.port(), RequestPayload, std::chrono::seconds(1)));
            EXPECT_FALSE(Result.Failure.Failed());
            EXPECT_EQ(Result.Source, TargetEndpoint);
            EXPECT_EQ(Result.Payload, Bytes(ReplyPayload));
            EXPECT_EQ(Result.Uploaded, RequestPayload.size());
        };
        using Net::experimental::awaitable_operators::operator&&;
        RunIo(Io, (ServerScript() && ClientScript()));
    }

    TEST(DatagramEgress, DuplicateExactTargetReplyReturnsSingleDatagram)
    {
        Net::io_context Io;
        Udp::socket Target(Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        ScriptedUdpServer Server(std::move(Target));
        const auto TargetEndpoint = Server.LocalEndpoint();
        auto Egress = std::make_shared<Prism::Network::UdpEgress>(nullptr);
        constexpr std::string_view RequestPayload = "duplicate-request";
        constexpr std::string_view FirstReply = "first-datagram";
        constexpr std::string_view DuplicateReply = "second-datagram";
        EXPECT_NE(FirstReply, DuplicateReply);

        auto ServerScript = [&Server, RequestPayload, FirstReply, DuplicateReply]() -> Net::awaitable<void>
        {
            const auto Peer = co_await Server.ReceiveExpected(RequestPayload);
            co_await Server.Send(Peer, FirstReply);
            co_await Server.Send(Peer, DuplicateReply);
        };
        auto ClientScript = [Egress, TargetEndpoint, RequestPayload, FirstReply]() -> Net::awaitable<void>
        {
            const auto Result = co_await Egress->Exchange(
                Request(TargetEndpoint.port(), RequestPayload, std::chrono::seconds(1)));
            EXPECT_FALSE(Result.Failure.Failed());
            EXPECT_EQ(Result.Source, TargetEndpoint);
            EXPECT_EQ(Result.Payload, Bytes(FirstReply));
            EXPECT_EQ(Result.Uploaded, RequestPayload.size());
        };
        using Net::experimental::awaitable_operators::operator&&;
        RunIo(Io, (ServerScript() && ClientScript()));
    }

    TEST(DatagramEgress, EightConcurrentExchangesKeepReplyIsolation)
    {
        Net::io_context Io;
        std::vector<ScriptedUdpServer> Servers;
        Servers.reserve(8U);
        std::array<ConcurrentExchangeCase, 8U> Cases;
        std::set<std::uint16_t> TargetPorts;
        std::set<std::string> RequestPayloads;
        std::set<std::string> ReplyPayloads;
        for (std::size_t Index = 0U; Index < Cases.size(); ++Index)
        {
            Udp::socket Target(Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
            Cases[Index].Target = Target.local_endpoint();
            Cases[Index].Request = "concurrent-request-" + std::to_string(Index);
            Cases[Index].Reply = "concurrent-reply-" + std::to_string(Index);
            Servers.emplace_back(std::move(Target));
            ASSERT_TRUE(TargetPorts.insert(Cases[Index].Target.port()).second);
            ASSERT_TRUE(RequestPayloads.insert(Cases[Index].Request).second);
            ASSERT_TRUE(ReplyPayloads.insert(Cases[Index].Reply).second);
        }
        ASSERT_EQ(TargetPorts.size(), Cases.size());
        ASSERT_EQ(RequestPayloads.size(), Cases.size());
        ASSERT_EQ(ReplyPayloads.size(), Cases.size());

        auto Egress = std::make_shared<Prism::Network::UdpEgress>(nullptr);
        // 服务端在逆序回复前检查八个交换均在进行中。
        ConcurrentExchangeProbe Probe;
        using Net::experimental::awaitable_operators::operator&&;
        RunIo(Io,
              (RunConcurrentServers(Servers, Cases, Probe) && RunConcurrentClients(Egress, Cases, Probe)));
        EXPECT_EQ(Probe.Active.load(std::memory_order_relaxed), 0U);
        EXPECT_EQ(Probe.Completed.load(std::memory_order_relaxed), Cases.size());
        EXPECT_EQ(Probe.ServerCoroutinesCompleted.load(std::memory_order_relaxed), 1U);
        EXPECT_TRUE(Io.stopped());
        for (auto& Server : Servers)
        {
            boost::system::error_code CloseError;
            Server.Close(CloseError);
            EXPECT_FALSE(CloseError);
        }
    }

    TEST(DatagramEgress, MaximumIpv6PayloadIsNotTruncated)
    {
        Net::io_context Io;
        boost::system::error_code OpenError;
        auto Target = OpenBoundUdpSocket(Io, Net::ip::address_v6::loopback(), OpenError);
        if (OpenError)
        {
            GTEST_SKIP() << "IPv6 loopback UDP is unavailable: " << OpenError.message();
        }
        ScriptedUdpServer Server(std::move(Target));
        const auto TargetEndpoint = Server.LocalEndpoint();
        auto Egress = std::make_shared<Prism::Network::UdpEgress>(nullptr);
        const std::string Payload(65527U, 'V');

        auto ServerScript = [&Server, &Payload]() -> Net::awaitable<void>
        {
            const auto Peer = co_await Server.ReceiveExpected(Payload);
            co_await Server.Send(Peer, Payload);
        };
        auto ClientScript = [Egress, TargetEndpoint, Payload]() -> Net::awaitable<void>
        {
            const auto Result = co_await Egress->Exchange(
                RequestIpv6(TargetEndpoint.port(), Payload, std::chrono::seconds(2)));
            EXPECT_FALSE(Result.Failure.Failed());
            EXPECT_EQ(Result.Source, TargetEndpoint);
            EXPECT_EQ(Result.Payload.size(), Payload.size());
            EXPECT_EQ(Result.Payload, Bytes(Payload));
            EXPECT_EQ(Result.Uploaded, Payload.size());
        };
        using Net::experimental::awaitable_operators::operator&&;
        RunIo(Io, (ServerScript() && ClientScript()));
    }

    TEST(DatagramEgress, OversizedIpv6UploadFailsBeforeReceive)
    {
#if !defined(_WIN32)
        GTEST_SKIP() << "WinSock oversized IPv6 datagram behavior is Windows-specific";
#else
        Net::io_context Io;
        boost::system::error_code OpenError;
        auto Target = OpenBoundUdpSocket(Io, Net::ip::address_v6::loopback(), OpenError);
        if (OpenError)
        {
            GTEST_SKIP() << "IPv6 loopback UDP is unavailable: " << OpenError.message();
        }
        const auto TargetEndpoint = Target.local_endpoint();
        auto Egress = std::make_shared<Prism::Network::UdpEgress>(nullptr);
        const std::string Payload(65528U, 'O');
        RunIo(Io, RunOversizedIpv6Upload(Egress, TargetEndpoint, Payload));
#endif
    }
} // namespace
