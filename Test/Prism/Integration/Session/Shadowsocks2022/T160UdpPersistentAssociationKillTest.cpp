/**
 * @file T160UdpPersistentAssociationKillTest.cpp
 * @brief 证明持久 UDP association 无法区分上一请求迟到回复与当前请求回复。
 * @details 测试使用真实 loopback UDP 和 Network::DatagramAssociationFactory；
 *          基线通过不同客户端 endpoint 隔离迟到的 A，持久复用则在同一 endpoint
 *          上首先观察到 A，因此明确记录该语义阻断点。
 */
#include <Prism/Contract/Services/Datagram/Association.hpp>
#include <Prism/Net/Datagram/Association.hpp>
#include <Prism/Net/Datagram/Egress.hpp>
#include <Prism/Net/Dns/Resolver.hpp>
#include <Prism/Net/Host.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Udp = Net::ip::udp;

    constexpr std::array<std::uint8_t, 4> RequestA{0x41, 0x31, 0x0a, 0x01};
    constexpr std::array<std::uint8_t, 4> ReplyA{0xa1, 0x1a, 0x0a, 0x02};
    constexpr std::array<std::uint8_t, 4> RequestB{0x42, 0x32, 0x0b, 0x03};
    constexpr std::array<std::uint8_t, 4> ReplyB{0xb2, 0x2b, 0x0b, 0x04};

    struct DatagramCapture final
    {
        std::size_t Bytes{0};
        Udp::endpoint Source;
        std::vector<std::uint8_t> Payload;
        Prism::Fault::Failure Failure{};
    };

    [[nodiscard]] auto OpenLoopbackSocket(Net::io_context& Io) -> Udp::socket
    {
        Udp::socket Socket(Io);
        Socket.open(Udp::v4());
        Socket.bind(Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        return Socket;
    }

    [[nodiscard]] auto CaptureServerDatagram(Udp::socket& Socket) -> Net::awaitable<DatagramCapture>
    {
        std::array<std::uint8_t, 64> Buffer{};
        DatagramCapture Result;
        Result.Bytes = co_await Socket.async_receive_from(Net::buffer(Buffer), Result.Source,
            Net::use_awaitable);
        Result.Payload.assign(Buffer.begin(), Buffer.begin() + Result.Bytes);
        co_return Result;
    }

    [[nodiscard]] auto CaptureAssociationReply(Prism::Contract::DatagramAssociation& Association)
        -> Net::awaitable<DatagramCapture>
    {
        std::vector<std::uint8_t> Buffer(Prism::Contract::DatagramAssociation::ReceiveBufferBytes);
        DatagramCapture Result;
        const auto Received = co_await Association.Receive(
            Prism::Contract::DatagramAddressFamily::Ipv4, std::span<std::uint8_t>(Buffer));
        Result.Bytes = Received.Bytes;
        Result.Source = Received.Source;
        Result.Failure = Received.Failure;
        Result.Payload.assign(Buffer.begin(), Buffer.begin() + Received.Bytes);
        co_return Result;
    }

    [[nodiscard]] auto SendAssociationDatagram(Prism::Contract::DatagramAssociation& Association,
        const Udp::endpoint Target, const std::span<const std::uint8_t> Payload) -> Net::awaitable<bool>
    {
        const auto Sent = co_await Association.Send(Target, Payload);
        EXPECT_EQ(Sent.Bytes, Payload.size());
        EXPECT_EQ(Sent.Failure.Code, Prism::Fault::Code::Success);
        co_return Sent.Bytes == Payload.size() && Sent.Failure.Code == Prism::Fault::Code::Success;
    }

    [[nodiscard]] auto SendServerDatagram(Udp::socket& Socket, const Udp::endpoint Target,
        const std::span<const std::uint8_t> Payload) -> Net::awaitable<bool>
    {
        const auto Sent =
            co_await Socket.async_send_to(
                Net::buffer(Payload.data(), Payload.size()), Target, Net::use_awaitable);
        EXPECT_EQ(Sent, Payload.size());
        co_return Sent == Payload.size();
    }

    [[nodiscard]] auto CloseAndDrain(Prism::Contract::DatagramAssociation& Association)
        -> Net::awaitable<bool>
    {
        const auto Closed = Association.Close();
        EXPECT_TRUE(Closed.has_value());
        if (!Closed)
        {
            co_return false;
        }
        const auto Drained = co_await Association.Drain();
        EXPECT_TRUE(Drained.has_value());
        co_return Drained.has_value();
    }

    auto ExpectPayload(const DatagramCapture& Actual, const std::span<const std::uint8_t> Expected) -> void
    {
        EXPECT_EQ(Actual.Bytes, Expected.size());
        EXPECT_EQ(Actual.Payload.size(), Expected.size());
        EXPECT_TRUE(std::equal(Expected.begin(), Expected.end(), Actual.Payload.begin(),
            Actual.Payload.end()));
    }

    auto ExpectSuccessfulReply(const DatagramCapture& Actual) -> void
    {
        EXPECT_EQ(Actual.Failure.Code, Prism::Fault::Code::Success);
    }

    auto ExpectExchangePayload(const Prism::Contract::DatagramExchangeResult& Actual,
        const Udp::endpoint ExpectedSource, const std::span<const std::uint8_t> ExpectedPayload)
        -> void
    {
        EXPECT_EQ(Actual.Failure.Code, Prism::Fault::Code::Success);
        EXPECT_EQ(Actual.Uploaded, ExpectedPayload.size());
        EXPECT_EQ(Actual.Source, ExpectedSource);
        EXPECT_EQ(Actual.Payload.size(), ExpectedPayload.size());
        EXPECT_TRUE(std::equal(ExpectedPayload.begin(), ExpectedPayload.end(), Actual.Payload.begin(),
            Actual.Payload.end()));
    }

    [[nodiscard]] auto MakeExchangeRequest(const Udp::endpoint Target,
        const std::span<const std::uint8_t> Payload) -> Prism::Contract::DatagramExchangeRequest
    {
        auto Host = Prism::Network::FromIpAddress(Target.address());
        if (!Host)
        {
            throw std::runtime_error("T160 loopback egress target conversion failed");
        }
        Prism::Contract::DatagramExchangeRequest Request;
        Request.Target = {std::move(*Host), Target.port()};
        Request.Payload.assign(Payload.begin(), Payload.end());
        Request.Timeout = std::chrono::seconds(5);
        return Request;
    }

    [[nodiscard]] auto OpenAssociation(Prism::Network::DatagramAssociationFactory& Factory,
        const Net::any_io_executor& Executor) -> std::unique_ptr<Prism::Contract::DatagramAssociation>
    {
        auto Opened = Factory.Open(Executor, Prism::Contract::DatagramAssociationLimits{});
        EXPECT_TRUE(Opened.has_value());
        if (!Opened)
        {
            return {};
        }
        return std::move(*Opened);
    }

    [[nodiscard]] auto ServeFirstExchange(Udp::socket& Server) -> Net::awaitable<DatagramCapture>
    {
        const auto RequestSeen = co_await CaptureServerDatagram(Server);
        ExpectPayload(RequestSeen, RequestA);
        if (!co_await SendServerDatagram(
                Server, RequestSeen.Source, std::span<const std::uint8_t>(ReplyA)))
        {
            co_return RequestSeen;
        }
        co_return RequestSeen;
    }

    [[nodiscard]] auto ServeSecondExchange(Udp::socket& Server, const Udp::endpoint ClientAEndpoint)
        -> Net::awaitable<DatagramCapture>
    {
        const auto RequestSeen = co_await CaptureServerDatagram(Server);
        ExpectPayload(RequestSeen, RequestB);
        EXPECT_NE(RequestSeen.Source, ClientAEndpoint);
        if (!co_await SendServerDatagram(
                Server, ClientAEndpoint, std::span<const std::uint8_t>(ReplyA)))
        {
            co_return RequestSeen;
        }
        if (!co_await SendServerDatagram(
                Server, RequestSeen.Source, std::span<const std::uint8_t>(ReplyB)))
        {
            co_return RequestSeen;
        }
        co_return RequestSeen;
    }

    auto RunFreshSocketBaseline(Net::io_context& Io) -> Net::awaitable<void>
    {
        auto Server = OpenLoopbackSocket(Io);
        const auto ServerEndpoint = Server.local_endpoint();
        auto Resolver = std::make_shared<Prism::Network::Dns::Resolver>(Io.get_executor());
        Prism::Network::DatagramEgress Egress(std::move(Resolver));

        using Net::experimental::awaitable_operators::operator&&;
        const auto [ResultA, RequestASeen] = co_await (
            Egress.Exchange(MakeExchangeRequest(ServerEndpoint, RequestA)) && ServeFirstExchange(Server));
        const auto ClientAEndpoint = RequestASeen.Source;
        ExpectExchangePayload(ResultA, ServerEndpoint, ReplyA);

        const auto [ResultB, RequestBSeen] = co_await (
            Egress.Exchange(MakeExchangeRequest(ServerEndpoint, RequestB)) &&
            ServeSecondExchange(Server, ClientAEndpoint));
        // 本测试只证明本次运行中 fresh sockets 使用不同 endpoint；endpoint 不是永久回复 token。
        EXPECT_NE(ClientAEndpoint, RequestBSeen.Source);
        ExpectExchangePayload(ResultB, ServerEndpoint, ReplyB);
    }

    auto RunPersistentReuseCounterexample(Net::io_context& Io) -> Net::awaitable<void>
    {
        auto Server = OpenLoopbackSocket(Io);
        const auto ServerEndpoint = Server.local_endpoint();
        Prism::Network::DatagramAssociationFactory Factory(
            std::shared_ptr<Prism::Network::Dns::Resolver>{});
        auto Association = OpenAssociation(Factory, Io.get_executor());
        if (!Association)
        {
            co_return;
        }
        if (!co_await SendAssociationDatagram(
                *Association, ServerEndpoint, std::span<const std::uint8_t>(RequestA)))
        {
            (void)co_await CloseAndDrain(*Association);
            co_return;
        }
        const auto RequestASeen = co_await CaptureServerDatagram(Server);
        ExpectPayload(RequestASeen, RequestA);
        const auto ReusedClientEndpoint = RequestASeen.Source;
        if (!co_await SendServerDatagram(
                Server, ReusedClientEndpoint, std::span<const std::uint8_t>(ReplyA)))
        {
            (void)co_await CloseAndDrain(*Association);
            co_return;
        }
        const auto ReplyASeen = co_await CaptureAssociationReply(*Association);
        ExpectSuccessfulReply(ReplyASeen);
        ExpectPayload(ReplyASeen, ReplyA);
        EXPECT_EQ(ReplyASeen.Source, ServerEndpoint);

        if (!co_await SendAssociationDatagram(
                *Association, ServerEndpoint, std::span<const std::uint8_t>(RequestB)))
        {
            (void)co_await CloseAndDrain(*Association);
            co_return;
        }
        const auto RequestBSeen = co_await CaptureServerDatagram(Server);
        ExpectPayload(RequestBSeen, RequestB);
        EXPECT_EQ(RequestBSeen.Source, ReusedClientEndpoint);
        if (!co_await SendServerDatagram(
                Server, ReusedClientEndpoint, std::span<const std::uint8_t>(ReplyA)))
        {
            (void)co_await CloseAndDrain(*Association);
            co_return;
        }

        // B 复用 A 的 client source；association 只看到不透明 ReplyA，无法知道它属于旧请求。
        const auto FirstReplyForB = co_await CaptureAssociationReply(*Association);
        ExpectSuccessfulReply(FirstReplyForB);
        ExpectPayload(FirstReplyForB, ReplyA);
        EXPECT_EQ(FirstReplyForB.Source, ReplyASeen.Source);
        EXPECT_EQ(FirstReplyForB.Source, ServerEndpoint);

        if (!co_await SendServerDatagram(
                Server, ReusedClientEndpoint, std::span<const std::uint8_t>(ReplyB)))
        {
            (void)co_await CloseAndDrain(*Association);
            co_return;
        }
        const auto DelayedActualB = co_await CaptureAssociationReply(*Association);
        ExpectSuccessfulReply(DelayedActualB);
        ExpectPayload(DelayedActualB, ReplyB);
        EXPECT_EQ(DelayedActualB.Source, FirstReplyForB.Source);
        EXPECT_TRUE(co_await CloseAndDrain(*Association));
    }

    auto RunCoro(Net::io_context& Io, Net::awaitable<void> Scenario) -> void
    {
        std::exception_ptr Exception;
        bool Completed = false;
        Net::co_spawn(Io, std::move(Scenario),
            [&Exception, &Completed, &Io](std::exception_ptr Error)
            {
                Exception = std::move(Error);
                Completed = true;
                Io.stop();
            });
        Io.run();
        EXPECT_TRUE(Completed);
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    TEST(T160UdpPersistentAssociationKill, FreshSocketsIsolateCorrectPayloadUnderDistinctEndpoints)
    {
        Net::io_context Io;
        RunCoro(Io, RunFreshSocketBaseline(Io));
    }

    TEST(T160UdpPersistentAssociationKill, ReusedEndpointExposesDelayedDuplicateAAsNextReply)
    {
        Net::io_context Io;
        RunCoro(Io, RunPersistentReuseCounterexample(Io));
    }
} // namespace
