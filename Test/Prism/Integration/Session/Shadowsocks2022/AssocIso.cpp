/**
 * @file AssocIso.cpp
 * @brief 验证新建 UDP socket 的迟到回复隔离，并保留持久复用对照辅助。
 * @details 使用真实回环 UDP 连接。
 */
#include <Prism/Contract/Services/Datagram/DgramAssoc.hpp>
#include <Prism/Net/Datagram/AssocFact.hpp>
#include <Prism/Net/Datagram/UdpEgress.hpp>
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

    /** @brief 记录接收数据报的来源、载荷、字节数和错误。 */
    struct DatagramCapture final
    {
        std::size_t Bytes{0};
        Udp::endpoint Source;
        std::vector<std::uint8_t> Payload;
        Prism::Fault::Failure Failure{};
    };

    [[nodiscard]] auto OpenLoopbackSocket(Net::io_context& Io)
        -> Udp::socket
    {
        Udp::socket Socket(Io);
        Socket.open(Udp::v4());
        Socket.bind(Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        return Socket;
    }

    /**
     * @brief 接收并记录一个服务端数据报。
     * @param Socket 借用的 UDP socket，须保持有效直至协程结束。
     * @return 等待接收并返回来源、字节数和载荷；接收异常向调用方传播。
     */
    [[nodiscard]] auto CaptureServerDatagram(Udp::socket& Socket)
        -> Net::awaitable<DatagramCapture>
    {
        std::array<std::uint8_t, 64> Buffer{};
        DatagramCapture Result;
        Result.Bytes = co_await Socket.async_receive_from(Net::buffer(Buffer), Result.Source,
            Net::use_awaitable);
        Result.Payload.assign(Buffer.begin(), Buffer.begin() + Result.Bytes);
        co_return Result;
    }

    [[nodiscard]] auto CaptureAssociationReply(Prism::Contract::DgramAssoc& Association)
        -> Net::awaitable<DatagramCapture>
    {
        std::vector<std::uint8_t> Buffer(Prism::Contract::DgramAssoc::ReceiveBufferBytes);
        DatagramCapture Result;
        const auto Received = co_await Association.Receive(
            Prism::Contract::DatagramAddressFamily::Ipv4, std::span<std::uint8_t>(Buffer));
        Result.Bytes = Received.Bytes;
        Result.Source = Received.Source;
        Result.Failure = Received.Failure;
        Result.Payload.assign(Buffer.begin(), Buffer.begin() + Received.Bytes);
        co_return Result;
    }

    /**
     * @brief 通过关联发送一个数据报并检查结果。
     * @param Association 借用的关联，须保持有效直至协程结束。
     * @param Target 按值接收的目标地址。
     * @param Payload 借用的载荷，须保持有效直至协程结束。
     * @return 报告完整字节数且无失败时返回 true，否则返回 false。
     */
    [[nodiscard]] auto SendAssociationDatagram(Prism::Contract::DgramAssoc& Association,
        const Udp::endpoint Target, const std::span<const std::uint8_t> Payload)
        -> Net::awaitable<bool>
    {
        const auto Sent = co_await Association.Send(Target, Payload);
        EXPECT_EQ(Sent.Bytes, Payload.size());
        EXPECT_EQ(Sent.Failure.Code, Prism::Fault::Code::Success);
        co_return Sent.Bytes == Payload.size() && Sent.Failure.Code == Prism::Fault::Code::Success;
    }

    [[nodiscard]] auto SendServerDatagram(Udp::socket& Socket, const Udp::endpoint Target,
        const std::span<const std::uint8_t> Payload)
        -> Net::awaitable<bool>
    {
        const auto Sent =
            co_await Socket.async_send_to(
                Net::buffer(Payload.data(), Payload.size()), Target, Net::use_awaitable);
        EXPECT_EQ(Sent, Payload.size());
        co_return Sent == Payload.size();
    }

    /**
     * @brief 请求关闭关联并在关闭成功时等待排空。
     * @param Association 借用的关联，须保持有效直至协程结束。
     * @return 关闭和排空均成功时返回 true，否则返回 false。
     * @note 关闭失败时直接返回，不等待排空。
     */
    [[nodiscard]] auto CloseAndDrain(Prism::Contract::DgramAssoc& Association)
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

    auto ExpectPayload(const DatagramCapture& Actual, const std::span<const std::uint8_t> Expected)
        -> void
    {
        EXPECT_EQ(Actual.Bytes, Expected.size());
        EXPECT_EQ(Actual.Payload.size(), Expected.size());
        EXPECT_TRUE(std::equal(Expected.begin(), Expected.end(), Actual.Payload.begin(),
            Actual.Payload.end()));
    }

    auto ExpectSuccessfulReply(const DatagramCapture& Actual)
        -> void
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
        const std::span<const std::uint8_t> Payload)
        -> Prism::Contract::DatagramExchangeRequest
    {
        auto Host = Prism::Network::ParseHost(Target.address().to_string());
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

    [[nodiscard]] auto OpenAssociation(Prism::Network::AssocFact& Factory,
        const Net::any_io_executor& Executor)
        -> std::unique_ptr<Prism::Contract::DgramAssoc>
    {
        auto Opened = Factory.Open(Executor, Prism::Contract::DatagramAssociationLimits{});
        EXPECT_TRUE(Opened.has_value());
        if (!Opened)
        {
            return {};
        }
        return std::move(*Opened);
    }

    [[nodiscard]] auto ServeFirstExchange(Udp::socket& Server)
        -> Net::awaitable<DatagramCapture>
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

    auto RunFreshSocketBaseline(Net::io_context& Io)
        -> Net::awaitable<void>
    {
        auto Server = OpenLoopbackSocket(Io);
        const auto ServerEndpoint = Server.local_endpoint();
        auto Resolver = std::make_shared<Prism::Network::Dns::Resolver>(Io.get_executor());
        Prism::Network::UdpEgress Egress(std::move(Resolver));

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

    /**
     * @brief 演示复用关联时旧回复可能先于当前回复到达。
     * @param Io 场景使用的事件循环，借用至协程结束。
     * @return 等待收发及关联关闭尝试结束。
     * @note 当前文件没有注册调用此场景的测试。
     */
    auto RunPersistentReuseCounterexample(Net::io_context& Io)
        -> Net::awaitable<void>
    {
        auto Server = OpenLoopbackSocket(Io);
        const auto ServerEndpoint = Server.local_endpoint();
        Prism::Network::AssocFact Factory(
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

    auto RunCoro(Net::io_context& Io, Net::awaitable<void> Scenario)
        -> void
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

    TEST(DatagramAssociationIsolation, FreshSocketsIsolatePayloadPerEndpoint)
    {
        Net::io_context Io;
        RunCoro(Io, RunFreshSocketBaseline(Io));
    }

} // namespace
