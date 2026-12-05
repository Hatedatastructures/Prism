/**
 * @file DialRes.cpp
 * @brief DNS 缓存与数据报出站交换、取消和超时测试。
 */

#include <gtest/gtest.h>
#include "ResHelp.hpp"

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/steady_timer.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>
#include <variant>
#include <vector>

#include <Prism/Net/Dns/Resolver.hpp>
#include <Prism/Net/Dns/Detail/ResFault.hpp>
#include <Prism/Net/Datagram/UdpEgress.hpp>
#include <TestSupport/Fixtures/RunHelp.hpp>

namespace
{

    namespace Net = boost::asio;
    namespace Network = Prism::Network;

    auto RunResolveLocalhost(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        Network::Dns::Resolver Resolver(IoContext.get_executor());
        auto Addresses = co_await Resolver.AsyncResolve("localhost");
        if (!Addresses)
        {
            ADD_FAILURE() << "localhost resolution failed";
            co_return;
        }
        EXPECT_FALSE(Addresses->Empty());
        auto CachedAddresses = co_await Resolver.AsyncResolve("localhost");
        if (!CachedAddresses)
        {
            ADD_FAILURE() << "cached localhost resolution failed";
            co_return;
        }
        EXPECT_GT(Resolver.HitCount(), 0u);
        EXPECT_TRUE(!Addresses->Empty() && !CachedAddresses->Empty());
    }

    auto RunNegativeCache(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto Server = std::make_shared<MiniDnsServer>(IoContext, MiniDnsServer::Behavior::NxDomain);
        Server->Start();
        Network::Dns::Config Configuration;
        Configuration.Servers = {Server->MakeConfig()};
        Configuration.DisableIpv6 = true;
        Network::Dns::Resolver Resolver(IoContext.get_executor(), Configuration);

        auto Addresses = co_await Resolver.AsyncResolve("nx.local");
        auto CachedAddresses = co_await Resolver.AsyncResolve("nx.local");
        EXPECT_FALSE(Addresses);
        EXPECT_FALSE(CachedAddresses);
        if (!Addresses)
        {
            EXPECT_EQ(Addresses.error().Code, Prism::Fault::Code::DnsFailed);
        }
        if (!CachedAddresses)
        {
            EXPECT_EQ(CachedAddresses.error().Code, Prism::Fault::Code::DnsFailed);
        }
        EXPECT_GT(Resolver.HitCount(), 0u);
        EXPECT_EQ(Resolver.Size(), 1U);
        EXPECT_EQ(Server->QueryCount(), 1U);
        const auto Shutdown = co_await Resolver.Shutdown();
        EXPECT_TRUE(Shutdown.has_value());
        Server->Close();
    }

    auto RunEgressTimeoutProgress(Net::io_context& IoContext, const std::size_t PayloadSize)
        -> Net::awaitable<void>
    {
        using Udp = Net::ip::udp;
        Udp::socket Receiver(IoContext.get_executor(), Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        auto Resolver = std::make_shared<Network::Dns::Resolver>(IoContext.get_executor());
        Network::UdpEgress Egress(Resolver);
        std::vector<std::uint8_t> Payload(PayloadSize, 0x41U);
        Prism::Contract::DatagramExchangeRequest Request;
        Request.Target = {*Network::ParseHost("127.0.0.1"), Receiver.local_endpoint().port()};
        Request.Payload = std::move(Payload);
        Request.Timeout = std::chrono::milliseconds(50);

        const auto Result = co_await Egress.Exchange(std::move(Request));
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::Timeout);
        EXPECT_EQ(Result.Uploaded, PayloadSize);

        std::array<std::byte, 8> Received{};
        Udp::endpoint Source;
        Net::steady_timer ReceiveDeadline(IoContext.get_executor());
        ReceiveDeadline.expires_after(std::chrono::milliseconds(500));
        using Net::experimental::awaitable_operators::operator||;
        const auto ReceivedOutcome =
            co_await (Receiver.async_receive_from(Net::buffer(Received), Source, Net::use_awaitable) ||
                      ReceiveDeadline.async_wait(Net::use_awaitable));
        if (ReceivedOutcome.index() != 0U)
        {
            ADD_FAILURE() << "egress packet was not received before the deadline";
            co_return;
        }
        const auto ReceivedBytes = std::get<0>(ReceivedOutcome);
        EXPECT_EQ(ReceivedBytes, PayloadSize);
    }

    /** @brief 保存出站数据报操作的异常和完成结果。 */
    struct EgressCompletion final
    {
        std::exception_ptr Error;
        std::optional<Prism::Contract::DatagramExchangeResult> Result;
    };

    auto RunEgressCancellationProgress(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        using Udp = Net::ip::udp;
        Udp::socket Receiver(IoContext.get_executor(), Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        auto Resolver = std::make_shared<Network::Dns::Resolver>(IoContext.get_executor());
        Network::UdpEgress Egress(Resolver);
        auto Cancellation = std::make_shared<Net::cancellation_signal>();
        auto Done = std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(
            IoContext.get_executor(), 1);
        auto Completion = std::make_shared<EgressCompletion>();

        Prism::Contract::DatagramExchangeRequest Request;
        Request.Target = {*Network::ParseHost("127.0.0.1"), Receiver.local_endpoint().port()};
        Request.Payload = {0x41U, 0x42U, 0x43U};
        Request.Timeout = std::chrono::seconds(2);
        Net::co_spawn(
            IoContext, Egress.Exchange(std::move(Request)),
            Net::bind_cancellation_slot(
                Cancellation->slot(),
                [Completion, Done](std::exception_ptr Error, Prism::Contract::DatagramExchangeResult Result)
                {
                    Completion->Error = std::move(Error);
                    if (!Completion->Error)
                    {
                        Completion->Result = std::move(Result);
                    }
                    (void)Done->try_send(boost::system::error_code{});
                }));

        std::array<std::byte, 8> Received{};
        Udp::endpoint Source;
        Net::steady_timer ReceiveDeadline(IoContext.get_executor());
        ReceiveDeadline.expires_after(std::chrono::milliseconds(500));
        using Net::experimental::awaitable_operators::operator||;
        const auto ReceivedOutcome =
            co_await (Receiver.async_receive_from(Net::buffer(Received), Source, Net::use_awaitable) ||
                      ReceiveDeadline.async_wait(Net::use_awaitable));
        if (ReceivedOutcome.index() != 0U)
        {
            ADD_FAILURE() << "egress did not send before the receive deadline";
            co_return;
        }
        Cancellation->emit(Net::cancellation_type::all);
        co_await Done->async_receive(Net::use_awaitable);
        EXPECT_FALSE(Completion->Error);
        if (!Completion->Result)
        {
            ADD_FAILURE() << "datagram exchange completed without a typed result";
            co_return;
        }
        EXPECT_EQ(Completion->Result->Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_EQ(Completion->Result->Uploaded, 3U);
    }

    auto RunEgressResolverFailure(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        auto Server = std::make_shared<MiniDnsServer>(IoContext, MiniDnsServer::Behavior::NxDomain);
        Server->Start();
        Network::Dns::Config Configuration;
        Configuration.Servers = {Server->MakeConfig()};
        Configuration.DisableIpv6 = true;
        auto Resolver = std::make_shared<Network::Dns::Resolver>(IoContext.get_executor(), Configuration);
        Network::UdpEgress Egress(Resolver);
        Prism::Contract::DatagramExchangeRequest Request;
        Request.Target = {*Network::ParseHost("nx.local"), 53U};
        Request.Payload = {0x41U};
        Request.Timeout = std::chrono::seconds(4);
        const auto Result = co_await Egress.Exchange(std::move(Request));
        EXPECT_EQ(Result.Failure.Code, Prism::Fault::Code::DnsFailed);
        EXPECT_FALSE(static_cast<bool>(Result.Failure.Native));
        EXPECT_EQ(Result.Uploaded, 0U);
        const auto Shutdown = co_await Resolver->Shutdown();
        EXPECT_TRUE(Shutdown.has_value());
        Server->Close();
    }

    /**
     * @brief 接收回环请求，检查内容并向来源发送应答。
     * @param Receiver 借用的 socket，须存活至协程完成。
     * @param ExpectedRequest 按值接收的预期请求。
     * @param Reply 按值接收的应答字节。
     * @return 等待收发结束；接收超时或长度不符时提前返回。
     */
    auto ReceiveRequestThenReply(Net::ip::udp::socket& Receiver, std::vector<std::uint8_t> ExpectedRequest,
                                 std::vector<std::uint8_t> Reply)
        -> Net::awaitable<void>
    {
        std::vector<std::uint8_t> ReceivedRequest(ExpectedRequest.size());
        Net::ip::udp::endpoint Source;
        Net::steady_timer ReceiveDeadline(Receiver.get_executor());
        ReceiveDeadline.expires_after(std::chrono::seconds(2));
        using Net::experimental::awaitable_operators::operator||;
        const auto ReceivedOutcome =
            co_await (Receiver.async_receive_from(Net::buffer(ReceivedRequest), Source, Net::use_awaitable) ||
                      ReceiveDeadline.async_wait(Net::use_awaitable));
        if (ReceivedOutcome.index() != 0U)
        {
            ADD_FAILURE() << "loopback server did not receive the request";
            co_return;
        }
        const auto ReceivedBytes = std::get<0>(ReceivedOutcome);
        EXPECT_EQ(ReceivedBytes, ExpectedRequest.size());
        EXPECT_EQ(ReceivedRequest, ExpectedRequest);
        if (ReceivedBytes != ExpectedRequest.size())
            co_return;

        const auto Sent = co_await Receiver.async_send_to(Net::buffer(Reply), Source, Net::use_awaitable);
        EXPECT_EQ(Sent, Reply.size());
    }

    auto RunEgressLoopbackExchange(Net::io_context& IoContext, const std::size_t ReplySize)
        -> Net::awaitable<void>
    {
        using Udp = Net::ip::udp;
        Udp::socket Receiver(IoContext.get_executor(), Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        auto Resolver = std::make_shared<Network::Dns::Resolver>(IoContext.get_executor());
        Network::UdpEgress Egress(Resolver);

        std::vector<std::uint8_t> RequestPayload{0x10U, 0x20U, 0x30U, 0x40U, 0x50U};
        std::vector<std::uint8_t> ReplyPayload(ReplySize);
        for (std::size_t Index = 0; Index < ReplyPayload.size(); ++Index)
        {
            ReplyPayload[Index] = static_cast<std::uint8_t>((Index * 37U + 11U) % 256U);
        }

        Prism::Contract::DatagramExchangeRequest Request;
        Request.Target = {*Network::ParseHost("127.0.0.1"), Receiver.local_endpoint().port()};
        Request.Payload = RequestPayload;
        Request.Timeout = std::chrono::seconds(2);

        using Net::experimental::awaitable_operators::operator&&;
        const auto Result = co_await (Egress.Exchange(std::move(Request)) &&
                                      ReceiveRequestThenReply(Receiver, RequestPayload, ReplyPayload));
        EXPECT_TRUE(Result.Failure.Succeeded());
        EXPECT_EQ(Result.Source, Receiver.local_endpoint());
        EXPECT_EQ(Result.Uploaded, RequestPayload.size());
        EXPECT_EQ(Result.Payload, ReplyPayload);
        EXPECT_LE(Result.Payload.capacity(), ReplySize * 2U);
    }

    /**
     * @brief 接收一次数据报并向来源回复空数据报。
     * @param Receiver 借用的 socket，须存活至协程完成。
     * @return 等待接收和发送结束；调用方以 detached 启动，不接收异常。
     */
    auto ReplyWithEmptyDatagram(boost::asio::ip::udp::socket& Receiver)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 8> Request{};
        boost::asio::ip::udp::endpoint Source;
        (void)co_await Receiver.async_receive_from(Net::buffer(Request), Source, Net::use_awaitable);
        const std::array<std::byte, 0> Empty{};
        (void)co_await Receiver.async_send_to(Net::buffer(Empty), Source, Net::use_awaitable);
    }

    auto RunEgressEmptyReply(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        using Udp = Net::ip::udp;
        Udp::socket Receiver(IoContext.get_executor(), Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        auto Resolver = std::make_shared<Network::Dns::Resolver>(IoContext.get_executor());
        Network::UdpEgress Egress(Resolver);
        Net::co_spawn(IoContext, ReplyWithEmptyDatagram(Receiver), Net::detached);

        Prism::Contract::DatagramExchangeRequest Request;
        Request.Target = {*Network::ParseHost("127.0.0.1"), Receiver.local_endpoint().port()};
        Request.Payload = {0x41U};
        const auto Result = co_await Egress.Exchange(std::move(Request));
        EXPECT_TRUE(Result.Failure.Succeeded());
        EXPECT_TRUE(Result.Payload.empty());
        EXPECT_EQ(Result.Uploaded, 1U);
    }

    TEST(DnsDialSuite, ResolveLocalhost)
    {
        Net::io_context IoContext;
        Prism::Testing::RunCoro(IoContext, RunResolveLocalhost(IoContext));
    }

    TEST(DnsDialSuite, NegativeCache)
    {
        Net::io_context IoContext;
        Prism::Testing::RunCoro(IoContext, RunNegativeCache(IoContext));
    }

    TEST(DnsDialSuite, EgressTimeoutRetainsUploadedBytes)
    {
        Net::io_context IoContext;
        Prism::Testing::RunCoro(IoContext, RunEgressTimeoutProgress(IoContext, 3));
    }

    TEST(DnsDialSuite, EgressTimeoutRetainsZeroLengthDatagram)
    {
        Net::io_context IoContext;
        Prism::Testing::RunCoro(IoContext, RunEgressTimeoutProgress(IoContext, 0));
    }

    TEST(DnsDialSuite, EgressCancellationRetainsUploadedBytes)
    {
        Net::io_context IoContext;
        Prism::Testing::RunCoro(IoContext, RunEgressCancellationProgress(IoContext));
    }

    TEST(DnsDialSuite, EgressResolverReturnsNxDomainFailure)
    {
        Net::io_context IoContext;
        Prism::Testing::RunCoro(IoContext, RunEgressResolverFailure(IoContext));
    }

    TEST(DnsDialSuite, EgressCompletesLoopbackDatagramExchange)
    {
        Net::io_context IoContext;
        Prism::Testing::RunCoro(IoContext, RunEgressLoopbackExchange(IoContext, 4096U));
    }

    TEST(DnsDialSuite, EgressPreservesMaximumIpv4Datagram)
    {
        Net::io_context IoContext;
        Prism::Testing::RunCoro(IoContext, RunEgressLoopbackExchange(IoContext, 65507U));
    }

    TEST(DnsDialSuite, ResolverFailurePreservesHostNotFoundNativeCause)
    {
        const auto NativeCause = Net::error::make_error_code(Net::error::host_not_found);
        const auto Failure = Network::Dns::Detail::ResolverFailureFromBoost(NativeCause);

        EXPECT_EQ(Failure.Code, Prism::Fault::Code::DnsFailed);
        EXPECT_TRUE(Failure.Native);
        EXPECT_EQ(Failure.Native, static_cast<std::error_code>(NativeCause));
    }

    TEST(DnsDialSuite, EgressAcceptsAnEmptyReplyDatagram)
    {
        Net::io_context IoContext;
        Prism::Testing::RunCoro(IoContext, RunEgressEmptyReply(IoContext));
    }

} // namespace
