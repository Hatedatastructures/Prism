/**
 * @file ProviderTest.cpp
 * @brief TUIC 数据报 provider 连接行为测试。
 * @details 覆盖内存 QUIC provider 的收发往返、短写与关闭错误。
 */

#include <Prism/Protocols/Tuic/Dgram.hpp>
#include <Prism/Protocols/Tuic/Tuic.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <cstdint>
#include <exception>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <TestSupport/Prism/Quic/MemoryProvider.hpp>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Tuic = Prism::Tuic;
    using Prism::AsU8Span;
    using Prism::Error;
    using Prism::Testing::MemoryDatagramProvider;
    using SharedDgram = std::shared_ptr<Tuic::Dgram<>>;

    /** @brief 驱动协程运行并传递异常。 */
    template <typename A>
    auto RunCoroutine(Net::io_context& IoContext, A Coroutine) -> void
    {
        IoContext.restart();
        std::exception_ptr Exception;
        Net::co_spawn(IoContext, std::move(Coroutine),
            [&](std::exception_ptr ErrorValue)
            {
                Exception = ErrorValue;
                IoContext.stop();
            });
        IoContext.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    /** @brief 构造固定 IPv4 目标地址。 */
    auto MakeDestination() -> Tuic::Address
    {
        Tuic::Address Destination{};
        Destination.Type = Tuic::AddressType::Ipv4;
        Destination.Host = "93.184.216.34";
        Destination.Port = 443;
        return Destination;
    }

    /** @brief 验证 provider 短写错误以及关闭后的发送错误。 */
    auto RunShortWriteClose(MemoryDatagramProvider& Provider, SharedDgram Client, SharedDgram Server)
        -> Net::awaitable<void>
    {
        const auto Target = MakeDestination();
        Provider.MaxSend = 2;
        Tuic::DatagramSendRequest ShortRequest{0U, Target, Tuic::DatagramPayload{'s', 'h', 'o', 'r', 't'}};
        const auto ShortWrite = co_await Client->AsyncSendTo(std::move(ShortRequest));
        EXPECT_EQ(ShortWrite.Native, static_cast<std::error_code>(Prism::make_error_code(Error::IoError)));
        Provider.MaxSend = 0;
        const auto CloseCommand = Server->Close();
        EXPECT_TRUE(CloseCommand);
        const auto CloseDrain = co_await Server->Activity()->Drain();
        EXPECT_TRUE(CloseDrain);
        Tuic::DatagramSendRequest ClosedRequest{0U, Target,
            Tuic::DatagramPayload{'c', 'l', 'o', 's', 'e', 'd'}};
        const auto ClosedWrite = co_await Client->AsyncSendTo(std::move(ClosedRequest));
        EXPECT_EQ(ClosedWrite.Code, Prism::Fault::Code::IoError);
        EXPECT_EQ(ClosedWrite.Native,
            static_cast<std::error_code>(Prism::make_error_code(Error::BrokenPipe)));
        (void)Client->Close();
    }

    auto RunMemoryRoundtrip(SharedDgram Client, SharedDgram Server, Tuic::ReceivedDatagram& Received)
        -> Net::awaitable<void>
    {
        const auto Target = MakeDestination();
        const auto Payload = AsU8Span(std::string_view{"tuic-provider"});
        const auto ClientTransport = Client->Stream();
        const auto ServerTransport = Server->Stream();
        Tuic::DatagramSendRequest Request{0U, Target,
            std::vector<std::uint8_t>(Payload.begin(), Payload.end())};
        const auto Sent = co_await Client->AsyncSendTo(std::move(Request));
        EXPECT_TRUE(Sent.Succeeded());
        const auto Read = co_await Server->AsyncReceiveFrom(Received);
        EXPECT_TRUE(Read.Succeeded());
        Tuic::DatagramSendRequest ReplyRequest{Received.AssocId, Received.Target, Received.Payload};
        const auto Reply = co_await Server->AsyncSendTo(std::move(ReplyRequest));
        EXPECT_TRUE(Reply.Succeeded());
        EXPECT_TRUE(Client->Close());
        EXPECT_TRUE(Server->Close());
        EXPECT_TRUE(co_await Client->Activity()->Drain());
        EXPECT_TRUE(co_await Server->Activity()->Drain());
        EXPECT_TRUE(co_await ClientTransport->Activity()->Drain());
        EXPECT_TRUE(co_await ServerTransport->Activity()->Drain());
    }

    TEST(TuicDgramProvider, MemoryProviderRoundtrip)
    {
        Net::io_context ioc;
        auto [ClientProvider, ServerProvider] = MemoryDatagramProvider::MakePair(ioc.get_executor());
        auto Client = Tuic::ConnectPacket(ClientProvider, Tuic::ClientConfig{});
        auto Server = Tuic::AcceptPacket(ServerProvider, Tuic::ServerConfig{});
        ASSERT_TRUE(Client);
        ASSERT_TRUE(Server);

        const auto Target = MakeDestination();
        Tuic::ReceivedDatagram Received;
        RunCoroutine(ioc, RunMemoryRoundtrip(*Client, *Server, Received));

        EXPECT_EQ(Received.AssocId, 0U);
        EXPECT_EQ(Received.Target.Host, Target.Host);
        EXPECT_EQ(Received.Target.Port, Target.Port);
        EXPECT_EQ(std::string(Received.Payload.begin(), Received.Payload.end()), "tuic-provider");
    }

    TEST(TuicDgramProvider, ShortWriteAndCloseAreErrors)
    {
        Net::io_context ioc;
        auto [ClientProvider, ServerProvider] = MemoryDatagramProvider::MakePair(ioc.get_executor());
        auto Client = Tuic::ConnectPacket(ClientProvider, Tuic::ClientConfig{});
        auto Server = Tuic::AcceptPacket(ServerProvider, Tuic::ServerConfig{});
        ASSERT_TRUE(Client);
        ASSERT_TRUE(Server);

        RunCoroutine(ioc, RunShortWriteClose(*ClientProvider, Client.value(), Server.value()));
    }

} // namespace
