/**
 * @file ProvTest.cpp
 * @brief TUIC 数据报 provider 连接行为测试。
 * @details 覆盖收发往返、短写与关闭错误。
 * @note 测试使用内存 QUIC provider。
 */

#include <Prism/Protocols/Proxy/Tuic/Packet/Packet.hpp>
#include <Prism/Protocols/Proxy/Tuic/Tuic.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <cstdint>
#include <exception>
#include <memory>
#include <string>
#include <system_error>
#include <TestSupport/Prism/Provider/QuicMemDgram.hpp>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    namespace Tuic = Prism::Tuic;
    using Prism::Error;
    using Prism::Testing::MemDgram;
    using SharedDgram = std::shared_ptr<Tuic::Dgram<>>;

    /**
     * @brief 驱动协程运行并传递异常。
     * @tparam Awaitable 测试协程类型。
     * @param IoContext 运行协程的事件循环。
     * @param Coroutine 待运行的协程。
     */
    template <typename Awaitable>
    auto RunCoroutine(Net::io_context& IoContext, Awaitable Coroutine)
        -> void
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

    /**
     * @brief 构造固定 IPv4 目标地址。
     * @return 测试使用的目标地址和端口。
     */
    auto MakeDestination()
        -> Tuic::Address
    {
        Tuic::Address Destination{};
        Destination.Type = Tuic::AddressType::Ipv4;
        Destination.Host = "93.184.216.34";
        Destination.Port = 443;
        return Destination;
    }

    /**
     * @brief 验证 provider 短写错误以及关闭后的发送错误。
     * @param Provider 借用的测试 provider，须保持至协程完成。
     * @param Client 客户端数据报连接共享句柄。
     * @param Server 服务端数据报连接共享句柄。
     * @return 等待发送和关闭断言结束。
     */
    auto RunShortWriteClose(MemDgram& Provider, SharedDgram Client, SharedDgram Server)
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

    /** @brief 一次 provider 往返使用的连接、载荷和接收结果。 */
    struct RoundtripRequest final
    {
        /** @brief 共享持有的客户端协议连接。 */
        SharedDgram Client;
        /** @brief 共享持有的服务端协议连接。 */
        SharedDgram Server;
        /** @brief 按值持有的请求载荷。 */
        Tuic::DatagramPayload Payload;
        /** @brief 借用的服务端接收结果。 */
        Tuic::ReceivedDatagram& Received;
    };

    /**
     * @brief 通过 provider 核对双向数据报并排空两端载体。
     * @param Value 按值持有连接和载荷，接收结果须保持至协程完成。
     * @return 等待收发和两端排空尝试结束。
     */
    auto RunMemoryRoundtrip(RoundtripRequest Value)
        -> Net::awaitable<void>
    {
        const auto Target = MakeDestination();
        const auto ClientTransport = Value.Client->Stream();
        const auto ServerTransport = Value.Server->Stream();
        Tuic::DatagramSendRequest Request{0U, Target, Value.Payload};
        const auto Sent = co_await Value.Client->AsyncSendTo(std::move(Request));
        EXPECT_TRUE(Sent.Succeeded());
        if (Sent.Succeeded())
        {
            const auto Read = co_await Value.Server->AsyncReceiveFrom(Value.Received);
            EXPECT_TRUE(Read.Succeeded());
            if (Read.Succeeded())
            {
                Tuic::DatagramSendRequest ReplyRequest{Value.Received.AssocId, Value.Received.Target,
                    Value.Received.Payload};
                const auto Reply = co_await Value.Server->AsyncSendTo(std::move(ReplyRequest));
                EXPECT_TRUE(Reply.Succeeded());
                if (Reply.Succeeded())
                {
                    Tuic::ReceivedDatagram Echo;
                    EXPECT_TRUE((co_await Value.Client->AsyncReceiveFrom(Echo)).Succeeded());
                    EXPECT_EQ(Echo.AssocId, Value.Received.AssocId);
                    EXPECT_EQ(Echo.Payload, Value.Payload);
                }
            }
        }
        EXPECT_TRUE(Value.Client->Close());
        EXPECT_TRUE(Value.Server->Close());
        EXPECT_TRUE(co_await Value.Client->Activity()->Drain());
        EXPECT_TRUE(co_await Value.Server->Activity()->Drain());
        EXPECT_TRUE(co_await ClientTransport->Activity()->Drain());
        EXPECT_TRUE(co_await ServerTransport->Activity()->Drain());
    }

    TEST(TuicDgramProvider, MemoryProviderRoundtrip)
    {
        Net::io_context IoContext;
        auto [ClientProvider, ServerProvider] = MemDgram::MakePair(IoContext.get_executor());
        auto Client = Tuic::MakeDgram(ClientProvider);
        auto Server = Tuic::MakeDgram(ServerProvider);
        ASSERT_TRUE(Client);
        ASSERT_TRUE(Server);

        const auto Target = MakeDestination();
        Tuic::ReceivedDatagram Received;
        const Tuic::DatagramPayload Payload{'t', 'u', 'i', 'c', '-', 'p', 'r', 'o', 'v', 'i', 'd', 'e', 'r'};
        RunCoroutine(IoContext, RunMemoryRoundtrip({*Client, *Server, Payload, Received}));

        EXPECT_EQ(Received.AssocId, 0U);
        EXPECT_EQ(Received.Target.Host, Target.Host);
        EXPECT_EQ(Received.Target.Port, Target.Port);
        EXPECT_EQ(std::string(Received.Payload.begin(), Received.Payload.end()), "tuic-provider");
    }

    TEST(TuicDgramProvider, LargePacketFragmentsAndRoundtrips)
    {
        Net::io_context IoContext;
        auto [ClientProvider, ServerProvider] = MemDgram::MakePair(IoContext.get_executor());
        auto Client = Tuic::MakeDgram(ClientProvider);
        auto Server = Tuic::MakeDgram(ServerProvider);
        ASSERT_TRUE(Client);
        ASSERT_TRUE(Server);
        Tuic::DatagramPayload Payload(4096U, 0U);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
        {
            Payload[Index] = static_cast<std::uint8_t>((Index * 37U) & 0xFFU);
        }
        Tuic::ReceivedDatagram Received;
        RunCoroutine(IoContext, RunMemoryRoundtrip({*Client, *Server, Payload, Received}));
        EXPECT_EQ(Received.Target.Host, "93.184.216.34");
        EXPECT_EQ(Received.Payload, Payload);
        EXPECT_GT(ClientProvider->Sent.size(), 1U);
        EXPECT_GT(ServerProvider->Sent.size(), 1U);
        for (const auto& Frame : ClientProvider->Sent)
        {
            EXPECT_LE(Frame.size(), 1200U);
        }
        for (const auto& Frame : ServerProvider->Sent)
        {
            EXPECT_LE(Frame.size(), 1200U);
        }
    }

    TEST(TuicDgramProvider, ShortWriteAndCloseAreErrors)
    {
        Net::io_context IoContext;
        auto [ClientProvider, ServerProvider] = MemDgram::MakePair(IoContext.get_executor());
        auto Client = Tuic::MakeDgram(ClientProvider);
        auto Server = Tuic::MakeDgram(ServerProvider);
        ASSERT_TRUE(Client);
        ASSERT_TRUE(Server);

        RunCoroutine(IoContext, RunShortWriteClose(*ClientProvider, Client.value(), Server.value()));
    }

} // namespace
