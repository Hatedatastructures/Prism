/** @file Provider.cpp @brief Hysteria2 数据报提供者的往返和错误路径测试。 */
#include "DgramKit.hpp"

namespace
{
    /** @brief 保存数据报往返测试的提供者、连接和目标。 */
    struct ProviderRoundtripRequest final
    {
        std::shared_ptr<MemDgram> ClientProvider;
        std::shared_ptr<MemDgram> ServerProvider;
        std::shared_ptr<Dgram> Client;
        std::shared_ptr<Dgram> Server;
        Address Target;
        std::string Payload;
        Address *ReceivedTarget;
        Hysteria2::DatagramPayload *ReceivedPayload;
    };

    auto RunProviderRoundtrip(ProviderRoundtripRequest Request)
        -> Net::awaitable<void>
    {
        const auto Payload = AsU8(std::string_view(Request.Payload));
        constexpr std::uint32_t SentSessionId = 17;
        const auto Sent = co_await Request.Client->AsyncSendTo(Request.Target, Payload, SentSessionId);
        EXPECT_TRUE(Sent.Succeeded());
        if (Sent.Failed())
        {
            co_await CloseProviders(Request.Client, Request.Server);
            co_return;
        }
        std::uint32_t SessionId = 0;
        const auto ReceiveError = co_await Request.Server->AsyncReceiveFrom(
            *Request.ReceivedTarget, *Request.ReceivedPayload, SessionId);
        EXPECT_EQ(ReceiveError, Error::None);
        EXPECT_EQ(SessionId, SentSessionId);
        if (ReceiveError == Error::None)
        {
            const Hysteria2::DatagramPayload ReplyPayload(
                Request.ReceivedPayload->rbegin(), Request.ReceivedPayload->rend());
            const auto Reply = co_await Request.Server->AsyncSendTo(
                *Request.ReceivedTarget, ReplyPayload, SessionId);
            EXPECT_TRUE(Reply.Succeeded());
            if (Reply.Succeeded())
            {
                Address EchoTarget;
                Hysteria2::DatagramPayload EchoPayload;
                std::uint32_t EchoSessionId = 0;
                const auto Echo = co_await Request.Client->AsyncReceiveFrom(
                    EchoTarget, EchoPayload, EchoSessionId);
                EXPECT_EQ(Echo, Error::None);
                EXPECT_EQ(EchoSessionId, SentSessionId);
                EXPECT_EQ(EchoTarget.Host, Request.Target.Host);
                EXPECT_EQ(EchoTarget.Port, Request.Target.Port);
                EXPECT_EQ(EchoPayload, ReplyPayload);
            }
        }
        co_await CloseProviders(Request.Client, Request.Server);
        EXPECT_TRUE(Request.ClientProvider->IsClosed());
        EXPECT_TRUE(Request.ServerProvider->IsClosed());
    }

    /** @brief 保存提供者短写测试的连接和目标。 */
    struct ProviderShortWriteRequest final
    {
        std::shared_ptr<MemDgram> ClientProvider;
        std::shared_ptr<Dgram> Client;
        std::shared_ptr<Dgram> Server;
        Address Target;
    };

    auto RunProviderShortWrite(ProviderShortWriteRequest Request)
        -> Net::awaitable<void>
    {
        Request.ClientProvider->MaxSend = 2;
        EXPECT_EQ((co_await Request.Client->AsyncSendTo(
            Request.Target, AsU8(std::string_view{"short"}), 0)).Code, Prism::Fault::Code::IoError);
        Request.ClientProvider->MaxSend = 0;
        co_await CloseProvider(Request.Server);
        EXPECT_EQ((co_await Request.Client->AsyncSendTo(
            Request.Target, AsU8(std::string_view{"closed"}), 0)).Code, Prism::Fault::Code::IoError);
        co_await CloseProvider(Request.Client);
        EXPECT_TRUE(Request.ClientProvider->IsClosed());
    }

}

    TEST(Hysteria2DgramProvider, MemoryProviderRoundtrip)
    {
        Net::io_context IoContext;
        auto [ClientProvider, ServerProvider] =
            MemDgram::MakePair(IoContext.get_executor());
        auto Client = std::make_shared<Dgram>(std::make_shared<DgramLink>(ClientProvider));
        auto Server = std::make_shared<Dgram>(std::make_shared<DgramLink>(ServerProvider));
        const auto Target = MakeAddress(AddressType::Domain, "example.com", 443);
        Address ReceivedTarget;
        Hysteria2::DatagramPayload ReceivedPayload;
        RunCoroutine(IoContext, RunProviderRoundtrip(ProviderRoundtripRequest{
            ClientProvider, ServerProvider, Client, Server, Target,
            "hysteria2-provider", &ReceivedTarget, &ReceivedPayload}));

        EXPECT_EQ(ReceivedTarget.Host, "example.com");
        EXPECT_EQ(ReceivedTarget.Port, 443u);
        EXPECT_EQ(std::string(ReceivedPayload.begin(), ReceivedPayload.end()), "hysteria2-provider");
    }

    /** @brief 标准 Hysteria2 UDPMessage 分片往返场景的拥有型状态。 */
    struct ReferenceUdpRoundtripState final
    {
        std::shared_ptr<Dgram> Client;
        std::shared_ptr<Dgram> Server;
        Address Target;
        Address ReceivedTarget;
        Address EchoTarget;
        Hysteria2::DatagramPayload Payload;
        Hysteria2::DatagramPayload ReceivedPayload;
        Hysteria2::DatagramPayload EchoPayload;
    };

    auto RunReferenceUdpRoundtrip(
        std::shared_ptr<ReferenceUdpRoundtripState> State)
        -> Net::awaitable<void>
    {
        constexpr std::uint32_t SentSessionId = 29;
        const auto Send = co_await State->Client->AsyncSendTo(State->Target, State->Payload, SentSessionId);
        EXPECT_TRUE(Send.Succeeded());
        if (Send.Failed())
        {
            co_await CloseProviders(State->Client, State->Server);
            co_return;
        }
        std::uint32_t SessionId = 0;
        const auto Receive = co_await State->Server->AsyncReceiveFrom(
            State->ReceivedTarget, State->ReceivedPayload, SessionId);
        EXPECT_EQ(Receive, Error::None);
        EXPECT_EQ(SessionId, SentSessionId);
        if (Receive != Error::None)
        {
            co_await CloseProviders(State->Client, State->Server);
            co_return;
        }
        EXPECT_EQ(State->ReceivedTarget.Host, State->Target.Host);
        EXPECT_EQ(State->ReceivedTarget.Port, State->Target.Port);
        EXPECT_EQ(State->ReceivedPayload, State->Payload);
        const auto Reply = co_await State->Server->AsyncSendTo(
            State->ReceivedTarget, State->ReceivedPayload, SessionId);
        EXPECT_TRUE(Reply.Succeeded());
        if (Reply.Failed())
        {
            co_await CloseProviders(State->Client, State->Server);
            co_return;
        }
        const auto Echo = co_await State->Client->AsyncReceiveFrom(
            State->EchoTarget, State->EchoPayload, SessionId);
        EXPECT_EQ(Echo, Error::None);
        EXPECT_EQ(SessionId, SentSessionId);
        EXPECT_EQ(State->EchoTarget.Host, State->Target.Host);
        EXPECT_EQ(State->EchoTarget.Port, State->Target.Port);
        EXPECT_EQ(State->EchoPayload, State->Payload);
        co_await CloseProviders(State->Client, State->Server);
    }

    TEST(Hysteria2DgramProvider, QuicProviderUsesReferenceUdpWire)
    {
        Net::io_context IoContext;
        auto [ClientProvider, ServerProvider] =
            MemDgram::MakePair(IoContext.get_executor());
        auto Client = std::make_shared<Dgram>(
            std::make_shared<DgramLink>(ClientProvider));
        auto Server = std::make_shared<Dgram>(
            std::make_shared<DgramLink>(ServerProvider));
        auto State = std::make_shared<ReferenceUdpRoundtripState>();
        State->Client = Client;
        State->Server = Server;
        State->Target = MakeAddress(AddressType::Domain, "example.com", 443);
        State->Payload.resize(4096U);
        for (std::size_t Index = 0; Index < State->Payload.size(); ++Index)
        {
            State->Payload[Index] = static_cast<std::uint8_t>((Index * 31U + 7U) & 0xFFU);
        }
        RunCoroutine(IoContext, RunReferenceUdpRoundtrip(State));

        EXPECT_TRUE(ClientProvider->IsClosed());
        EXPECT_TRUE(ServerProvider->IsClosed());
        ASSERT_EQ(ClientProvider->Sent.size(), 4U);
        ASSERT_EQ(ServerProvider->Sent.size(), 4U);
        for (const auto *Frames : {&ClientProvider->Sent, &ServerProvider->Sent})
        {
            for (std::size_t Index = 0; Index < Frames->size(); ++Index)
            {
                const auto &Wire = (*Frames)[Index];
                ASSERT_LE(Wire.size(), 1200U);
                ASSERT_GE(Wire.size(), 8U);
                EXPECT_EQ(Wire[6], std::byte{static_cast<std::uint8_t>(Index)});
                EXPECT_EQ(Wire[7], std::byte{4});
            }
        }
    }

    TEST(Hysteria2DgramProvider, ShortWriteAndCloseAreErrors)
    {
        Net::io_context IoContext;
        auto [ClientProvider, ServerProvider] =
            MemDgram::MakePair(IoContext.get_executor());
        const auto Target = MakeAddress(
            AddressType::Ipv4,
            "127.0.0.1",
            53);
        auto Client = std::make_shared<Dgram>(std::make_shared<DgramLink>(ClientProvider));
        auto Server = std::make_shared<Dgram>(std::make_shared<DgramLink>(ServerProvider));
        RunCoroutine(IoContext, RunProviderShortWrite(
            ProviderShortWriteRequest{ClientProvider, Client, Server, Target}));
    }
