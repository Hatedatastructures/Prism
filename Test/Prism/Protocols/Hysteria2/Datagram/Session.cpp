/**
 * @file Session.cpp
 * @brief Hysteria2 数据报会话生命周期测试。
 */
#include "DgramSupport.hpp"
#include <array>

namespace
{
    struct StreamDatagramRejectRequest final
    {
        std::shared_ptr<Dgram> Datagram;
        std::shared_ptr<MemoryStream> Peer;
    };

    /**
     * @brief 验证 stream-backed 数据报的收发均被拒绝。
     * @param Request 数据报 owner 与对端流。
     */
    auto RunStreamDatagramReject(StreamDatagramRejectRequest Request) -> Net::awaitable<void>
    {
        Address Source;
        std::vector<std::uint8_t> Payload;
        std::uint32_t SessionId = 0;
        EXPECT_EQ(co_await Request.Datagram->AsyncReceiveFrom(Source, Payload, SessionId), Error::Unsupported);
        EXPECT_EQ((co_await Request.Datagram->AsyncSendTo(
            MakeAddress(AddressType::Ipv4, "127.0.0.1", 53),
            AsU8Span(std::string_view{"payload"}), 0)).Native,
            static_cast<std::error_code>(Prism::make_error_code(Error::Unsupported)));
        Request.Datagram->Close();
        Request.Peer->Close();
    }

    /**
     * @brief 验证 stream-backed 数据报发送被拒绝。
     * @param Request 数据报 owner 与对端流。
     */
    auto RunStreamDatagramSendReject(StreamDatagramRejectRequest Request) -> Net::awaitable<void>
    {
        EXPECT_EQ((co_await Request.Datagram->AsyncSendTo(
            MakeAddress(AddressType::Ipv4, "93.184.216.34", 443),
            AsU8Span(std::string_view{"payload"}), 0)).Native,
            static_cast<std::error_code>(Prism::make_error_code(Error::Unsupported)));
        Request.Datagram->Close();
        Request.Peer->Close();
    }

    struct RawDatagramRequest final
    {
        std::shared_ptr<Dgram> Client;
        std::shared_ptr<Dgram> Server;
        std::string Payload;
    };

    /**
     * @brief 发送并接收一个真实 UDP 数据报，核对地址和完整 payload。
     * @param Request UDP 两端与拥有型 payload。
     */
    auto RunRawDatagram(RawDatagramRequest Request) -> Net::awaitable<void>
    {
        const auto SendError = co_await Request.Client->AsyncSendTo(
            MakeAddress(AddressType::Domain, "example.com", 443),
            AsU8Span(std::string_view(Request.Payload)), 0);
        EXPECT_TRUE(SendError.Succeeded());
        Address Target;
        std::vector<std::uint8_t> Received;
        std::uint32_t SessionId = 0;
        const auto ReceiveError = co_await Request.Server->AsyncReceiveFrom(Target, Received, SessionId);
        EXPECT_EQ(ReceiveError, Error::None);
        EXPECT_EQ(Target.Host, "example.com");
        EXPECT_EQ(std::string(Received.begin(), Received.end()), Request.Payload);
        Request.Server->Close();
        Request.Client->Close();
    }

    struct InvalidWireRequest final
    {
        std::shared_ptr<MemoryDatagramProvider> ClientProvider;
        std::shared_ptr<MemoryDatagramProvider> ServerProvider;
        std::vector<std::uint8_t> Wire;
        Error Expected{Error::BadMessage};
    };

    struct InvalidWireServerRequest final
    {
        std::shared_ptr<Dgram> Datagram;
        Error Expected;
    };

    auto RunInvalidWireServer(InvalidWireServerRequest Request) -> Net::awaitable<void>
    {
        Address Source;
        std::vector<std::uint8_t> Payload;
        std::uint32_t SessionId = 0;
        const auto ErrorValue = co_await Request.Datagram->AsyncReceiveFrom(Source, Payload, SessionId);
        EXPECT_EQ(ErrorValue, Request.Expected);
        Request.Datagram->Close();
    }

    /**
     * @brief 通过真实数据报 provider 注入非法 wire 并等待解析结果。
     * @param Request 数据报提供者、完整 wire 和预期错误。
     */
    auto RunInvalidWire(InvalidWireRequest Request) -> Net::awaitable<void>
    {
        auto Datagram = std::make_shared<Dgram>(
            std::make_shared<DatagramAdapter>(Request.ServerProvider));
        const auto ServerDone = SpawnServer(
            Datagram->Executor(),
            RunInvalidWireServer(InvalidWireServerRequest{Datagram, Request.Expected}));
        std::error_code ErrorCode;
        const auto Data = AsBytes(std::span<const std::uint8_t>(Request.Wire));
        const auto Sent = co_await Request.ClientProvider->Send(Data, ErrorCode);
        EXPECT_FALSE(ErrorCode);
        EXPECT_EQ(Sent, Data.size());
        const auto ServerCompleted = co_await ServerDone->async_receive(Net::use_awaitable);
        EXPECT_TRUE(ServerCompleted);
        Request.ClientProvider->Close();
    }

    struct PeerClosedRequest final
    {
        std::shared_ptr<Dgram> Datagram;
        std::shared_ptr<MemoryStream> Peer;
    };

    /**
     * @brief 验证对端 EOF 后数据报 owner 的错误收口。
     * @param Request 数据报 owner 与对端流。
     */
    auto RunPeerClosed(PeerClosedRequest Request) -> Net::awaitable<void>
    {
        Request.Peer->Close();
        Address Source;
        std::vector<std::uint8_t> Payload;
        std::uint32_t SessionId = 0;
        const auto ErrorValue = co_await Request.Datagram->AsyncReceiveFrom(Source, Payload, SessionId);
        EXPECT_EQ(ErrorValue, Error::Unsupported);
        Request.Datagram->Close();
    }

    struct AssociationPair final
    {
        std::shared_ptr<Dgram> Client;
        std::shared_ptr<Dgram> Server;
    };

    auto ExerciseInterleavedAssociations(AssociationPair Pair) -> Net::awaitable<void>
    {
        const auto Target = MakeAddress(AddressType::Domain, "example.com", 443);
        const std::vector<std::uint8_t> FirstPayload{1U};
        const std::vector<std::uint8_t> SecondPayload{2U};
        const auto FirstSend = co_await Pair.Client->AsyncSendTo(Target, FirstPayload, 11U);
        const auto SecondSend = co_await Pair.Client->AsyncSendTo(Target, SecondPayload, 22U);
        EXPECT_TRUE(FirstSend.Succeeded());
        EXPECT_TRUE(SecondSend.Succeeded());
        if (FirstSend.Failed() || SecondSend.Failed()) co_return;

        Address FirstTarget;
        Address SecondTarget;
        std::vector<std::uint8_t> FirstReceived;
        std::vector<std::uint8_t> SecondReceived;
        std::uint32_t FirstSession = 0;
        std::uint32_t SecondSession = 0;
        const auto FirstRead = co_await Pair.Server->AsyncReceiveFrom(
            FirstTarget, FirstReceived, FirstSession);
        const auto SecondRead = co_await Pair.Server->AsyncReceiveFrom(
            SecondTarget, SecondReceived, SecondSession);
        EXPECT_EQ(FirstRead, Error::None);
        EXPECT_EQ(SecondRead, Error::None);
        EXPECT_EQ(FirstSession, 11U);
        EXPECT_EQ(SecondSession, 22U);
        EXPECT_EQ(FirstReceived, FirstPayload);
        EXPECT_EQ(SecondReceived, SecondPayload);
        if (FirstRead != Error::None || SecondRead != Error::None) co_return;

        const auto SecondReply = co_await Pair.Server->AsyncSendTo(
            SecondTarget, SecondReceived, SecondSession);
        const auto FirstReply = co_await Pair.Server->AsyncSendTo(
            FirstTarget, FirstReceived, FirstSession);
        EXPECT_TRUE(SecondReply.Succeeded());
        EXPECT_TRUE(FirstReply.Succeeded());
        if (SecondReply.Failed() || FirstReply.Failed()) co_return;

        Address EchoTarget;
        std::vector<std::uint8_t> Echo;
        std::uint32_t EchoSession = 0;
        EXPECT_EQ(co_await Pair.Client->AsyncReceiveFrom(EchoTarget, Echo, EchoSession), Error::None);
        EXPECT_EQ(EchoSession, 22U);
        EXPECT_EQ(Echo, SecondPayload);
        EXPECT_EQ(co_await Pair.Client->AsyncReceiveFrom(EchoTarget, Echo, EchoSession), Error::None);
        EXPECT_EQ(EchoSession, 11U);
        EXPECT_EQ(Echo, FirstPayload);

        const std::array<Address, 3> Endpoints{{
            MakeAddress(AddressType::Ipv4, "127.0.0.1", 0),
            MakeAddress(AddressType::Ipv6, "::1", 65535),
            MakeAddress(AddressType::Domain, "long-datagram-target.example", 53),
        }};
        for (const auto &Endpoint : Endpoints)
        {
            const auto Sent = co_await Pair.Client->AsyncSendTo(Endpoint, FirstPayload, 33U);
            EXPECT_TRUE(Sent.Succeeded());
            if (Sent.Failed()) co_return;
            Address ReceivedEndpoint;
            std::vector<std::uint8_t> ReceivedPayload;
            std::uint32_t ReceivedSession = 0;
            const auto Read = co_await Pair.Server->AsyncReceiveFrom(
                ReceivedEndpoint, ReceivedPayload, ReceivedSession);
            EXPECT_EQ(Read, Error::None);
            if (Read != Error::None) co_return;
            EXPECT_EQ(ReceivedEndpoint.Type, Endpoint.Type);
            EXPECT_EQ(ReceivedEndpoint.Host, Endpoint.Host);
            EXPECT_EQ(ReceivedEndpoint.Port, Endpoint.Port);
            EXPECT_EQ(ReceivedPayload, FirstPayload);
            EXPECT_EQ(ReceivedSession, 33U);
        }
        const auto Invalid = MakeAddress(AddressType::Ipv4, "999.1.1.1", 53);
        EXPECT_EQ((co_await Pair.Client->AsyncSendTo(Invalid, FirstPayload, 33U)).Native,
            static_cast<std::error_code>(Prism::make_error_code(Error::BadAddress)));
    }

    auto RunInterleavedAssociations(AssociationPair Pair) -> Net::awaitable<void>
    {
        std::exception_ptr Failure;
        try { co_await ExerciseInterleavedAssociations(Pair); }
        catch (...) { Failure = std::current_exception(); }
        EXPECT_TRUE(Pair.Client->Close());
        EXPECT_TRUE(Pair.Server->Close());
        EXPECT_TRUE(co_await Pair.Client->Activity()->Drain());
        EXPECT_TRUE(co_await Pair.Server->Activity()->Drain());
        if (Failure) std::rethrow_exception(Failure);
    }
}

TEST(Hysteria2DgramSession, InterleavedAssociationsKeepReplyIdentity)
{
    Net::io_context IoContext;
    auto [ClientProvider, ServerProvider] = MemoryDatagramProvider::MakePair(IoContext.get_executor());
    auto Client = std::make_shared<Dgram>(std::make_shared<DatagramAdapter>(ClientProvider), true);
    auto Server = std::make_shared<Dgram>(std::make_shared<DatagramAdapter>(ServerProvider), true);
    std::exception_ptr Failure;
    bool Completed = false;
    Net::co_spawn(IoContext, RunInterleavedAssociations({Client, Server}),
        [&Failure, &Completed](std::exception_ptr ErrorValue)
        {
            Failure = std::move(ErrorValue);
            Completed = true;
        });
    IoContext.run();
    EXPECT_TRUE(Completed);
    if (Failure) std::rethrow_exception(Failure);
}

TEST(Hysteria2DgramSession, StreamBackedDatagramIsRejected)
    {
        Net::io_context IoContext;
        auto [ClientMemory, ServerMemory] =
            MakeMemoryPair(IoContext.get_executor());
        auto Peer = std::make_shared<MemoryStream>(std::move(ServerMemory));
        auto Datagram = std::make_shared<Dgram>(
            std::make_shared<MemoryStream>(std::move(ClientMemory)));
        RunCoroutine(IoContext, RunStreamDatagramReject(
            StreamDatagramRejectRequest{Datagram, Peer}));
    }

    TEST(Hysteria2DgramSession, StreamBackedSendIsRejected)
    {
        Net::io_context IoContext;
        auto [ClientMemory, ServerMemory] =
            MakeMemoryPair(IoContext.get_executor());
        auto Peer = std::make_shared<MemoryStream>(std::move(ServerMemory));
        auto Datagram = std::make_shared<Dgram>(
            std::make_shared<MemoryStream>(std::move(ClientMemory)));
        RunCoroutine(IoContext, RunStreamDatagramSendReject(
            StreamDatagramRejectRequest{Datagram, Peer}));
    }

    TEST(Hysteria2DgramSession, RawUdpDatagramKeepsFrameBoundary)
    {
        Net::io_context IoContext;
        auto RawServer = std::make_shared<Unreliable>(
            IoContext.get_executor());
        auto RawClient = std::make_shared<Unreliable>(
            IoContext.get_executor());
        boost::system::error_code OpenError;
        RawServer->NativeSocket().open(
            Net::ip::udp::v4(),
            OpenError);
        RawServer->NativeSocket().bind(
            {Net::ip::address_v4::loopback(), 0},
            OpenError);
        EXPECT_FALSE(OpenError);
        const auto ServerEndpoint = RawServer->NativeSocket().local_endpoint();
        EXPECT_TRUE(
            RawClient->Connect(
                "127.0.0.1:" +
                std::to_string(ServerEndpoint.port())));
        auto Server = std::make_shared<Dgram>(RawServer);
        auto Client = std::make_shared<Dgram>(RawClient);
        const std::string Payload = "udp-payload-without-truncation";
        RunCoroutine(IoContext, RunRawDatagram(
            RawDatagramRequest{Client, Server, Payload}));
    }

    TEST(Hysteria2DgramSession, BadKindRejected)
    {
        Net::io_context IoContext;
        auto [ClientProvider, ServerProvider] =
            MemoryDatagramProvider::MakePair(IoContext.get_executor());
        const std::vector<std::uint8_t> Wire{0x01, 0, 0, 0, 0, 0, 0, 0, 0};
        RunCoroutine(IoContext, RunInvalidWire(
            InvalidWireRequest{ClientProvider, ServerProvider, Wire, Error::BadMessage}));
    }

    TEST(Hysteria2DgramSession, BadAtypRejected)
    {
        Net::io_context IoContext;
        auto [ClientProvider, ServerProvider] =
            MemoryDatagramProvider::MakePair(IoContext.get_executor());
        // UDP Kind + Session/packet Id(8) + 非法 ATYP
        const auto Wire = BuildReceiveWire(ReceiveWireRequest{0x99, {}, 0, {}});
        RunCoroutine(IoContext, RunInvalidWire(
            InvalidWireRequest{ClientProvider, ServerProvider, Wire, Error::BadMessage}));
    }

    TEST(Hysteria2DgramSession, PeerClosedEof)
    {
        Net::io_context IoContext;
        auto [ClientMemory, ServerMemory] =
            MakeMemoryPair(IoContext.get_executor());
        auto Peer = std::make_shared<MemoryStream>(std::move(ClientMemory));
        auto Datagram = std::make_shared<Dgram>(
            std::make_shared<MemoryStream>(std::move(ServerMemory)));
        RunCoroutine(IoContext, RunPeerClosed(PeerClosedRequest{Datagram, Peer}));
    }
