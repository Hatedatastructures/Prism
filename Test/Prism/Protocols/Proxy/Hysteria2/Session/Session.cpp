/**
 * @file Session.cpp
 * @brief Hysteria2 数据报会话生命周期测试。
 */
#include <array>

#include "../Assoc/DgramKit.hpp"

namespace
{
    /** @brief 保存数据报拒绝流操作测试的连接和对端。 */
    struct StreamDatagramRejectRequest final
    {
        std::shared_ptr<Dgram> Datagram;
        std::shared_ptr<MemStream> Peer;
    };

    /**
     * @brief 验证 stream-backed 数据报的收发均被拒绝。
     * @param Request 数据报 owner 与对端流。
     */
    auto RunStreamDatagramReject(StreamDatagramRejectRequest Request)
        -> Net::awaitable<void>
    {
        Address Source;
        Hysteria2::DatagramPayload Payload;
        std::uint32_t SessionId = 0;
        EXPECT_EQ(co_await Request.Datagram->AsyncReceiveFrom(Source, Payload, SessionId),
            Error::Unsupported);
        EXPECT_EQ((co_await Request.Datagram->AsyncSendTo(MakeAddress(AddressType::Ipv4, "127.0.0.1", 53),
                       AsU8(std::string_view{"payload"}), 0))
                      .Native,
            static_cast<std::error_code>(Prism::make_error_code(Error::Unsupported)));
        co_await CloseProvider(Request.Datagram);
        const auto Closed = Request.Peer->Close();
        EXPECT_TRUE(Closed);
        if (!Closed)
        {
            co_return;
        }
        EXPECT_TRUE(co_await Request.Peer->AwaitCloseDispatch());
        const auto Activity = Request.Peer->Activity();
        EXPECT_TRUE(Activity);
        if (Activity)
        {
            EXPECT_TRUE(co_await Activity->Drain());
            EXPECT_TRUE(Activity->IsRetired());
        }
    }

    /** @brief 保存无效报文测试的提供者、输入和预期错误。 */
    struct InvalidWireRequest final
    {
        std::shared_ptr<MemDgram> ClientProvider;
        std::shared_ptr<MemDgram> ServerProvider;
        std::vector<std::uint8_t> Wire;
        Error Expected{Error::BadMessage};
    };

    /** @brief 保存服务端无效数据报测试的连接和预期错误。 */
    struct InvalidWireServerRequest final
    {
        std::shared_ptr<Dgram> Datagram;
        Error Expected;
    };

    auto RunInvalidWireServer(InvalidWireServerRequest Request)
        -> Net::awaitable<void>
    {
        Address Source;
        Hysteria2::DatagramPayload Payload;
        std::uint32_t SessionId = 0;
        const auto ErrorValue = co_await Request.Datagram->AsyncReceiveFrom(Source, Payload, SessionId);
        EXPECT_EQ(ErrorValue, Request.Expected);
        co_await CloseProvider(Request.Datagram);
    }

    /**
     * @brief 通过真实数据报 provider 注入非法 wire 并等待解析结果。
     * @param Request 数据报提供者、完整 wire 和预期错误。
     */
    auto RunInvalidWire(InvalidWireRequest Request)
        -> Net::awaitable<void>
    {
        auto Datagram = std::make_shared<Dgram>(std::make_shared<DgramLink>(Request.ServerProvider));
        const auto ServerDone = SpawnServer(Datagram->Executor(),
            RunInvalidWireServer(InvalidWireServerRequest{Datagram, Request.Expected}));
        std::error_code ErrorCode;
        const auto Data = AsBytes(std::span<const std::uint8_t>(Request.Wire));
        const auto Sent = co_await Request.ClientProvider->Send(Data, ErrorCode);
        EXPECT_FALSE(ErrorCode);
        EXPECT_EQ(Sent, Data.size());
        if (ErrorCode || Sent != Data.size())
        {
            Request.ClientProvider->Close();
        }
        const auto ServerCompleted = co_await ServerDone->async_receive(Net::use_awaitable);
        EXPECT_TRUE(ServerCompleted);
        Request.ClientProvider->Close();
        EXPECT_TRUE(Request.ClientProvider->IsClosed());
        EXPECT_TRUE(Request.ServerProvider->IsClosed());
    }

    /** @brief 保存数据报测试的客户端和服务端连接。 */
    struct AssociationPair final
    {
        std::shared_ptr<Dgram> Client;
        std::shared_ptr<Dgram> Server;
    };

    auto ExerciseInterleavedAssociations(AssociationPair Pair)
        -> Net::awaitable<void>
    {
        const auto Target = MakeAddress(AddressType::Domain, "example.com", 443);
        const Hysteria2::DatagramPayload FirstPayload(1200U, 0x31U);
        const Hysteria2::DatagramPayload SecondPayload{2U};
        const auto FirstSend = co_await Pair.Client->AsyncSendTo(Target, FirstPayload, 11U);
        const auto SecondSend = co_await Pair.Client->AsyncSendTo(Target, SecondPayload, 22U);
        EXPECT_TRUE(FirstSend.Succeeded());
        EXPECT_TRUE(SecondSend.Succeeded());
        if (FirstSend.Failed() || SecondSend.Failed())
            co_return;

        Address FirstTarget;
        Address SecondTarget;
        Hysteria2::DatagramPayload FirstReceived;
        Hysteria2::DatagramPayload SecondReceived;
        std::uint32_t FirstSession = 0;
        std::uint32_t SecondSession = 0;
        const auto FirstRead =
            co_await Pair.Server->AsyncReceiveFrom(FirstTarget, FirstReceived, FirstSession);
        const auto SecondRead =
            co_await Pair.Server->AsyncReceiveFrom(SecondTarget, SecondReceived, SecondSession);
        EXPECT_EQ(FirstRead, Error::None);
        EXPECT_EQ(SecondRead, Error::None);
        EXPECT_EQ(FirstSession, 11U);
        EXPECT_EQ(SecondSession, 22U);
        EXPECT_EQ(FirstReceived, FirstPayload);
        EXPECT_EQ(SecondReceived, SecondPayload);
        if (FirstRead != Error::None || SecondRead != Error::None)
            co_return;

        const auto SecondReply =
            co_await Pair.Server->AsyncSendTo(SecondTarget, SecondReceived, SecondSession);
        const auto FirstReply = co_await Pair.Server->AsyncSendTo(FirstTarget, FirstReceived, FirstSession);
        EXPECT_TRUE(SecondReply.Succeeded());
        EXPECT_TRUE(FirstReply.Succeeded());
        if (SecondReply.Failed() || FirstReply.Failed())
            co_return;

        Address EchoTarget;
        Hysteria2::DatagramPayload Echo;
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
        for (const auto& Endpoint : Endpoints)
        {
            const auto Sent = co_await Pair.Client->AsyncSendTo(Endpoint, FirstPayload, 33U);
            EXPECT_TRUE(Sent.Succeeded());
            if (Sent.Failed())
                co_return;
            Address ReceivedEndpoint;
            Hysteria2::DatagramPayload ReceivedPayload;
            std::uint32_t ReceivedSession = 0;
            const auto Read =
                co_await Pair.Server->AsyncReceiveFrom(ReceivedEndpoint, ReceivedPayload, ReceivedSession);
            EXPECT_EQ(Read, Error::None);
            if (Read != Error::None)
                co_return;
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

    auto RunInterleavedAssociations(AssociationPair Pair)
        -> Net::awaitable<void>
    {
        std::exception_ptr Failure;
        try
        {
            co_await ExerciseInterleavedAssociations(Pair);
        }
        catch (...)
        {
            Failure = std::current_exception();
        }
        co_await CloseProviders(Pair.Client, Pair.Server);
        if (Failure)
            std::rethrow_exception(Failure);
    }
} // namespace

TEST(Hysteria2DgramSession, InterleavedAssociationsKeepReplyIdentity)
{
    Net::io_context IoContext;
    auto [ClientProvider, ServerProvider] = MemDgram::MakePair(IoContext.get_executor());
    auto Client = std::make_shared<Dgram>(std::make_shared<DgramLink>(ClientProvider));
    auto Server = std::make_shared<Dgram>(std::make_shared<DgramLink>(ServerProvider));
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
    EXPECT_TRUE(ClientProvider->IsClosed());
    EXPECT_TRUE(ServerProvider->IsClosed());
    if (Failure)
        std::rethrow_exception(Failure);
}

TEST(Hysteria2DgramSession, StreamBackedDatagramIsRejected)
{
    Net::io_context IoContext;
    auto [ClientMemory, ServerMemory] = MakeMemoryPair(IoContext.get_executor());
    auto Peer = std::make_shared<MemStream>(std::move(ServerMemory));
    auto Datagram = std::make_shared<Dgram>(std::make_shared<MemStream>(std::move(ClientMemory)));
    RunCoroutine(IoContext, RunStreamDatagramReject(StreamDatagramRejectRequest{Datagram, Peer}));
}

TEST(Hysteria2DgramSession, ZeroFragmentCountRejected)
{
    Net::io_context IoContext;
    auto [ClientProvider, ServerProvider] = MemDgram::MakePair(IoContext.get_executor());
    const std::vector<std::uint8_t> Wire{0, 0, 0, 0, 0, 0, 0, 0, 1};
    RunCoroutine(IoContext,
        RunInvalidWire(InvalidWireRequest{ClientProvider, ServerProvider, Wire, Error::BadMessage}));
}

TEST(Hysteria2DgramSession, InvalidEndpointRejected)
{
    Net::io_context IoContext;
    auto [ClientProvider, ServerProvider] = MemDgram::MakePair(IoContext.get_executor());
    const std::vector<std::uint8_t> Wire{0, 0, 0, 0, 0, 0, 0, 1, 3, 'b', 'a', 'd'};
    RunCoroutine(IoContext,
        RunInvalidWire(InvalidWireRequest{ClientProvider, ServerProvider, Wire, Error::BadAddress}));
}
