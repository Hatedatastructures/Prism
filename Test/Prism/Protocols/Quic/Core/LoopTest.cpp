/**
 * @file LoopTest.cpp
 * @brief 测试原生 QUIC 回环握手、流和数据报收发。
 */
#include <Prism/Protocols/Quic/Native/NativeConn.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>

#include <chrono>

#include "LoopHelp.hpp"

namespace Prism::Quic::Detail
{
    /** @brief 读取测试服务端连接的本地 CID。 */
    struct NativeReceiveTestAccess final
    {
        /**
         * @brief 复制测试服务端连接的本地 CID。
         * @param Owner 要读取的服务端。
         * @return 连接和 CID 均存在时返回字节副本，否则返回空容器。
         */
        [[nodiscard]] static auto LocalCid(Prism::Quic::Server& Owner)
            -> std::vector<std::byte>
        {
            if (!Owner.Connection_ || Owner.Connection_->LocalCid_.datalen == 0U)
            {
                return {};
            }
            const auto* First = Owner.Connection_->LocalCid_.data;
            std::vector<std::byte> Value(Owner.Connection_->LocalCid_.datalen);
            for (std::size_t Index = 0; Index < Value.size(); ++Index)
            {
                Value[Index] = static_cast<std::byte>(First[Index]);
            }
            return Value;
        }
    };
} // namespace Prism::Quic::Detail

TEST(NativeQuicClock, UsesNanosecondSteadyClockTimestamps)
{
    const auto Before = std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch())
                            .count();
    const auto Timestamp = Prism::Quic::Detail::Now();
    const auto After = std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch())
                           .count();
    EXPECT_GE(Timestamp, static_cast<ngtcp2_tstamp>(Before));
    EXPECT_LE(Timestamp, static_cast<ngtcp2_tstamp>(After));
}

namespace
{
    /** @brief 启动随机源失败 client 并等待握手拒绝。 */
    auto RunRandomSourceFailure(std::shared_ptr<Prism::Quic::Client> Client)
        -> Net::awaitable<void>
    {
        Client->Start();
        EXPECT_FALSE(co_await Client->WaitHandshake());
        Client->Close();
    }

    /**
     * @brief 哑端接收 Initial 后保持静默，检查客户端握手超时和排空。
     * @param Client 共享持有的客户端。
     * @param DummyTarget 共享持有的静默接收端套接字。
     * @return 等待握手、收包及客户端关闭排空检查结束。
     */
    auto RunClientHandshakeTimeout(std::shared_ptr<Prism::Quic::Client> Client,
        std::shared_ptr<Net::ip::udp::socket> DummyTarget)
        -> Net::awaitable<void>
    {
        Client->Start();
        std::array<std::byte, 2048> Datagram{};
        Net::ip::udp::endpoint DummySource;
        boost::system::error_code ReceiveError;
        const auto [HandshakeReady, Received] = co_await (Client->WaitHandshake() &&
            DummyTarget->async_receive_from(Net::buffer(Datagram), DummySource,
                Net::redirect_error(Net::use_awaitable, ReceiveError)));
        EXPECT_FALSE(HandshakeReady);
        EXPECT_FALSE(ReceiveError);
        EXPECT_GT(Received, 0U);
        EXPECT_TRUE(DummySource.address().is_loopback());

        Client->Close();
        const auto Drained = co_await Client->Drain();
        EXPECT_TRUE(Drained);
        boost::system::error_code CloseError;
        DummyTarget->close(CloseError);
        EXPECT_FALSE(CloseError);
        EXPECT_FALSE(DummyTarget->is_open());
        EXPECT_TRUE(Client->IsRetired());
    }

    /** @brief 保存回环场景的客户端和服务端。 */
    struct StreamDatagramRequest final
    {
        /** @brief 回环服务端。 */
        std::shared_ptr<Prism::Quic::Server> Server;
        /** @brief 回环客户端。 */
        std::shared_ptr<Prism::Quic::Client> Client;
    };

    /** @brief 使用 generation pin 携带的 CID 完成真实握手并核对 Native 主 LocalCid。 */
    auto RunConfiguredServerConnectionIdHandshake(std::shared_ptr<Prism::Quic::Server> Server,
        std::shared_ptr<Prism::Quic::Client> Client,
        const Prism::Contract::QuicServerConnectionId ExpectedCid)
        -> Net::awaitable<void>
    {
        Server->Start();
        Client->Start();
        const auto Handshake = co_await (Client->WaitHandshake() && Server->WaitHandshake());
        EXPECT_TRUE(std::get<0>(Handshake));
        EXPECT_TRUE(std::get<1>(Handshake));
        const auto Actual = Prism::Quic::Detail::NativeReceiveTestAccess::LocalCid(*Server);
        EXPECT_EQ(Actual, (std::vector<std::byte>(ExpectedCid.begin(), ExpectedCid.end())));
        Client->Close();
        Server->Close();
        const auto Drained = co_await (Client->Drain() && Server->Drain());
        EXPECT_TRUE(std::get<0>(Drained));
        EXPECT_TRUE(std::get<1>(Drained));
    }

    /** @brief 保存回环流的客户端和服务端提供者。 */
    struct StreamRoundtripProviders final
    {
        Prism::Quic::SharedStreamProvider Client;
        Prism::Quic::SharedStreamProvider Server;
    };

    /**
     * @brief 等待 QUIC 握手并检查两侧启动状态。
     * @param Request 按值持有的回环客户端和服务端。
     * @return 等待结束时两侧握手均成功返回 true，否则返回 false。
     */
    auto RunHandshake(StreamDatagramRequest Request)
        -> Net::awaitable<bool>
    {
        const auto Handshake = co_await (Request.Client->WaitHandshake() && Request.Server->WaitHandshake());
        EXPECT_TRUE(std::get<0>(Handshake));
        EXPECT_TRUE(std::get<1>(Handshake));
        EXPECT_FALSE(Request.Client->Health().BoundedFailure);
        EXPECT_FALSE(Request.Server->Health().BoundedFailure);
        EXPECT_TRUE(Request.Client->Health().SocketReady);
        EXPECT_TRUE(Request.Client->Health().ReceiveLoopReady);
        EXPECT_TRUE(Request.Client->Health().HandshakeReady);
        EXPECT_TRUE(Request.Server->Health().SocketReady);
        EXPECT_TRUE(Request.Server->Health().ReceiveLoopReady);
        EXPECT_TRUE(Request.Server->Health().HandshakeReady);
        co_return std::get<0>(Handshake) && std::get<1>(Handshake);
    }

    using ServerClosedSignal = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 可切换为静默丢弃数据报的测试发送器。 */
    class SilentQuicSender final : public Prism::Contract::QuicDatagramSender
    {
    public:
        explicit SilentQuicSender(std::shared_ptr<Prism::Contract::QuicDatagramSender> Sender)
            : Sender_(std::move(Sender))
        {
        }

        auto Silence() noexcept
            -> void
        {
            Silent_ = true;
        }

        auto SendTo(std::span<const std::byte> Data, const Net::ip::udp::endpoint& Peer)
            -> Net::awaitable<boost::system::error_code> override
        {
            if (Silent_)
            {
                co_return boost::system::error_code{};
            }
            co_return co_await Sender_->SendTo(Data, Peer);
        }

    private:
        std::shared_ptr<Prism::Contract::QuicDatagramSender> Sender_;
        bool Silent_{false};
    };

    /** @brief 保存服务端空闲超时场景的连接和套接字。 */
    struct ServerIdleTimeoutRequest final
    {
        std::shared_ptr<Prism::Quic::Server> Server;
        std::shared_ptr<Prism::Quic::Client> Client;
        std::shared_ptr<Net::ip::udp::socket> ServerSocket;
        std::shared_ptr<Net::ip::udp::socket> ClientSocket;
        std::shared_ptr<ServerClosedSignal> Closed;
        std::shared_ptr<SilentQuicSender> Sender;
    };

    /**
     * @brief 静默发送器并请求关闭空闲超时场景的连接和套接字。
     * @param Request 借用的场景资源，须在本次调用期间保持有效。
     */
    auto CloseIdleTimeoutPeers(const ServerIdleTimeoutRequest& Request)
        -> void
    {
        Request.Sender->Silence();
        Request.Client->Close();
        Request.Server->Close();
        boost::system::error_code ClientError;
        Request.ClientSocket->close(ClientError);
        boost::system::error_code ServerError;
        Request.ServerSocket->close(ServerError);
    }

    /** @brief 客户端不发送 QUIC close，等待服务端 idle expiry 通知和完整退栈。 */
    auto RunServerIdleTimeout(ServerIdleTimeoutRequest Request)
        -> Net::awaitable<void>
    {
        Request.Server->Start();
        Request.Client->Start();
        if (!co_await RunHandshake(StreamDatagramRequest{Request.Server, Request.Client}))
        {
            CloseIdleTimeoutPeers(Request);
            const auto Drained = co_await (Request.Client->Drain() && Request.Server->Drain());
            EXPECT_TRUE(std::get<0>(Drained));
            EXPECT_TRUE(std::get<1>(Drained));
            Request.Closed->close();
            co_return;
        }

        Request.Sender->Silence();
        const auto Started = std::chrono::steady_clock::now();
        Request.Client->Close();
        const auto ClientDrained = co_await Request.Client->Drain();
        EXPECT_TRUE(ClientDrained);

        boost::system::error_code ClosedError;
        co_await Request.Closed->async_receive(Net::redirect_error(Net::use_awaitable, ClosedError));
        EXPECT_FALSE(ClosedError);
        EXPECT_GE(std::chrono::steady_clock::now() - Started, std::chrono::milliseconds(300));
        EXPECT_TRUE(Request.Server->Health().Closed);

        const auto ServerDrained = co_await Request.Server->Drain();
        EXPECT_TRUE(ServerDrained);
        EXPECT_TRUE(Request.Server->IsRetired());
        Request.Closed->close();
    }

    /** @brief 写入数据、接收 FIN 并等待 echo 与传输层 FIN ACK。 */
    auto RunStreamFinRoundtrip(StreamDatagramRequest Request)
        -> Net::awaitable<StreamRoundtripProviders>
    {
        auto OpenedClientStream = co_await Request.Client->OpenBidirectionalStream();
        EXPECT_TRUE(OpenedClientStream);
        if (!OpenedClientStream)
        {
            Request.Client->Close();
            Request.Server->Close();
            co_return StreamRoundtripProviders{};
        }
        auto ClientStream = std::move(*OpenedClientStream);
        std::vector<std::byte> Message(128 * 1024, std::byte{0x5A});
        std::vector<std::byte> Received(Message.size());
        std::error_code ClientWriteError;
        const auto [ClientWritten, ReceiveResult] =
            co_await (ClientStream->Write(Message, ClientWriteError) &&
                AcceptAndReadStream(Request.Server, std::span<std::byte>(Received)));
        auto ServerStream = std::move(ReceiveResult.first);
        const auto ReceivedLength = ReceiveResult.second;
        EXPECT_NE(ServerStream, nullptr);
        EXPECT_EQ(ClientWritten, Message.size());
        EXPECT_FALSE(ClientWriteError);
        EXPECT_EQ(ReceivedLength, Received.size());
        EXPECT_EQ(Received, Message);
        if (ClientWriteError || ClientWritten != Message.size() || ReceivedLength != Received.size())
        {
            Request.Client->Close();
            Request.Server->Close();
            co_return StreamRoundtripProviders{};
        }
        const auto PrematureAcknowledgement = co_await ClientStream->WaitForWriteAcknowledgement();
        EXPECT_FALSE(PrematureAcknowledgement);
        if (PrematureAcknowledgement ||
            PrematureAcknowledgement.error().Code != Prism::Fault::Code::InvalidArgument)
        {
            Request.Client->Close();
            Request.Server->Close();
            co_return StreamRoundtripProviders{};
        }
        const auto Shutdown = co_await ClientStream->ShutdownWrite();
        EXPECT_TRUE(Shutdown);
        if (!Shutdown)
        {
            Request.Client->Close();
            Request.Server->Close();
            co_return StreamRoundtripProviders{};
        }
        std::array<std::byte, 1> FinProbe{};
        std::error_code FinError;
        const auto FinRead = co_await ServerStream->Read(FinProbe, FinError);
        EXPECT_EQ(FinRead, 0U);
        EXPECT_EQ(FinError,
            static_cast<std::error_code>(boost::asio::error::make_error_code(boost::asio::error::eof)));
        EXPECT_FALSE(Request.Client->Health().Closed);
        EXPECT_FALSE(Request.Server->Health().Closed);

        std::vector<std::byte> Echo(Message.size());
        std::error_code ServerWriteError;
        const auto [ServerWritten, EchoLength] = co_await (ServerStream->Write(Received, ServerWriteError) &&
            ReadExactStream(ClientStream, std::span<std::byte>(Echo)));
        EXPECT_EQ(ServerWritten, Received.size());
        EXPECT_FALSE(ServerWriteError);
        EXPECT_EQ(EchoLength, Echo.size());
        EXPECT_EQ(Echo, Message);
        const auto FinAcknowledged = co_await ClientStream->WaitForWriteAcknowledgement();
        EXPECT_TRUE(FinAcknowledged);
        if (!FinAcknowledged)
        {
            Request.Client->Close();
            Request.Server->Close();
            co_return StreamRoundtripProviders{};
        }
        co_return StreamRoundtripProviders{std::move(ClientStream), std::move(ServerStream)};
    }

    /**
     * @brief 检查回环握手、流回显、数据报和关闭请求。
     * @param Request 按值持有的回环客户端和服务端。
     * @return 等待场景结束；握手或流、数据报不可用时可提前结束。
     */
    auto RunStreamDatagramRoundtrip(StreamDatagramRequest Request)
        -> Net::awaitable<void>
    {
        Request.Server->Start();
        Request.Client->Start();
        if (!co_await RunHandshake(Request))
        {
            Request.Client->Close();
            Request.Server->Close();
            co_return;
        }
        const auto Streams = co_await RunStreamFinRoundtrip(Request);
        if (!Streams.Client || !Streams.Server)
        {
            co_return;
        }
        std::error_code ErrorCode;
        auto ClientDatagram = Request.Client->Datagram();
        auto ServerDatagram = Request.Server->Datagram();
        EXPECT_NE(ClientDatagram, nullptr);
        EXPECT_NE(ServerDatagram, nullptr);
        if (!ClientDatagram || !ServerDatagram)
        {
            Request.Client->Close();
            Request.Server->Close();
            co_return;
        }
        const std::array<std::byte, 7> Datagram{std::byte{0x01}, std::byte{0x02}, std::byte{0x03},
            std::byte{0x04}, std::byte{0x05}, std::byte{0x06}, std::byte{0x07}};
        auto SendBuffer = Datagram;
        EXPECT_EQ(co_await ClientDatagram->Send(SendBuffer, ErrorCode), Datagram.size());
        EXPECT_FALSE(ErrorCode);
        SendBuffer.fill(std::byte{});
        std::array<std::byte, 32> DatagramReceived{};
        EXPECT_EQ(co_await ServerDatagram->Receive(DatagramReceived, ErrorCode), Datagram.size());
        EXPECT_FALSE(ErrorCode);
        EXPECT_TRUE(std::equal(Datagram.begin(), Datagram.end(), DatagramReceived.begin()));
        CloseStreamForTest(Streams.Client);
        CloseStreamForTest(Streams.Server);
        Request.Client->Close();
        Request.Server->Close();
    }

    /** @brief 保存数据报队列容量场景的连接和事件信号。 */
    struct MaxDatagramRequest final
    {
        std::shared_ptr<Prism::Quic::Server> Server;
        std::shared_ptr<Prism::Quic::Client> Client;
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> PacketGate;
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> DropGate;
        std::shared_ptr<std::atomic<bool>> Armed;
        Net::io_context& IoContext;
    };

    /** @brief 验证原生接收队列超限时记录数据报丢弃。 */
    auto RunMaxDatagramScenario(MaxDatagramRequest Request)
        -> Net::awaitable<void>
    {
        Request.Server->Start();
        Request.Client->Start();
        const auto Handshake = co_await (Request.Client->WaitHandshake() && Request.Server->WaitHandshake());
        EXPECT_TRUE(std::get<0>(Handshake));
        EXPECT_TRUE(std::get<1>(Handshake));
        if (!std::get<0>(Handshake) || !std::get<1>(Handshake))
        {
            Request.Client->Close();
            Request.Server->Close();
            co_return;
        }
        auto ClientDatagram = Request.Client->Datagram();
        EXPECT_NE(ClientDatagram, nullptr);
        if (!ClientDatagram)
        {
            Request.Client->Close();
            Request.Server->Close();
            co_return;
        }
        co_await Net::post(Request.IoContext.get_executor(), Net::use_awaitable);
        Request.Armed->store(true, std::memory_order_release);
        const std::array<std::byte, 7> First{std::byte{0x01}, std::byte{0x02}, std::byte{0x03},
            std::byte{0x04}, std::byte{0x05}, std::byte{0x06}, std::byte{0x07}};
        const std::array<std::byte, 7> Second{std::byte{0x11}, std::byte{0x12}, std::byte{0x13},
            std::byte{0x14}, std::byte{0x15}, std::byte{0x16}, std::byte{0x17}};
        std::error_code FirstError;
        std::error_code SecondError;
        EXPECT_EQ(co_await ClientDatagram->Send(First, FirstError), First.size());
        EXPECT_FALSE(FirstError);
        boost::system::error_code GateError;
        co_await Request.PacketGate->async_receive(Net::redirect_error(Net::use_awaitable, GateError));
        EXPECT_FALSE(GateError);
        if (GateError)
        {
            Request.Client->Close();
            Request.Server->Close();
            co_return;
        }
        EXPECT_EQ(co_await ClientDatagram->Send(Second, SecondError), Second.size());
        EXPECT_FALSE(SecondError);
        GateError.clear();
        co_await Request.DropGate->async_receive(Net::redirect_error(Net::use_awaitable, GateError));
        EXPECT_FALSE(GateError);
        if (GateError)
        {
            Request.Client->Close();
            Request.Server->Close();
            co_return;
        }
        EXPECT_GE(Request.Server->Health().DroppedDatagrams, 1U);
        Request.Client->Close();
        Request.Server->Close();
    }

    /** @brief 验证 TLS exporter 和两个方向的单向流收发。 */
    auto RunUnidirectionalStreams(StreamDatagramRequest Request)
        -> Net::awaitable<void>
    {
        Request.Server->Start();
        Request.Client->Start();
        const auto Handshake = co_await (Request.Client->WaitHandshake() && Request.Server->WaitHandshake());
        EXPECT_TRUE(std::get<0>(Handshake));
        EXPECT_TRUE(std::get<1>(Handshake));
        if (!std::get<0>(Handshake) || !std::get<1>(Handshake))
        {
            Request.Client->Close();
            Request.Server->Close();
            co_return;
        }
        const std::array<std::uint8_t, 16> Label{0x12, 0x3E, 0x45, 0x67, 0xE8, 0x9B, 0x12, 0xD3, 0xA4, 0x56,
            0x42, 0x66, 0x14, 0x17, 0x40, 0x00};
        std::array<std::uint8_t, 32> ClientExport{};
        std::array<std::uint8_t, 32> ServerExport{};
        EXPECT_TRUE(Request.Client->ExportKeyingMaterial(ClientExport, Label, "tuic_password"));
        EXPECT_TRUE(Request.Server->ExportKeyingMaterial(ServerExport, Label, "tuic_password"));
        EXPECT_EQ(ClientExport, ServerExport);
        auto OpenedClientUni = co_await Request.Client->OpenUnidirectionalStream();
        EXPECT_TRUE(OpenedClientUni);
        if (!OpenedClientUni)
        {
            Request.Client->Close();
            Request.Server->Close();
            co_return;
        }
        auto ClientUni = std::move(*OpenedClientUni);
        std::error_code ErrorCode;
        const std::array<std::byte, 3> ClientMessage{std::byte{0x03}, std::byte{0x01}, std::byte{0x02}};
        EXPECT_EQ(co_await ClientUni->Write(ClientMessage, ErrorCode), ClientMessage.size());
        EXPECT_FALSE(ErrorCode);
        auto AcceptedServerUni = co_await Request.Server->AcceptUnidirectionalStream();
        EXPECT_TRUE(AcceptedServerUni);
        if (!AcceptedServerUni)
        {
            Request.Client->Close();
            Request.Server->Close();
            co_return;
        }
        auto ServerUni = std::move(*AcceptedServerUni);
        std::array<std::byte, 8> ServerBuffer{};
        const auto ServerRead = co_await ServerUni->Read(ServerBuffer, ErrorCode);
        EXPECT_FALSE(ErrorCode);
        EXPECT_EQ(ServerRead, ClientMessage.size());
        EXPECT_TRUE(std::equal(ClientMessage.begin(), ClientMessage.end(), ServerBuffer.begin()));
        auto OpenedServerStream = co_await Request.Server->OpenUnidirectionalStream();
        EXPECT_TRUE(OpenedServerStream);
        if (!OpenedServerStream)
        {
            Request.Client->Close();
            Request.Server->Close();
            co_return;
        }
        auto ServerCreated = std::move(*OpenedServerStream);
        const std::array<std::byte, 2> ServerMessage{std::byte{0xA5}, std::byte{0x5A}};
        EXPECT_EQ(co_await ServerCreated->Write(ServerMessage, ErrorCode), ServerMessage.size());
        EXPECT_FALSE(ErrorCode);
        auto AcceptedClientStream = co_await Request.Client->AcceptUnidirectionalStream();
        EXPECT_TRUE(AcceptedClientStream);
        if (!AcceptedClientStream)
        {
            Request.Client->Close();
            Request.Server->Close();
            co_return;
        }
        auto ClientReceived = std::move(*AcceptedClientStream);
        std::array<std::byte, 8> ClientBuffer{};
        const auto ClientRead = co_await ClientReceived->Read(ClientBuffer, ErrorCode);
        EXPECT_FALSE(ErrorCode);
        EXPECT_EQ(ClientRead, ServerMessage.size());
        EXPECT_TRUE(std::equal(ServerMessage.begin(), ServerMessage.end(), ClientBuffer.begin()));
        CloseStreamForTest(ClientUni);
        CloseStreamForTest(ServerUni);
        CloseStreamForTest(ServerCreated);
        CloseStreamForTest(ClientReceived);
        Request.Client->Close();
        Request.Server->Close();
    }

    TEST(NativeQuicLoopback, RandomSourceFailureRejectsConnection)
    {
        Net::io_context Ioc;
        auto ClientTls = std::make_shared<Ssl::context>(Ssl::context::tlsv13_client);
        auto ClientSocket = std::make_shared<Net::ip::udp::socket>(Ioc,
            Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0));
        const Prism::Quic::RandomSource FailingRandom = [](std::uint8_t*, int) { return 0; };
        auto Client = std::make_shared<Prism::Quic::Client>(Prism::Quic::ClientOptions{
            .Executor = Ioc.get_executor(),
            .ProtocolExecutor = Ioc.get_executor(),
            .Socket = ClientSocket,
            .Peer = Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 1),
            .TlsContext = ClientTls,
            .ServerName = "localhost",
            .Random = FailingRandom,
        });

        RunLoopback(Ioc, RunRandomSourceFailure(Client),
            LoopbackLifecycle{[Client]() { Client->Close(); }, [] {}, std::chrono::seconds(5)});
    }

    TEST(NativeQuicLoopback, UsesBoundaryAssignedServerConnectionId)
    {
        Net::io_context Ioc;
        auto ServerTls = std::make_shared<Ssl::context>(Ssl::context::tlsv13_server);
        auto ClientTls = std::make_shared<Ssl::context>(Ssl::context::tlsv13_client);
        ConfigureH3Tls(*ServerTls, *ClientTls);
        auto ServerSocket = std::make_shared<Net::ip::udp::socket>(Ioc,
            Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0));
        auto ClientSocket = std::make_shared<Net::ip::udp::socket>(Ioc,
            Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0));
        const Prism::Contract::QuicServerConnectionId ServerCid{std::byte{0xA0}, std::byte{0xA1},
            std::byte{0xA2}, std::byte{0xA3}, std::byte{0xA4}, std::byte{0xA5}, std::byte{0xA6},
            std::byte{0xA7}};

        Prism::Quic::ServerOptions ServerOptions;
        ServerOptions.Executor = Ioc.get_executor();
        ServerOptions.Socket = ServerSocket;
        ServerOptions.Sender = Prism::Testing::Quic::MakeSender(ServerSocket);
        ServerOptions.TlsContext = ServerTls;
        ServerOptions.ExpectedAlpn = "h3";
        ServerOptions.Generation =
            Prism::Quic::AttachServerConnectionId(Prism::Foundation::GenerationPin{}, ServerCid);
        auto Server = std::make_shared<Prism::Quic::Server>(ServerOptions);

        Prism::Quic::ClientOptions ClientOptions;
        ClientOptions.Executor = Ioc.get_executor();
        ClientOptions.Socket = ClientSocket;
        ClientOptions.Peer = ServerSocket->local_endpoint();
        ClientOptions.TlsContext = ClientTls;
        ClientOptions.ServerName = "localhost";
        auto Client = std::make_shared<Prism::Quic::Client>(ClientOptions);

        RunLoopback(Ioc, RunConfiguredServerConnectionIdHandshake(Server, Client, ServerCid),
            LoopbackLifecycle{[Server, Client]
                {
                    Client->Close();
                    Server->Close();
                },
                [Server, Client]
                {
                    Client->Close();
                    Server->Close();
                },
                std::chrono::seconds(5)});
    }
    TEST(NativeQuicLoopback, ClientHandshakeTimeoutFailsWithoutPeerResponse)
    {
        Net::io_context Ioc;
        auto ClientTls = std::make_shared<Ssl::context>(Ssl::context::tlsv13_client);
        ClientTls->set_verify_mode(Ssl::verify_none);
        static constexpr unsigned char H3Alpn[] = {0x02, 'h', '3'};
        ASSERT_EQ(SSL_CTX_set_alpn_protos(ClientTls->native_handle(), H3Alpn, sizeof(H3Alpn)), 0);
        auto ClientSocket = std::make_shared<Net::ip::udp::socket>(Ioc,
            Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0));
        auto DummyTarget = std::make_shared<Net::ip::udp::socket>(Ioc,
            Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0));

        Prism::Quic::ClientOptions Options;
        Options.Executor = Ioc.get_executor();
        Options.Socket = ClientSocket;
        Options.Peer = DummyTarget->local_endpoint();
        Options.TlsContext = ClientTls;
        Options.ServerName = "localhost";
        Options.HandshakeTimeout = std::chrono::milliseconds(50);
        auto Client = std::make_shared<Prism::Quic::Client>(Options);

        RunLoopback(Ioc, RunClientHandshakeTimeout(Client, DummyTarget),
            LoopbackLifecycle{[Client, DummyTarget]()
                {
                    Client->Close();
                    boost::system::error_code Ignored;
                    DummyTarget->close(Ignored);
                },
                [Client, DummyTarget]()
                {
                    Client->Close();
                    boost::system::error_code Ignored;
                    DummyTarget->close(Ignored);
                },
                std::chrono::seconds(5)});
    }
    TEST(NativeQuicLoopback, ServerIdleTimeoutClosesAndRetires)
    {
        Net::io_context Ioc;
        auto ServerTls = std::make_shared<Ssl::context>(Ssl::context::tlsv13_server);
        auto ClientTls = std::make_shared<Ssl::context>(Ssl::context::tlsv13_client);
        ConfigureH3Tls(*ServerTls, *ClientTls);
        auto ServerSocket = std::make_shared<Net::ip::udp::socket>(Ioc,
            Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0));
        auto ClientSocket = std::make_shared<Net::ip::udp::socket>(Ioc,
            Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0));
        auto ServerClosed = std::make_shared<ServerClosedSignal>(Ioc.get_executor(), 1);

        Prism::Quic::ServerOptions ServerOptions;
        ServerOptions.Executor = Ioc.get_executor();
        ServerOptions.Socket = ServerSocket;
        auto Sender = std::make_shared<SilentQuicSender>(Prism::Testing::Quic::MakeSender(ServerSocket));
        ServerOptions.Sender = Sender;
        ServerOptions.TlsContext = ServerTls;
        ServerOptions.ExpectedAlpn = "h3";
        ServerOptions.IdleTimeout = std::chrono::milliseconds(500);
        ServerOptions.OnClosed = [ServerClosed]()
        { (void)ServerClosed->try_send(boost::system::error_code{}); };
        auto Server = std::make_shared<Prism::Quic::Server>(ServerOptions);

        Prism::Quic::ClientOptions ClientOptions;
        ClientOptions.Executor = Ioc.get_executor();
        ClientOptions.Socket = ClientSocket;
        ClientOptions.Peer = ServerSocket->local_endpoint();
        ClientOptions.TlsContext = ClientTls;
        ClientOptions.ServerName = "localhost";
        ClientOptions.IdleTimeout = std::chrono::milliseconds(5000);
        auto Client = std::make_shared<Prism::Quic::Client>(ClientOptions);

        const ServerIdleTimeoutRequest Request{Server, Client, ServerSocket, ClientSocket, ServerClosed,
            Sender};
        const auto ClosePeers = [Request]() { CloseIdleTimeoutPeers(Request); };
        RunLoopback(Ioc, RunServerIdleTimeout(Request),
            LoopbackLifecycle{ClosePeers, ClosePeers, std::chrono::seconds(5)});
    }
    TEST(NativeQuicLoopback, CloseFromForeignExecutor)
    {
        Net::io_context ConnectionIoc;
        Net::io_context CallerIoc;
        auto ClientTls = std::make_shared<Ssl::context>(Ssl::context::tlsv13_client);
        auto Socket = std::make_shared<Net::ip::udp::socket>(ConnectionIoc,
            Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0));
        auto Client = std::make_shared<Prism::Quic::Client>(Prism::Quic::ClientOptions{
            .Executor = ConnectionIoc.get_executor(),
            .ProtocolExecutor = ConnectionIoc.get_executor(),
            .Socket = Socket,
            .Peer = Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 1),
            .TlsContext = ClientTls,
            .ServerName = "localhost",
        });

        std::promise<void> CloseCalled;
        auto CloseCalledFuture = CloseCalled.get_future();
        std::thread Caller(
            [&CallerIoc, Client, &CloseCalled]() mutable
            {
                Net::post(CallerIoc,
                    [Client = std::move(Client), &CloseCalled]() mutable
                    {
                        Client->Close();
                        CloseCalled.set_value();
                    });
                CallerIoc.run();
            });

        CloseCalledFuture.wait();
        ConnectionIoc.run();
        Caller.join();
        EXPECT_FALSE(Socket->is_open());
    }
    TEST(NativeQuicLoopback, HandshakeStreamAndDatagramRoundtrip)
    {
        Net::io_context Ioc;
        NativeLoopbackPeers Peers(Ioc);
        RunLoopback(Ioc, RunStreamDatagramRoundtrip(StreamDatagramRequest{Peers.Server, Peers.Client}),
            LoopbackLifecycle{[Server = Peers.Server, Client = Peers.Client]()
                {
                    Client->Close();
                    Server->Close();
                },
                [Server = Peers.Server, Client = Peers.Client]()
                {
                    Client->Close();
                    Server->Close();
                },
                std::chrono::seconds(5)});
    }
    TEST(NativeQuicLoopback, DatagramCancelIsOneShotAndKeepsConnectionUsable)
    {
        RunDatagramProviderLifecycle(DatagramProviderAction::Cancel);
    }
    TEST(NativeQuicLoopback, DatagramCloseReturnsBrokenPipeWithoutClosingConnection)
    {
        RunDatagramProviderLifecycle(DatagramProviderAction::Close);
    }

    /** @brief 将数据包接收和丢弃事件转为测试信号。 */
    struct ServerMaxDatagramObserver final
    {
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> PacketGate;
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> DropGate;
        std::shared_ptr<std::atomic<bool>> Armed;

        auto operator()(const Prism::Quic::ServerLifecycleEvent Event) const
            -> void
        {
            if (Event.Stage == Prism::Quic::ServerLifecycleStage::DatagramDropped)
            {
                (void)DropGate->try_send(boost::system::error_code{});
            }
            else if (Armed->load(std::memory_order_acquire) &&
                Event.Stage == Prism::Quic::ServerLifecycleStage::PacketAccepted)
            {
                (void)PacketGate->try_send(boost::system::error_code{});
            }
        }
    };

    TEST(NativeQuicLoopback, ServerMaxDatagramsBoundsNativeInbox)
    {
        Net::io_context Ioc;
        auto PacketGate = std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(
            Ioc.get_executor(), 1);
        auto DropGate = std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(
            Ioc.get_executor(), 1);
        auto Armed = std::make_shared<std::atomic<bool>>(false);
        NativeLoopbackPeers Peers(Ioc, NativeLoopbackOptions{
            .MaxDatagrams = 1,
            .OnLifecycle = ServerMaxDatagramObserver{PacketGate, DropGate, Armed}});
        RunLoopback(Ioc,
            RunMaxDatagramScenario(
                MaxDatagramRequest{Peers.Server, Peers.Client, PacketGate, DropGate, Armed, Ioc}),
            LoopbackLifecycle{[Client = Peers.Client, Server = Peers.Server, PacketGate, DropGate]()
                {
                    Client->Close();
                    Server->Close();
                    PacketGate->close();
                    DropGate->close();
                },
                [Client = Peers.Client, Server = Peers.Server, PacketGate, DropGate]()
                {
                    Client->Close();
                    Server->Close();
                    PacketGate->close();
                    DropGate->close();
                },
                std::chrono::seconds(5)});
    }
    TEST(NativeQuicLoopback, UnidirectionalStreamsRoundtrip)
    {
        Net::io_context Ioc;
        NativeLoopbackPeers Peers(Ioc);
        RunLoopback(Ioc, RunUnidirectionalStreams(StreamDatagramRequest{Peers.Server, Peers.Client}),
            LoopbackLifecycle{[Server = Peers.Server, Client = Peers.Client]()
                {
                    Client->Close();
                    Server->Close();
                },
                [Server = Peers.Server, Client = Peers.Client]()
                {
                    Client->Close();
                    Server->Close();
                },
                std::chrono::seconds(5)});
    }
} // namespace
