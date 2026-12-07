/**
 * @file PathMove.cpp
 * @brief 测试 QUIC 源地址切换、路径验证和注册表迁移。
 */
#include <Prism/Network/Boundary/QuicRegistry.hpp>
#include <Prism/Protocols/Transport/Quic/Engine/Connection.hpp>

#include <boost/asio/error.hpp>
#include <boost/asio/post.hpp>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>

#include "../EngLoop/LoopHelp.hpp"

namespace
{
    using Prism::Quic::ServerOptions;

    using PeerChangedSignal = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 用两个上游套接字模拟 UDP 源地址切换。 */
    class UdpNatProxy final : public std::enable_shared_from_this<UdpNatProxy>
    {
    public:
        UdpNatProxy(Net::io_context& Ioc, const Net::ip::udp::endpoint& Server)
            : Ioc_(Ioc), Server_(Server),
              ClientFacing_(Ioc, Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0)),
              FirstUpstream_(Ioc, Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0)),
              SecondUpstream_(Ioc, Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0)),
              Held_(Ioc.get_executor(), 1)
        {
        }

        auto Start()
            -> void
        {
            const auto Self = shared_from_this();
            Net::co_spawn(
                Ioc_, [Self]() -> Net::awaitable<void> { co_await Self->ForwardClientFacing(); },
                Net::detached);
            Net::co_spawn(
                Ioc_, [Self]() -> Net::awaitable<void> { co_await Self->ForwardUpstream(0); }, Net::detached);
            Net::co_spawn(
                Ioc_, [Self]() -> Net::awaitable<void> { co_await Self->ForwardUpstream(1); }, Net::detached);
        }

        [[nodiscard]] auto ClientEndpoint() const
            -> Net::ip::udp::endpoint
        {
            return ClientFacing_.local_endpoint();
        }

        [[nodiscard]] auto UpstreamEndpoint(const std::size_t Index) const
            -> Net::ip::udp::endpoint
        {
            return Upstream(Index).local_endpoint();
        }

        auto Migrate(const std::size_t Index) noexcept
            -> void
        {
            ActiveUpstream_.store(Index, std::memory_order_release);
        }

        /**
         * @brief 控制是否丢弃指定路径的服务端回复。
         * @param Index 上游路径索引，须为 0 或 1。
         * @param Value 为 true 时丢弃回复，为 false 时恢复转发。
         */
        auto Hold(const std::size_t Index, const bool Value) noexcept
            -> void
        {
            HeldPath_[Index] = Value;
        }

        [[nodiscard]] auto WaitHeld()
            -> Net::awaitable<bool>
        {
            boost::system::error_code Error;
            co_await Held_.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            co_return !Error;
        }

        [[nodiscard]] auto Received(const std::size_t Index) const noexcept
            -> std::uint64_t
        {
            return UpstreamReceived_[Index].load(std::memory_order_acquire);
        }

        auto Close() noexcept
            -> void
        {
            boost::system::error_code Error;
            ClientFacing_.close(Error);
            FirstUpstream_.close(Error);
            SecondUpstream_.close(Error);
            try
            {
                Held_.close();
            }
            catch (...)
            {
            }
        }

    private:
        /**
         * @brief 借用上游路径的套接字。
         * @param Index 路径索引，零选择第一个，其余值选择第二个。
         * @return 所选套接字的引用，本对象销毁时失效。
         */
        [[nodiscard]] auto Upstream(const std::size_t Index) noexcept
            -> Net::ip::udp::socket&
        {
            if (Index == 0U)
            {
                return FirstUpstream_;
            }
            return SecondUpstream_;
        }

        /**
         * @brief 借用只读的上游路径套接字。
         * @param Index 路径索引，零选择第一个，其余值选择第二个。
         * @return 所选套接字的常量引用，本对象销毁时失效。
         */
        [[nodiscard]] auto Upstream(const std::size_t Index) const noexcept
            -> const Net::ip::udp::socket&
        {
            if (Index == 0U)
            {
                return FirstUpstream_;
            }
            return SecondUpstream_;
        }

        auto ForwardClientFacing()
            -> Net::awaitable<void>
        {
            std::array<std::byte, 65536> Buffer{};
            while (ClientFacing_.is_open())
            {
                Net::ip::udp::endpoint From;
                boost::system::error_code Error;
                const auto Length = co_await ClientFacing_.async_receive_from(Net::buffer(Buffer), From,
                    Net::redirect_error(Net::use_awaitable, Error));
                if (Error)
                    co_return;
                ClientPeer_ = From;
                const auto Active = ActiveUpstream_.load(std::memory_order_acquire);
                Error.clear();
                (void)co_await Upstream(Active).async_send_to(Net::buffer(Buffer.data(), Length), Server_,
                    Net::redirect_error(Net::use_awaitable, Error));
                if (Error)
                    co_return;
            }
        }

        auto ForwardUpstream(const std::size_t Index)
            -> Net::awaitable<void>
        {
            auto& Socket = Upstream(Index);
            std::array<std::byte, 65536> Buffer{};
            while (Socket.is_open())
            {
                Net::ip::udp::endpoint From;
                boost::system::error_code Error;
                const auto Length = co_await Socket.async_receive_from(Net::buffer(Buffer), From,
                    Net::redirect_error(Net::use_awaitable, Error));
                if (Error)
                    co_return;
                if (From != Server_)
                    continue;
                UpstreamReceived_[Index].fetch_add(1U, std::memory_order_release);
                if (HeldPath_[Index])
                {
                    (void)Held_.try_send(boost::system::error_code{});
                    continue;
                }
                if (ClientPeer_.port() == 0U)
                    continue;
                (void)co_await ClientFacing_.async_send_to(Net::buffer(Buffer.data(), Length), ClientPeer_,
                    Net::redirect_error(Net::use_awaitable, Error));
                if (Error)
                    co_return;
            }
        }

        Net::io_context& Ioc_;
        Net::ip::udp::endpoint Server_;
        Net::ip::udp::socket ClientFacing_;
        Net::ip::udp::socket FirstUpstream_;
        Net::ip::udp::socket SecondUpstream_;
        PeerChangedSignal Held_;
        Net::ip::udp::endpoint ClientPeer_;
        std::array<bool, 2> HeldPath_{};
        std::atomic<std::size_t> ActiveUpstream_{0U};
        std::array<std::atomic<std::uint64_t>, 2> UpstreamReceived_{};
    };

    /** @brief 保存路径切换时的对端地址和候选路径收包计数。 */
    struct MigrationObserver final
    {
        std::shared_ptr<UdpNatProxy> Proxy;
        std::shared_ptr<PeerChangedSignal> Changed;
        Net::ip::udp::endpoint Current;
        Net::ip::udp::endpoint Candidate;
        std::uint64_t CandidatePacketsAtSuccess{0};

        auto operator()(const Net::ip::udp::endpoint& CurrentValue,
            const Net::ip::udp::endpoint& CandidateValue)
            -> std::expected<void, Prism::Fault::Failure>
        {
            Current = CurrentValue;
            Candidate = CandidateValue;
            CandidatePacketsAtSuccess = Proxy->Received(1U);
            (void)Changed->try_send(boost::system::error_code{});
            return {};
        }
    };

    /** @brief 转发注册表的对端变更处理器并记录结果。 */
    struct MigrationSlot final
    {
        Prism::Contract::QuicPeerChangeHandler Handler;
        std::shared_ptr<MigrationObserver> Observer;

        [[nodiscard]] auto Invoke(const Net::ip::udp::endpoint& OldPeer,
            const Net::ip::udp::endpoint& NewPeer)
            -> std::expected<void, Prism::Fault::Failure>
        {
            if (!Handler)
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            const auto Result = Handler(OldPeer, NewPeer);
            if (!Result)
                return Result;
            return (*Observer)(OldPeer, NewPeer);
        }
    };

    /** @brief 将测试服务端适配为注册表持有的连接。 */
    class NativeRegistryOwner final : public Prism::Contract::QuicConnectionOwner
    {
    public:
        NativeRegistryOwner(std::shared_ptr<Prism::Quic::Server> Server, std::shared_ptr<MigrationSlot> Slot)
            : Server_(std::move(Server)), Slot_(std::move(Slot))
        {
        }

        auto Start()
            -> void override
        {
            Server_->Start();
        }

        [[nodiscard]] auto ReceivePacket(std::span<const std::byte> Data, const Net::ip::udp::endpoint& Peer)
            -> bool override
        {
            return Server_->ReceivePacket(Data, Peer);
        }

        [[nodiscard]] auto State() const noexcept
            -> Prism::Contract::QuicConnectionState override
        {
            const auto Value = Server_->State();
            return {Value.HandshakeReady, Value.Closed};
        }

        [[nodiscard]] auto SetPeerChangeHandler(Prism::Contract::QuicPeerChangeHandler Handler)
            -> std::expected<void, Prism::Fault::Failure> override
        {
            if (Slot_->Handler)
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            Slot_->Handler = std::move(Handler);
            return {};
        }

        [[nodiscard]] auto RequestClose() noexcept
            -> std::expected<void, Prism::Fault::Failure> override
        {
            try
            {
                Server_->Close();
                return {};
            }
            catch (...)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::GenericError});
            }
        }

        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            return Server_->Drain();
        }

    private:
        std::shared_ptr<Prism::Quic::Server> Server_;
        std::shared_ptr<MigrationSlot> Slot_;
    };

    /** @brief 保存边界收包循环、注册表和完成结果。 */
    struct BoundaryMigrationInput final
    {
        std::shared_ptr<Net::ip::udp::socket> Socket;
        std::shared_ptr<Prism::Boundary::DatagramClassifier> Classifier;
        std::shared_ptr<Prism::Boundary::QuicRegistry> Registry;
        std::shared_ptr<Prism::Contract::QuicConnectionLease> Lease;
        std::shared_ptr<PeerChangedSignal> Finished;
        std::exception_ptr Failure;
        bool InitialRegistered{false};
    };

    auto ReceiveBoundaryPackets(std::shared_ptr<BoundaryMigrationInput> Input)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 65536> Buffer{};
        while (Input->Socket->is_open())
        {
            Net::ip::udp::endpoint Peer;
            boost::system::error_code Error;
            const auto Length = co_await Input->Socket->async_receive_from(Net::buffer(Buffer), Peer,
                Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                co_return;
            Prism::Boundary::BoundaryPacket Packet;
            Packet.Peer = Peer;
            Packet.Payload.assign(Buffer.begin(), Buffer.begin() + Length);
            Packet.Classification = Input->Classifier->Classify(Packet.Payload);
            if (!Input->InitialRegistered && !Packet.Classification.ConnectionIdBytes.empty())
            {
                Input->InitialRegistered =
                    Input->Registry->Register({Packet.Classification.ConnectionIdBytes, Input->Lease, Peer});
            }
            (void)Input->Registry->TryHandleKnown(Packet);
        }
    }

    /** @brief 保存路径迁移场景使用的连接、代理和观察状态。 */
    struct MigrationRequest final
    {
        std::shared_ptr<Prism::Quic::Server> Server;
        std::shared_ptr<Prism::Quic::Client> Client;
        std::shared_ptr<UdpNatProxy> Proxy;
        std::shared_ptr<PeerChangedSignal> Changed;
        std::shared_ptr<MigrationObserver> Observer;
        std::shared_ptr<BoundaryMigrationInput> Input;
    };

    /** @brief 保存同一 QUIC 流的客户端和服务端。 */
    struct MigrationStreams final
    {
        Prism::Quic::SharedStreamProvider Client;
        Prism::Quic::SharedStreamProvider Server;
    };

    auto VerifyCandidate(MigrationRequest Request)
        -> Net::awaitable<void>
    {
        if (!co_await Request.Proxy->WaitHeld())
            co_return;
        const auto OldPeer = Request.Proxy->UpstreamEndpoint(0U);
        const auto NewPeer = Request.Proxy->UpstreamEndpoint(1U);
        EXPECT_EQ(Request.Observer->Candidate, Net::ip::udp::endpoint{});
        EXPECT_EQ(Request.Input->Registry->MigratePeer(*Request.Input->Lease, OldPeer, OldPeer),
            Prism::Boundary::QuicPeerMigrationDisposition::Migrated);
        EXPECT_EQ(Request.Input->Registry->MigratePeer(*Request.Input->Lease, NewPeer, NewPeer),
            Prism::Boundary::QuicPeerMigrationDisposition::NotHandled);
        Request.Proxy->Hold(1U, false);
        boost::system::error_code Error;
        co_await Request.Changed->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_FALSE(Error);
        EXPECT_EQ(Request.Observer->Current, OldPeer);
        EXPECT_EQ(Request.Observer->Candidate, NewPeer);
        co_await Net::post(Request.Input->Socket->get_executor(), Net::use_awaitable);
        EXPECT_EQ(Request.Input->Registry->MigratePeer(*Request.Input->Lease, NewPeer, NewPeer),
            Prism::Boundary::QuicPeerMigrationDisposition::Migrated);
    }

    auto VerifyConfirmedReturn(MigrationRequest Request, MigrationStreams Streams)
        -> Net::awaitable<void>
    {
        const auto OldPeer = Request.Proxy->UpstreamEndpoint(0U);
        const auto NewPeer = Request.Proxy->UpstreamEndpoint(1U);
        Request.Proxy->Hold(0U, true);
        Request.Proxy->Migrate(0U);
        const std::array<std::byte, 1> Return{std::byte{0x33}};
        std::error_code Error;
        EXPECT_EQ(co_await Streams.Client->Write(Return, Error), Return.size());
        EXPECT_FALSE(Error);
        std::array<std::byte, 1> Received{};
        EXPECT_EQ(co_await ReadExactStream(Streams.Server, Received), Return.size());
        EXPECT_EQ(Received, Return);
        boost::system::error_code ChangedError;
        co_await Request.Changed->async_receive(Net::redirect_error(Net::use_awaitable, ChangedError));
        EXPECT_FALSE(ChangedError);
        EXPECT_EQ(Request.Observer->Current, NewPeer);
        EXPECT_EQ(Request.Observer->Candidate, OldPeer);
        co_await Net::post(Request.Input->Socket->get_executor(), Net::use_awaitable);
        EXPECT_EQ(Request.Input->Registry->MigratePeer(*Request.Input->Lease, OldPeer, OldPeer),
            Prism::Boundary::QuicPeerMigrationDisposition::Migrated);
        EXPECT_EQ(Request.Input->Registry->MigratePeer(*Request.Input->Lease, NewPeer, NewPeer),
            Prism::Boundary::QuicPeerMigrationDisposition::NotHandled);
        Request.Proxy->Hold(0U, false);
    }

    auto RunPathMigration(MigrationRequest Request)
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
            Request.Proxy->Close();
            if (Request.Input)
            {
                boost::system::error_code Ignored;
                Request.Input->Socket->close(Ignored);
            }
            co_return;
        }

        auto Opened = co_await Request.Client->OpenBidirectionalStream();
        EXPECT_TRUE(Opened);
        if (!Opened)
        {
            Request.Client->Close();
            Request.Server->Close();
            Request.Proxy->Close();
            if (Request.Input)
            {
                boost::system::error_code Ignored;
                Request.Input->Socket->close(Ignored);
            }
            co_return;
        }
        auto ClientStream = std::move(*Opened);
        std::error_code WriteError;
        const std::array<std::byte, 1> Before{std::byte{0x31}};
        EXPECT_EQ(co_await ClientStream->Write(Before, WriteError), Before.size());
        EXPECT_FALSE(WriteError);

        auto Accepted = co_await Request.Server->AcceptBidirectionalStream();
        EXPECT_TRUE(Accepted);
        if (!Accepted)
        {
            (void)ClientStream->Close();
            Request.Client->Close();
            Request.Server->Close();
            Request.Proxy->Close();
            if (Request.Input)
            {
                boost::system::error_code Ignored;
                Request.Input->Socket->close(Ignored);
            }
            co_return;
        }
        auto ServerStream = std::move(*Accepted);
        std::array<std::byte, 1> BeforeRead{};
        EXPECT_EQ(co_await ReadExactStream(ServerStream, BeforeRead), BeforeRead.size());
        EXPECT_EQ(BeforeRead, Before);

        Request.Proxy->Hold(1U, true);
        Request.Proxy->Migrate(1U);
        const std::array<std::byte, 1> After{std::byte{0x32}};
        EXPECT_EQ(co_await ClientStream->Write(After, WriteError), After.size());
        EXPECT_FALSE(WriteError);
        std::array<std::byte, 1> AfterRead{};
        EXPECT_EQ(co_await ReadExactStream(ServerStream, AfterRead), AfterRead.size());
        EXPECT_EQ(AfterRead, After);
        co_await VerifyCandidate(Request);
        EXPECT_EQ(co_await ServerStream->Write(AfterRead, WriteError), AfterRead.size());
        EXPECT_FALSE(WriteError);
        std::array<std::byte, 1> Echo{};
        EXPECT_EQ(co_await ReadExactStream(ClientStream, Echo), Echo.size());
        EXPECT_EQ(Echo, AfterRead);
        EXPECT_GT(Request.Proxy->Received(1U), Request.Observer->CandidatePacketsAtSuccess);

        auto ClientDatagram = Request.Client->Datagram();
        auto ServerDatagram = Request.Server->Datagram();
        EXPECT_TRUE(ClientDatagram);
        EXPECT_TRUE(ServerDatagram);
        if (ClientDatagram && ServerDatagram)
        {
            const std::array<std::byte, 5> Payload{std::byte{0x10}, std::byte{0x20}, std::byte{0x30},
                std::byte{0x40}, std::byte{0x50}};
            std::array<std::byte, 8> Datagram{};
            EXPECT_EQ(co_await ServerDatagram->Send(Payload, WriteError), Payload.size());
            EXPECT_FALSE(WriteError);
            EXPECT_EQ(co_await ClientDatagram->Receive(Datagram, WriteError), Payload.size());
            EXPECT_FALSE(WriteError);
            EXPECT_TRUE(std::equal(Payload.begin(), Payload.end(), Datagram.begin()));
            ClientDatagram->Close();
            ServerDatagram->Close();
        }
        co_await VerifyConfirmedReturn(Request, {ClientStream, ServerStream});
        EXPECT_TRUE(ClientStream->Close());
        EXPECT_TRUE(ServerStream->Close());
        Request.Client->Close();
        Request.Server->Close();
        const auto Drained = co_await (Request.Client->Drain() && Request.Server->Drain());
        EXPECT_TRUE(std::get<0>(Drained));
        EXPECT_TRUE(std::get<1>(Drained));
        Request.Proxy->Close();
        Request.Changed->close();
        if (Request.Input)
        {
            boost::system::error_code Ignored;
            Request.Input->Socket->close(Ignored);
            co_await Request.Input->Finished->async_receive(Net::use_awaitable);
            EXPECT_FALSE(Request.Input->Failure);
            EXPECT_TRUE(Request.Input->Registry->OnOwnerClosed(*Request.Input->Lease));
        }
    }

    auto CloseMigration(const MigrationRequest& Request)
        -> void
    {
        Request.Client->Close();
        Request.Server->Close();
        Request.Proxy->Close();
        Request.Changed->close();
        if (Request.Input)
        {
            boost::system::error_code Ignored;
            Request.Input->Socket->close(Ignored);
        }
    }

    TEST(NativePathMigration, RealUdpSourceChangeValidatesAndUsesNewPeer)
    {
        Net::io_context Ioc;
        auto ServerTls = std::make_shared<Ssl::context>(Ssl::context::tlsv13_server);
        auto ClientTls = std::make_shared<Ssl::context>(Ssl::context::tlsv13_client);
        ConfigureH3Tls(*ServerTls, *ClientTls);
        auto ServerSocket = std::make_shared<Net::ip::udp::socket>(Ioc,
            Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0));
        auto ClientSocket = std::make_shared<Net::ip::udp::socket>(Ioc,
            Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0));
        auto Proxy = std::make_shared<UdpNatProxy>(Ioc, ServerSocket->local_endpoint());
        auto Changed = std::make_shared<PeerChangedSignal>(Ioc.get_executor(), 1);

        ServerOptions ServerOptions;
        ServerOptions.Executor = Ioc.get_executor();
        ServerOptions.Socket = ServerSocket;
        ServerOptions.Sender = Prism::Testing::Quic::MakeSender(ServerSocket);
        ServerOptions.TlsContext = ServerTls;
        ServerOptions.ExternalReceive = true;
        const Prism::Contract::QuicServerConnectionId ServerCid{std::byte{1}, std::byte{2}, std::byte{3},
            std::byte{4}, std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
        ServerOptions.ServerConnectionId = ServerCid;
        ServerOptions.ExpectedAlpn = "h3";
        ServerOptions.IdleTimeout = std::chrono::seconds(10);
        auto Observer = std::make_shared<MigrationObserver>(Proxy, Changed);
        auto Slot = std::make_shared<MigrationSlot>();
        Slot->Observer = Observer;
        ServerOptions.OnPeerChange = [Slot](const auto& Current, const auto& Candidate)
        { return Slot->Invoke(Current, Candidate); };
        auto Server = std::make_shared<Prism::Quic::Server>(ServerOptions);

        auto Input = std::make_shared<BoundaryMigrationInput>();
        Input->Socket = ServerSocket;
        Input->Classifier = std::make_shared<Prism::Boundary::DatagramClassifier>();
        auto RegistryOptions = Prism::Boundary::QuicRegistry::Options{};
        RegistryOptions.AdmissionBudget =
            std::make_shared<Prism::Boundary::QuicBudget>(Prism::Boundary::QuicAdmissionBudgetLimits{4U});
        RegistryOptions.Classifier = Input->Classifier;
        RegistryOptions.Executor = Ioc.get_executor();
        Input->Registry = std::make_shared<Prism::Boundary::QuicRegistry>(std::move(RegistryOptions));
        Input->Lease = std::make_shared<Prism::Contract::QuicConnectionLease>(
            std::make_shared<NativeRegistryOwner>(Server, Slot));
        Input->Finished = std::make_shared<PeerChangedSignal>(Ioc.get_executor(), 1);
        ASSERT_TRUE(Input->Registry->Register({Prism::Boundary::QuicCid(ServerCid.begin(), ServerCid.end()),
            Input->Lease, Proxy->UpstreamEndpoint(0U)}));
        Net::co_spawn(Ioc, ReceiveBoundaryPackets(Input),
            [Input](std::exception_ptr Error)
            {
                Input->Failure = std::move(Error);
                (void)Input->Finished->try_send(boost::system::error_code{});
            });

        Prism::Quic::ClientOptions ClientOptions;
        ClientOptions.Executor = Ioc.get_executor();
        ClientOptions.Socket = ClientSocket;
        ClientOptions.Peer = Proxy->ClientEndpoint();
        ClientOptions.TlsContext = ClientTls;
        ClientOptions.ServerName = "localhost";
        ClientOptions.IdleTimeout = std::chrono::seconds(10);
        auto Client = std::make_shared<Prism::Quic::Client>(ClientOptions);

        const MigrationRequest Request{Server, Client, Proxy, Changed, Observer, Input};
        Proxy->Start();
        RunLoopback(Ioc, RunPathMigration(Request),
            LoopbackLifecycle{[Request] { CloseMigration(Request); }, [Request] { CloseMigration(Request); },
                std::chrono::seconds(10)});
    }
} // namespace
