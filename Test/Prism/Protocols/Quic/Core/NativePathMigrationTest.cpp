#include <Prism/Protocols/Quic/Native/Connection.hpp>

#include <boost/asio/error.hpp>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>

#include "LoopbackSupport.hpp"

namespace Prism::Quic::Detail
{
    struct NativePathTestAccess final
    {
        static auto SetPeer(NativeConnection& Owner, const Udp::endpoint& Value) -> void
        {
            Owner.Peer_ = Value;
        }

        [[nodiscard]] static auto Peer(const NativeConnection& Owner) -> Udp::endpoint
        {
            return Owner.Peer_;
        }

        static auto SetLocal(NativeConnection& Owner, const Udp::endpoint& Value) -> void
        {
            Owner.LocalEndpoint_ = Value;
        }

        [[nodiscard]] static auto Local(const NativeConnection& Owner) -> Udp::endpoint
        {
            return Owner.LocalEndpoint_.value_or(Udp::endpoint{});
        }

        [[nodiscard]] static auto HasCandidate(const NativeConnection& Owner) noexcept -> bool
        {
            return Owner.PathCandidate_.has_value();
        }

        [[nodiscard]] static auto BoundedFailure(const NativeConnection& Owner) -> Prism::Fault::Failure
        {
            return Owner.BoundedFailureAtomic_.Failure_.Load();
        }

        [[nodiscard]] static auto PendingFlush(const NativeConnection& Owner) noexcept -> bool
        {
            return Owner.FlushPending_;
        }

        [[nodiscard]] static auto FastDatagramUnavailable(NativeConnection& Owner) -> bool
        {
            std::error_code Error;
            const std::array<std::byte, 1> Data{std::byte{0x01}};
            return Owner.TryWriteDatagramFast(Data, Error) ==
                NativeConnection::FastDatagramWrite::Unavailable;
        }

        static auto QueueFlush(NativeConnection& Owner) -> void
        {
            Owner.QueueFlush();
        }

        [[nodiscard]] static auto OutboundSize(const NativeConnection& Owner) -> std::size_t
        {
            return Owner.Outbound_.size();
        }

        [[nodiscard]] static auto QueueSelectedWhileClosed(NativeConnection& Owner, const ngtcp2_path& Path)
            -> std::expected<Udp::endpoint, Prism::Fault::Failure>
        {
            Owner.Closed_ = true;
            NativeConnection::OutboundReservation Reservation{Owner, false};
            const auto Queued = Reservation.Queue(1, Path);
            if (!Queued)
                return std::unexpected(Queued.error());
            return Owner.Outbound_.front().Peer;
        }

        [[nodiscard]] static auto QueuedPeer(const NativeConnection& Owner) -> Udp::endpoint
        {
            return Owner.Outbound_.front().Peer;
        }
    };

    struct PathChangeObserver final
    {
        NativeConnection* Owner{nullptr};
        bool Called{false};
        bool SawAuthoritativePeer{false};
        boost::asio::ip::udp::endpoint Current;
        boost::asio::ip::udp::endpoint Candidate;

        auto operator()(const boost::asio::ip::udp::endpoint& CurrentValue,
            const boost::asio::ip::udp::endpoint& CandidateValue)
            -> std::expected<void, Prism::Fault::Failure>
        {
            Called = true;
            Current = CurrentValue;
            Candidate = CandidateValue;
            SawAuthoritativePeer = Owner && NativePathTestAccess::Peer(*Owner) == CurrentValue;
            return {};
        }
    };

    struct ReentrantPathObserver final
    {
        NativeConnection* Owner{nullptr};
        bool Called{false};
        bool FastUnavailable{false};

        auto operator()(const boost::asio::ip::udp::endpoint&, const boost::asio::ip::udp::endpoint&)
            -> std::expected<void, Prism::Fault::Failure>
        {
            Called = true;
            FastUnavailable = NativePathTestAccess::FastDatagramUnavailable(*Owner);
            NativePathTestAccess::QueueFlush(*Owner);
            return {};
        }
    };
} // namespace Prism::Quic::Detail

namespace
{
    using Prism::Quic::ServerOptions;
    using Prism::Quic::Detail::NativeConnection;
    using Prism::Quic::Detail::NativePathTestAccess;

    [[nodiscard]] auto MakeConnection(Net::io_context& Ioc, ServerOptions::PeerChangeHandler Handler)
        -> std::shared_ptr<NativeConnection>
    {
        auto Socket = std::make_shared<Net::ip::udp::socket>(Ioc);
        ServerOptions Options;
        Options.Executor = Ioc.get_executor();
        Options.Socket = std::move(Socket);
        Options.OnPeerChange = std::move(Handler);
        return std::make_shared<NativeConnection>(Options);
    }

    [[nodiscard]] auto LoopbackEndpoint(const std::uint16_t Port) -> Net::ip::udp::endpoint
    {
        return {Net::ip::address_v4::loopback(), Port};
    }

    void ConfigurePath(ngtcp2_path_storage& Storage, const Net::ip::udp::endpoint& Local,
        const Net::ip::udp::endpoint& Peer)
    {
        (void)NativeConnection::MakePath(Storage, Local, Peer);
    }

    void InvokeSuccessPath(NativeConnection& Connection, ngtcp2_path_storage& Candidate,
        ngtcp2_path_storage& Fallback)
    {
        const auto Callbacks = NativeConnection::MakeCallbacks(true);
        ASSERT_NE(Callbacks.begin_path_validation, nullptr);
        ASSERT_NE(Callbacks.path_validation, nullptr);
        EXPECT_EQ(Callbacks.begin_path_validation(nullptr, 0, &Candidate.path, &Fallback.path, &Connection),
            0);
        EXPECT_EQ(Callbacks.path_validation(nullptr, 0, &Candidate.path, &Fallback.path,
                      NGTCP2_PATH_VALIDATION_RESULT_SUCCESS, &Connection),
            0);
    }

    TEST(NativePathMigration, ValidatedCandidateCommitsOnlyAfterHandlerSuccess)
    {
        Net::io_context Ioc;
        Prism::Quic::Detail::PathChangeObserver Observer;
        auto Connection = MakeConnection(Ioc,
            [&Observer](const auto& Current, const auto& Candidate) { return Observer(Current, Candidate); });
        Observer.Owner = Connection.get();

        const auto OldLocal = LoopbackEndpoint(4400);
        const auto OldPeer = LoopbackEndpoint(4500);
        const auto CandidateLocal = LoopbackEndpoint(4400);
        const auto CandidatePeer = LoopbackEndpoint(4600);
        NativePathTestAccess::SetLocal(*Connection, OldLocal);
        NativePathTestAccess::SetPeer(*Connection, OldPeer);

        ngtcp2_path_storage Candidate{};
        ConfigurePath(Candidate, CandidateLocal, CandidatePeer);
        ngtcp2_path_storage Fallback{};
        ConfigurePath(Fallback, OldLocal, OldPeer);
        InvokeSuccessPath(*Connection, Candidate, Fallback);

        EXPECT_TRUE(Observer.Called);
        EXPECT_TRUE(Observer.SawAuthoritativePeer);
        EXPECT_EQ(Observer.Current, OldPeer);
        EXPECT_EQ(Observer.Candidate, CandidatePeer);
        EXPECT_EQ(NativePathTestAccess::Peer(*Connection), CandidatePeer);
        EXPECT_EQ(NativePathTestAccess::Local(*Connection), CandidateLocal);
        EXPECT_FALSE(NativePathTestAccess::HasCandidate(*Connection));
    }

    TEST(NativePathMigration, HandlerFailureRollsBackPeerAndPreservesTypedFailure)
    {
        Net::io_context Ioc;
        const Prism::Fault::Failure Expected{Prism::Fault::Code::ResourceUnavailable,
            std::make_error_code(std::errc::not_enough_memory)};
        auto Connection = MakeConnection(Ioc, [Expected](const auto&, const auto&)
            { return std::expected<void, Prism::Fault::Failure>{std::unexpected(Expected)}; });

        const auto OldLocal = LoopbackEndpoint(4400);
        const auto OldPeer = LoopbackEndpoint(4500);
        const auto CandidatePeer = LoopbackEndpoint(4600);
        NativePathTestAccess::SetLocal(*Connection, OldLocal);
        NativePathTestAccess::SetPeer(*Connection, OldPeer);

        ngtcp2_path_storage Candidate{};
        ConfigurePath(Candidate, OldLocal, CandidatePeer);
        ngtcp2_path_storage Fallback{};
        ConfigurePath(Fallback, OldLocal, OldPeer);
        const auto Callbacks = NativeConnection::MakeCallbacks(true);
        ASSERT_EQ(
            Callbacks.begin_path_validation(nullptr, 0, &Candidate.path, &Fallback.path, Connection.get()),
            0);
        EXPECT_EQ(Callbacks.path_validation(nullptr, 0, &Candidate.path, &Fallback.path,
                      NGTCP2_PATH_VALIDATION_RESULT_SUCCESS, Connection.get()),
            NGTCP2_ERR_CALLBACK_FAILURE);

        EXPECT_EQ(NativePathTestAccess::Peer(*Connection), OldPeer);
        EXPECT_EQ(NativePathTestAccess::Local(*Connection), OldLocal);
        EXPECT_FALSE(NativePathTestAccess::HasCandidate(*Connection));
        const auto Actual = NativePathTestAccess::BoundedFailure(*Connection);
        EXPECT_EQ(Actual.Code, Expected.Code);
        EXPECT_EQ(Actual.Native, Expected.Native);
    }

    TEST(NativePathMigration, HandlerExceptionRollsBackWithoutHalfMigration)
    {
        Net::io_context Ioc;
        auto Connection =
            MakeConnection(Ioc, [](const auto&, const auto&) -> std::expected<void, Prism::Fault::Failure>
                { throw std::runtime_error("peer change rejected"); });

        const auto OldLocal = LoopbackEndpoint(4400);
        const auto OldPeer = LoopbackEndpoint(4500);
        const auto CandidatePeer = LoopbackEndpoint(4600);
        NativePathTestAccess::SetLocal(*Connection, OldLocal);
        NativePathTestAccess::SetPeer(*Connection, OldPeer);

        ngtcp2_path_storage Candidate{};
        ConfigurePath(Candidate, OldLocal, CandidatePeer);
        ngtcp2_path_storage Fallback{};
        ConfigurePath(Fallback, OldLocal, OldPeer);
        const auto Callbacks = NativeConnection::MakeCallbacks(true);
        ASSERT_EQ(
            Callbacks.begin_path_validation(nullptr, 0, &Candidate.path, &Fallback.path, Connection.get()),
            0);
        EXPECT_EQ(Callbacks.path_validation(nullptr, 0, &Candidate.path, &Fallback.path,
                      NGTCP2_PATH_VALIDATION_RESULT_SUCCESS, Connection.get()),
            NGTCP2_ERR_CALLBACK_FAILURE);

        EXPECT_EQ(NativePathTestAccess::Peer(*Connection), OldPeer);
        EXPECT_EQ(NativePathTestAccess::Local(*Connection), OldLocal);
        EXPECT_FALSE(NativePathTestAccess::HasCandidate(*Connection));
        EXPECT_EQ(NativePathTestAccess::BoundedFailure(*Connection).Code, Prism::Fault::Code::Blocked);
    }

    TEST(NativePathMigration, FailedValidationKeepsAuthoritativePathAndSkipsHandler)
    {
        Net::io_context Ioc;
        Prism::Quic::Detail::PathChangeObserver Observer;
        auto Connection = MakeConnection(Ioc,
            [&Observer](const auto& Current, const auto& Candidate) { return Observer(Current, Candidate); });
        Observer.Owner = Connection.get();

        const auto OldLocal = LoopbackEndpoint(4400);
        const auto OldPeer = LoopbackEndpoint(4500);
        const auto CandidatePeer = LoopbackEndpoint(4600);
        NativePathTestAccess::SetLocal(*Connection, OldLocal);
        NativePathTestAccess::SetPeer(*Connection, OldPeer);

        ngtcp2_path_storage Candidate{};
        ConfigurePath(Candidate, OldLocal, CandidatePeer);
        ngtcp2_path_storage Fallback{};
        ConfigurePath(Fallback, OldLocal, OldPeer);
        const auto Callbacks = NativeConnection::MakeCallbacks(true);
        ASSERT_EQ(
            Callbacks.begin_path_validation(nullptr, 0, &Candidate.path, &Fallback.path, Connection.get()),
            0);
        EXPECT_EQ(Callbacks.path_validation(nullptr, 0, &Candidate.path, &Fallback.path,
                      NGTCP2_PATH_VALIDATION_RESULT_FAILURE, Connection.get()),
            0);

        EXPECT_FALSE(Observer.Called);
        EXPECT_EQ(NativePathTestAccess::Peer(*Connection), OldPeer);
        EXPECT_EQ(NativePathTestAccess::Local(*Connection), OldLocal);
        EXPECT_FALSE(NativePathTestAccess::HasCandidate(*Connection));
    }

    TEST(NativePathMigration, CallbackReentryDefersEncodingAndLeavesQueuesUntouched)
    {
        Net::io_context Ioc;
        Prism::Quic::Detail::ReentrantPathObserver Observer;
        auto Connection = MakeConnection(Ioc,
            [&Observer](const auto& Current, const auto& Candidate) { return Observer(Current, Candidate); });
        Observer.Owner = Connection.get();
        NativePathTestAccess::SetPeer(*Connection, LoopbackEndpoint(4500));

        ngtcp2_path_storage Candidate{};
        ConfigurePath(Candidate, LoopbackEndpoint(4400), LoopbackEndpoint(4600));
        ngtcp2_path_storage Fallback{};
        ConfigurePath(Fallback, LoopbackEndpoint(4400), LoopbackEndpoint(4500));
        InvokeSuccessPath(*Connection, Candidate, Fallback);

        EXPECT_TRUE(Observer.Called);
        EXPECT_TRUE(Observer.FastUnavailable);
        EXPECT_TRUE(NativePathTestAccess::PendingFlush(*Connection));
        EXPECT_EQ(NativePathTestAccess::OutboundSize(*Connection), 0U);
    }

    TEST(NativePathMigration, QueuedPacketSnapshotsSelectedPathPeer)
    {
        Net::io_context Ioc;
        auto Connection = MakeConnection(Ioc, {});
        const auto OldPeer = LoopbackEndpoint(4500);
        const auto SelectedPeer = LoopbackEndpoint(4700);
        NativePathTestAccess::SetPeer(*Connection, OldPeer);

        ngtcp2_path_storage Selected{};
        ConfigurePath(Selected, LoopbackEndpoint(4400), SelectedPeer);
        const auto Queued = NativePathTestAccess::QueueSelectedWhileClosed(*Connection, Selected.path);
        ASSERT_TRUE(Queued);
        EXPECT_EQ(*Queued, SelectedPeer);
        EXPECT_EQ(NativePathTestAccess::QueuedPeer(*Connection), SelectedPeer);
    }

    using PeerChangedSignal = Net::experimental::channel<void(boost::system::error_code)>;

    class UdpNatProxy final : public std::enable_shared_from_this<UdpNatProxy>
    {
    public:
        UdpNatProxy(Net::io_context& Ioc, const Net::ip::udp::endpoint& Server)
            : Ioc_(Ioc), Server_(Server),
              ClientFacing_(Ioc, Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0)),
              FirstUpstream_(Ioc, Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0)),
              SecondUpstream_(Ioc, Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0))
        {
        }

        auto Start() -> void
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

        [[nodiscard]] auto ClientEndpoint() const -> Net::ip::udp::endpoint
        {
            return ClientFacing_.local_endpoint();
        }

        [[nodiscard]] auto UpstreamEndpoint(const std::size_t Index) const -> Net::ip::udp::endpoint
        {
            return Upstream(Index).local_endpoint();
        }

        auto Migrate() noexcept -> void
        {
            ActiveUpstream_.store(1U, std::memory_order_release);
        }

        [[nodiscard]] auto Received(const std::size_t Index) const noexcept -> std::uint64_t
        {
            return UpstreamReceived_[Index].load(std::memory_order_acquire);
        }

        auto Close() noexcept -> void
        {
            boost::system::error_code Error;
            ClientFacing_.close(Error);
            FirstUpstream_.close(Error);
            SecondUpstream_.close(Error);
        }

    private:
        [[nodiscard]] auto Upstream(const std::size_t Index) noexcept -> Net::ip::udp::socket&
        {
            return Index == 0U ? FirstUpstream_ : SecondUpstream_;
        }

        [[nodiscard]] auto Upstream(const std::size_t Index) const noexcept -> const Net::ip::udp::socket&
        {
            return Index == 0U ? FirstUpstream_ : SecondUpstream_;
        }

        auto ForwardClientFacing() -> Net::awaitable<void>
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

        auto ForwardUpstream(const std::size_t Index) -> Net::awaitable<void>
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
        Net::ip::udp::endpoint ClientPeer_;
        std::atomic<std::size_t> ActiveUpstream_{0U};
        std::array<std::atomic<std::uint64_t>, 2> UpstreamReceived_{};
    };

    struct MigrationObserver final
    {
        std::shared_ptr<UdpNatProxy> Proxy;
        std::shared_ptr<PeerChangedSignal> Changed;
        Net::ip::udp::endpoint Current;
        Net::ip::udp::endpoint Candidate;
        std::uint64_t CandidatePacketsAtSuccess{0};

        auto operator()(const Net::ip::udp::endpoint& CurrentValue,
            const Net::ip::udp::endpoint& CandidateValue) -> std::expected<void, Prism::Fault::Failure>
        {
            Current = CurrentValue;
            Candidate = CandidateValue;
            CandidatePacketsAtSuccess = Proxy->Received(1U);
            (void)Changed->try_send(boost::system::error_code{});
            return {};
        }
    };

    struct MigrationRequest final
    {
        std::shared_ptr<Prism::Quic::Server> Server;
        std::shared_ptr<Prism::Quic::Client> Client;
        std::shared_ptr<UdpNatProxy> Proxy;
        std::shared_ptr<PeerChangedSignal> Changed;
        std::shared_ptr<MigrationObserver> Observer;
    };

    auto RunPathMigration(MigrationRequest Request) -> Net::awaitable<void>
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
            co_return;
        }

        auto Opened = co_await Request.Client->OpenBidirectionalStream();
        EXPECT_TRUE(Opened);
        if (!Opened)
        {
            Request.Client->Close();
            Request.Server->Close();
            Request.Proxy->Close();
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
            co_return;
        }
        auto ServerStream = std::move(*Accepted);
        std::array<std::byte, 1> BeforeRead{};
        EXPECT_EQ(co_await ReadExactStream(ServerStream, BeforeRead), BeforeRead.size());
        EXPECT_EQ(BeforeRead, Before);

        const auto OldPeer = Request.Proxy->UpstreamEndpoint(0U);
        const auto NewPeer = Request.Proxy->UpstreamEndpoint(1U);
        Request.Proxy->Migrate();
        const std::array<std::byte, 1> After{std::byte{0x32}};
        EXPECT_EQ(co_await ClientStream->Write(After, WriteError), After.size());
        EXPECT_FALSE(WriteError);

        boost::system::error_code ChangedError;
        co_await Request.Changed->async_receive(Net::redirect_error(Net::use_awaitable, ChangedError));
        EXPECT_FALSE(ChangedError);
        EXPECT_EQ(Request.Observer->Current, OldPeer);
        EXPECT_EQ(Request.Observer->Candidate, NewPeer);

        std::array<std::byte, 1> AfterRead{};
        EXPECT_EQ(co_await ReadExactStream(ServerStream, AfterRead), AfterRead.size());
        EXPECT_EQ(AfterRead, After);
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
        EXPECT_TRUE(ClientStream->Close());
        EXPECT_TRUE(ServerStream->Close());
        Request.Client->Close();
        Request.Server->Close();
        const auto Drained = co_await (Request.Client->Drain() && Request.Server->Drain());
        EXPECT_TRUE(std::get<0>(Drained));
        EXPECT_TRUE(std::get<1>(Drained));
        Request.Proxy->Close();
        Request.Changed->close();
    }

    void CloseMigration(const MigrationRequest& Request)
    {
        Request.Client->Close();
        Request.Server->Close();
        Request.Proxy->Close();
        Request.Changed->close();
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
        ServerOptions.ExpectedAlpn = "h3";
        ServerOptions.IdleTimeout = std::chrono::seconds(10);
        auto Observer = std::make_shared<MigrationObserver>(Proxy, Changed);
        ServerOptions.OnPeerChange = [Observer](const auto& Current, const auto& Candidate)
        { return (*Observer)(Current, Candidate); };
        auto Server = std::make_shared<Prism::Quic::Server>(ServerOptions);

        Prism::Quic::ClientOptions ClientOptions;
        ClientOptions.Executor = Ioc.get_executor();
        ClientOptions.Socket = ClientSocket;
        ClientOptions.Peer = Proxy->ClientEndpoint();
        ClientOptions.TlsContext = ClientTls;
        ClientOptions.ServerName = "localhost";
        ClientOptions.IdleTimeout = std::chrono::seconds(10);
        auto Client = std::make_shared<Prism::Quic::Client>(ClientOptions);

        const MigrationRequest Request{Server, Client, Proxy, Changed, Observer};
        Proxy->Start();
        RunLoopback(Ioc, RunPathMigration(Request),
            LoopbackLifecycle{[Request] { CloseMigration(Request); }, [Request] { CloseMigration(Request); },
                std::chrono::seconds(10)});
    }
} // namespace
