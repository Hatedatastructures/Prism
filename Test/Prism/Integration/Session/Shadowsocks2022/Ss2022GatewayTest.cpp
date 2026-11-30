/** @file Ss2022GatewayTest.cpp @brief 真实账户关联 raw UDP、bad auth/replay/多 key/取消退栈。 */
#include <gtest/gtest.h>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <latch>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>
#include <TestSupport/Prism/ProviderBindings.hpp>
#include <TestSupport/Prism/Account/Admission.hpp>
#include <TestSupport/Fixtures/RuntimeTestHelpers.hpp>
#include <Prism/Boundary/Datagram/Listener.hpp>
#include <Prism/Boundary/Datagram/Classifier.hpp>
#include <Prism/Contract/Services/Datagram/Association.hpp>
#include <Prism/Net/Datagram/Association.hpp>
#include <Prism/Net/Dns/Resolver.hpp>
#include <Prism/Protocols/Shadowsocks2022/Detail/AdmissionBatch.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include "Ss2022GatewayFixture.hpp"

namespace Prism::Testing::Shadowsocks2022Gateway
{
    struct InjectedAdmission final
    {
        InjectedAdmission(Prism::Contract::DatagramPacket Value, std::shared_ptr<std::size_t> Counter)
            : Packet(std::move(Value)), Releases(std::move(Counter)) {}
        InjectedAdmission(InjectedAdmission&&) noexcept = default;
        ~InjectedAdmission() { if (Releases) ++*Releases; }
        Prism::Contract::DatagramPacket Packet;
        std::shared_ptr<std::size_t> Releases;
    };

    TEST(Ss2022Gateway, BatchPostExceptionRestoresPacketsAndReleasesEveryReservation)
    {
        std::vector<Prism::Contract::DatagramPacket> Packets(3U);
        auto Releases = std::make_shared<std::size_t>(0U);
        auto Admissions = std::make_shared<std::vector<InjectedAdmission>>();
        Admissions->reserve(Packets.size());
        for (std::size_t Index = 0; Index < Packets.size(); ++Index)
        {
            Packets[Index].Sequence = Index + 1U;
            Packets[Index].Payload = {std::byte{static_cast<unsigned char>(Index + 1U)}};
            Admissions->emplace_back(std::move(Packets[Index]), Releases);
        }
        const auto Published = Ss::Detail::PublishAdmissions(
            Ss::Detail::AdmissionBatch<InjectedAdmission>{Packets, Admissions},
            [](const auto&) { throw std::runtime_error("injected post failure"); },
            [](auto& Packet, auto& Admission) { Packet = std::move(Admission.Packet); });
        EXPECT_FALSE(Published);
        EXPECT_TRUE(Admissions->empty());
        EXPECT_EQ(*Releases, 3U);
        for (std::size_t Index = 0; Index < Packets.size(); ++Index)
        {
            EXPECT_EQ(Packets[Index].Sequence, Index + 1U);
            EXPECT_EQ(Packets[Index].Payload, (std::vector<std::byte>{std::byte{static_cast<unsigned char>(Index + 1U)}}));
        }
    }

    auto CloseAndDrainFixture(Fixture& F) -> Net::awaitable<void>
    {
        F.Binding->Close();
        EXPECT_TRUE(co_await F.Binding->Drain());
    }

    TEST(Ss2022Gateway, BatchReservesOrderedPrefixAndPreservesUnacceptedSuffix)
    {
        Fixture F;
        std::vector<Prism::Contract::DatagramPacket> Packets(130U);
        for (std::size_t Index = 0U; Index < Packets.size(); ++Index)
        {
            Packets[Index].Sequence = Index;
            Packets[Index].Payload = {std::byte{0x42}};
        }
        EXPECT_EQ(F.Gateway->Consume(Packets), 128U);
        EXPECT_TRUE(Packets[127].Payload.empty());
        EXPECT_EQ(Packets[128].Payload, (std::vector<std::byte>{std::byte{0x42}}));
        EXPECT_EQ(Packets[129].Sequence, 129U);
        F.Run(CloseAndDrainFixture(F));
    }

    TEST(Ss2022Gateway, ByteBudgetRejectsOnlyUnacceptedSuffixAndDrainsReservations)
    {
        Fixture F;
        std::vector<Prism::Contract::DatagramPacket> Packets(9U);
        for (std::size_t Index = 0; Index < Packets.size(); ++Index)
        {
            Packets[Index].Sequence = Index;
            Packets[Index].Payload.resize(1024U * 1024U, std::byte{0x42});
        }
        EXPECT_EQ(F.Gateway->Consume(Packets), 8U);
        EXPECT_TRUE(Packets[7].Payload.empty());
        EXPECT_EQ(Packets[8].Payload.size(), 1024U * 1024U);
        EXPECT_EQ(Packets[8].Sequence, 8U);
        F.Run(CloseAndDrainFixture(F));
    }

    struct TargetRequest final
    {
        std::string Payload;
        Udp::endpoint Source;
    };
    auto ReceiveTargetRequest(Udp::socket& Echo) -> Net::awaitable<TargetRequest>
    {
        std::array<std::byte, 2048> Bytes{};
        Udp::endpoint Source;
        const auto Size =
            co_await Echo.async_receive_from(Net::buffer(Bytes), Source, Net::use_awaitable);
        co_return TargetRequest{
            std::string(reinterpret_cast<const char*>(Bytes.data()), Size), std::move(Source)};
    }
    auto RunWithReceiveWatchdog(Fixture& F, Net::awaitable<void> Operation,
        const std::chrono::milliseconds Timeout = std::chrono::milliseconds{2000})
        -> Net::awaitable<void>
    {
        using Net::experimental::awaitable_operators::operator||;
        Net::steady_timer Watchdog(F.Io);
        Watchdog.expires_after(Timeout);
        const auto Result =
            co_await(std::move(Operation) || Watchdog.async_wait(Net::use_awaitable));
        if (Result.index() != 1U)
        {
            co_return;
        }
        ADD_FAILURE() << "SS2022 receive watchdog expired";
        F.Binding->Close();
        EXPECT_TRUE(co_await F.Binding->Drain());
    }

    struct ServerReply final
    {
        std::vector<std::uint8_t> Payload;
        Ss::Address Source;
        std::array<std::uint8_t, Ss::SessionIdLen> ClientSession{};
    };

    auto ReceiveServerReply(Udp::socket& Client, std::span<const std::uint8_t> Key)
        -> Net::awaitable<ServerReply>
    {
        std::array<std::uint8_t, 4096> Wire{};
        Udp::endpoint Peer;
        const auto Size =
            co_await Client.async_receive_from(Net::buffer(Wire), Peer, Net::use_awaitable);
        Ss::Address Source;
        std::vector<std::uint8_t> Payload;
        std::array<std::uint8_t, Ss::SessionIdLen> Session{};
        std::array<std::uint8_t, Ss::SessionIdLen> RemoteSession{};
        std::uint8_t Type = 0;
        EXPECT_EQ(Ss::ParseUdpPacket(Ss::UdpParseInput{
                      Key,
                      std::span(Wire).first(Size),
                      &Source,
                      &Payload,
                      &Session,
                      nullptr,
                      nullptr,
                      &Type,
                      &RemoteSession}),
            Prism::Error::None);
        EXPECT_EQ(Type, Ss::HeaderTypeServer);
        co_return ServerReply{std::move(Payload), std::move(Source), RemoteSession};
    }

    auto ExpectServerReply(const ServerReply& Reply, const std::string_view Payload,
        const std::array<std::uint8_t, Ss::SessionIdLen>& Session, const Udp::endpoint& Source)
        -> void
    {
        EXPECT_EQ(std::string(Reply.Payload.begin(), Reply.Payload.end()), Payload);
        EXPECT_EQ(Reply.ClientSession, Session);
        EXPECT_EQ(Reply.Source.Type, Ss::AddressType::Ipv4);
        EXPECT_EQ(Reply.Source.Host, Source.address().to_string());
        EXPECT_EQ(Reply.Source.Port, Source.port());
    }

    auto ExerciseIdleRefresh(Fixture& F, const std::shared_ptr<ObservedAssociationFactory>& Associations,
        std::chrono::milliseconds Idle)
        -> Net::awaitable<void>
    {
        constexpr auto FirstReplyDelay = std::chrono::milliseconds{500};
        constexpr auto BeforeRefreshedDeadline = std::chrono::milliseconds{400};
        const std::string FirstPayload(512U, 'A');
        const std::string SecondPayload(512U, 'B');
        Fixture::PeerIdentity Identity{.Peer = F.Client.local_endpoint()};
        Identity.ClientSession.fill(0x61U);
        F.Consume(F.PacketWithIdentity(F.Key, Identity));
        co_await Associations->State()->Opened->async_receive(Net::use_awaitable);
        co_await Associations->State()->SendStarted->async_receive(Net::use_awaitable);
        const auto Request = co_await ReceiveTargetRequest(F.Echo);
        EXPECT_EQ(Request.Payload, "account-linked-raw-udp");
        const auto RequestReceived = std::chrono::steady_clock::now();

        Net::steady_timer Timer(F.Io);
        Timer.expires_after(FirstReplyDelay);
        co_await Timer.async_wait(Net::use_awaitable);
        co_await F.Echo.async_send_to(
            Net::buffer(FirstPayload), Request.Source, Net::use_awaitable);
        ExpectServerReply(
            co_await ReceiveServerReply(F.Client, F.Key), FirstPayload,
            Identity.ClientSession, F.Echo.local_endpoint());

        const auto FirstReplyReceived = std::chrono::steady_clock::now();
        Timer.expires_at(FirstReplyReceived + Idle - BeforeRefreshedDeadline);
        co_await Timer.async_wait(Net::use_awaitable);
        EXPECT_GE(std::chrono::steady_clock::now(), RequestReceived + Idle);
        co_await Net::post(F.Io, Net::use_awaitable);
        co_await Net::post(F.Io, Net::use_awaitable);
        co_await F.Echo.async_send_to(
            Net::buffer(SecondPayload), Request.Source, Net::use_awaitable);
        ExpectServerReply(
            co_await ReceiveServerReply(F.Client, F.Key), SecondPayload,
            Identity.ClientSession, F.Echo.local_endpoint());

        co_await Associations->State()->Closed->async_receive(Net::use_awaitable);
        co_await Associations->State()->Drained->async_receive(Net::use_awaitable);
        co_await Net::post(F.Io, Net::use_awaitable);
        co_await Net::post(F.Io, Net::use_awaitable);
        EXPECT_EQ(Associations->State()->Opens.load(), 1U);
        EXPECT_EQ(Associations->State()->Closes.load(), 1U);
        EXPECT_EQ(Associations->State()->Drains.load(), 1U);
        EXPECT_EQ(F.UseState->Outstanding(), 0U);
        EXPECT_EQ(
            F.Accounts->FindById(Prism::AccountId{1})->Runtime()->ActiveConnections(), 0U);
        EXPECT_FALSE(F.Gateway->HasActiveAssociations());
        F.Binding->Close();
        EXPECT_TRUE(co_await F.Binding->Drain());
    }

    TEST(Ss2022Gateway, DownstreamRepliesRefreshIdlePastOriginalDeadlineThenExpire)
    {
        constexpr auto Idle = std::chrono::milliseconds{1000};
        auto Associations = std::make_shared<ObservedAssociationFactory>();
        Fixture F({.Associations = Associations, .PeerIdleTimeout = Idle});
        Associations->State()->Observe(F.Context);
        F.Run(RunWithReceiveWatchdog(
            F, ExerciseIdleRefresh(F, Associations, Idle), std::chrono::milliseconds{6000}));
    }

    auto ExerciseTerminalReceive(Fixture& F, const std::shared_ptr<ObservedAssociationFactory>& Associations,
        const std::string& Payload)
        -> Net::awaitable<void>
    {
        Fixture::PeerIdentity Identity{.Peer = F.Client.local_endpoint()};
        Identity.ClientSession.fill(0x62U);
        F.Consume(F.PacketWithIdentity(F.Key, Identity));
        co_await Associations->State()->Opened->async_receive(Net::use_awaitable);
        co_await Associations->State()->SendStarted->async_receive(Net::use_awaitable);
        ExpectServerReply(
            co_await ReceiveServerReply(F.Client, F.Key), Payload,
            Identity.ClientSession, F.Echo.local_endpoint());

        co_await Associations->State()->Closed->async_receive(Net::use_awaitable);
        co_await Associations->State()->Drained->async_receive(Net::use_awaitable);
        co_await Net::post(F.Io, Net::use_awaitable);
        co_await Net::post(F.Io, Net::use_awaitable);
        EXPECT_EQ(Associations->State()->Opens.load(), 1U);
        EXPECT_EQ(Associations->State()->Resolves.load(), 1U);
        EXPECT_EQ(Associations->State()->Sends.load(), 1U);
        EXPECT_EQ(Associations->State()->Receives.load(), 5U);
        EXPECT_EQ(Associations->State()->Closes.load(), 1U);
        EXPECT_EQ(Associations->State()->Drains.load(), 1U);
        EXPECT_EQ(F.UseState->Outstanding(), 0U);
        EXPECT_EQ(
            F.Accounts->FindById(Prism::AccountId{1})->Runtime()->ActiveConnections(), 0U);
        EXPECT_FALSE(F.Gateway->HasActiveAssociations());
        F.Binding->Close();
        EXPECT_TRUE(co_await F.Binding->Drain());
    }

    TEST(Ss2022Gateway, RecoverableReceiveErrorsContinueUntilTerminalIoErrorDrains)
    {
        const std::string Payload(512U, 'R');
        auto Associations = std::make_shared<ObservedAssociationFactory>();
        Fixture F({.Associations = Associations});
        Associations->State()->Observe(F.Context);
        Associations->State()->Scripted = true;
        Associations->State()->ResolveTo = F.Echo.local_endpoint();
        Associations->State()->Replies.push_back(
            {.Failure = {Prism::Fault::Code::OversizedMsg}});
        Associations->State()->Replies.push_back(
            {.Failure = {Prism::Fault::Code::ConnectionReset}});
        Associations->State()->Replies.push_back(
            {.Failure = {Prism::Fault::Code::ConnectionRefused}});
        Associations->State()->Replies.push_back({
            .Payload = std::vector<std::uint8_t>(Payload.begin(), Payload.end()),
            .Source = F.Echo.local_endpoint()});
        Associations->State()->Replies.push_back(
            {.Failure = {Prism::Fault::Code::IoError}});

        F.Run(RunWithReceiveWatchdog(
            F, ExerciseTerminalReceive(F, Associations, Payload), std::chrono::milliseconds{4000}));
    }

    auto ExerciseSessionRouting(Fixture& F, const std::shared_ptr<ObservedAssociationFactory>& Associations,
        const std::shared_ptr<Prism::Testing::TrafficRecorder>& Traffic)
        -> Net::awaitable<void>
    {
        using Net::experimental::awaitable_operators::operator&&;
        Fixture::PeerIdentity First{.Peer = F.Client.local_endpoint()};
        First.ClientSession.fill(0x41U);
        auto FirstPacket = F.PacketWithIdentity(F.Key, First, 0);
        auto Replay = F.CloneWithNewUseLease(FirstPacket);
        F.Consume(std::move(FirstPacket));
        co_await Associations->State()->Opened->async_receive(Net::use_awaitable);
        F.Consume(std::move(Replay));

        const auto Request = co_await ReceiveTargetRequest(F.Echo);
        EXPECT_EQ(Request.Payload, "account-linked-raw-udp");
        const auto FirstSource = Request.Source;
        co_await F.Echo.async_send_to(
            Net::buffer(std::string_view{"reply-a"}), FirstSource, Net::use_awaitable);
        ExpectServerReply(co_await ReceiveServerReply(F.Client, F.Key), "reply-a",
            First.ClientSession, F.Echo.local_endpoint());

        co_await F.Echo.async_send_to(
            Net::buffer(std::string_view{"reply-a-extra"}), FirstSource, Net::use_awaitable);
        ExpectServerReply(co_await ReceiveServerReply(F.Client, F.Key), "reply-a-extra",
            First.ClientSession, F.Echo.local_endpoint());

        F.Consume(F.PacketWithIdentity(F.Key, First, 1));
        const auto Reused = co_await ReceiveTargetRequest(F.Echo);
        EXPECT_EQ(Reused.Payload, "account-linked-raw-udp");
        EXPECT_EQ(Reused.Source, FirstSource);

        Udp::socket OtherClient(F.Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        Fixture::PeerIdentity Second{.Peer = OtherClient.local_endpoint()};
        Second.ClientSession.fill(0x72U);
        F.Consume(F.PacketWithIdentity(F.Key, Second, 0));
        co_await Associations->State()->Opened->async_receive(Net::use_awaitable);
        const auto OtherRequest = co_await ReceiveTargetRequest(F.Echo);
        EXPECT_NE(OtherRequest.Source, FirstSource);
        co_await F.Echo.async_send_to(
            Net::buffer(std::string_view{"reply-a-late"}), FirstSource, Net::use_awaitable);
        co_await F.Echo.async_send_to(
            Net::buffer(std::string_view{"reply-b"}), OtherRequest.Source, Net::use_awaitable);
        auto [FirstReply, SecondReply] = co_await (
            ReceiveServerReply(F.Client, F.Key) &&
            ReceiveServerReply(OtherClient, F.Key));
        ExpectServerReply(FirstReply, "reply-a-late", First.ClientSession,
            F.Echo.local_endpoint());
        ExpectServerReply(SecondReply, "reply-b", Second.ClientSession,
            F.Echo.local_endpoint());

        Udp::socket OtherAccountClient(
            F.Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        Fixture::PeerIdentity Third{.Peer = OtherAccountClient.local_endpoint()};
        Third.ClientSession.fill(0x53U);
        F.Consume(F.PacketWithIdentity(F.OtherKey, Third, 0));
        co_await Associations->State()->Opened->async_receive(Net::use_awaitable);
        const auto AccountRequest = co_await ReceiveTargetRequest(F.Echo);
        EXPECT_NE(AccountRequest.Source, FirstSource);
        EXPECT_NE(AccountRequest.Source, OtherRequest.Source);
        co_await F.Echo.async_send_to(
            Net::buffer(std::string_view{"reply-other-account"}), AccountRequest.Source,
            Net::use_awaitable);
        ExpectServerReply(
            co_await ReceiveServerReply(OtherAccountClient, F.OtherKey),
            "reply-other-account", Third.ClientSession, F.Echo.local_endpoint());

        auto OtherPeer = First;
        OtherPeer.Peer = Udp::endpoint(
            Net::ip::make_address_v4("127.0.0.2"), First.Peer.port());
        auto DifferentPeer = F.PacketWithIdentity(F.Key, OtherPeer, 1);
        EXPECT_TRUE(F.Gateway->MatchesExistingAssociation(
            {DifferentPeer.Payload, DifferentPeer.Peer, DifferentPeer.Sequence}));
        auto UnknownSession = First;
        UnknownSession.ClientSession.fill(0x33U);
        auto Unknown = F.PacketWithIdentity(F.Key, UnknownSession, 0);
        EXPECT_FALSE(F.Gateway->MatchesExistingAssociation(
            {Unknown.Payload, Unknown.Peer, Unknown.Sequence}));

        Udp::socket UpdatedClient(F.Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        auto Updated = First;
        Updated.Peer = UpdatedClient.local_endpoint();
        F.Consume(F.PacketWithIdentity(F.Key, Updated, 2));
        const auto UpdatedRequest = co_await ReceiveTargetRequest(F.Echo);
        EXPECT_EQ(UpdatedRequest.Source, FirstSource);
        co_await F.Echo.async_send_to(
            Net::buffer(std::string_view{"reply-updated"}), FirstSource, Net::use_awaitable);
        ExpectServerReply(co_await ReceiveServerReply(UpdatedClient, F.Key), "reply-updated",
            First.ClientSession, F.Echo.local_endpoint());

        boost::system::error_code ReceiveError;
        std::array<std::uint8_t, 1024> Unexpected{};
        Udp::endpoint UnexpectedPeer;
        F.Client.non_blocking(true);
        (void)F.Client.receive_from(
            Net::buffer(Unexpected), UnexpectedPeer, 0, ReceiveError);
        F.Client.non_blocking(false);
        EXPECT_EQ(ReceiveError, Net::error::would_block);
        EXPECT_EQ(Associations->State()->Opens.load(), 3U);
        EXPECT_EQ(Associations->State()->Resolves.load(), 5U);
        EXPECT_EQ(Associations->State()->Sends.load(), 5U);

        F.Binding->Close();
        EXPECT_TRUE(co_await F.Binding->Drain());
        EXPECT_EQ(Traffic->Calls, 11);
        EXPECT_EQ(Traffic->ByteCalls, 11);
        EXPECT_EQ(Traffic->Up, 110U);
        EXPECT_EQ(Traffic->Down, 71U);
    }

    auto ExerciseMixedCredentialBatch(Fixture& F,
        const std::shared_ptr<ObservedAssociationFactory>& Associations) -> Net::awaitable<void>
    {
        Fixture::PeerIdentity First{.Peer = F.Client.local_endpoint()};
        Fixture::PeerIdentity Second{.Peer = F.Client.local_endpoint()};
        First.ClientSession.fill(0x41U);
        Second.ClientSession.fill(0x52U);
        F.Consume(F.PacketWithIdentity(F.Key, First, 0));
        const auto A = co_await ReceiveTargetRequest(F.Echo);
        F.Consume(F.PacketWithIdentity(F.OtherKey, Second, 0));
        const auto B = co_await ReceiveTargetRequest(F.Echo);
        EXPECT_NE(A.Source, B.Source);
        std::vector<Prism::Contract::DatagramPacket> Batch;
        auto BadHeader = F.PacketWithIdentity(F.Key, First, 1);
        BadHeader.Payload[0] ^= std::byte{1};
        Batch.push_back(std::move(BadHeader));
        auto BadTag = F.PacketWithIdentity(F.OtherKey, Second, 1);
        BadTag.Payload.back() ^= std::byte{1};
        Batch.push_back(std::move(BadTag));
        Batch.push_back(F.PacketWithIdentity(F.Key, First, 1));
        Batch.push_back(F.PacketWithIdentity(F.OtherKey, Second, 1));
        EXPECT_EQ(F.Gateway->Consume(Batch), 4U);
        const auto A2 = co_await ReceiveTargetRequest(F.Echo);
        const auto B2 = co_await ReceiveTargetRequest(F.Echo);
        EXPECT_EQ(A2.Source, A.Source);
        EXPECT_EQ(B2.Source, B.Source);
        EXPECT_EQ(Associations->State()->Sends.load(), 4U);
        co_await F.Echo.async_send_to(Net::buffer(std::string_view{"first"}), A.Source, Net::use_awaitable);
        ExpectServerReply(co_await ReceiveServerReply(F.Client, F.Key), "first", First.ClientSession,
            F.Echo.local_endpoint());
        co_await F.Echo.async_send_to(Net::buffer(std::string_view{"second"}), B.Source, Net::use_awaitable);
        ExpectServerReply(co_await ReceiveServerReply(F.Client, F.OtherKey), "second", Second.ClientSession,
            F.Echo.local_endpoint());
        co_await F.Echo.async_send_to(Net::buffer(std::string_view{"first-again"}), A.Source,
            Net::use_awaitable);
        ExpectServerReply(co_await ReceiveServerReply(F.Client, F.Key), "first-again", First.ClientSession,
            F.Echo.local_endpoint());
        co_await F.Echo.async_send_to(Net::buffer(std::string_view{"second-again"}), B.Source,
            Net::use_awaitable);
        ExpectServerReply(co_await ReceiveServerReply(F.Client, F.OtherKey), "second-again",
            Second.ClientSession, F.Echo.local_endpoint());
        F.Binding->Close();
        EXPECT_TRUE(co_await F.Binding->Drain());
    }

    TEST(Ss2022Gateway, MixedCredentialBatchRejectsTamperingAndKeepsSessionsSeparate)
    {
        auto Associations = std::make_shared<ObservedAssociationFactory>();
        Fixture F({.Associations = Associations});
        F.Run(RunWithReceiveWatchdog(F, ExerciseMixedCredentialBatch(F, Associations)));
    }

    TEST(Ss2022Gateway, SameClientSessionReusesAssociationAndRoutesDelayedReplies)
    {
        auto Associations = std::make_shared<ObservedAssociationFactory>();
        auto Traffic = std::make_shared<Prism::Testing::TrafficRecorder>();
        Fixture F({.Associations=Associations,.Traffic=Traffic,.MaxConnections=2U});
        Associations->State()->Observe(F.Context);
        F.Run(RunWithReceiveWatchdog(F, ExerciseSessionRouting(F, Associations, Traffic)));
    }

    class CompletionSignalTrafficSink final : public Prism::Testing::TrafficRecorder
    {
    public:
        using CompletionSignal = Net::experimental::channel<void(boost::system::error_code)>;

        auto Watch(const std::shared_ptr<CompletionSignal>& Signal) noexcept -> void
        {
            Signal_ = Signal;
        }

        auto Report(Prism::Foundation::TrafficEvent Event) noexcept -> void override
        {
            Prism::Testing::TrafficRecorder::Report(Event);
            if (Event.Kind != Prism::Foundation::TrafficEventKind::Completed)
            {
                return;
            }
            try
            {
                if (const auto Signal = Signal_.lock())
                {
                    (void)Signal->try_send(boost::system::error_code{});
                }
            }
            catch (...)
            {
            }
        }

    private:
        std::weak_ptr<CompletionSignal> Signal_;
    };

    auto RunTrafficCompletions(Fixture& F,
        const std::shared_ptr<CompletionSignalTrafficSink::CompletionSignal>& Signal,
        const std::size_t Count)
        -> Net::awaitable<void>
    {
        F.Consume(F.Packet(F.Key));
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            co_await Signal->async_receive(Net::use_awaitable);
        }
        F.Binding->Close();
        EXPECT_TRUE(co_await F.Binding->Drain());
    }

    TEST(Ss2022Gateway, ReportsSendBytesAndFailureWithoutStartingReceive)
    {
        auto Traffic = std::make_shared<CompletionSignalTrafficSink>();
        auto Associations = std::make_shared<ObservedAssociationFactory>();
        Fixture F({.Associations=Associations,.Traffic=Traffic});
        Associations->State()->Observe(F.Context);
        Associations->State()->Scripted = true;
        Associations->State()->SendResult = {
            .Bytes = 5U, .Failure = {Prism::Fault::Code::Timeout}};
        auto Signal = std::make_shared<CompletionSignalTrafficSink::CompletionSignal>(F.Io, 1);
        Traffic->Watch(Signal);

        F.Run(RunTrafficCompletions(F, Signal, 1U));

        EXPECT_EQ(Traffic->Calls, 1);
        EXPECT_EQ(Traffic->ByteCalls, 1);
        EXPECT_EQ(Traffic->Up, 5U);
        EXPECT_EQ(Traffic->Down, 0U);
        EXPECT_EQ(Traffic->LastEvent.Failure.Code, Prism::Fault::Code::Timeout);
        EXPECT_EQ(Associations->State()->Receives.load(), 0U);
    }

    TEST(Ss2022Gateway, ReportsSenderFailureWithoutDownload)
    {
        auto Traffic = std::make_shared<CompletionSignalTrafficSink>();
        auto Associations = std::make_shared<ObservedAssociationFactory>();
        Fixture F({.Associations=Associations,.Traffic=Traffic});
        Associations->State()->Observe(F.Context);
        Associations->State()->Scripted = true;
        Associations->State()->SendResult = {.Bytes = 22U};
        Associations->State()->Replies.push_back({
            .Payload = {1U, 2U, 3U, 4U, 5U, 6U, 7U},
            .Source = {Net::ip::make_address_v4("127.0.0.1"), 9U}});
        auto Signal = std::make_shared<CompletionSignalTrafficSink::CompletionSignal>(F.Io, 2);
        Traffic->Watch(Signal);
        F.Listener->close();

        F.Run(RunTrafficCompletions(F, Signal, 2U));

        EXPECT_EQ(Traffic->Calls, 2);
        EXPECT_EQ(Traffic->ByteCalls, 1);
        EXPECT_EQ(Traffic->Up, 22U);
        EXPECT_EQ(Traffic->Down, 0U);
        EXPECT_TRUE(Traffic->LastEvent.Failure.Failed());
        EXPECT_EQ(Associations->State()->Opens.load(), 1U);
    }
    auto ExerciseExistingAssociationSnapshot(Fixture& F,
        const std::shared_ptr<ObservedAssociationFactory>& Associations)
        -> Net::awaitable<void>
    {
        Fixture::PeerIdentity Identity{.Peer = F.Client.local_endpoint()};
        Identity.ClientSession.fill(0x41U);
        auto Initial = F.PacketWithIdentity(F.Key, Identity, 7U);
        const Prism::Contract::DatagramView InitialView{
            Initial.Payload, Initial.Peer, Initial.Sequence};
        EXPECT_TRUE(F.Gateway->Matches(InitialView));
        EXPECT_FALSE(F.Gateway->MatchesExistingAssociation(InitialView));
        EXPECT_FALSE(F.Gateway->HasActiveAssociations());

        F.Consume(std::move(Initial));
        co_await Associations->State()->Opened->async_receive(Net::use_awaitable);
        co_await Associations->State()->SendStarted->async_receive(Net::use_awaitable);
        (void)co_await ReceiveTargetRequest(F.Echo);
        EXPECT_TRUE(F.Gateway->HasActiveAssociations());
        co_await Associations->State()->Closed->async_receive(Net::use_awaitable);
        co_await Associations->State()->Drained->async_receive(Net::use_awaitable);
        co_await Net::post(F.Io, Net::use_awaitable);
        co_await Net::post(F.Io, Net::use_awaitable);
        EXPECT_FALSE(F.Gateway->HasActiveAssociations());
        EXPECT_EQ(F.UseState->Outstanding(), 0U);
        EXPECT_EQ(F.Accounts->FindById(Prism::AccountId{1})->Runtime()->ActiveConnections(), 0U);

        F.Consume(F.PacketWithIdentity(F.Key, Identity, 7U));
        auto ReplacementIdentity = Identity;
        ReplacementIdentity.ClientSession.fill(0x72U);
        F.Consume(F.PacketWithIdentity(F.Key, ReplacementIdentity, 0U));
        co_await Associations->State()->Opened->async_receive(Net::use_awaitable);
        co_await Associations->State()->SendStarted->async_receive(Net::use_awaitable);
        EXPECT_EQ(Associations->State()->Opens.load(), 2U);
        EXPECT_EQ(Associations->State()->Resolves.load(), 2U);
        {
            auto ExpiredSession = F.PacketWithIdentity(F.Key, Identity, 7U);
            const Prism::Contract::DatagramView ExpiredView{
                ExpiredSession.Payload, ExpiredSession.Peer, ExpiredSession.Sequence};
            EXPECT_FALSE(F.Gateway->MatchesExistingAssociation(ExpiredView));
            auto CurrentSession = F.PacketWithIdentity(F.Key, ReplacementIdentity, 0U);
            const Prism::Contract::DatagramView CurrentView{
                CurrentSession.Payload, CurrentSession.Peer, CurrentSession.Sequence};
            EXPECT_TRUE(F.Gateway->MatchesExistingAssociation(CurrentView));
        }
        EXPECT_EQ(F.UseState->Outstanding(), 1U);
        EXPECT_EQ(F.Accounts->FindById(Prism::AccountId{1})->Runtime()->ActiveConnections(), 1U);
        F.Binding->Close();
        const auto Drained = co_await F.Binding->Drain();
        EXPECT_TRUE(Drained);
        EXPECT_FALSE(F.Gateway->HasActiveAssociations());
        EXPECT_EQ(F.UseState->Outstanding(), 0U);
    }

    TEST(Ss2022Gateway, ExistingAssociationSnapshotMatchesIdentityAndExpiresOldSession)
    {
        auto Associations = std::make_shared<ObservedAssociationFactory>();
        Fixture F({.Associations=Associations,.PeerIdleTimeout=std::chrono::milliseconds(5)});
        Associations->State()->Observe(F.Context);
        F.Run(ExerciseExistingAssociationSnapshot(F, Associations));
    }

    TEST(Ss2022Gateway, CloseCancelsAssociationAndDrainWaitsForExitAndLeaseRelease)
    {
        auto Associations = std::make_shared<ObservedAssociationFactory>();
        Fixture F({.Associations=Associations});
        Associations->State()->Observe(F.Context);
        Associations->State()->Scripted = true;
        Associations->State()->HoldSend = true;
        std::weak_ptr<const Prism::Foundation::GenerationLifetime> Weak=F.Pin;
        auto Run=[&]()->Net::awaitable<void>
        {
            F.Consume(F.Packet(F.Key));
            co_await Associations->State()->Opened->async_receive(Net::use_awaitable);
            co_await Associations->State()->SendStarted->async_receive(Net::use_awaitable);
            F.Accounts->ForEach([](const auto& Record){
                if(Record->AccountId()==Prism::AccountId{1})EXPECT_EQ(Record->Runtime()->ActiveConnections(),1);});
            F.Pin.reset();EXPECT_FALSE(Weak.expired());F.Binding->Close();
            EXPECT_TRUE(co_await F.Binding->Drain());
            EXPECT_TRUE(Associations->State()->SendAborted.load());
            EXPECT_EQ(Associations->State()->Closes.load(), 1U);
            EXPECT_EQ(Associations->State()->Drains.load(), 1U);
            F.Accounts->ForEach([](const auto& Record){EXPECT_EQ(Record->Runtime()->ActiveConnections(),0);});
            EXPECT_TRUE(Weak.expired());EXPECT_FALSE(F.Gateway->Matches({{}, {},0}));
        };
        F.Run(Run());
    }

    auto WaitForTwoPeerSends(std::shared_ptr<ObservedAssociationFactory> Associations)
        -> Net::awaitable<void>
    {
        for (std::size_t Index = 0; Index < 2U; ++Index)
        {
            co_await Associations->State()->Opened->async_receive(Net::use_awaitable);
            co_await Associations->State()->SendStarted->async_receive(Net::use_awaitable);
        }
    }

    auto ExerciseBatchPeerDrain(Fixture& F, std::shared_ptr<ObservedAssociationFactory> Associations)
        -> Net::awaitable<void>
    {
        std::array<Prism::Contract::DatagramPacket, 2> Packets{F.Packet(F.Key), F.Packet(F.OtherKey)};
        EXPECT_EQ(F.Gateway->Consume(Packets), 2U);
        co_await RunWithReceiveWatchdog(F, WaitForTwoPeerSends(Associations));
        F.Binding->Close();
        EXPECT_TRUE(co_await F.Binding->Drain());
        EXPECT_EQ(Associations->State()->Opens.load(), 2U);
        EXPECT_EQ(Associations->State()->Closes.load(), 2U);
        EXPECT_EQ(Associations->State()->Drains.load(), 2U);
        EXPECT_EQ(F.UseState->Outstanding(), 0U);
    }

    TEST(Ss2022Gateway, BatchCloseWaitsForEveryAssociationToRetire)
    {
        auto Associations = std::make_shared<ObservedAssociationFactory>();
        Fixture F({.Associations = Associations});
        Associations->State()->Observe(F.Context);
        Associations->State()->Scripted = true;
        Associations->State()->HoldSend = true;
        F.Run(ExerciseBatchPeerDrain(F, Associations));
    }

    auto ExerciseBatchFailureAndHeldSibling(Fixture& F,
        std::shared_ptr<ObservedAssociationFactory> Associations) -> Net::awaitable<void>
    {
        std::array<Prism::Contract::DatagramPacket, 2> Packets{F.Packet(F.Key), F.Packet(F.OtherKey)};
        EXPECT_EQ(F.Gateway->Consume(Packets), 2U);
        co_await RunWithReceiveWatchdog(F, WaitForTwoPeerSends(Associations));
        co_await Associations->State()->SendFailed->async_receive(Net::use_awaitable);
        EXPECT_EQ(F.UseState->Outstanding(), 2U);
        EXPECT_FALSE(Associations->State()->SendAborted.load());
        F.Binding->Close();
        EXPECT_TRUE(co_await F.Binding->Drain());
        EXPECT_TRUE(Associations->State()->SendAborted.load());
        EXPECT_EQ(Associations->State()->Drains.load(), 2U);
        EXPECT_EQ(F.UseState->Outstanding(), 0U);
    }

    TEST(Ss2022Gateway, FailedBatchPacketDoesNotEndHeldSiblingBeforeDrain)
    {
        auto Associations = std::make_shared<ObservedAssociationFactory>();
        Fixture F({.Associations = Associations});
        Associations->State()->Observe(F.Context);
        Associations->State()->Scripted = true;
        Associations->State()->HoldSend = true;
        Associations->State()->FailFirstSend = true;
        F.Run(ExerciseBatchFailureAndHeldSibling(F, Associations));
    }
    auto FinishPeerExchange(Fixture& F,std::latch& Ready)->Net::awaitable<void>
    {
        using Net::experimental::awaitable_operators::operator&&;
        F.Consume(F.Packet(F.Key));co_await(F.EchoOnce()&&F.Receive(F.Key));
        co_await Net::post(F.Io,Net::use_awaitable);
        co_await Net::post(F.Io,Net::use_awaitable);
        Ready.count_down();
    }
    TEST(Ss2022Gateway, CloseDrainAcrossExecutorsWaitsForFinalizerWithOnlyPeerLeaseRemaining)
    {
        Fixture F;Net::io_context Control;auto Work=Net::make_work_guard(F.Io);std::latch Ready(1);
        Net::co_spawn(F.Io,FinishPeerExchange(F,Ready),[&Ready](std::exception_ptr Failure)
        {if(Failure){ADD_FAILURE();Ready.count_down();}});
        std::thread Worker([&]{F.Io.run();});Ready.wait();
        F.Accounts->ForEach([](const auto& Record){if(Record->AccountId()==Prism::AccountId{1})EXPECT_EQ(Record->Runtime()->ActiveConnections(),1);});
        std::weak_ptr<const Prism::Foundation::GenerationLifetime> Weak=F.Pin;F.Pin.reset();
        F.Binding->Close();bool Drained=false;
        Net::co_spawn(Control,F.Binding->Drain(),[&](std::exception_ptr Error,
            std::expected<void,Prism::Fault::Failure> Result)
        {EXPECT_FALSE(Error);Drained=!Error && static_cast<bool>(Result);});Control.run();
        Work.reset();Worker.join();EXPECT_TRUE(Drained);EXPECT_TRUE(Weak.expired());
        F.Accounts->ForEach([](const auto& Record){EXPECT_EQ(Record->Runtime()->ActiveConnections(),0);});
    }
    TEST(Ss2022Gateway, SenderReturnsCancellationForListenerClosedOnItsOwnExecutor)
    {
        Net::io_context SocketIo,CallerIo;auto Socket=std::make_shared<Udp::socket>(SocketIo,Udp::endpoint(Udp::v4(),0));
        auto Sender=std::make_shared<Prism::Boundary::DatagramSender>(Socket);auto Work=Net::make_work_guard(SocketIo);
        std::latch Ready(1);Net::post(SocketIo,[&]{Socket->close();Ready.count_down();});
        std::thread Worker([&]{SocketIo.run();});Ready.wait();
        bool Completed=false;Prism::Contract::DatagramPacket Packet{{std::byte{0x12}},Udp::endpoint(Net::ip::address_v4::loopback(),9),0};
        Net::co_spawn(CallerIo,Sender->Send(std::move(Packet)),[&](std::exception_ptr Failure,boost::system::error_code Result)
        {EXPECT_FALSE(Failure);EXPECT_EQ(Result,Net::error::operation_aborted);Completed=true;});CallerIo.run();
        Work.reset();Worker.join();EXPECT_TRUE(Completed);
    }
    TEST(Ss2022Gateway, StoppedRawContextKeepsPeerLeaseAndGenerationUntilL1Retirement)
    {
        auto F=std::make_unique<Fixture>();auto Storage=F->Storage;auto UseState=F->UseState;
        std::weak_ptr<Prism::Executor::ContextOwner> WeakContext=F->Context;
        std::weak_ptr<const Prism::Foundation::GenerationLifetime> WeakPin=F->Pin;
        auto Exchange=[&]()->Net::awaitable<void>
        {
            using Net::experimental::awaitable_operators::operator&&;
            F->Consume(F->Packet(F->Key));co_await(F->EchoOnce()&&F->Receive(F->Key));
            co_await Net::post(F->Io,Net::use_awaitable);co_await Net::post(F->Io,Net::use_awaitable);
        };
        Net::co_spawn(F->Io,Exchange(),[&](std::exception_ptr Error){EXPECT_FALSE(Error);F->Io.stop();});
        F->Io.run();ASSERT_TRUE(F->Io.stopped());
        EXPECT_EQ(UseState->Outstanding(),1U);
        auto Runtime=F->Accounts->FindById(Prism::AccountId{1})->Runtime();EXPECT_EQ(Runtime->ActiveConnections(),1);
        F->Pin.reset();F->Binding->Close();EXPECT_EQ(Storage->Pending(),1);EXPECT_TRUE(Storage->IsSealed());
        EXPECT_EQ(UseState->Outstanding(),1U);
        Net::io_context Control;bool Failed=false;
        Net::co_spawn(Control,F->Binding->Drain(),[&](std::exception_ptr Error,
            std::expected<void,Prism::Fault::Failure> Result)
        {Failed=bool(Error) || !Result;});Control.run();
        EXPECT_TRUE(Failed);F.reset();EXPECT_FALSE(WeakPin.expired());EXPECT_FALSE(WeakContext.expired());
        EXPECT_EQ(Runtime->ActiveConnections(),1);auto Context=WeakContext.lock();Context->Io.restart();
        Storage->Retry();Context->Io.run();Storage->Collect();EXPECT_EQ(Storage->Pending(),0);
        EXPECT_EQ(Runtime->ActiveConnections(),0);EXPECT_EQ(UseState->Outstanding(),0U);EXPECT_TRUE(WeakPin.expired());Context.reset();EXPECT_TRUE(WeakContext.expired());
    }
}
