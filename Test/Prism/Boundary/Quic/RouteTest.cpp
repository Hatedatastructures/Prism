/** @file RouteTest.cpp @brief 验证既有 QUIC owner 的无 admission 快速路由。 */
#include <Prism/Boundary/Contract/DgramDisp.hpp>
#include <Prism/Boundary/Datagram/Classifier.hpp>
#include <Prism/Boundary/Quic/Connection/QuicReg.hpp>
#include <Prism/Contract/Ingress/Datagram/Raw.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <TestSupport/Prism/QuicFact.hpp>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Udp = Net::ip::udp;
    using Registry = Prism::Boundary::QuicReg;
    using GenerationUse = Prism::Contract::QuicConnectionGenerationLease;

    /** @brief 记录 ReceivePacket 次数并允许测试显式标记关闭的既有 owner。 */
    class KnownRouteOwner final : public Prism::Contract::QuicConnectionOwner
    {
    public:
        auto Start()
            -> void override
        {
        }

        [[nodiscard]] auto ReceivePacket(std::span<const std::byte>, const Udp::endpoint&)
            -> bool override
        {
            if (Closed_)
            {
                return false;
            }
            ++ReceivedPackets_;
            return true;
        }

        [[nodiscard]] auto State() const noexcept
            -> Prism::Contract::QuicConnectionState override
        {
            return {false, Closed_};
        }

        auto RequestClose() noexcept
            -> std::expected<void, Prism::Fault::Failure> override
        {
            Closed_ = true;
            return {};
        }

        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        [[nodiscard]] auto ReceivedPackets() const noexcept
            -> std::size_t
        {
            return ReceivedPackets_;
        }

    private:
        std::size_t ReceivedPackets_{0};
        bool Closed_{false};
    };

    /** @brief 保留 admission factory 交付的 generation 与关闭回执。 */
    class AdmissionOwner final : public Prism::Contract::QuicConnectionOwner
    {
    public:
        AdmissionOwner(GenerationUse Use, std::function<void()> OnClosed)
            : Use_(std::move(Use)), OnClosed_(std::move(OnClosed))
        {
        }

        auto Start()
            -> void override
        {
        }

        [[nodiscard]] auto ReceivePacket(std::span<const std::byte>, const Udp::endpoint&)
            -> bool override
        {
            if (Closed_)
            {
                return false;
            }
            ++ReceivedPackets_;
            return true;
        }

        [[nodiscard]] auto State() const noexcept
            -> Prism::Contract::QuicConnectionState override
        {
            return {false, Closed_};
        }

        auto RequestClose() noexcept
            -> std::expected<void, Prism::Fault::Failure> override
        {
            Closed_ = true;
            return {};
        }

        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            Closed_ = true;
            Use_ = {};
            auto OnClosed = std::move(OnClosed_);
            if (OnClosed)
            {
                OnClosed();
            }
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        [[nodiscard]] auto ReceivedPackets() const noexcept
            -> std::size_t
        {
            return ReceivedPackets_;
        }

    private:
        GenerationUse Use_;
        std::function<void()> OnClosed_;
        std::size_t ReceivedPackets_{0};
        bool Closed_{false};
    };

    /** @brief 记录 factory 调用并只在测试要求时创建 owner。 */
    class AdmissionFactory final : public Prism::Contract::QuicConnectionFactory
    {
    public:
        explicit AdmissionFactory(const bool CreateOwner) : CreateOwner_(CreateOwner)
        {
        }

        [[nodiscard]] auto Create(Prism::Contract::QuicAcceptRequest Request)
            -> std::expected<Prism::Contract::QuicConnectionLease, Prism::Contract::ProvFail> override
        {
            ++Calls_;
            if (!CreateOwner_)
            {
                return std::unexpected(
                    Prism::Contract::ProvFail{Prism::Contract::ProviderError::InvalidConfiguration,
                                                     {},
                                                     "Quic.Test"});
            }
            Owner_ = std::make_shared<AdmissionOwner>(std::move(Request.GenerationUse),
                                                      std::move(Request.OnClosed));
            return Prism::Contract::QuicConnectionLease{Owner_};
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return false;
        }

        [[nodiscard]] auto Calls() const noexcept
            -> std::size_t
        {
            return Calls_;
        }

        [[nodiscard]] auto Owner() const noexcept
            -> const std::shared_ptr<AdmissionOwner>&
        {
            return Owner_;
        }

    private:
        bool CreateOwner_{false};
        std::size_t Calls_{0};
        std::shared_ptr<AdmissionOwner> Owner_;
    };

    /** @brief 仅声明一个可被 dispatcher 认证并消费的新 raw association。 */
    class MatchingRawIngress final : public Prism::Contract::RawDatagramIngress
    {
    public:
        explicit MatchingRawIngress(const std::byte FirstByte) : FirstByte_(FirstByte)
        {
        }

        [[nodiscard]] auto Matches(const Prism::Contract::DatagramView Packet) const
            -> bool override
        {
            return !Packet.Payload.empty() && Packet.Payload.front() == FirstByte_;
        }

        [[nodiscard]] auto MatchesExistingAssociation(const Prism::Contract::DatagramView) const
            -> bool override
        {
            return false;
        }

        [[nodiscard]] auto HasActiveAssociations() const noexcept
            -> bool override
        {
            return false;
        }

        auto Consume(std::span<Prism::Contract::DatagramPacket> Packets)
            -> std::size_t override
        {
            for (auto& Packet : Packets)
            {
                ++Consumed_;
                GenerationUseObserved_ = static_cast<bool>(Packet.GenerationUse);
            }
            return Packets.size();
        }

        auto Close() noexcept
            -> void override
        {
        }

        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        [[nodiscard]] auto Consumed() const noexcept
            -> std::size_t
        {
            return Consumed_;
        }

        [[nodiscard]] auto GenerationUseObserved() const noexcept
            -> bool
        {
            return GenerationUseObserved_;
        }

    private:
        std::byte FirstByte_;
        std::size_t Consumed_{0};
        bool GenerationUseObserved_{false};
    };

    [[nodiscard]] auto MakeRegistryOptions()
        -> Registry::Options
    {
        Registry::Options Value;
        Value.AdmissionBudget = std::make_shared<Prism::Boundary::QuicBudget>(
            Prism::Boundary::QuicAdmissionBudgetLimits{4096U});
        return Value;
    }

    [[nodiscard]] auto
    MakeRegistryOptions(const std::shared_ptr<Prism::Boundary::DatagramClassifier>& Classifier)
        -> Registry::Options
    {
        auto Value = MakeRegistryOptions();
        Value.Classifier = Classifier;
        return Value;
    }

    [[nodiscard]] auto MakeUnknownQuicPacket(const std::array<std::byte, 4>& ConnectionId,
                                             const Udp::endpoint& Peer)
        -> Prism::Boundary::BoundaryPacket
    {
        Prism::Boundary::BoundaryPacket Packet;
        Packet.Peer = Peer;
        Packet.Payload = {std::byte{0x01}};
        Packet.Classification.Kind = Prism::Boundary::DatagramKind::Quic;
        Packet.Classification.Route = Prism::Boundary::DatagramRoute::UnknownCid;
        (void)Packet.Classification.ConnectionIdBytes.assign(ConnectionId.begin(), ConnectionId.end());
        return Packet;
    }

    [[nodiscard]] auto MakeBudget()
        -> std::shared_ptr<Prism::Boundary::QuicBudget>
    {
        return std::make_shared<Prism::Boundary::QuicBudget>(
            Prism::Boundary::QuicAdmissionBudgetLimits{4096U});
    }

    [[nodiscard]] auto MakeClassifiedPacket(std::vector<std::byte> Payload, const Udp::endpoint& Peer,
                                            Prism::Boundary::DatagramClassifier& Classifier)
        -> Prism::Boundary::BoundaryPacket
    {
        Prism::Boundary::BoundaryPacket Packet;
        Packet.Peer = Peer;
        Packet.Payload = std::move(Payload);
        Packet.Classification = Classifier.Classify(Packet.Payload);
        return Packet;
    }

    [[nodiscard]] auto MakeInitialPayload(const std::array<std::byte, 4>& ConnectionId)
        -> std::vector<std::byte>
    {
        return {std::byte{0xC0}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x01},
                std::byte{0x04}, ConnectionId[0], ConnectionId[1], ConnectionId[2], ConnectionId[3],
                std::byte{0x00}, std::byte{0x00}, std::byte{0x00}};
    }

    [[nodiscard]] auto MakeHandshakePayload(const std::array<std::byte, 4>& ConnectionId)
        -> std::vector<std::byte>
    {
        auto Payload = MakeInitialPayload(ConnectionId);
        Payload.front() = std::byte{0xE0};
        return Payload;
    }

    [[nodiscard]] auto MakeShortHeaderPayload(const std::array<std::byte, 4>& ConnectionId)
        -> std::vector<std::byte>
    {
        return {std::byte{0x41}, ConnectionId[0], ConnectionId[1],
                ConnectionId[2], ConnectionId[3], std::byte{0xAA}};
    }
} // namespace

TEST(QuicConnectionRegistry, TryHandleKnownRoutesExactCidAndUniqueActivePeer)
{
    Registry Owners(MakeRegistryOptions());
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const auto OtherPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4434);
    const std::array<std::byte, 4> PrimaryCid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    const std::array<std::byte, 4> UnknownAtActivePeer{std::byte{5}, std::byte{6}, std::byte{7},
                                                       std::byte{8}};
    const auto Owner = std::make_shared<KnownRouteOwner>();
    auto Lease = std::make_shared<Prism::Contract::QuicConnectionLease>(Owner);
    ASSERT_TRUE(Owners.Register({Registry::Cid(PrimaryCid.begin(), PrimaryCid.end()), Lease, Peer}));

    EXPECT_EQ(Owners.TryHandleKnown(MakeUnknownQuicPacket(PrimaryCid, Peer)),
              Prism::Boundary::QuicAdmissionDisposition::Accepted);
    EXPECT_EQ(Owners.TryHandleKnown(MakeUnknownQuicPacket(UnknownAtActivePeer, Peer)),
              Prism::Boundary::QuicAdmissionDisposition::Accepted);
    EXPECT_EQ(Owners.TryHandleKnown(MakeUnknownQuicPacket(PrimaryCid, OtherPeer)),
              Prism::Boundary::QuicAdmissionDisposition::NotHandled);
    EXPECT_EQ(Owner->ReceivedPackets(), 2U);
    EXPECT_EQ(Owners.Size(), 1U);
    ASSERT_TRUE(Owners.Close());
}

TEST(QuicConnectionRegistry, TryHandleKnownSkipsClosedExactOwner)
{
    Registry Owners(MakeRegistryOptions());
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const std::array<std::byte, 4> ConnectionId{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    const auto Owner = std::make_shared<KnownRouteOwner>();
    auto Lease = std::make_shared<Prism::Contract::QuicConnectionLease>(Owner);
    ASSERT_TRUE(Owners.Register({Registry::Cid(ConnectionId.begin(), ConnectionId.end()), Lease, Peer}));
    ASSERT_TRUE(Owner->RequestClose());

    EXPECT_EQ(Owners.TryHandleKnown(MakeUnknownQuicPacket(ConnectionId, Peer)),
              Prism::Boundary::QuicAdmissionDisposition::NotHandled);
    EXPECT_EQ(Owner->ReceivedPackets(), 0U);
    EXPECT_EQ(Owners.Size(), 1U);
    ASSERT_TRUE(Owners.Close());
}

TEST(QuicAdmission, RejectsForgedHandshakeLongHeaderBeforeFactory)
{
    const auto Budget = MakeBudget();
    Registry Owners(Registry::Options{.AdmissionBudget = Budget});
    const auto Factory = std::make_shared<AdmissionFactory>(true);
    const auto Ingress = Prism::Testing::Quic::MakeIngress(Factory);
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const std::array<std::byte, 4> ConnectionId{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    Prism::Boundary::DatagramClassifier Classifier;
    const auto Packet = MakeClassifiedPacket(MakeHandshakePayload(ConnectionId), Peer, Classifier);

    ASSERT_EQ(Packet.Classification.Kind, Prism::Boundary::DatagramKind::Quic);
    ASSERT_EQ(Packet.Classification.Route, Prism::Boundary::DatagramRoute::UnknownCid);
    ASSERT_FALSE(Packet.Classification.ConnectionIdBytes.empty());
    EXPECT_EQ(Owners.Handle(Packet, Ingress), Prism::Boundary::QuicAdmissionDisposition::NotHandled);
    EXPECT_EQ(Factory->Calls(), 0U);
    EXPECT_EQ(Budget->ActiveConnections(), 0U);
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);
    EXPECT_EQ(Owners.Size(), 0U);
}

TEST(QuicAdmission, RejectsUnknownRegisteredShortHeaderBeforeFactory)
{
    const auto Budget = MakeBudget();
    Registry Owners(Registry::Options{.AdmissionBudget = Budget});
    const auto Factory = std::make_shared<AdmissionFactory>(true);
    const auto Ingress = Prism::Testing::Quic::MakeIngress(Factory);
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const std::array<std::byte, 4> ConnectionId{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    Prism::Boundary::DatagramClassifier Classifier;
    ASSERT_EQ(Classifier.TryRegisterQuicCid(ConnectionId), Prism::Boundary::QuicCidRegistration::Inserted);
    const auto Packet = MakeClassifiedPacket({std::byte{0x41}, ConnectionId[0], ConnectionId[1],
                                              ConnectionId[2], ConnectionId[3], std::byte{0xAA}},
                                             Peer, Classifier);

    ASSERT_EQ(Packet.Classification.Kind, Prism::Boundary::DatagramKind::Quic);
    ASSERT_EQ(Packet.Classification.Route, Prism::Boundary::DatagramRoute::RegisteredCid);
    ASSERT_FALSE(Packet.Classification.ConnectionIdBytes.empty());
    EXPECT_EQ(Owners.Handle(Packet, Ingress), Prism::Boundary::QuicAdmissionDisposition::NotHandled);
    EXPECT_EQ(Factory->Calls(), 0U);
    EXPECT_EQ(Budget->ActiveConnections(), 0U);
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);
    EXPECT_EQ(Owners.Size(), 0U);
}

TEST(QuicAdmission, RealInitialCreatesNewPeerOwner)
{
    const auto Budget = MakeBudget();
    auto Owners = std::make_shared<Registry>(Registry::Options{.AdmissionBudget = Budget});
    const auto Factory = std::make_shared<AdmissionFactory>(true);
    const auto Ingress = Prism::Testing::Quic::MakeIngress(Factory);
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const std::array<std::byte, 4> ConnectionId{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    Prism::Boundary::DatagramClassifier Classifier;
    const auto Packet = MakeClassifiedPacket(MakeInitialPayload(ConnectionId), Peer, Classifier);

    ASSERT_EQ(Packet.Classification.Kind, Prism::Boundary::DatagramKind::Quic);
    ASSERT_EQ(Packet.Classification.Route, Prism::Boundary::DatagramRoute::UnknownCid);
    EXPECT_EQ(Owners->Handle(Packet, Ingress), Prism::Boundary::QuicAdmissionDisposition::Accepted);
    EXPECT_EQ(Factory->Calls(), 1U);
    EXPECT_EQ(Budget->ActiveConnections(), 1U);
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 1U);
    EXPECT_EQ(Owners->Size(), 2U);
    ASSERT_TRUE(Factory->Owner());
    EXPECT_EQ(Factory->Owner()->ReceivedPackets(), 1U);

    ASSERT_TRUE(Owners->Close());
    Net::io_context Io;
    std::optional<std::expected<void, Prism::Fault::Failure>> Drained;
    std::exception_ptr Failure;
    Net::co_spawn(
        Io, Factory->Owner()->Drain(),
        [&Drained, &Failure](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
        {
            Failure = std::move(Error);
            Drained.emplace(std::move(Result));
        });
    Io.run();

    ASSERT_FALSE(Failure);
    ASSERT_TRUE(Drained);
    EXPECT_TRUE(*Drained);
    EXPECT_EQ(Budget->ActiveConnections(), 0U);
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);
    EXPECT_TRUE(Owners->IsRetired());
}

TEST(QuicAdmission, HandshakeLongHeaderRoutesExistingOwnerDuringHandshake)
{
    const auto Budget = MakeBudget();
    Registry Owners(Registry::Options{.AdmissionBudget = Budget});
    const auto Factory = std::make_shared<AdmissionFactory>(true);
    const auto Ingress = Prism::Testing::Quic::MakeIngress(Factory);
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const std::array<std::byte, 4> PrimaryCid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    const std::array<std::byte, 4> RotatedCid{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
    const auto ExistingOwner = std::make_shared<KnownRouteOwner>();
    auto ExistingLease = std::make_shared<Prism::Contract::QuicConnectionLease>(ExistingOwner);
    ASSERT_TRUE(Owners.Register({Registry::Cid(PrimaryCid.begin(), PrimaryCid.end()), ExistingLease, Peer}));
    ASSERT_EQ(Budget->ActiveConnections(), 1U);
    Prism::Boundary::DatagramClassifier Classifier;
    const auto Packet = MakeClassifiedPacket(MakeHandshakePayload(RotatedCid), Peer, Classifier);

    ASSERT_EQ(Packet.Classification.Kind, Prism::Boundary::DatagramKind::Quic);
    ASSERT_EQ(Packet.Classification.Route, Prism::Boundary::DatagramRoute::UnknownCid);
    ASSERT_FALSE(Packet.Classification.ConnectionIdBytes.empty());
    EXPECT_EQ(Owners.Handle(Packet, Ingress), Prism::Boundary::QuicAdmissionDisposition::Accepted);
    EXPECT_EQ(ExistingOwner->ReceivedPackets(), 1U);
    EXPECT_EQ(Factory->Calls(), 0U);
    EXPECT_EQ(Budget->ActiveConnections(), 1U);
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);
    EXPECT_EQ(Owners.Size(), 1U);
    ASSERT_TRUE(Owners.Close());
}

TEST(QuicAdmission, RawClaimsNonInitialBeforeIngressAdmission)
{
    const auto Budget = MakeBudget();
    Registry Owners(Registry::Options{.AdmissionBudget = Budget});
    const auto Factory = std::make_shared<AdmissionFactory>(true);
    const auto Ingress = Prism::Testing::Quic::MakeIngress(Factory);
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const std::array<std::byte, 4> ConnectionId{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    const auto RawOwner = std::make_shared<MatchingRawIngress>(std::byte{0xE0});
    const auto Raw = std::make_shared<const Prism::Contract::RawDatagramIngressSnapshot>(
        Prism::Contract::RawDatagramIngressSnapshot::Options{Ingress->Generation(),
                                                             Ingress->UseState(),
                                                             {{RawOwner, Ingress->UseState()}},
                                                             {}});
    const auto Selection = std::make_shared<const Prism::Contract::DgramSel>(
        Prism::Contract::DgramSel::Options{Ingress->GenerationOwner(), Ingress->UseState(),
                                                           Raw, Ingress});
    Prism::Boundary::DatagramClassifier Classifier;
    const auto Packet = MakeClassifiedPacket(MakeHandshakePayload(ConnectionId), Peer, Classifier);
    std::size_t AdmissionCalls = 0U;
    std::size_t KnownCalls = 0U;
    Prism::Boundary::DgramDisp Dispatcher(Prism::Boundary::DgramDisp::Options{
        .QuicAdmission =
            [&Owners, &AdmissionCalls](
                const Prism::Boundary::BoundaryPacketView& Candidate,
                const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>& CurrentIngress)
        {
            ++AdmissionCalls;
            return Owners.Handle(Candidate, CurrentIngress);
        },
        .QuicKnown =
            [&Owners, &KnownCalls](const Prism::Boundary::BoundaryPacketView& Candidate)
        {
            ++KnownCalls;
            return Owners.TryHandleKnown(Candidate);
        }});

    Dispatcher.Dispatch(Packet, Selection);

    EXPECT_EQ(RawOwner->Consumed(), 1U);
    EXPECT_TRUE(RawOwner->GenerationUseObserved());
    EXPECT_EQ(KnownCalls, 1U);
    EXPECT_EQ(AdmissionCalls, 0U);
    EXPECT_EQ(Factory->Calls(), 0U);
    EXPECT_EQ(Budget->ActiveConnections(), 0U);
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);
    EXPECT_EQ(Dispatcher.Snapshot().DatagramPackets, 1U);
    EXPECT_EQ(Dispatcher.Snapshot().RejectedPackets, 0U);
}

TEST(QuicAdmission, PublishesAcceptedCidToSharedClassifier)
{
    const auto Classifier = std::make_shared<Prism::Boundary::DatagramClassifier>();
    Registry Owners(MakeRegistryOptions(Classifier));
    const auto Factory = std::make_shared<AdmissionFactory>(true);
    const auto Ingress = Prism::Testing::Quic::MakeIngress(Factory);
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const std::array<std::byte, 4> ConnectionId{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    const auto Initial = MakeClassifiedPacket(MakeInitialPayload(ConnectionId), Peer, *Classifier);

    ASSERT_EQ(Classifier->QuicCidCount(), 0U);
    ASSERT_EQ(Initial.Classification.Route, Prism::Boundary::DatagramRoute::UnknownCid);
    EXPECT_EQ(Owners.Handle(Initial, Ingress), Prism::Boundary::QuicAdmissionDisposition::Accepted);
    EXPECT_EQ(Classifier->QuicCidCount(), 2U);

    const auto Short = MakeClassifiedPacket(MakeShortHeaderPayload(ConnectionId), Peer, *Classifier);
    ASSERT_EQ(Short.Classification.Kind, Prism::Boundary::DatagramKind::Quic);
    ASSERT_EQ(Short.Classification.Route, Prism::Boundary::DatagramRoute::RegisteredCid);
    EXPECT_EQ(Short.Classification.ConnectionIdBytes,
              (std::vector<std::byte>(ConnectionId.begin(), ConnectionId.end())));
    EXPECT_EQ(Owners.TryHandleKnown(Short), Prism::Boundary::QuicAdmissionDisposition::Accepted);
    ASSERT_TRUE(Factory->Owner());
    EXPECT_EQ(Factory->Owner()->ReceivedPackets(), 2U);

    ASSERT_TRUE(Owners.Remove(ConnectionId));
    EXPECT_EQ(Classifier->QuicCidCount(), 1U);
    EXPECT_TRUE(Owners.Close());
    EXPECT_EQ(Classifier->QuicCidCount(), 0U);
}

TEST(QuicConnectionRegistry, MirrorsEveryAliasLifecycleIntoClassifier)
{
    const auto Classifier = std::make_shared<Prism::Boundary::DatagramClassifier>();
    Registry Owners(MakeRegistryOptions(Classifier));
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const auto OtherPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4434);
    const std::array<std::byte, 4> PrimaryCid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    const std::array<std::byte, 4> AliasCid{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
    const std::array<std::byte, 4> LaterCid{std::byte{9}, std::byte{10}, std::byte{11}, std::byte{12}};
    const std::array<std::byte, 4> FinalCid{std::byte{13}, std::byte{14}, std::byte{15}, std::byte{16}};
    const auto Owner = std::make_shared<KnownRouteOwner>();
    const auto Lease = std::make_shared<Prism::Contract::QuicConnectionLease>(Owner);

    ASSERT_TRUE(Owners.Register({Registry::Cid(PrimaryCid.begin(), PrimaryCid.end()), Lease, Peer}));
    ASSERT_TRUE(Owners.Register({Registry::Cid(AliasCid.begin(), AliasCid.end()), Lease, Peer}));
    EXPECT_EQ(Classifier->QuicCidCount(), 2U);

    ASSERT_TRUE(Owners.Remove(PrimaryCid));
    EXPECT_EQ(Classifier->QuicCidCount(), 1U);
    ASSERT_TRUE(Owners.Remove(AliasCid));
    EXPECT_EQ(Classifier->QuicCidCount(), 0U);

    const auto LaterOwner = std::make_shared<KnownRouteOwner>();
    const auto LaterLease = std::make_shared<Prism::Contract::QuicConnectionLease>(LaterOwner);
    ASSERT_TRUE(Owners.Register({Registry::Cid(LaterCid.begin(), LaterCid.end()), LaterLease, OtherPeer}));
    EXPECT_EQ(Classifier->QuicCidCount(), 1U);

    ASSERT_TRUE(LaterOwner->RequestClose());
    ASSERT_TRUE(Owners.OnOwnerClosed(*LaterLease));
    EXPECT_EQ(Owners.Size(), 0U);
    EXPECT_EQ(Classifier->QuicCidCount(), 0U);

    const auto FinalOwner = std::make_shared<KnownRouteOwner>();
    const auto FinalLease = std::make_shared<Prism::Contract::QuicConnectionLease>(FinalOwner);
    const auto FinalPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4435);
    ASSERT_TRUE(Owners.Register({Registry::Cid(FinalCid.begin(), FinalCid.end()), FinalLease, FinalPeer}));
    EXPECT_EQ(Classifier->QuicCidCount(), 1U);

    ASSERT_TRUE(Owners.Close());
    EXPECT_EQ(Owners.Size(), 0U);
    EXPECT_EQ(Classifier->QuicCidCount(), 0U);
}

TEST(QuicConnectionRegistry, ClassifierPublishFailureRollsBackWithoutClosingOriginalOwner)
{
    const auto Classifier = std::make_shared<Prism::Boundary::DatagramClassifier>();
    Registry Owners(MakeRegistryOptions(Classifier));
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const auto OtherPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4434);
    const std::array<std::byte, 4> OriginalCid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    const std::array<std::byte, 4> RejectedCid{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
    const std::array<std::byte, 4> UnknownCid{std::byte{9}, std::byte{10}, std::byte{11}, std::byte{12}};
    const auto OriginalOwner = std::make_shared<KnownRouteOwner>();
    const auto OriginalLease = std::make_shared<Prism::Contract::QuicConnectionLease>(OriginalOwner);
    const auto RejectedOwner = std::make_shared<KnownRouteOwner>();
    const auto RejectedLease = std::make_shared<Prism::Contract::QuicConnectionLease>(RejectedOwner);

    ASSERT_TRUE(
        Owners.Register({Registry::Cid(OriginalCid.begin(), OriginalCid.end()), OriginalLease, Peer}));
    ASSERT_EQ(Classifier->TryRegisterQuicCid(RejectedCid), Prism::Boundary::QuicCidRegistration::Inserted);
    EXPECT_FALSE(
        Owners.Register({Registry::Cid(RejectedCid.begin(), RejectedCid.end()), RejectedLease, OtherPeer}));
    EXPECT_EQ(Owners.Size(), 1U);
    EXPECT_EQ(Owners.ActiveConnectionCount(), 1U);
    EXPECT_FALSE(RejectedOwner->State().Closed);
    EXPECT_EQ(Owners.TryHandleKnown(MakeUnknownQuicPacket(RejectedCid, OtherPeer)),
              Prism::Boundary::QuicAdmissionDisposition::NotHandled);

    Classifier->RemoveQuicCid(RejectedCid);
    EXPECT_EQ(Classifier->QuicCidCount(), 1U);
    const auto Fallback = MakeClassifiedPacket(MakeShortHeaderPayload(UnknownCid), Peer, *Classifier);
    ASSERT_EQ(Fallback.Classification.Route, Prism::Boundary::DatagramRoute::UnknownCid);
    EXPECT_EQ(Owners.TryHandleKnown(Fallback), Prism::Boundary::QuicAdmissionDisposition::Accepted);
    EXPECT_EQ(OriginalOwner->ReceivedPackets(), 1U);
    EXPECT_FALSE(OriginalOwner->State().Closed);

    ASSERT_TRUE(Owners.Remove(OriginalCid));
    EXPECT_EQ(Classifier->QuicCidCount(), 0U);
    EXPECT_TRUE(Owners.Close());
}

TEST(QuicConnectionRegistry, ExactCidTakesPriorityOverActivePeerFallback)
{
    const auto Classifier = std::make_shared<Prism::Boundary::DatagramClassifier>();
    Registry Owners(MakeRegistryOptions(Classifier));
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const std::array<std::byte, 4> ClosedCid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    const std::array<std::byte, 4> ActiveCid{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
    const std::array<std::byte, 4> UnknownCid{std::byte{9}, std::byte{10}, std::byte{11}, std::byte{12}};
    const auto ClosedOwner = std::make_shared<KnownRouteOwner>();
    const auto ClosedLease = std::make_shared<Prism::Contract::QuicConnectionLease>(ClosedOwner);
    ASSERT_TRUE(Owners.Register({Registry::Cid(ClosedCid.begin(), ClosedCid.end()), ClosedLease, Peer}));
    ASSERT_TRUE(ClosedOwner->RequestClose());

    const auto Factory = std::make_shared<AdmissionFactory>(true);
    const auto Ingress = Prism::Testing::Quic::MakeIngress(Factory);
    const auto Initial = MakeClassifiedPacket(MakeInitialPayload(ActiveCid), Peer, *Classifier);
    ASSERT_EQ(Owners.Handle(Initial, Ingress), Prism::Boundary::QuicAdmissionDisposition::Accepted);
    ASSERT_TRUE(Factory->Owner());
    EXPECT_EQ(Factory->Owner()->ReceivedPackets(), 1U);

    const auto ClosedExact = MakeClassifiedPacket(MakeShortHeaderPayload(ClosedCid), Peer, *Classifier);
    ASSERT_EQ(ClosedExact.Classification.Route, Prism::Boundary::DatagramRoute::RegisteredCid);
    EXPECT_EQ(Owners.TryHandleKnown(ClosedExact), Prism::Boundary::QuicAdmissionDisposition::NotHandled);
    EXPECT_EQ(Factory->Owner()->ReceivedPackets(), 1U);

    const auto ActiveExact = MakeClassifiedPacket(MakeShortHeaderPayload(ActiveCid), Peer, *Classifier);
    ASSERT_EQ(ActiveExact.Classification.Route, Prism::Boundary::DatagramRoute::RegisteredCid);
    EXPECT_EQ(Owners.TryHandleKnown(ActiveExact), Prism::Boundary::QuicAdmissionDisposition::Accepted);
    EXPECT_EQ(Factory->Owner()->ReceivedPackets(), 2U);

    const auto PeerFallback = MakeClassifiedPacket(MakeShortHeaderPayload(UnknownCid), Peer, *Classifier);
    ASSERT_EQ(PeerFallback.Classification.Route, Prism::Boundary::DatagramRoute::UnknownCid);
    EXPECT_EQ(Owners.TryHandleKnown(PeerFallback), Prism::Boundary::QuicAdmissionDisposition::Accepted);
    EXPECT_EQ(Factory->Owner()->ReceivedPackets(), 3U);

    ASSERT_TRUE(Owners.Remove(ClosedCid));
    ASSERT_TRUE(Owners.Remove(ActiveCid));
    EXPECT_EQ(Classifier->QuicCidCount(), 1U);
    EXPECT_TRUE(Owners.Close());
    EXPECT_EQ(Classifier->QuicCidCount(), 0U);
}

TEST(QuicAdmission, StaleRegisteredClassifierHintStillAllowsRawBeforeAdmission)
{
    const auto Budget = MakeBudget();
    const auto Classifier = std::make_shared<Prism::Boundary::DatagramClassifier>();
    Registry Owners(Registry::Options{.AdmissionBudget = Budget, .Classifier = Classifier});
    const auto Factory = std::make_shared<AdmissionFactory>(true);
    const auto Ingress = Prism::Testing::Quic::MakeIngress(Factory);
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const std::array<std::byte, 4> ConnectionId{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    ASSERT_EQ(Classifier->TryRegisterQuicCid(ConnectionId), Prism::Boundary::QuicCidRegistration::Inserted);
    auto Packet = MakeClassifiedPacket(MakeShortHeaderPayload(ConnectionId), Peer, *Classifier);
    ASSERT_EQ(Packet.Classification.Route, Prism::Boundary::DatagramRoute::RegisteredCid);
    const auto RawOwner = std::make_shared<MatchingRawIngress>(std::byte{0x41});
    const auto Raw = std::make_shared<const Prism::Contract::RawDatagramIngressSnapshot>(
        Prism::Contract::RawDatagramIngressSnapshot::Options{Ingress->Generation(),
                                                             Ingress->UseState(),
                                                             {{RawOwner, Ingress->UseState()}},
                                                             {}});
    const auto Selection = std::make_shared<const Prism::Contract::DgramSel>(
        Prism::Contract::DgramSel::Options{Ingress->GenerationOwner(), Ingress->UseState(),
                                                           Raw, Ingress});
    std::size_t KnownCalls = 0U;
    std::size_t AdmissionCalls = 0U;
    Prism::Boundary::DgramDisp Dispatcher(Prism::Boundary::DgramDisp::Options{
        .QuicAdmission =
            [&Owners, &AdmissionCalls](
                const Prism::Boundary::BoundaryPacketView& Candidate,
                const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>& CurrentIngress)
        {
            ++AdmissionCalls;
            return Owners.Handle(Candidate, CurrentIngress);
        },
        .QuicKnown =
            [&Owners, &KnownCalls](const Prism::Boundary::BoundaryPacketView& Candidate)
        {
            ++KnownCalls;
            return Owners.TryHandleKnown(Candidate);
        }});

    Dispatcher.Dispatch(Packet, Selection);

    EXPECT_EQ(RawOwner->Consumed(), 1U);
    EXPECT_TRUE(RawOwner->GenerationUseObserved());
    EXPECT_EQ(KnownCalls, 1U);
    EXPECT_EQ(AdmissionCalls, 0U);
    EXPECT_EQ(Factory->Calls(), 0U);
    EXPECT_EQ(Budget->ActiveConnections(), 0U);
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);
    EXPECT_EQ(Dispatcher.Snapshot().QuicPackets, 0U);
    EXPECT_EQ(Dispatcher.Snapshot().DatagramPackets, 1U);
    EXPECT_EQ(Dispatcher.Snapshot().RejectedPackets, 0U);
}

TEST(QuicConnectionRegistry, TypedCloseReceiptSurvivesCidReuse)
{
    const auto Budget = MakeBudget();
    Registry Owners(Registry::Options{.AdmissionBudget = Budget});
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const std::array<std::byte, 4> ConnectionId{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    const auto FirstOwner = std::make_shared<KnownRouteOwner>();
    const auto FirstLease = std::make_shared<Prism::Contract::QuicConnectionLease>(FirstOwner);
    ASSERT_TRUE(Owners.Register({Registry::Cid(ConnectionId.begin(), ConnectionId.end()), FirstLease, Peer}));
    EXPECT_FALSE(Owners.OnOwnerClosed(*FirstLease));
    ASSERT_TRUE(FirstOwner->RequestClose());
    ASSERT_TRUE(Owners.Remove(ConnectionId));
    EXPECT_EQ(Owners.Size(), 0U);
    EXPECT_EQ(Budget->ActiveConnections(), 1U);

    const auto SecondOwner = std::make_shared<KnownRouteOwner>();
    const auto SecondLease = std::make_shared<Prism::Contract::QuicConnectionLease>(SecondOwner);
    EXPECT_FALSE(
        Owners.Register({Registry::Cid(ConnectionId.begin(), ConnectionId.end()), SecondLease, Peer}));
    ASSERT_TRUE(Owners.OnOwnerClosed(*FirstLease));
    EXPECT_EQ(Budget->ActiveConnections(), 0U);

    ASSERT_TRUE(
        Owners.Register({Registry::Cid(ConnectionId.begin(), ConnectionId.end()), SecondLease, Peer}));
    EXPECT_EQ(Budget->ActiveConnections(), 1U);
    EXPECT_FALSE(Owners.OnOwnerClosed(ConnectionId));
    EXPECT_FALSE(Owners.OnOwnerClosed(*FirstLease));
    EXPECT_EQ(Owners.Size(), 1U);
    EXPECT_EQ(Budget->ActiveConnections(), 1U);
    ASSERT_TRUE(SecondOwner->RequestClose());
    ASSERT_TRUE(Owners.Remove(ConnectionId));
    ASSERT_TRUE(Owners.OnOwnerClosed(*SecondLease));
    EXPECT_TRUE(Owners.Close());
}
