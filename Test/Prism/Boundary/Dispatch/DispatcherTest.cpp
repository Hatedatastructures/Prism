/**
 * @file DispatcherTest.cpp
 * @brief UDP 入口分发契约测试
 * @details 生产证据：SS2022 UDP 的 separate header 是 AES-ECB 密文，
 *          首字节随机；约一半概率命中 QUIC short header 的 fixed bit
 *          （0x40），被 demux 分类为 Quic/UnknownCid。
 *          当部署未配置 QUIC gateway 时，这类包必须回落到普通
 *          datagram handler（SS2022 gateway），否则会被静默丢弃，
 *          表现为 SS2022 UDP 请求随机失败。
 */

#include <Prism/Boundary/Contract/BoundaryDispatcher.hpp>
#include <Prism/Boundary/Datagram/Classifier.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <array>
#include <cstdint>
#include <expected>
#include <memory>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{

    using Prism::Boundary::BoundaryDispatcher;
    using Prism::Boundary::BoundaryPacket;
    using Prism::Boundary::BoundaryPacketView;
    using Prism::Boundary::DatagramKind;
    using Prism::Boundary::DatagramRoute;

    auto MakeOwnershipPacket() -> BoundaryPacket
    {
        BoundaryPacket Packet;
        Packet.Payload = {std::byte{0x41}, std::byte{0x00}, std::byte{0xA5}, std::byte{0xFF}};
        Packet.Peer = {boost::asio::ip::make_address("2001:db8::27"), 45123};
        Packet.Classification = {DatagramKind::Quic, 0x123456789ABCDEF0ULL, DatagramRoute::RegisteredCid,
            Prism::Boundary::QuicHeaderError::None, 1,
            {std::byte{0x00}, std::byte{0x17}, std::byte{0xFF}, std::byte{0x42}}};
        Packet.Sequence = 0x1020304050607080ULL;
        return Packet;
    }

    auto ExpectOwnershipPacket(const BoundaryPacket& Packet) -> void
    {
        EXPECT_EQ(Packet.Payload,
            (std::vector<std::byte>{std::byte{0x41}, std::byte{0x00}, std::byte{0xA5}, std::byte{0xFF}}));
        EXPECT_EQ(Packet.Peer.address(), boost::asio::ip::make_address("2001:db8::27"));
        EXPECT_EQ(Packet.Peer.port(), 45123);
        EXPECT_EQ(Packet.Classification.Kind, DatagramKind::Quic);
        EXPECT_EQ(Packet.Classification.ConnectionId, 0x123456789ABCDEF0ULL);
        EXPECT_EQ(Packet.Classification.Route, DatagramRoute::RegisteredCid);
        EXPECT_EQ(Packet.Classification.Error, Prism::Boundary::QuicHeaderError::None);
        EXPECT_EQ(Packet.Classification.Version, 1U);
        EXPECT_EQ(Packet.Classification.ConnectionIdBytes,
            (std::vector<std::byte>{std::byte{0x00}, std::byte{0x17}, std::byte{0xFF}, std::byte{0x42}}));
        EXPECT_EQ(Packet.Sequence, 0x1020304050607080ULL);
    }

    TEST(BoundaryDispatcher, KnownOwnerAcceptanceCountsExactlyOnce)
    {
        std::size_t KnownCalls = 0U;
        std::size_t AdmissionCalls = 0U;
        std::size_t DatagramCalls = 0U;
        std::vector<Prism::Boundary::BoundaryDispatchEvent> Events;
        BoundaryDispatcher Dispatcher(BoundaryDispatcher::Options{.Datagram = [&DatagramCalls](BoundaryPacket)
            { ++DatagramCalls; },
            .QuicAdmission =
                [&AdmissionCalls](const BoundaryPacketView&,
                    const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>&)
            {
                ++AdmissionCalls;
                return Prism::Boundary::QuicAdmissionDisposition::Accepted;
            },
            .OnEvent = [&Events](Prism::Boundary::BoundaryDispatchEvent Event) { Events.push_back(Event); },
            .QuicKnown =
                [&KnownCalls](const BoundaryPacketView&)
            {
                ++KnownCalls;
                return Prism::Boundary::QuicAdmissionDisposition::Accepted;
            }});

        Dispatcher.Dispatch(MakeOwnershipPacket(), {});

        EXPECT_EQ(KnownCalls, 1U);
        EXPECT_EQ(AdmissionCalls, 0U);
        EXPECT_EQ(DatagramCalls, 0U);
        EXPECT_EQ(Dispatcher.Snapshot().QuicPackets, 1U);
        EXPECT_EQ(Dispatcher.Snapshot().DatagramPackets, 0U);
        EXPECT_EQ(Dispatcher.Snapshot().RejectedPackets, 0U);
        ASSERT_EQ(Events.size(), 2U);
        EXPECT_EQ(Events.back().Stage, Prism::Boundary::BoundaryDispatchStage::QuicAdmissionAccepted);
    }

    auto MakeQuicClassifiedPacket() -> BoundaryPacket
    {
        BoundaryPacket Packet;
        Packet.Payload = {std::byte{0x7F}, std::byte{0x00}, std::byte{0x01}};
        Packet.Classification.Kind = DatagramKind::Quic;
        Packet.Classification.Route = DatagramRoute::UnknownCid;
        return Packet;
    }

    /** @brief 为同代 datagram selection 提供不可变的测试代次 owner。 */
    class BoundaryTestGeneration final : public Prism::Foundation::GenerationLifetime
    {
    public:
        explicit BoundaryTestGeneration(Prism::GenerationId Id) : Id_(Id)
        {
        }

        [[nodiscard]] auto Id() const noexcept -> Prism::GenerationId override
        {
            return Id_;
        }

    private:
        Prism::GenerationId Id_;
    };

    /** @brief 按凭据前缀区分旧代既有关联和当前代新关联的 raw ingress。 */
    class CredentialAssociationIngress final : public Prism::Contract::RawDatagramIngress
    {
    public:
        CredentialAssociationIngress(std::string Key, std::string Session, const bool HasExistingAssociation)
            : Prefix_(std::move(Key) + "|" + std::move(Session) + "|"),
              HasExistingAssociation_(HasExistingAssociation)
        {
        }

        [[nodiscard]] auto Matches(Prism::Contract::DatagramView Packet) const -> bool override
        {
            return MatchesCredential(Packet);
        }

        [[nodiscard]] auto MatchesExistingAssociation(Prism::Contract::DatagramView Packet) const
            -> bool override
        {
            return HasExistingAssociation_ && MatchesCredential(Packet);
        }

        [[nodiscard]] auto HasActiveAssociations() const noexcept -> bool override
        {
            return HasExistingAssociation_;
        }

        auto Consume(std::span<Prism::Contract::DatagramPacket> Packets) -> std::size_t override
        {
            const auto Accepted = (std::min)(Packets.size(), Limit);
            for (auto& Packet : Packets.first(Accepted))
            {
                Sequences.push_back(Packet.Sequence);
                Peers.push_back(Packet.Peer);
                if (Packet.GenerationUse)
                    ++NewAssociations;
                else
                    ++ExistingAssociations;
            }
            return Accepted;
        }

        auto Close() noexcept -> void override
        {
        }

        [[nodiscard]] auto Drain()
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        std::size_t ExistingAssociations{0U};
        std::size_t NewAssociations{0U};
        std::size_t Limit{(std::numeric_limits<std::size_t>::max)()};
        std::vector<std::uint64_t> Sequences;
        std::vector<boost::asio::ip::udp::endpoint> Peers;

    private:
        [[nodiscard]] auto MatchesCredential(Prism::Contract::DatagramView Packet) const noexcept -> bool
        {
            const std::string_view Payload{reinterpret_cast<const char*>(Packet.Payload.data()),
                Packet.Payload.size()};
            return Payload.starts_with(Prefix_);
        }

        const std::string Prefix_;
        const bool HasExistingAssociation_;
    };

    /** @brief 构造普通 UDP 边界包，正文携带测试凭据与会话标识。 */
    [[nodiscard]] auto MakeCredentialPacket(const std::string_view Payload) -> BoundaryPacket
    {
        BoundaryPacket Packet;
        Packet.Payload.reserve(Payload.size());
        for (const auto Character : Payload)
        {
            Packet.Payload.push_back(static_cast<std::byte>(static_cast<unsigned char>(Character)));
        }
        Packet.Classification.Kind = DatagramKind::Ordinary;
        Packet.Peer = {boost::asio::ip::make_address_v4("127.0.0.1"), 45123};
        return Packet;
    }

    /** @brief 将同一代 raw snapshot 与空 QUIC binding 固定为真实 typed selection。 */
    [[nodiscard]] auto MakeSelection(std::shared_ptr<const Prism::Foundation::GenerationLifetime> Generation,
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState,
        std::shared_ptr<const Prism::Contract::RawDatagramIngressSnapshot> Raw)
        -> std::shared_ptr<const Prism::Contract::DatagramIngressSelection>
    {
        Prism::Contract::RequestMetadata Metadata;
        Metadata.TaskIdentity.Generation = Generation->Id();
        auto Quic = std::make_shared<const Prism::Contract::QuicIngressBindingSnapshot>(
            Prism::Contract::QuicIngressBindingSnapshot::Options{Generation, UseState, std::move(Metadata),
                {}});
        return std::make_shared<const Prism::Contract::DatagramIngressSelection>(
            Prism::Contract::DatagramIngressSelection::Options{std::move(Generation), std::move(UseState),
                std::move(Raw), std::move(Quic)});
    }

    TEST(BoundaryDispatcher, ExistingRawBatchStopsAtDifferentOwnerAndKeepsOrder)
    {
        auto Generation = std::make_shared<BoundaryTestGeneration>(Prism::GenerationId{27U});
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto First = std::make_shared<CredentialAssociationIngress>("a", "one", true);
        auto Second = std::make_shared<CredentialAssociationIngress>("b", "two", true);
        auto Raw = std::make_shared<const Prism::Contract::RawDatagramIngressSnapshot>(
            Prism::Contract::RawDatagramIngressSnapshot::Options{Prism::GenerationId{27U}, UseState,
                {{First, UseState}, {Second, UseState}}, {}});
        const auto Selection = MakeSelection(Generation, UseState, Raw);
        auto One = MakeCredentialPacket("a|one|first");
        auto Two = MakeCredentialPacket("a|one|second");
        auto Three = MakeCredentialPacket("b|two|third");
        One.Sequence = 1U;
        Two.Sequence = 2U;
        Three.Sequence = 3U;
        const std::array<BoundaryPacketView, 3> Views{One, Two, Three};
        BoundaryDispatcher Dispatcher(BoundaryDispatcher::Options{.Datagram = [](BoundaryPacket) {}});
        EXPECT_EQ(Dispatcher.DispatchKnownBatch(Views, Selection), 2U);
        EXPECT_EQ(First->ExistingAssociations, 2U);
        EXPECT_EQ(First->Sequences, (std::vector<std::uint64_t>{1U, 2U}));
        EXPECT_EQ(Second->ExistingAssociations, 0U);
        Dispatcher.Dispatch(Three, Selection);
        EXPECT_EQ(Second->ExistingAssociations, 1U);
    }

    TEST(BoundaryDispatcher, RawPartialBatchLeavesSuffixForOrderedRedispatch)
    {
        auto Generation = std::make_shared<BoundaryTestGeneration>(Prism::GenerationId{28U});
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Owner = std::make_shared<CredentialAssociationIngress>("a", "one", true);
        Owner->Limit = 1U;
        auto Raw = std::make_shared<const Prism::Contract::RawDatagramIngressSnapshot>(
            Prism::Contract::RawDatagramIngressSnapshot::Options{Prism::GenerationId{28U}, UseState,
                {{Owner, UseState}}, {}});
        const auto Selection = MakeSelection(Generation, UseState, Raw);
        auto First = MakeCredentialPacket("a|one|first");
        auto Second = MakeCredentialPacket("a|one|second");
        First.Sequence = 4U;
        Second.Sequence = 5U;
        Second.Peer = {boost::asio::ip::make_address_v6("::1"), 45124U};
        const std::array<BoundaryPacketView, 2> Views{First, Second};
        BoundaryDispatcher Dispatcher(BoundaryDispatcher::Options{.Datagram = [](BoundaryPacket) {}});
        EXPECT_EQ(Dispatcher.DispatchKnownBatch(Views, Selection), 1U);
        Dispatcher.Dispatch(Second, Selection);
        EXPECT_EQ(Owner->Sequences, (std::vector<std::uint64_t>{4U, 5U}));
        ASSERT_EQ(Owner->Peers.size(), 2U);
        EXPECT_TRUE(Owner->Peers[0].address().is_v4());
        EXPECT_TRUE(Owner->Peers[1].address().is_v6());
    }

    TEST(BoundaryDispatcher, RejectedSinglePacketFallsBackToNextMatchingOwner)
    {
        auto Generation = std::make_shared<BoundaryTestGeneration>(Prism::GenerationId{29U});
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto First = std::make_shared<CredentialAssociationIngress>("a", "one", true);
        auto Second = std::make_shared<CredentialAssociationIngress>("a", "one", true);
        First->Limit = 0U;
        auto Raw = std::make_shared<const Prism::Contract::RawDatagramIngressSnapshot>(
            Prism::Contract::RawDatagramIngressSnapshot::Options{Prism::GenerationId{29U}, UseState,
                {{First, UseState}, {Second, UseState}}, {}});
        const auto Selection = MakeSelection(Generation, UseState, Raw);
        BoundaryDispatcher Dispatcher(BoundaryDispatcher::Options{.Datagram = [](BoundaryPacket) {}});
        Dispatcher.Dispatch(MakeCredentialPacket("a|one|first"), Selection);
        EXPECT_EQ(First->ExistingAssociations, 0U);
        EXPECT_EQ(Second->ExistingAssociations, 1U);
    }

    TEST(BoundaryDispatcher, PartialBatchReclassifiesSuffixAgainstChangedOwner)
    {
        auto Generation = std::make_shared<BoundaryTestGeneration>(Prism::GenerationId{30U});
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto First = std::make_shared<CredentialAssociationIngress>("a", "one", true);
        auto Second = std::make_shared<CredentialAssociationIngress>("a", "one", true);
        First->Limit = 1U;
        auto Raw = std::make_shared<const Prism::Contract::RawDatagramIngressSnapshot>(
            Prism::Contract::RawDatagramIngressSnapshot::Options{Prism::GenerationId{30U}, UseState,
                {{First, UseState}, {Second, UseState}}, {}});
        const auto Selection = MakeSelection(Generation, UseState, Raw);
        auto One = MakeCredentialPacket("a|one|first");
        auto Two = MakeCredentialPacket("a|one|second");
        One.Sequence = 1U;
        Two.Sequence = 2U;
        const std::array<BoundaryPacketView, 2> Views{One, Two};
        BoundaryDispatcher Dispatcher(BoundaryDispatcher::Options{.Datagram = [](BoundaryPacket) {}});
        ASSERT_EQ(Dispatcher.DispatchKnownBatch(Views, Selection), 1U);
        First->Limit = 0U;
        Dispatcher.Dispatch(Two, Selection);
        EXPECT_EQ(First->Sequences, (std::vector<std::uint64_t>{1U}));
        EXPECT_EQ(Second->Sequences, (std::vector<std::uint64_t>{2U}));
    }

    TEST(BoundaryDispatcher, KnownQuicOwnerPrecedesMatchingRawBinding)
    {
        auto Generation = std::make_shared<BoundaryTestGeneration>(Prism::GenerationId{17U});
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto RawOwner = std::make_shared<CredentialAssociationIngress>("known-key", "session-17", false);
        auto Raw = std::make_shared<const Prism::Contract::RawDatagramIngressSnapshot>(
            Prism::Contract::RawDatagramIngressSnapshot::Options{Prism::GenerationId{17U}, UseState,
                {{RawOwner, UseState}}, {}});
        const auto Selection = MakeSelection(Generation, UseState, Raw);
        auto Packet = MakeCredentialPacket("known-key|session-17|payload");
        Packet.Classification.Kind = DatagramKind::Quic;
        Packet.Classification.Route = DatagramRoute::UnknownCid;
        Packet.Classification.ConnectionIdBytes = {std::byte{0x01}, std::byte{0x02}, std::byte{0x03},
            std::byte{0x04}};
        std::size_t AdmissionCalls = 0U;
        BoundaryDispatcher Dispatcher(BoundaryDispatcher::Options{
            .QuicAdmission =
                [&AdmissionCalls](const BoundaryPacketView&,
                    const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>&)
            {
                ++AdmissionCalls;
                return Prism::Boundary::QuicAdmissionDisposition::Accepted;
            },
            .QuicKnown = [](const BoundaryPacketView&)
            { return Prism::Boundary::QuicAdmissionDisposition::Accepted; }});

        Dispatcher.Dispatch(Packet, Selection);

        EXPECT_EQ(RawOwner->ExistingAssociations, 0U);
        EXPECT_EQ(RawOwner->NewAssociations, 0U);
        EXPECT_EQ(AdmissionCalls, 0U);
        EXPECT_EQ(UseState->Outstanding(), 0U);
    }

    TEST(BoundaryDispatcher, UnknownQuicRawClaimPrecedesUnknownAdmission)
    {
        auto Generation = std::make_shared<BoundaryTestGeneration>(Prism::GenerationId{18U});
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto RawOwner = std::make_shared<CredentialAssociationIngress>("ss-key", "session-18", false);
        auto Raw = std::make_shared<const Prism::Contract::RawDatagramIngressSnapshot>(
            Prism::Contract::RawDatagramIngressSnapshot::Options{Prism::GenerationId{18U}, UseState,
                {{RawOwner, UseState}}, {}});
        const auto Selection = MakeSelection(Generation, UseState, Raw);
        auto Packet = MakeCredentialPacket("ss-key|session-18|payload");
        Packet.Classification.Kind = DatagramKind::Quic;
        Packet.Classification.Route = DatagramRoute::UnknownCid;
        std::size_t AdmissionCalls = 0U;
        BoundaryDispatcher Dispatcher(BoundaryDispatcher::Options{
            .QuicAdmission =
                [&AdmissionCalls](const BoundaryPacketView&,
                    const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>&)
            {
                ++AdmissionCalls;
                return Prism::Boundary::QuicAdmissionDisposition::Accepted;
            },
            .QuicKnown = [](const BoundaryPacketView&)
            { return Prism::Boundary::QuicAdmissionDisposition::NotHandled; }});

        Dispatcher.Dispatch(Packet, Selection);

        EXPECT_EQ(RawOwner->ExistingAssociations, 0U);
        EXPECT_EQ(RawOwner->NewAssociations, 1U);
        EXPECT_EQ(AdmissionCalls, 0U);
        EXPECT_EQ(UseState->Outstanding(), 0U);
        EXPECT_EQ(Dispatcher.Snapshot().QuicPackets, 0U);
        EXPECT_EQ(Dispatcher.Snapshot().DatagramPackets, 1U);
        EXPECT_EQ(Dispatcher.Snapshot().RejectedPackets, 0U);
    }

    TEST(BoundaryDispatcher, StaleRegisteredHintStillTriesRawBeforeAdmission)
    {
        auto Generation = std::make_shared<BoundaryTestGeneration>(Prism::GenerationId{19U});
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto RawOwner = std::make_shared<CredentialAssociationIngress>("stale-key", "session-19", false);
        auto Raw = std::make_shared<const Prism::Contract::RawDatagramIngressSnapshot>(
            Prism::Contract::RawDatagramIngressSnapshot::Options{Prism::GenerationId{19U}, UseState,
                {{RawOwner, UseState}}, {}});
        const auto Selection = MakeSelection(Generation, UseState, Raw);
        auto Packet = MakeCredentialPacket("stale-key|session-19|payload");
        Packet.Classification.Kind = DatagramKind::Quic;
        Packet.Classification.Route = DatagramRoute::RegisteredCid;
        std::size_t KnownCalls = 0U;
        std::size_t AdmissionCalls = 0U;
        BoundaryDispatcher Dispatcher(BoundaryDispatcher::Options{
            .QuicAdmission =
                [&AdmissionCalls](const BoundaryPacketView&,
                    const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>&)
            {
                ++AdmissionCalls;
                return Prism::Boundary::QuicAdmissionDisposition::Accepted;
            },
            .QuicKnown =
                [&KnownCalls](const BoundaryPacketView&)
            {
                ++KnownCalls;
                return Prism::Boundary::QuicAdmissionDisposition::NotHandled;
            }});

        Dispatcher.Dispatch(Packet, Selection);

        EXPECT_EQ(KnownCalls, 1U);
        EXPECT_EQ(RawOwner->NewAssociations, 1U);
        EXPECT_EQ(AdmissionCalls, 0U);
        EXPECT_EQ(Dispatcher.Snapshot().QuicPackets, 0U);
        EXPECT_EQ(Dispatcher.Snapshot().DatagramPackets, 1U);
    }

    TEST(BoundaryDispatcher, FallsBackToDatagramWhenNoQuicRouteConfigured)
    {
        std::size_t DatagramCalls = 0;
        BoundaryDispatcher Dispatcher(
            BoundaryDispatcher::Options{.Datagram = [&DatagramCalls](BoundaryPacket) { ++DatagramCalls; }});

        Dispatcher.Dispatch(MakeQuicClassifiedPacket(), {});

        EXPECT_EQ(DatagramCalls, 1U);
        EXPECT_EQ(Dispatcher.Snapshot().DatagramPackets, 1U);
        EXPECT_EQ(Dispatcher.Snapshot().RejectedPackets, 0U);
    }

    TEST(BoundaryDispatcher, QuicAdmissionBorrowsPacketAndFallbackKeepsItsPayload)
    {
        auto Packet = MakeQuicClassifiedPacket();
        const auto Expected = Packet.Payload;
        const auto* Original = Packet.Payload.data();
        const std::byte* AdmissionData = nullptr;
        const std::byte* FallbackData = nullptr;
        std::vector<std::byte> Received;
        BoundaryDispatcher Dispatcher(
            BoundaryDispatcher::Options{.Datagram =
                                            [&FallbackData, &Received](BoundaryPacket Value)
                {
                    FallbackData = Value.Payload.data();
                    Received = std::move(Value.Payload);
                },
                .QuicAdmission =
                    [&AdmissionData](const BoundaryPacketView& Value,
                        const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>&)
                {
                    AdmissionData = Value.Payload.data();
                    return Prism::Boundary::QuicAdmissionDisposition::NotHandled;
                }});

        Dispatcher.Dispatch(std::move(Packet), {});

        EXPECT_EQ(AdmissionData, Original);
        EXPECT_NE(FallbackData, Original);
        Packet.Payload.assign(Packet.Payload.size(), std::byte{0});
        EXPECT_EQ(Received, Expected);
        EXPECT_EQ(Dispatcher.Snapshot().DatagramPackets, 1U);
    }

    TEST(BoundaryDispatcher, UnknownAdmissionAcceptanceCountsExactlyOnce)
    {
        std::size_t DatagramCalls = 0U;
        std::size_t AdmissionCalls = 0U;
        BoundaryDispatcher Dispatcher(
            BoundaryDispatcher::Options{.Datagram = [&DatagramCalls](BoundaryPacket) { ++DatagramCalls; },
                .QuicAdmission =
                    [&AdmissionCalls](const BoundaryPacketView&,
                        const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>&)
                {
                    ++AdmissionCalls;
                    return Prism::Boundary::QuicAdmissionDisposition::Accepted;
                },
                .QuicKnown = [](const BoundaryPacketView&)
                { return Prism::Boundary::QuicAdmissionDisposition::NotHandled; }});

        Dispatcher.Dispatch(MakeQuicClassifiedPacket(), {});

        EXPECT_EQ(AdmissionCalls, 1U);
        EXPECT_EQ(DatagramCalls, 0U);
        EXPECT_EQ(Dispatcher.Snapshot().QuicPackets, 1U);
        EXPECT_EQ(Dispatcher.Snapshot().DatagramPackets, 0U);
        EXPECT_EQ(Dispatcher.Snapshot().RejectedPackets, 0U);
    }

    TEST(BoundaryDispatcher, AdmissionNotHandledUsesDatagramFallbackOnce)
    {
        std::size_t DatagramCalls = 0U;
        BoundaryDispatcher Dispatcher(BoundaryDispatcher::Options{.Datagram = [&DatagramCalls](BoundaryPacket)
            { ++DatagramCalls; },
            .QuicAdmission = [](const BoundaryPacketView&,
                                 const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>&)
            { return Prism::Boundary::QuicAdmissionDisposition::NotHandled; },
            .QuicKnown = [](const BoundaryPacketView&)
            { return Prism::Boundary::QuicAdmissionDisposition::NotHandled; }});

        Dispatcher.Dispatch(MakeOwnershipPacket(), {});

        EXPECT_EQ(DatagramCalls, 1U);
        EXPECT_EQ(Dispatcher.Snapshot().DatagramPackets, 1U);
        EXPECT_EQ(Dispatcher.Snapshot().RejectedPackets, 0U);
    }

    TEST(BoundaryDispatcher, CapacityExceededRejectsWithoutFallback)
    {
        std::size_t DatagramCalls = 0U;
        BoundaryDispatcher Dispatcher(BoundaryDispatcher::Options{.Datagram = [&DatagramCalls](BoundaryPacket)
            { ++DatagramCalls; },
            .QuicAdmission = [](const BoundaryPacketView&,
                                 const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>&)
            { return Prism::Boundary::QuicAdmissionDisposition::CapacityExceeded; },
            .QuicKnown = [](const BoundaryPacketView&)
            { return Prism::Boundary::QuicAdmissionDisposition::NotHandled; }});

        Dispatcher.Dispatch(MakeOwnershipPacket(), {});

        EXPECT_EQ(DatagramCalls, 0U);
        EXPECT_EQ(Dispatcher.Snapshot().QuicPackets, 0U);
        EXPECT_EQ(Dispatcher.Snapshot().DatagramPackets, 0U);
        EXPECT_EQ(Dispatcher.Snapshot().RejectedPackets, 1U);
    }

    TEST(BoundaryDispatcher, RetiredCredentialAssociationAndCurrentCredentialBothDispatch)
    {
        auto Generation = std::make_shared<BoundaryTestGeneration>(Prism::GenerationId{2U});
        auto PreviousUse = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto CurrentUse = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Previous = std::make_shared<CredentialAssociationIngress>("old-key", "session-17", true);
        auto Current = std::make_shared<CredentialAssociationIngress>("new-key", "session-42", false);
        auto Ingress = std::make_shared<const Prism::Contract::RawDatagramIngressSnapshot>(
            Prism::Contract::RawDatagramIngressSnapshot::Options{Prism::GenerationId{2U}, CurrentUse,
                {{Current, CurrentUse}}, {{Previous, PreviousUse}}});
        const auto Selection = MakeSelection(Generation, CurrentUse, Ingress);
        std::size_t FallbackCalls = 0U;
        BoundaryDispatcher Dispatcher(
            BoundaryDispatcher::Options{.Datagram = [&FallbackCalls](BoundaryPacket) { ++FallbackCalls; }});

        Dispatcher.Dispatch(MakeCredentialPacket("old-key|session-17|old-payload"), Selection);
        Dispatcher.Dispatch(MakeCredentialPacket("new-key|session-42|new-payload"), Selection);

        EXPECT_EQ(Previous->ExistingAssociations, 1U);
        EXPECT_EQ(Previous->NewAssociations, 0U);
        EXPECT_EQ(Current->ExistingAssociations, 0U);
        EXPECT_EQ(Current->NewAssociations, 1U);
        EXPECT_EQ(PreviousUse->Outstanding(), 0U);
        EXPECT_EQ(CurrentUse->Outstanding(), 0U);
        EXPECT_EQ(FallbackCalls, 0U);
        EXPECT_EQ(Dispatcher.Snapshot().DatagramPackets, 2U);
    }

    TEST(BoundaryDispatcher, GenerationUseLeaseMoveTransfersSingleReservationAndPinsState)
    {
        auto Owner = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto OtherOwner = std::make_shared<Prism::Foundation::GenerationUseState>();
        const std::weak_ptr<Prism::Foundation::GenerationUseState> WeakOwner = Owner;
        auto First = Owner->Acquire();
        auto Other = OtherOwner->Acquire();
        ASSERT_TRUE(First);
        ASSERT_TRUE(Other);
        auto Lease = std::move(*First);
        EXPECT_FALSE(static_cast<bool>(*First));
        EXPECT_EQ(Owner->Outstanding(), 1U);

        *Other = std::move(Lease);
        EXPECT_FALSE(static_cast<bool>(Lease));
        EXPECT_EQ(OtherOwner->Outstanding(), 0U);
        EXPECT_EQ(Owner->Outstanding(), 1U);
        EXPECT_FALSE(Owner->CloseAdmissionIfUnused());

        Owner.reset();
        EXPECT_FALSE(WeakOwner.expired());
        *Other = Prism::Foundation::GenerationUseLease{};
        EXPECT_TRUE(WeakOwner.expired());
        EXPECT_TRUE(OtherOwner->CloseAdmissionIfUnused());
        EXPECT_EQ(OtherOwner->Outstanding(), 0U);
    }

    TEST(BoundaryDispatcher, UnownedGenerationUseStateRejectsWithoutBurningReservation)
    {
        Prism::Foundation::GenerationUseState Unowned;
        const auto Acquired = Unowned.Acquire();
        ASSERT_FALSE(Acquired);
        EXPECT_EQ(Acquired.error().Code, Prism::Fault::Code::ResourceUnavailable);
        EXPECT_EQ(Unowned.Outstanding(), 0U);
        EXPECT_TRUE(Unowned.AdmissionOpen());
        EXPECT_TRUE(Unowned.CloseAdmissionIfUnused());
        EXPECT_FALSE(Unowned.AdmissionOpen());
    }

    TEST(BoundaryDispatcher, GenerationUseAdmissionClosesOnlyAfterLastLease)
    {
        auto UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        auto Acquired = UseState->Acquire();
        ASSERT_TRUE(Acquired);
        auto Lease = std::move(*Acquired);

        EXPECT_FALSE(UseState->CloseAdmissionIfUnused());
        EXPECT_TRUE(UseState->AdmissionOpen());
        EXPECT_EQ(UseState->Outstanding(), 1U);

        Lease = Prism::Foundation::GenerationUseLease{};
        EXPECT_TRUE(UseState->CloseAdmissionIfUnused());
        EXPECT_FALSE(UseState->AdmissionOpen());
        EXPECT_EQ(UseState->Outstanding(), 0U);
        EXPECT_FALSE(UseState->Acquire());
    }

} // namespace
