/**
 * @file PeerMigrationTest.cpp
 * @brief 验证 QUIC Registry 的单 owner NAT peer 原子迁移。
 */
#include <Prism/Boundary/Quic/Connection/Registry.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/udp.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <expected>
#include <memory>
#include <new>
#include <span>

namespace
{
    namespace Net = boost::asio;
    using Registry = Prism::Boundary::QuicConnectionRegistry;
    using Udp = Net::ip::udp;

    class MigrationOwner final : public Prism::Contract::QuicConnectionOwner
    {
    public:
        auto Start() -> void override
        {
        }

        [[nodiscard]] auto ReceivePacket(std::span<const std::byte>, const Udp::endpoint&) -> bool override
        {
            ++Received_;
            return true;
        }

        [[nodiscard]] auto State() const noexcept -> Prism::Contract::QuicConnectionState override
        {
            return {false, Closed_};
        }

        [[nodiscard]] auto RequestClose() noexcept -> std::expected<void, Prism::Fault::Failure> override
        {
            Closed_ = true;
            return {};
        }

        [[nodiscard]] auto Drain() -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        [[nodiscard]] auto Received() const noexcept -> std::size_t
        {
            return Received_;
        }

    private:
        std::size_t Received_{0};
        bool Closed_{false};
    };

    [[nodiscard]] auto MakePacket(const std::array<std::byte, 4>& Cid, const Udp::endpoint& Peer)
        -> Prism::Boundary::BoundaryPacket
    {
        Prism::Boundary::BoundaryPacket Packet;
        Packet.Peer = Peer;
        Packet.Payload = {std::byte{0x01}};
        Packet.Classification.Kind = Prism::Boundary::DatagramKind::Quic;
        Packet.Classification.Route = Prism::Boundary::DatagramRoute::UnknownCid;
        (void)Packet.Classification.ConnectionIdBytes.assign(Cid.begin(), Cid.end());
        return Packet;
    }

    auto RegisterAlias(Registry& Owners, const std::array<std::byte, 4>& Cid,
        const std::shared_ptr<Prism::Contract::QuicConnectionLease>& Lease, const Udp::endpoint& Peer) -> void
    {
        ASSERT_TRUE(Owners.Register({Registry::Cid(Cid.begin(), Cid.end()), Lease, Peer}));
    }

    auto CloseOwner(Registry& Owners, const std::shared_ptr<Prism::Contract::QuicConnectionLease>& Lease,
        MigrationOwner& Owner) -> void
    {
        ASSERT_TRUE(Owner.RequestClose());
        ASSERT_TRUE(Owners.OnOwnerClosed(*Lease));
    }

    TEST(QuicPeerMigration, MigratesEveryAliasAtomically)
    {
        const auto Budget = std::make_shared<Prism::Boundary::QuicAdmissionBudget>(
            Prism::Boundary::QuicAdmissionBudgetLimits{4U});
        Registry Owners(Registry::Options{.AdmissionBudget = Budget});
        const auto OldPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
        const auto NewPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4434);
        const std::array<std::byte, 4> FirstCid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
        const std::array<std::byte, 4> SecondCid{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
        const std::array<std::byte, 4> ThirdCid{std::byte{9}, std::byte{10}, std::byte{11}, std::byte{12}};
        const auto Owner = std::make_shared<MigrationOwner>();
        const auto Lease = std::make_shared<Prism::Contract::QuicConnectionLease>(Owner);
        RegisterAlias(Owners, FirstCid, Lease, OldPeer);
        RegisterAlias(Owners, SecondCid, Lease, OldPeer);
        RegisterAlias(Owners, ThirdCid, Lease, OldPeer);

        EXPECT_EQ(Owners.MigratePeer(*Lease, OldPeer, NewPeer),
            Prism::Boundary::QuicPeerMigrationDisposition::Migrated);
        EXPECT_EQ(Owners.Size(), 3U);
        EXPECT_EQ(Budget->ActiveConnections(), 1U);
        EXPECT_EQ(Owners.TryHandleKnown(MakePacket(FirstCid, NewPeer)),
            Prism::Boundary::QuicAdmissionDisposition::Accepted);
        EXPECT_EQ(Owners.TryHandleKnown(MakePacket(SecondCid, NewPeer)),
            Prism::Boundary::QuicAdmissionDisposition::Accepted);
        EXPECT_EQ(Owners.TryHandleKnown(MakePacket(ThirdCid, NewPeer)),
            Prism::Boundary::QuicAdmissionDisposition::Accepted);
        EXPECT_EQ(Owners.TryHandleKnown(MakePacket(FirstCid, OldPeer)),
            Prism::Boundary::QuicAdmissionDisposition::NotHandled);
        EXPECT_EQ(Owners.TryHandleKnown(MakePacket(ThirdCid, OldPeer)),
            Prism::Boundary::QuicAdmissionDisposition::NotHandled);
        EXPECT_EQ(Owner->Received(), 3U);
        ASSERT_TRUE(Owners.Remove(FirstCid));
        const std::array<std::byte, 4> UnknownCid{std::byte{13}, std::byte{14}, std::byte{15}, std::byte{16}};
        EXPECT_EQ(Owners.TryHandleKnown(MakePacket(UnknownCid, NewPeer)),
            Prism::Boundary::QuicAdmissionDisposition::Accepted);
        EXPECT_EQ(Owner->Received(), 4U);
        CloseOwner(Owners, Lease, *Owner);
    }

    TEST(QuicPeerMigration, NewPeerConflictLeavesOldRoutesUnchanged)
    {
        const auto Budget = std::make_shared<Prism::Boundary::QuicAdmissionBudget>(
            Prism::Boundary::QuicAdmissionBudgetLimits{4U});
        Registry Owners(Registry::Options{.AdmissionBudget = Budget});
        const auto OldPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
        const auto NewPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4434);
        const std::array<std::byte, 4> MigratingCid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
        const std::array<std::byte, 4> OccupiedCid{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
        const auto MigratingOwner = std::make_shared<MigrationOwner>();
        const auto OccupiedOwner = std::make_shared<MigrationOwner>();
        const auto MigratingLease = std::make_shared<Prism::Contract::QuicConnectionLease>(MigratingOwner);
        const auto OccupiedLease = std::make_shared<Prism::Contract::QuicConnectionLease>(OccupiedOwner);
        RegisterAlias(Owners, MigratingCid, MigratingLease, OldPeer);
        RegisterAlias(Owners, OccupiedCid, OccupiedLease, NewPeer);

        EXPECT_EQ(Owners.MigratePeer(*MigratingLease, OldPeer, NewPeer),
            Prism::Boundary::QuicPeerMigrationDisposition::Conflict);
        EXPECT_EQ(Owners.TryHandleKnown(MakePacket(MigratingCid, OldPeer)),
            Prism::Boundary::QuicAdmissionDisposition::Accepted);
        EXPECT_EQ(Owners.TryHandleKnown(MakePacket(OccupiedCid, NewPeer)),
            Prism::Boundary::QuicAdmissionDisposition::Accepted);
        EXPECT_EQ(Budget->ActiveConnections(), 2U);
        CloseOwner(Owners, MigratingLease, *MigratingOwner);
        CloseOwner(Owners, OccupiedLease, *OccupiedOwner);
    }

    TEST(QuicPeerMigration, ClosedOwnerAliasesDoNotBlockRoutes)
    {
        const auto Budget = std::make_shared<Prism::Boundary::QuicAdmissionBudget>(
            Prism::Boundary::QuicAdmissionBudgetLimits{4U});
        Registry Owners(Registry::Options{.AdmissionBudget = Budget});
        const auto OldPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
        const auto NewPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4434);
        const std::array<std::byte, 4> MigratingCid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
        const std::array<std::byte, 4> StaleCid{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
        const std::array<std::byte, 4> StaleAliasCid{std::byte{13}, std::byte{14}, std::byte{15},
            std::byte{16}};
        const auto MigratingOwner = std::make_shared<MigrationOwner>();
        const auto StaleOwner = std::make_shared<MigrationOwner>();
        const auto MigratingLease = std::make_shared<Prism::Contract::QuicConnectionLease>(MigratingOwner);
        const auto StaleLease = std::make_shared<Prism::Contract::QuicConnectionLease>(StaleOwner);
        RegisterAlias(Owners, MigratingCid, MigratingLease, OldPeer);
        RegisterAlias(Owners, StaleCid, StaleLease, NewPeer);
        RegisterAlias(Owners, StaleAliasCid, StaleLease, NewPeer);
        ASSERT_TRUE(StaleOwner->RequestClose());

        EXPECT_EQ(Owners.MigratePeer(*MigratingLease, OldPeer, NewPeer),
            Prism::Boundary::QuicPeerMigrationDisposition::Migrated);
        EXPECT_EQ(Owners.TryHandleKnown(MakePacket(StaleCid, NewPeer)),
            Prism::Boundary::QuicAdmissionDisposition::NotHandled);
        EXPECT_EQ(Owners.TryHandleKnown(MakePacket(StaleAliasCid, NewPeer)),
            Prism::Boundary::QuicAdmissionDisposition::NotHandled);
        EXPECT_EQ(Owners.TryHandleKnown(MakePacket(MigratingCid, NewPeer)),
            Prism::Boundary::QuicAdmissionDisposition::Accepted);
        const std::array<std::byte, 4> UnknownCid{std::byte{9}, std::byte{10}, std::byte{11}, std::byte{12}};
        EXPECT_EQ(Owners.TryHandleKnown(MakePacket(UnknownCid, NewPeer)),
            Prism::Boundary::QuicAdmissionDisposition::Accepted);
        auto Initial = MakePacket(MigratingCid, NewPeer);
        Initial.Classification.ConnectionIdBytes.clear();
        Initial.Payload = {std::byte{0xC0}};
        EXPECT_EQ(Owners.TryHandleKnown(Initial), Prism::Boundary::QuicAdmissionDisposition::Rejected);
        EXPECT_EQ(Owners.Size(), 3U);
        EXPECT_EQ(Budget->ActiveConnections(), 2U);

        ASSERT_TRUE(Owners.OnOwnerClosed(*StaleLease));
        EXPECT_EQ(Owners.Size(), 1U);
        EXPECT_EQ(Budget->ActiveConnections(), 1U);
        CloseOwner(Owners, MigratingLease, *MigratingOwner);
    }

    TEST(QuicPeerMigration, IndexInsertionFailureRollsBackPublishedNodes)
    {
        const auto Budget = std::make_shared<Prism::Boundary::QuicAdmissionBudget>(
            Prism::Boundary::QuicAdmissionBudgetLimits{4U});
        auto FailIndex = std::size_t{0};
        Registry Owners(Registry::Options{.AdmissionBudget = Budget,
            .BeforePeerMigrationIndexInsert = [&FailIndex](const std::size_t Index)
            {
                if (Index == FailIndex)
                {
                    throw std::bad_alloc{};
                }
            }});
        const auto OldPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
        const auto NewPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4434);
        const std::array<std::byte, 4> FirstCid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
        const std::array<std::byte, 4> SecondCid{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
        const std::array<std::byte, 4> ThirdCid{std::byte{9}, std::byte{10}, std::byte{11}, std::byte{12}};
        const auto Owner = std::make_shared<MigrationOwner>();
        const auto Lease = std::make_shared<Prism::Contract::QuicConnectionLease>(Owner);
        RegisterAlias(Owners, FirstCid, Lease, OldPeer);
        RegisterAlias(Owners, SecondCid, Lease, OldPeer);
        RegisterAlias(Owners, ThirdCid, Lease, OldPeer);

        for (const auto FailureIndex : {std::size_t{0}, std::size_t{1}, std::size_t{2}})
        {
            FailIndex = FailureIndex;
            EXPECT_EQ(Owners.MigratePeer(*Lease, OldPeer, NewPeer),
                Prism::Boundary::QuicPeerMigrationDisposition::Failed);
            EXPECT_EQ(Owners.TryHandleKnown(MakePacket(FirstCid, OldPeer)),
                Prism::Boundary::QuicAdmissionDisposition::Accepted);
            EXPECT_EQ(Owners.TryHandleKnown(MakePacket(SecondCid, OldPeer)),
                Prism::Boundary::QuicAdmissionDisposition::Accepted);
            EXPECT_EQ(Owners.TryHandleKnown(MakePacket(FirstCid, NewPeer)),
                Prism::Boundary::QuicAdmissionDisposition::NotHandled);
            EXPECT_EQ(Owners.TryHandleKnown(MakePacket(SecondCid, NewPeer)),
                Prism::Boundary::QuicAdmissionDisposition::NotHandled);
            EXPECT_EQ(Owners.TryHandleKnown(MakePacket(ThirdCid, NewPeer)),
                Prism::Boundary::QuicAdmissionDisposition::NotHandled);
            EXPECT_EQ(Owners.Size(), 3U);
            EXPECT_EQ(Budget->ActiveConnections(), 1U);

            const std::array<std::byte, 4> ProbeCid{std::byte{20}, std::byte{21}, std::byte{22},
                std::byte{23}};
            const auto ProbeOwner = std::make_shared<MigrationOwner>();
            const auto ProbeLease = std::make_shared<Prism::Contract::QuicConnectionLease>(ProbeOwner);
            ASSERT_TRUE(
                Owners.Register({Registry::Cid(ProbeCid.begin(), ProbeCid.end()), ProbeLease, NewPeer}));
            ASSERT_TRUE(Owners.Remove(ProbeCid));
            CloseOwner(Owners, ProbeLease, *ProbeOwner);
            EXPECT_EQ(Owners.Size(), 3U);
        }

        FailIndex = 3U;
        EXPECT_EQ(Owners.MigratePeer(*Lease, OldPeer, NewPeer),
            Prism::Boundary::QuicPeerMigrationDisposition::Migrated);
        EXPECT_EQ(Owners.TryHandleKnown(MakePacket(FirstCid, NewPeer)),
            Prism::Boundary::QuicAdmissionDisposition::Accepted);
        EXPECT_EQ(Owners.TryHandleKnown(MakePacket(SecondCid, NewPeer)),
            Prism::Boundary::QuicAdmissionDisposition::Accepted);
        EXPECT_EQ(Owners.TryHandleKnown(MakePacket(ThirdCid, NewPeer)),
            Prism::Boundary::QuicAdmissionDisposition::Accepted);
        CloseOwner(Owners, Lease, *Owner);
    }
} // namespace
