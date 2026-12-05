/**
 * @file PeerMove.cpp
 * @brief 验证 QUIC Registry 的单 owner NAT peer 原子迁移。
 */
#include <Prism/Boundary/Quic/Connection/QuicReg.hpp>
#include <TestSupport/Prism/QuicFact.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    using Registry = Prism::Boundary::QuicReg;
    using Udp = Net::ip::udp;

    /** @brief 记录迁移测试中收到的数据包及连接关闭状态。 */
    class MigrationOwner final : public Prism::Contract::QuicConnectionOwner
    {
    public:
        /** @brief @brief 测试桩启动时不执行额外操作。 */
        auto Start()
            -> void override
        {
        }

        /**
         * @brief 累计接收次数并接受数据包。
         * @param 1 未使用的数据包字节。
         * @param 2 未使用的对端地址。
         * @return 始终返回 true。
         */
        [[nodiscard]] auto ReceivePacket(std::span<const std::byte>, const Udp::endpoint&)
            -> bool override
        {
            ++Received_;
            return true;
        }

        /**
         * @brief 查询测试桩状态。
         * @return 握手未就绪及当前关闭标志。
         */
        [[nodiscard]] auto State() const noexcept
            -> Prism::Contract::QuicConnectionState override
        {
            return {false, Closed_};
        }

        /**
         * @brief 设置关闭标志。
         * @return 始终返回成功。
         */
        [[nodiscard]] auto RequestClose() noexcept
            -> std::expected<void, Prism::Fault::Failure> override
        {
            Closed_ = true;
            return {};
        }

        /**
         * @brief 模拟无需等待的排空。
         * @return 立即返回成功，不执行额外操作。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 查询已接收的数据包数。
         * @return ReceivePacket 的累计调用数。
         */
        [[nodiscard]] auto Received() const noexcept
            -> std::size_t
        {
            return Received_;
        }

    private:
        /** @brief 已接收的数据包数。 */
        std::size_t Received_{0};
        /** @brief 是否已请求关闭。 */
        bool Closed_{false};
    };

    /** @brief 拒绝首个数据包并模拟关闭重试和代次租约归还。 */
    class RejectedInitialOwner final : public Prism::Contract::QuicConnectionOwner
    {
    public:
        /**
         * @brief 接管代次租约和关闭通知回调。
         * @param Request 按值接收的 QUIC 接纳请求。
         */
        explicit RejectedInitialOwner(Prism::Contract::QuicAcceptRequest Request)
            : Use_(std::move(Request.GenerationUse)), OnClosed_(std::move(Request.OnClosed))
        {
        }

        /** @brief @brief 记录测试所有者已启动。 */
        auto Start()
            -> void override
        {
            Started_ = true;
        }

        /**
         * @brief 标记关闭并拒绝数据包。
         * @param 1 未使用的数据包字节。
         * @param 2 未使用的对端地址。
         * @return 始终返回 false。
         */
        [[nodiscard]] auto ReceivePacket(std::span<const std::byte>, const Udp::endpoint&)
            -> bool override
        {
            Closed_ = true;
            return false;
        }

        /**
         * @brief 查询测试桩状态。
         * @return 握手未就绪及当前关闭标志。
         */
        [[nodiscard]] auto State() const noexcept
            -> Prism::Contract::QuicConnectionState override
        {
            return {false, Closed_};
        }

        /**
         * @brief 记录关闭调用并模拟首次阻断。
         * @return 首次调用返回 Blocked，后续调用返回成功。
         */
        [[nodiscard]] auto RequestClose() noexcept
            -> std::expected<void, Prism::Fault::Failure> override
        {
            ++CloseCalls_;
            if (CloseCalls_ == 1U)
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            return {};
        }

        /**
         * @brief 模拟关闭重试后的租约归还和关闭通知。
         * @return 关闭调用不足两次时返回 Blocked；否则释放代次租约、调用一次通知并返回成功。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            if (CloseCalls_ < 2U)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            Use_ = {};
            auto Observer = std::move(OnClosed_);
            if (Observer)
                Observer();
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 查询关闭请求次数。
         * @return RequestClose 的累计调用数。
         */
        [[nodiscard]] auto CloseCalls() const noexcept
            -> std::size_t
        {
            return CloseCalls_;
        }

        /**
         * @brief 查询是否已经启动。
         * @return Start 已调用时为 true，否则为 false。
         */
        [[nodiscard]] auto Started() const noexcept
            -> bool
        {
            return Started_;
        }

        /**
         * @brief 查询是否仍持有代次租约。
         * @return 租约有效时为 true，否则为 false。
         */
        [[nodiscard]] auto HasUse() const noexcept
            -> bool
        {
            return static_cast<bool>(Use_);
        }

    private:
        /** @brief 待关闭重试成功后归还的代次租约。 */
        Prism::Contract::QuicConnectionGenerationLease Use_;
        /** @brief 排空成功时移出并调用的关闭通知。 */
        std::function<void()> OnClosed_;
        /** @brief 关闭请求次数。 */
        std::size_t CloseCalls_{0};
        /** @brief 是否调用过 Start。 */
        bool Started_{false};
        /** @brief 首包拒绝后设置的关闭标志。 */
        bool Closed_{false};
    };

    /** @brief 创建并保留拒绝首包的测试连接所有者。 */
    class RejectedInitialFactory final : public Prism::Contract::QuicConnectionFactory
    {
    public:
        /**
         * @brief 创建并保留拒绝首包的测试所有者。
         * @param Request 按值接收并交给所有者的接纳请求。
         * @return 包含该所有者的连接租约；分配异常可传播。
         */
        [[nodiscard]] auto Create(Prism::Contract::QuicAcceptRequest Request)
            -> std::expected<Prism::Contract::QuicConnectionLease, Prism::Contract::ProvFail> override
        {
            Owner = std::make_shared<RejectedInitialOwner>(std::move(Request));
            return std::expected<Prism::Contract::QuicConnectionLease, Prism::Contract::ProvFail>{
                std::in_place, Owner};
        }

        /**
         * @brief 查询测试工厂持有的代次租约是否已归还。
         * @return 尚无 owner 或 owner 不再持有租约时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return !Owner || !Owner->HasUse();
        }

        /** @brief 最近一次创建的共享测试所有者。 */
        std::shared_ptr<RejectedInitialOwner> Owner;
    };

    /**
     * @brief 构造指定 CID 和对端的未知连接测试包。
     * @param Cid 同步借用并复制的四字节连接标识。
     * @param Peer 同步借用并复制的对端地址。
     * @return 拥有固定负载和分类信息的数据包。
     */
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

    /** @brief 一次别名注册所需的借用输入；引用须保持至登记结束。 */
    struct AliasInput final
    {
        /** @brief 待登记的连接 ID。 */
        const std::array<std::byte, 4>& Cid;
        /** @brief 连接所有者租约。 */
        const std::shared_ptr<Prism::Contract::QuicConnectionLease>& Lease;
        /** @brief 当前对端地址。 */
        const Udp::endpoint& Peer;
    };

    /**
     * @brief 注册连接 ID 别名并断言成功。
     * @param Owners 测试注册表。
     * @param Input 连接 ID、租约及地址，调用期间借用。
     */
    auto RegisterAlias(Registry& Owners, AliasInput Input)
        -> void
    {
        ASSERT_TRUE(
            Owners.Register({Registry::Cid(Input.Cid.begin(), Input.Cid.end()), Input.Lease, Input.Peer}));
    }

    /**
     * @brief 请求关闭测试所有者并断言注册表收到关闭通知。
     * @param Owners 同步借用的连接注册表。
     * @param Lease 同步借用的非空连接租约句柄。
     * @param Owner 同步借用的测试连接所有者。
     */
    auto CloseOwner(Registry& Owners, const std::shared_ptr<Prism::Contract::QuicConnectionLease>& Lease,
                    MigrationOwner& Owner)
        -> void
    {
        ASSERT_TRUE(Owner.RequestClose());
        ASSERT_TRUE(Owners.OnOwnerClosed(*Lease));
    }

    TEST(QuicPeerMigration, MigratesEveryAliasAtomically)
    {
        const auto Budget = std::make_shared<Prism::Boundary::QuicBudget>(
            Prism::Boundary::QuicAdmissionBudgetLimits{4U});
        Registry Owners(Registry::Options{.AdmissionBudget = Budget});
        const auto OldPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
        const auto NewPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4434);
        const std::array<std::byte, 4> FirstCid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
        const std::array<std::byte, 4> SecondCid{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
        const std::array<std::byte, 4> ThirdCid{std::byte{9}, std::byte{10}, std::byte{11}, std::byte{12}};
        const auto Owner = std::make_shared<MigrationOwner>();
        const auto Lease = std::make_shared<Prism::Contract::QuicConnectionLease>(Owner);
        RegisterAlias(Owners, {FirstCid, Lease, OldPeer});
        RegisterAlias(Owners, {SecondCid, Lease, OldPeer});
        RegisterAlias(Owners, {ThirdCid, Lease, OldPeer});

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
        const auto Budget = std::make_shared<Prism::Boundary::QuicBudget>(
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
        RegisterAlias(Owners, {MigratingCid, MigratingLease, OldPeer});
        RegisterAlias(Owners, {OccupiedCid, OccupiedLease, NewPeer});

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
        const auto Budget = std::make_shared<Prism::Boundary::QuicBudget>(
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
        RegisterAlias(Owners, {MigratingCid, MigratingLease, OldPeer});
        RegisterAlias(Owners, {StaleCid, StaleLease, NewPeer});
        RegisterAlias(Owners, {StaleAliasCid, StaleLease, NewPeer});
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
        const auto Budget = std::make_shared<Prism::Boundary::QuicBudget>(
            Prism::Boundary::QuicAdmissionBudgetLimits{4U});
        auto FailIndex = std::size_t{0};
        Registry Owners(
            Registry::Options{.AdmissionBudget = Budget,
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
        RegisterAlias(Owners, {FirstCid, Lease, OldPeer});
        RegisterAlias(Owners, {SecondCid, Lease, OldPeer});
        RegisterAlias(Owners, {ThirdCid, Lease, OldPeer});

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

    TEST(QuicConnectionRegistry, RejectedFirstPacketRequestsCloseOnceAndRetriesWithoutPackets)
    {
        Net::io_context Io;
        const auto Budget = std::make_shared<Prism::Boundary::QuicBudget>(
            Prism::Boundary::QuicAdmissionBudgetLimits{2U});
        auto Owners = std::make_shared<Registry>(
            Registry::Options{.AdmissionBudget = Budget, .Executor = Io.get_executor()});
        const auto Factory = std::make_shared<RejectedInitialFactory>();
        const auto Ingress = Prism::Testing::Quic::MakeIngress(Factory);
        const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
        const auto OtherPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4434);
        const std::array<std::byte, 4> Cid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
        const std::array<std::byte, 4> OtherCid{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
        const auto Other = std::make_shared<MigrationOwner>();
        const auto OtherLease = std::make_shared<Prism::Contract::QuicConnectionLease>(Other);
        RegisterAlias(*Owners, {OtherCid, OtherLease, OtherPeer});

        auto Initial = MakePacket(Cid, Peer);
        Initial.Payload.front() = std::byte{0xC0};
        EXPECT_EQ(Owners->Handle(Initial, Ingress), Prism::Boundary::QuicAdmissionDisposition::Rejected);
        ASSERT_TRUE(Factory->Owner);
        EXPECT_TRUE(Factory->Owner->Started());
        EXPECT_EQ(Factory->Owner->CloseCalls(), 1U);
        EXPECT_TRUE(Factory->Owner->HasUse());
        EXPECT_EQ(Budget->ActiveConnections(), 2U);
        EXPECT_EQ(Ingress->UseState()->Outstanding(), 1U);

        Io.run();
        EXPECT_EQ(Factory->Owner->CloseCalls(), 2U);
        EXPECT_TRUE(Factory->Owner->HasUse());
        EXPECT_EQ(Budget->ActiveConnections(), 2U);
        EXPECT_EQ(Ingress->UseState()->Outstanding(), 1U);
        EXPECT_FALSE(Other->State().Closed);
        EXPECT_EQ(Owners->TryHandleKnown(MakePacket(OtherCid, OtherPeer)),
                  Prism::Boundary::QuicAdmissionDisposition::Accepted);

        Io.restart();
        std::optional<std::expected<void, Prism::Fault::Failure>> Drained;
        std::exception_ptr Error;
        Net::co_spawn(
            Io, Factory->Owner->Drain(),
            [&Drained, &Error](std::exception_ptr Failure, std::expected<void, Prism::Fault::Failure> Value)
            {
                Error = std::move(Failure);
                Drained.emplace(std::move(Value));
            });
        Io.run();
        ASSERT_FALSE(Error);
        ASSERT_TRUE(Drained);
        EXPECT_TRUE(*Drained);
        EXPECT_EQ(Budget->ActiveConnections(), 1U);
        EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);
        EXPECT_FALSE(Factory->Owner->HasUse());
        CloseOwner(*Owners, OtherLease, *Other);
        EXPECT_EQ(Budget->ActiveConnections(), 0U);
        ASSERT_TRUE(Owners->Close());
    }

    TEST(QuicConnectionRegistry, PendingRetryDoesNotKeepDestroyedRegistryAlive)
    {
        Net::io_context Io;
        const auto Budget = std::make_shared<Prism::Boundary::QuicBudget>(
            Prism::Boundary::QuicAdmissionBudgetLimits{1U});
        auto Owners = std::make_shared<Registry>(
            Registry::Options{.AdmissionBudget = Budget, .Executor = Io.get_executor()});
        const auto Factory = std::make_shared<RejectedInitialFactory>();
        const auto Ingress = Prism::Testing::Quic::MakeIngress(Factory);
        const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
        const std::array<std::byte, 4> Cid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
        auto Initial = MakePacket(Cid, Peer);
        Initial.Payload.front() = std::byte{0xC0};
        ASSERT_EQ(Owners->Handle(Initial, Ingress), Prism::Boundary::QuicAdmissionDisposition::Rejected);
        ASSERT_TRUE(Factory->Owner);
        ASSERT_EQ(Factory->Owner->CloseCalls(), 1U);
        const std::weak_ptr<Registry> Weak = Owners;
        Owners.reset();
        EXPECT_TRUE(Weak.expired());
        const auto CallsAfterDestruction = Factory->Owner->CloseCalls();
        Io.run();
        EXPECT_EQ(Factory->Owner->CloseCalls(), CallsAfterDestruction);
        EXPECT_EQ(Budget->ActiveConnections(), 1U);
        EXPECT_EQ(Ingress->UseState()->Outstanding(), 1U);

        Io.restart();
        std::optional<std::expected<void, Prism::Fault::Failure>> Drained;
        std::exception_ptr Error;
        Net::co_spawn(
            Io, Factory->Owner->Drain(),
            [&Drained, &Error](std::exception_ptr Failure, std::expected<void, Prism::Fault::Failure> Value)
            {
                Error = std::move(Failure);
                Drained.emplace(std::move(Value));
            });
        Io.run();
        ASSERT_FALSE(Error);
        ASSERT_TRUE(Drained);
        EXPECT_TRUE(*Drained);
        EXPECT_EQ(Budget->ActiveConnections(), 0U);
        EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);
    }
} // namespace
