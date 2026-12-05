/** @file GenBind.cpp @brief 验证 QUIC 新 CID 按发布代次选择 factory。 */
#include <Prism/Boundary/Contract/DgramDisp.hpp>
#include <Prism/Boundary/Quic/Connection/QuicReg.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <array>
#include <functional>
#include <memory>
#include <span>
#include <TestSupport/Prism/QuicFact.hpp>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Udp = Net::ip::udp;

    /** @brief 持有代次租约并记录收到的数据包和关闭请求。 */
    class GenerationOwner final : public Prism::Contract::QuicConnectionOwner
    {
    public:
        /**
         * @brief 保存测试连接的代次租约和关闭回调。
         * @param GenerationUse 按值接收的代次使用租约。
         * @param OnClosed 按值接收的关闭观察回调。
         */
        GenerationOwner(Prism::Contract::QuicConnectionGenerationLease GenerationUse,
                        std::function<void()> OnClosed)
            : GenerationUse_(std::move(GenerationUse)), OnClosed_(std::move(OnClosed))
        {
        }

        /** @brief 标记测试连接握手就绪。 */
        auto Start()
            -> void override
        {
            HandshakeReady_ = true;
        }

        /**
         * @brief 在未关闭时记录接收到的数据包。
         * @param 1 未使用的数据包字节。
         * @param 2 未使用的对端地址。
         * @return 未关闭时为 true；已关闭时为 false。
         */
        [[nodiscard]] auto ReceivePacket(std::span<const std::byte>, const Udp::endpoint&)
            -> bool override
        {
            if (Closed_)
                return false;
            ++ReceivedPackets_;
            return true;
        }

        /**
         * @brief 读取测试连接状态。
         * @return 保存的握手和关闭标志。
         */
        [[nodiscard]] auto State() const noexcept
            -> Prism::Contract::QuicConnectionState override
        {
            return {HandshakeReady_, Closed_};
        }

        /**
         * @brief 记录一次关闭请求。
         * @return 始终返回成功；此入口不标记关闭。
         */
        auto RequestClose() noexcept
            -> std::expected<void, Prism::Fault::Failure> override
        {
            ++CloseRequests_;
            return {};
        }

        /**
         * @brief 标记关闭，调用观察回调并释放代次租约。
         * @return 等待操作结束并返回成功；观察回调异常向等待方传播。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            Closed_ = true;
            auto OnClosed = std::move(OnClosed_);
            if (OnClosed)
                OnClosed();
            GenerationUse_ = {};
            co_return std::expected<void, Prism::Fault::Failure>{};
        }

        /**
         * @brief 读取已接受的数据包数量。
         * @return 记录的数据包数。
         */
        [[nodiscard]] auto ReceivedPackets() const noexcept
            -> std::size_t
        {
            return ReceivedPackets_;
        }

        /**
         * @brief 读取关闭请求次数。
         * @return 已记录的关闭请求数。
         */
        [[nodiscard]] auto CloseRequests() const noexcept
            -> std::size_t
        {
            return CloseRequests_;
        }

    private:
        /** @brief 连接持有的代次使用租约。 */
        Prism::Contract::QuicConnectionGenerationLease GenerationUse_;
        /** @brief 排空时最多移出并调用一次的关闭观察回调。 */
        std::function<void()> OnClosed_;
        /** @brief 已接受的数据包数。 */
        std::size_t ReceivedPackets_{0};
        /** @brief 关闭请求次数。 */
        std::size_t CloseRequests_{0};
        /** @brief 测试连接的握手就绪标志。 */
        bool HandshakeReady_{false};
        /** @brief 测试连接的关闭标志。 */
        bool Closed_{false};
    };

    /** @brief 校验代次与绑定后创建测试连接所有者。 */
    class GenerationFactory final : public Prism::Contract::QuicConnectionFactory
    {
    public:
        /**
         * @brief 保存测试工厂要求的代次和绑定标识。
         * @param Generation 要求的代次标识。
         * @param BindingId 按值接收的绑定标识。
         */
        GenerationFactory(Prism::GenerationId Generation, std::string BindingId)
            : Generation_(Generation), BindingId_(std::move(BindingId))
        {
        }

        /**
         * @brief 校验请求代次和绑定，成功时创建测试连接。
         * @param Request 按值接收的接纳请求；成功时接管其租约和关闭回调。
         * @return 校验成功返回连接租约，否则返回 GenerationMismatch；分配异常会传播。
         */
        [[nodiscard]] auto Create(Prism::Contract::QuicAcceptRequest Request)
            -> std::expected<Prism::Contract::QuicConnectionLease, Prism::Contract::ProvFail> override
        {
            if (!Request.GenerationUse || Request.GenerationUse.Generation() != Generation_ ||
                Request.GenerationUse.BindingId() != BindingId_ ||
                Request.Metadata.TaskIdentity.Generation != Generation_)
            {
                return std::unexpected(Prism::Contract::ProvFail{
                    Prism::Contract::ProviderError::GenerationMismatch, BindingId_, "Quic.Generation"});
            }
            ++Calls_;
            Owner_ = std::make_shared<GenerationOwner>(std::move(Request.GenerationUse),
                                                       std::move(Request.OnClosed));
            return Prism::Contract::QuicConnectionLease{Owner_};
        }

        /**
         * @brief 查询测试工厂的退休状态。
         * @return 始终返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return false;
        }

        /**
         * @brief 读取通过代次校验的创建次数。
         * @return 已通过校验的调用数。
         */
        [[nodiscard]] auto Calls() const noexcept
            -> std::size_t
        {
            return Calls_;
        }

        /**
         * @brief 获取最近创建的测试连接。
         * @return 共享连接句柄；未创建或已释放时为空。
         */
        [[nodiscard]] auto Owner() const noexcept
            -> std::shared_ptr<GenerationOwner>
        {
            return Owner_;
        }

        /** @brief 释放工厂保存的连接引用。 */
        auto ReleaseOwner() noexcept
            -> void
        {
            Owner_.reset();
        }

    private:
        /** @brief 工厂接受的代次标识。 */
        Prism::GenerationId Generation_;
        /** @brief 工厂接受的监听绑定标识。 */
        std::string BindingId_;
        /** @brief 工厂持有的最近一次创建的连接。 */
        std::shared_ptr<GenerationOwner> Owner_;
        /** @brief 通过代次和绑定校验的创建调用数。 */
        std::size_t Calls_{0};
    };

    /**
     * @brief 构造用于代次准入测试的 QUIC Initial 数据包。
     * @param Cid 同步借用的四字节连接标识。
     * @param Peer 同步借用的对端地址。
     * @return 带 Initial 前缀及未知 CID 分类的数据包。
     */
    [[nodiscard]] auto MakePacket(const std::array<std::byte, 4>& Cid, const Udp::endpoint& Peer)
        -> Prism::Boundary::BoundaryPacket
    {
        Prism::Boundary::BoundaryPacket Packet;
        Packet.Peer = Peer;
        // 代次准入场景使用 Initial 前缀，长头与固定比特均必须置位。
        Packet.Payload = {std::byte{0xC0}};
        Packet.Classification.Kind = Prism::Boundary::DatagramKind::Quic;
        Packet.Classification.Route = Prism::Boundary::DatagramRoute::UnknownCid;
        (void)Packet.Classification.ConnectionIdBytes.assign(Cid.begin(), Cid.end());
        return Packet;
    }
} // namespace

TEST(QuicGenerationBinding, NewCidUsesCurrentFactoryAndExistingCidKeepsOldOwner)
{
    Net::io_context Io;
    auto Budget = std::make_shared<Prism::Boundary::QuicBudget>(
        Prism::Boundary::QuicAdmissionBudgetLimits{8U});
    auto Registry = std::make_shared<Prism::Boundary::QuicReg>(
        Prism::Boundary::QuicReg::Options{.AdmissionBudget = Budget});
    const auto PeerA = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const auto PeerB = Udp::endpoint(Net::ip::address_v4::loopback(), 4434);
    const std::array<std::byte, 4> CidA{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    const std::array<std::byte, 4> CidAliasA{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
    const std::array<std::byte, 4> CidB{std::byte{9}, std::byte{10}, std::byte{11}, std::byte{12}};
    auto FactoryA = std::make_shared<GenerationFactory>(Prism::GenerationId{31}, "quic-a");
    auto FactoryB = std::make_shared<GenerationFactory>(Prism::GenerationId{32}, "quic-b");
    const auto SnapshotA = Prism::Testing::Quic::MakeIngress(FactoryA, Prism::GenerationId{31}, "quic-a");
    const auto SnapshotB = Prism::Testing::Quic::MakeIngress(FactoryB, Prism::GenerationId{32}, "quic-b");
    const auto SelectionA = Prism::Testing::Quic::MakeSelection(SnapshotA);
    ASSERT_TRUE(SelectionA->Matches(SnapshotA->GenerationOwner(), SnapshotA->UseState()));
    EXPECT_FALSE(SelectionA->Matches(SnapshotB->GenerationOwner(), SnapshotB->UseState()));

    EXPECT_EQ(Registry->Handle(MakePacket(CidA, PeerA), SnapshotA),
              Prism::Boundary::QuicAdmissionDisposition::Accepted);
    ASSERT_TRUE(FactoryA->Owner());
    auto OwnerA = FactoryA->Owner();
    EXPECT_EQ(FactoryA->Calls(), 1U);
    EXPECT_EQ(FactoryB->Calls(), 0U);
    EXPECT_EQ(SnapshotA->UseState()->Outstanding(), 1U);

    EXPECT_EQ(Registry->Handle(MakePacket(CidAliasA, PeerA), SnapshotB),
              Prism::Boundary::QuicAdmissionDisposition::Rejected);
    EXPECT_EQ(FactoryA->Calls(), 1U);
    EXPECT_EQ(FactoryB->Calls(), 0U);
    EXPECT_EQ(OwnerA->CloseRequests(), 0U);
    EXPECT_FALSE(OwnerA->State().Closed);

    EXPECT_EQ(Registry->Handle(MakePacket(CidA, PeerA), SnapshotB),
              Prism::Boundary::QuicAdmissionDisposition::Accepted);
    EXPECT_EQ(OwnerA->ReceivedPackets(), 2U);
    EXPECT_EQ(FactoryB->Calls(), 0U);
    EXPECT_EQ(SnapshotA->UseState()->Outstanding(), 1U);
    EXPECT_EQ(SnapshotB->UseState()->Outstanding(), 0U);

    auto AliasLease = std::make_shared<Prism::Contract::QuicConnectionLease>(OwnerA);
    ASSERT_TRUE(
        Registry->Register({Prism::Boundary::QuicReg::Cid(CidAliasA.begin(), CidAliasA.end()),
                            AliasLease, PeerA}));
    EXPECT_EQ(Registry->ActiveConnectionCount(), 1U);
    EXPECT_EQ(Registry->Handle(MakePacket(CidAliasA, PeerA), SnapshotB),
              Prism::Boundary::QuicAdmissionDisposition::Accepted);
    EXPECT_EQ(FactoryA->Calls(), 1U);
    EXPECT_EQ(SnapshotA->UseState()->Outstanding(), 1U);

    const auto SelectionB = Prism::Testing::Quic::MakeSelection(SnapshotB);
    std::size_t AdmissionCalls = 0U;
    Prism::Boundary::DgramDisp KnownFirst(Prism::Boundary::DgramDisp::Options{
        .QuicAdmission =
            [&AdmissionCalls,
             Registry](const Prism::Boundary::BoundaryPacketView& Packet,
                       const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>& Snapshot)
        {
            ++AdmissionCalls;
            return Registry->Handle(Packet, Snapshot);
        },
        .QuicKnown = [Registry](const Prism::Boundary::BoundaryPacketView& Packet)
        { return Registry->TryHandleKnown(Packet); }});
    const auto ReceivedBeforeKnown = OwnerA->ReceivedPackets();
    KnownFirst.Dispatch(MakePacket(CidA, PeerA), SelectionB);
    EXPECT_EQ(OwnerA->ReceivedPackets(), ReceivedBeforeKnown + 1U);
    EXPECT_EQ(AdmissionCalls, 0U);
    EXPECT_EQ(FactoryA->Calls(), 1U);
    EXPECT_EQ(FactoryB->Calls(), 0U);
    EXPECT_EQ(SnapshotB->UseState()->Outstanding(), 0U);

    EXPECT_EQ(Registry->Handle(MakePacket(CidB, PeerB), SnapshotB),
              Prism::Boundary::QuicAdmissionDisposition::Accepted);
    ASSERT_TRUE(FactoryB->Owner());
    auto OwnerB = FactoryB->Owner();
    EXPECT_EQ(FactoryB->Calls(), 1U);
    EXPECT_EQ(SnapshotB->UseState()->Outstanding(), 1U);
    EXPECT_EQ(Registry->ActiveConnectionCount(), 2U);

    ASSERT_TRUE(Registry->Close());
    EXPECT_FALSE(Registry->IsRetired());
    bool DrainA = false;
    bool DrainB = false;
    Net::co_spawn(Io, OwnerA->Drain(),
                  [&DrainA](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
                  { DrainA = !Error && static_cast<bool>(Result); });
    Net::co_spawn(Io, OwnerB->Drain(),
                  [&DrainB](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
                  { DrainB = !Error && static_cast<bool>(Result); });
    Io.run();

    EXPECT_TRUE(DrainA);
    EXPECT_TRUE(DrainB);
    EXPECT_TRUE(Registry->IsRetired());
    EXPECT_EQ(Budget->ActiveConnections(), 0U);
    EXPECT_EQ(SnapshotA->UseState()->Outstanding(), 0U);
    EXPECT_EQ(SnapshotB->UseState()->Outstanding(), 0U);
    AliasLease.reset();
    OwnerA.reset();
    OwnerB.reset();
    FactoryA->ReleaseOwner();
    FactoryB->ReleaseOwner();
    EXPECT_EQ(SnapshotA->UseState()->Outstanding(), 0U);
    EXPECT_EQ(SnapshotB->UseState()->Outstanding(), 0U);
}

TEST(QuicGenerationBinding, DispatcherRejectsRawAndQuicSnapshotsFromDifferentGenerations)
{
    auto FactoryA = std::make_shared<GenerationFactory>(Prism::GenerationId{41}, "quic-a");
    auto FactoryB = std::make_shared<GenerationFactory>(Prism::GenerationId{42}, "quic-b");
    const auto SnapshotA = Prism::Testing::Quic::MakeIngress(FactoryA, Prism::GenerationId{41}, "quic-a");
    const auto SnapshotB = Prism::Testing::Quic::MakeIngress(FactoryB, Prism::GenerationId{42}, "quic-b");
    const auto RawB = std::make_shared<const Prism::Contract::RawDatagramIngressSnapshot>(
        Prism::Contract::RawDatagramIngressSnapshot::Options{SnapshotA->Generation(),
                                                             SnapshotB->UseState(),
                                                             {},
                                                             {}});
    const auto Mismatched = std::make_shared<const Prism::Contract::DgramSel>(
        Prism::Contract::DgramSel::Options{SnapshotA->GenerationOwner(),
                                                           SnapshotA->UseState(), RawB, SnapshotA});
    std::size_t AdmissionCalls = 0;
    Prism::Boundary::DgramDisp Dispatcher(Prism::Boundary::DgramDisp::Options{
        .QuicAdmission =
            [&AdmissionCalls](const Prism::Boundary::BoundaryPacketView&,
                              const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>&)
        {
            ++AdmissionCalls;
            return Prism::Boundary::QuicAdmissionDisposition::Accepted;
        }});

    Dispatcher.Dispatch(MakePacket({std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}},
                                   Udp::endpoint(Net::ip::address_v4::loopback(), 4433)),
                        Mismatched);

    EXPECT_EQ(AdmissionCalls, 0U);
    EXPECT_EQ(Dispatcher.Snapshot().RejectedPackets, 1U);
    EXPECT_EQ(SnapshotB->UseState()->Outstanding(), 0U);
}
