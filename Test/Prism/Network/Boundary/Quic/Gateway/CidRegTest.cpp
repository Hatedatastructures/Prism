/**
 * @file CidRegTest.cpp
 * @brief QUIC CID 到已绑定 Native server owner 的注册与生命周期合同。
 */

#include <Prism/Network/Boundary/PacketDispatch.hpp>
#include <Prism/Network/Boundary/QuicRegistry.hpp>
#include <Prism/Network/Packet/Classifier.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/ssl/context.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <TestSupport/Prism/Provider/QuicFact.hpp>
#include <utility>
#include <vector>

#include "CidOwners.hpp"

using Prism::Testing::Quic::MakeFactory;
using Prism::Testing::Quic::MakeLease;
using Prism::Testing::Quic::MakeSender;

namespace
{
    using BoundaryPacket = Prism::Boundary::BoundaryPacket;
    using BoundaryPacketView = Prism::Boundary::BoundaryPacketView;
    using BoundaryDisposition = Prism::Boundary::QuicAdmissionDisposition;
    using Registry = Prism::Boundary::QuicRegistry;

    /**
     * @brief 创建连接准入预算。
     * @param MaxConnections 最大连接数。
     * @return 新建预算的共享句柄。
     */
    [[nodiscard]] auto MakeBudget(const std::size_t MaxConnections = 4096U)
        -> std::shared_ptr<Prism::Boundary::QuicBudget>
    {
        return std::make_shared<Prism::Boundary::QuicBudget>(
            Prism::Boundary::QuicAdmissionBudgetLimits{MaxConnections});
    }

    /**
     * @brief 创建带默认连接预算的注册表选项。
     * @return 持有新建预算的选项。
     */
    [[nodiscard]] auto MakeRegistryOptions()
        -> Registry::Options
    {
        Registry::Options Value;
        Value.AdmissionBudget = MakeBudget();
        return Value;
    }

    /**
     * @brief 关闭通知落到 registry owner 后移除同一主 CID。
     * @param OwnerSlot 同步借用的注册表弱引用槽。
     * @param PrimaryCid 同步借用的主连接标识。
     */
    auto RemoveClosedOwner(const std::shared_ptr<std::weak_ptr<Registry>>& OwnerSlot,
        const std::array<std::byte, 4>& PrimaryCid)
        -> void
    {
        if (const auto RegistryOwner = OwnerSlot->lock())
        {
            (void)RegistryOwner->OnOwnerClosed(PrimaryCid);
        }
    }

    /**
     * @brief 创建使用外部接收模式的 QUIC 测试服务端。
     * @param Io 借用的事件循环，须覆盖服务端使用。
     * @param Tls 按值接收的可选 TLS 上下文。
     * @param ClosedCalls 可选的关闭计数器；非空时须保持至关闭回调结束。
     * @return 新建服务端的共享句柄。
     */
    [[nodiscard]] auto MakeServer(Net::io_context& Io, std::shared_ptr<Net::ssl::context> Tls = {},
        std::size_t* ClosedCalls = nullptr)
        -> std::shared_ptr<Prism::Quic::Server>
    {
        Prism::Quic::ServerOptions Options;
        Options.Executor = Io.get_executor();
        Options.Socket = std::make_shared<Udp::socket>(Io, Udp::v4());
        Options.Sender = MakeSender(Options.Socket);
        Options.TlsContext = std::move(Tls);
        Options.ExternalReceive = true;
        if (ClosedCalls)
        {
            Options.OnClosed = [ClosedCalls] { ++*ClosedCalls; };
        }
        return std::make_shared<Prism::Quic::Server>(std::move(Options));
    }

    /**
     * @brief 构造包含指定 CID 的长头测试包。
     * @param ConnectionId 同步借用并复制的连接标识。
     * @param Peer 同步借用并复制的对端地址。
     * @return 拥有负载、CID 字节和对端的数据包。
     */
    [[nodiscard]] auto MakePacket(const std::array<std::byte, 4>& ConnectionId, const Udp::endpoint& Peer)
        -> Prism::Boundary::BoundaryPacket
    {
        Prism::Boundary::BoundaryPacket Packet;
        Packet.Peer = Peer;
        Packet.Payload = {std::byte{0xC0}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x01},
            std::byte{0x04}, ConnectionId[0], ConnectionId[1], ConnectionId[2], ConnectionId[3],
            std::byte{0x00}, std::byte{0x00}, std::byte{0x00}};
        (void)Packet.Classification.ConnectionIdBytes.assign(ConnectionId.begin(), ConnectionId.end());
        return Packet;
    }

    /**
     * @brief 构造分类为未知 CID 的 QUIC 长头测试包。
     * @param ConnectionId 同步借用并复制的连接标识。
     * @param Peer 同步借用并复制的对端地址。
     * @return 带未知 CID 分类的数据包。
     */
    [[nodiscard]] auto MakeUnknownQuicPacket(const std::array<std::byte, 4>& ConnectionId,
        const Udp::endpoint& Peer)
        -> Prism::Boundary::BoundaryPacket
    {
        auto Packet = MakePacket(ConnectionId, Peer);
        Packet.Classification.Kind = Prism::Boundary::DatagramKind::Quic;
        Packet.Classification.Route = Prism::Boundary::DatagramRoute::UnknownCid;
        return Packet;
    }
} // namespace

TEST(QuicConnectionRegistry, RejectsDuplicateCidAndPeerConflicts)
{
    Net::io_context Io;
    Registry Owners(MakeRegistryOptions());
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const auto OtherPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4434);
    const std::array<std::byte, 4> Cid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    ASSERT_TRUE(Owners.Register({Registry::Cid(Cid.begin(), Cid.end()), MakeLease(MakeServer(Io)), Peer}));
    EXPECT_FALSE(
        Owners.Register({Registry::Cid(Cid.begin(), Cid.end()), MakeLease(MakeServer(Io)), OtherPeer}));
    const std::array<std::byte, 4> OtherCid{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
    EXPECT_FALSE(
        Owners.Register({Registry::Cid(OtherCid.begin(), OtherCid.end()), MakeLease(MakeServer(Io)), Peer}));
    EXPECT_EQ(Owners.Size(), 1U);
    ASSERT_TRUE(Owners.Close());
    EXPECT_EQ(Owners.Size(), 0U);
}

TEST(QuicConnectionRegistry, RequiresBoundFactoryForUnknownCid)
{
    Net::io_context Io;
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const std::array<std::byte, 4> Cid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    const auto Packet = MakePacket(Cid, Peer);
    Registry MissingFactory(MakeRegistryOptions());
    EXPECT_EQ(MissingFactory.Handle(Packet, Prism::Testing::Quic::MakeIngress()),
        Prism::Boundary::QuicAdmissionDisposition::NotHandled);
    EXPECT_EQ(MissingFactory.Size(), 0U);
    std::size_t FactoryCalls = 0;
    Registry NullFactory(MakeRegistryOptions());
    const auto Ingress = Prism::Testing::Quic::MakeIngress(MakeFactory(
        [&FactoryCalls](Prism::Contract::QuicAcceptRequest) -> std::shared_ptr<Prism::Quic::Server>
        {
            ++FactoryCalls;
            return {};
        }));
    EXPECT_EQ(NullFactory.Handle(Packet, Ingress), Prism::Boundary::QuicAdmissionDisposition::Rejected);
    EXPECT_EQ(FactoryCalls, 1U);
    EXPECT_EQ(NullFactory.Size(), 0U);
}

TEST(QuicConnectionRegistry, RejectsEmptyCidFromNewPeerBeforeFactoryAndPreservesFallback)
{
    Net::io_context Io;
    const auto ExistingPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const auto NewPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4434);
    const std::array<std::byte, 4> ExistingCid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    std::size_t ExistingCloseCalls = 0;
    const auto ExistingServer = MakeServer(Io, {}, &ExistingCloseCalls);
    std::size_t FactoryCalls = 0;
    auto Owners = std::make_shared<Registry>(MakeRegistryOptions());
    const auto Ingress = Prism::Testing::Quic::MakeIngress(MakeFactory(
        [&FactoryCalls](Prism::Contract::QuicAcceptRequest) -> std::shared_ptr<Prism::Quic::Server>
        {
            ++FactoryCalls;
            return {};
        }));
    const auto Selection = Prism::Testing::Quic::MakeSelection(Ingress);
    ASSERT_TRUE(Owners->Register(
        {Registry::Cid(ExistingCid.begin(), ExistingCid.end()), MakeLease(ExistingServer), ExistingPeer}));
    const std::vector<std::byte> ExpectedPayload{std::byte{0x40}, std::byte{0xA1}, std::byte{0x02},
        std::byte{0x03}};
    Prism::Boundary::DatagramClassifier Classifier;
    BoundaryPacket Packet;
    Packet.Payload = ExpectedPayload;
    Packet.Peer = NewPeer;
    Packet.Classification = Classifier.Classify(Packet.Payload);
    Packet.Sequence = 0x1020304050607080ULL;
    ASSERT_EQ(Packet.Classification.Kind, Prism::Boundary::DatagramKind::Quic);
    ASSERT_EQ(Packet.Classification.Route, Prism::Boundary::DatagramRoute::UnknownCid);
    ASSERT_TRUE(Packet.Classification.ConnectionIdBytes.empty());

    std::optional<BoundaryPacket> Fallback;
    Prism::Boundary::DatagramDispatch Dispatcher(
        {nullptr, [&Fallback](BoundaryPacket Received) { Fallback = std::move(Received); },
            [Owners](const BoundaryPacketView& Candidate,
                std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot> Ingress)
            { return Owners->Handle(Candidate, Ingress); }});

    Dispatcher.Dispatch(Packet, Selection);

    EXPECT_EQ(FactoryCalls, 0U);
    EXPECT_EQ(Owners->Size(), 1U);
    EXPECT_FALSE(ExistingServer->Health().Closed);
    EXPECT_EQ(ExistingCloseCalls, 0U);
    ASSERT_TRUE(Fallback.has_value());
    EXPECT_EQ(Fallback->Payload, ExpectedPayload);
    EXPECT_EQ(Fallback->Peer, NewPeer);
    EXPECT_EQ(Fallback->Sequence, Packet.Sequence);
    EXPECT_EQ(Fallback->Classification.Kind, Prism::Boundary::DatagramKind::Quic);
    EXPECT_EQ(Fallback->Classification.Route, Prism::Boundary::DatagramRoute::UnknownCid);
    EXPECT_TRUE(Fallback->Classification.ConnectionIdBytes.empty());
    EXPECT_EQ(Dispatcher.Snapshot().DatagramPackets, 1U);
    EXPECT_EQ(Dispatcher.Snapshot().QuicPackets, 0U);
    EXPECT_EQ(Dispatcher.Snapshot().RejectedPackets, 0U);

    ASSERT_TRUE(Owners->Close());
    Io.run();
    EXPECT_EQ(ExistingCloseCalls, 1U);
}

TEST(QuicConnectionRegistry, PreboundFactoryReceivesCidPeerAndRollsBackRejectedPacket)
{
    Net::io_context Io;
    auto Tls = std::make_shared<Net::ssl::context>(Net::ssl::context::tls_server);
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const std::array<std::byte, 4> Cid{std::byte{9}, std::byte{10}, std::byte{11}, std::byte{12}};
    std::size_t FactoryCalls = 0;
    std::size_t ClosedCalls = 0;
    std::vector<std::byte> FactoryCid;
    Udp::endpoint FactoryPeer;
    std::shared_ptr<Prism::Quic::Server> CreatedServer;
    Registry Owners(MakeRegistryOptions());

    /** @brief 借用测试状态，记录预绑定工厂的 CID、对端和创建结果。 */
    struct PreboundRecorder final
    {
        /** @brief 借用的事件循环，须覆盖工厂及服务端使用。 */
        Net::io_context& Io;
        /** @brief 共享持有的测试 TLS 上下文。 */
        std::shared_ptr<Net::ssl::context> Tls;
        /** @brief 借用的工厂调用次数。 */
        std::size_t& FactoryCalls;
        /** @brief 借用的输出位置，接收请求 CID。 */
        std::vector<std::byte>& FactoryCid;
        /** @brief 借用的输出位置，接收请求对端。 */
        Udp::endpoint& FactoryPeer;
        /** @brief 借用的关闭回调计数器。 */
        std::size_t& ClosedCalls;
        /** @brief 借用的输出位置，接收创建的服务端。 */
        std::shared_ptr<Prism::Quic::Server>& CreatedServer;

        /**
         * @brief 记录接纳输入，创建服务端并请求关闭。
         * @param Request 按值接收的 QUIC 接纳请求。
         * @return 运行事件循环后返回创建的服务端共享句柄。
         */
        auto Create(const Prism::Contract::QuicAcceptRequest Request)
            -> std::shared_ptr<Prism::Quic::Server>
        {
            ++FactoryCalls;
            FactoryCid = Request.ConnectionId;
            FactoryPeer = Request.Peer;
            CreatedServer = MakeServer(Io, Tls, &ClosedCalls);
            CreatedServer->Close();
            Io.run();
            return CreatedServer;
        }
    } Recorder{Io, Tls, FactoryCalls, FactoryCid, FactoryPeer, ClosedCalls, CreatedServer};

    const auto Ingress =
        Prism::Testing::Quic::MakeIngress(MakeFactory([&Recorder](Prism::Contract::QuicAcceptRequest Request)
            { return Recorder.Create(std::move(Request)); }));

    EXPECT_EQ(Owners.Handle(MakePacket(Cid, Peer), Ingress),
        Prism::Boundary::QuicAdmissionDisposition::Rejected);
    EXPECT_EQ(FactoryCalls, 1U);
    EXPECT_EQ(FactoryCid, (std::vector<std::byte>(Cid.begin(), Cid.end())));
    EXPECT_EQ(FactoryPeer, Peer);
    EXPECT_EQ(Owners.Size(), 0U);
    ASSERT_TRUE(CreatedServer);
    Io.run();
    EXPECT_TRUE(CreatedServer->Health().Closed);
    EXPECT_EQ(ClosedCalls, 1U);
}

TEST(QuicConnectionRegistry, RemovesServerWhenFirstPacketIsRejected)
{
    Net::io_context Io;
    auto Tls = std::make_shared<Net::ssl::context>(Net::ssl::context::tls_server);
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const std::array<std::byte, 4> Cid{std::byte{9}, std::byte{10}, std::byte{11}, std::byte{12}};
    std::size_t ClosedCalls = 0;
    std::shared_ptr<Prism::Quic::Server> CreatedServer;
    Registry Owners(MakeRegistryOptions());
    const auto Ingress = Prism::Testing::Quic::MakeIngress(MakeFactory(
        [&Io, &Tls, &ClosedCalls, &CreatedServer](
            Prism::Contract::QuicAcceptRequest) -> std::shared_ptr<Prism::Quic::Server>
        {
            CreatedServer = MakeServer(Io, Tls, &ClosedCalls);
            CreatedServer->Close();
            Io.run();
            return CreatedServer;
        }));

    EXPECT_EQ(Owners.Handle(MakePacket(Cid, Peer), Ingress),
        Prism::Boundary::QuicAdmissionDisposition::Rejected);
    EXPECT_EQ(Owners.Size(), 0U);
    ASSERT_TRUE(CreatedServer);
    Io.run();
    EXPECT_TRUE(CreatedServer->Health().Closed);
    EXPECT_EQ(ClosedCalls, 1U);
}

TEST(QuicConnectionRegistry, KeepsRegisteredCidOwnersIndependent)
{
    Net::io_context Io;
    Registry Owners(MakeRegistryOptions());
    const auto FirstPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const auto SecondPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4434);
    const std::array<std::byte, 4> FirstCid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    const std::array<std::byte, 4> SecondCid{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};

    ASSERT_TRUE(Owners.Register(
        {Registry::Cid(FirstCid.begin(), FirstCid.end()), MakeLease(MakeServer(Io)), FirstPeer}));
    ASSERT_TRUE(Owners.Register(
        {Registry::Cid(SecondCid.begin(), SecondCid.end()), MakeLease(MakeServer(Io)), SecondPeer}));
    ASSERT_EQ(Owners.Size(), 2U);
    EXPECT_TRUE(Owners.Remove(FirstCid));
    EXPECT_EQ(Owners.Size(), 1U);
    EXPECT_TRUE(Owners.Remove(SecondCid));
    EXPECT_EQ(Owners.Size(), 0U);
    ASSERT_TRUE(Owners.Close());
}

TEST(QuicConnectionRegistry, RemoveKeepsBudgetUntilPhysicalOwnerReceipt)
{
    auto Budget = MakeBudget(2U);
    Registry::Options Options;
    Options.AdmissionBudget = Budget;
    Registry Owners(std::move(Options));
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const std::array<std::byte, 4> ConnectionId{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    auto Owner = std::make_shared<RetryCloseOwner>(std::vector<Prism::Fault::Failure>{});
    auto Lease = std::make_shared<Prism::Contract::QuicConnectionLease>(Owner);

    ASSERT_TRUE(Owners.Register({Registry::Cid(ConnectionId.begin(), ConnectionId.end()), Lease, Peer}));
    ASSERT_TRUE(Owner->RequestClose());
    ASSERT_TRUE(Owners.Remove(ConnectionId));
    EXPECT_EQ(Owners.Size(), 0U);
    EXPECT_EQ(Budget->ActiveConnections(), 1U);

    ASSERT_TRUE(Owners.Close());
    EXPECT_FALSE(Owners.IsRetired());
    EXPECT_EQ(Budget->ActiveConnections(), 1U);
    ASSERT_TRUE(Owners.OnOwnerClosed(ConnectionId));
    EXPECT_TRUE(Owners.IsRetired());
    EXPECT_EQ(Budget->ActiveConnections(), 0U);
}

TEST(QuicConnectionRegistry, RegisteredAliasesShareOwnerUntilFinalCidIsRemoved)
{
    Net::io_context Io;
    auto Tls = std::make_shared<Net::ssl::context>(Net::ssl::context::tls_server);
    Registry Owners(MakeRegistryOptions());
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const auto OtherPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4434);
    const std::array<std::byte, 4> FirstCid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    const std::array<std::byte, 4> AliasCid{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
    const std::array<std::byte, 4> SecondAliasCid{std::byte{9}, std::byte{10}, std::byte{11}, std::byte{12}};
    const std::array<std::byte, 4> ConflictingPeerCid{std::byte{13}, std::byte{14}, std::byte{15},
        std::byte{16}};
    std::size_t ClosedCalls = 0;
    const auto Server = MakeServer(Io, Tls, &ClosedCalls);
    ASSERT_TRUE(Owners.Register({Registry::Cid(FirstCid.begin(), FirstCid.end()), MakeLease(Server), Peer}));
    ASSERT_TRUE(Owners.Register({Registry::Cid(AliasCid.begin(), AliasCid.end()), MakeLease(Server), Peer}));
    EXPECT_EQ(Owners.ActiveConnectionCount(), 1U);
    EXPECT_EQ(Owners.Size(), 2U);
    EXPECT_FALSE(Owners.Register(
        {Registry::Cid(ConflictingPeerCid.begin(), ConflictingPeerCid.end()), MakeLease(Server), OtherPeer}));
    EXPECT_EQ(Owners.Size(), 2U);
    EXPECT_EQ(Owners.ActiveConnectionCount(), 1U);
    EXPECT_TRUE(Owners.Remove(AliasCid));
    EXPECT_EQ(Owners.ActiveConnectionCount(), 1U);
    EXPECT_EQ(Owners.Size(), 1U);
    EXPECT_FALSE(Server->Health().Closed);
    EXPECT_EQ(ClosedCalls, 0U);

    EXPECT_TRUE(Owners.Register(
        {Registry::Cid(SecondAliasCid.begin(), SecondAliasCid.end()), MakeLease(Server), Peer}));
    EXPECT_EQ(Owners.Size(), 2U);

    ASSERT_TRUE(Owners.Close());
    Io.run();
    EXPECT_TRUE(Server->Health().Closed);
    EXPECT_EQ(ClosedCalls, 1U);
    EXPECT_EQ(Owners.Size(), 0U);
}

TEST(QuicConnectionRegistry, SharedBudgetUses4096ProductionOwnerLimit)
{
    const Prism::Boundary::QuicBudget Budget;
    const auto Limits = Budget.Limits();
    EXPECT_EQ(Limits.MaxConnections, 4096U);
}

TEST(QuicConnectionRegistry, KnownRouteRejectsInitialAndKeepsExactAndNonInitialFallback)
{
    auto Owners = std::make_shared<Registry>(MakeRegistryOptions());
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const std::array<std::byte, 4> PrimaryCid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    const std::array<std::byte, 4> AliasCid{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
    const auto Owner = std::make_shared<BudgetAdmissionOwner>(std::vector<Prism::Fault::Failure>{},
        std::function<void()>{}, Prism::Contract::QuicConnectionGenerationLease{});
    auto Lease = std::make_shared<Prism::Contract::QuicConnectionLease>(Owner);
    ASSERT_TRUE(Owners->Register({Registry::Cid(PrimaryCid.begin(), PrimaryCid.end()), Lease, Peer}));
    EXPECT_EQ(Owners->TryHandleKnown(MakeUnknownQuicPacket(PrimaryCid, Peer)), BoundaryDisposition::Accepted);
    auto Conflict = MakeUnknownQuicPacket(AliasCid, Peer);
    std::size_t DatagramFallbackCalls = 0;
    std::size_t AdmissionCalls = 0;
    Prism::Boundary::DatagramDispatch Dispatcher(
        {nullptr, [&DatagramFallbackCalls](BoundaryPacket) { ++DatagramFallbackCalls; },
            [&AdmissionCalls](const BoundaryPacketView&,
                const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>&)
            {
                ++AdmissionCalls;
                return BoundaryDisposition::Accepted;
            },
            {}, [Owners](const BoundaryPacketView& Packet) { return Owners->TryHandleKnown(Packet); }});
    Dispatcher.Dispatch(Conflict, {});
    EXPECT_EQ(DatagramFallbackCalls, 0U);
    EXPECT_EQ(AdmissionCalls, 0U);
    EXPECT_EQ(Owners->Handle(Conflict, Prism::Testing::Quic::MakeIngress()), BoundaryDisposition::Rejected);
    auto EmptyCidInitial = Conflict;
    EmptyCidInitial.Classification.ConnectionIdBytes.clear();
    EXPECT_EQ(Owners->TryHandleKnown(EmptyCidInitial), BoundaryDisposition::Rejected);
    auto NonInitial = Conflict;
    NonInitial.Payload.front() = std::byte{0x40};
    EXPECT_EQ(Owners->TryHandleKnown(NonInitial), BoundaryDisposition::Accepted);
    EXPECT_EQ(Owners->Size(), 1U);
    EXPECT_EQ(Owner->Attempts(), 0U);
    EXPECT_FALSE(Owner->State().Closed);
    ASSERT_TRUE(Owners->Close());
    EXPECT_FALSE(Owners->IsRetired());
    EXPECT_TRUE(Owners->OnOwnerClosed(PrimaryCid));
    EXPECT_TRUE(Owners->IsRetired());
}

TEST(QuicConnectionRegistry, PeerDispatchSurvivesCidRehashAndAliasRemoval)
{
    Registry Owners(MakeRegistryOptions());
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const std::array<std::byte, 4> FirstCid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    const std::array<std::byte, 4> AliasCid{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
    const auto Owner = std::make_shared<RetryCloseOwner>(std::vector<Prism::Fault::Failure>{});
    auto Lease = std::make_shared<Prism::Contract::QuicConnectionLease>(Owner);
    ASSERT_TRUE(Owners.Register({Registry::Cid(FirstCid.begin(), FirstCid.end()), Lease, Peer}));
    ASSERT_TRUE(Owners.Register({Registry::Cid(AliasCid.begin(), AliasCid.end()), Lease, Peer}));
    for (std::size_t Index = 0; Index < 128U; ++Index)
    {
        auto Other = std::make_shared<RetryCloseOwner>(std::vector<Prism::Fault::Failure>{});
        auto OtherLease = std::make_shared<Prism::Contract::QuicConnectionLease>(Other);
        const Registry::Cid Cid{std::byte{0xff}, std::byte{static_cast<unsigned char>(Index)}};
        const auto OtherPeer =
            Udp::endpoint(Net::ip::address_v4::loopback(), static_cast<unsigned short>(5000U + Index));
        ASSERT_TRUE(Owners.Register({Cid, OtherLease, OtherPeer}));
    }
    auto Packet = MakePacket(FirstCid, Peer);
    Packet.Classification.ConnectionIdBytes.clear();
    EXPECT_EQ(Owners.Handle(Packet, {}), Prism::Boundary::QuicAdmissionDisposition::Rejected);
    ASSERT_TRUE(Owners.Remove(FirstCid));
    EXPECT_EQ(Owners.Handle(Packet, {}), Prism::Boundary::QuicAdmissionDisposition::Rejected);
    ASSERT_TRUE(Owners.Remove(AliasCid));
    EXPECT_EQ(Owners.Handle(Packet, {}), Prism::Boundary::QuicAdmissionDisposition::NotHandled);
    ASSERT_TRUE(Owners.Close());
}

TEST(QuicConnectionRegistry, PeerDispatchSkipsClosedOwnerAwaitingRetirement)
{
    Registry Owners(MakeRegistryOptions());
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const std::array<std::byte, 4> OldCid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    const std::array<std::byte, 4> NewCid{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
    const auto OldOwner = std::make_shared<RetryCloseOwner>(std::vector<Prism::Fault::Failure>{});
    auto OldLease = std::make_shared<Prism::Contract::QuicConnectionLease>(OldOwner);
    ASSERT_TRUE(Owners.Register({Registry::Cid(OldCid.begin(), OldCid.end()), OldLease, Peer}));
    ASSERT_TRUE(OldOwner->RequestClose());

    const auto Factory = std::make_shared<BudgetAdmissionFactory>(std::vector<Prism::Fault::Failure>{});
    const auto Ingress = Prism::Testing::Quic::MakeIngress(Factory);
    auto Packet = MakePacket(NewCid, Peer);
    Packet.Payload.front() = std::byte{0xc0};
    ASSERT_EQ(Owners.Handle(Packet, Ingress), Prism::Boundary::QuicAdmissionDisposition::Accepted);
    ASSERT_EQ(Owners.Size(), 3U);
    Packet.Payload.front() = std::byte{0x40};
    Packet.Classification.ConnectionIdBytes.clear();
    EXPECT_EQ(Owners.Handle(Packet, Ingress), Prism::Boundary::QuicAdmissionDisposition::Accepted);
    ASSERT_TRUE(Owners.Close());
}

TEST(QuicConnectionRegistry, ServerCloseCallbackRemovesOwnerAndAliasesWithoutAnotherPacket)
{
    Net::io_context Io;
    auto Tls = std::make_shared<Net::ssl::context>(Net::ssl::context::tls_server);
    auto Owners = std::make_shared<Registry>(MakeRegistryOptions());
    auto OwnerSlot = std::make_shared<std::weak_ptr<Registry>>(Owners);
    const auto Peer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const std::array<std::byte, 4> PrimaryCid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    const std::array<std::byte, 4> AliasCid{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
    std::size_t OwnerCloseCalls = 0;

    Prism::Quic::ServerOptions Options;
    Options.Executor = Io.get_executor();
    Options.Socket = std::make_shared<Udp::socket>(Io, Udp::v4());
    Options.Sender = MakeSender(Options.Socket);
    Options.TlsContext = Tls;
    Options.ExternalReceive = true;
    Options.OnClosed = [OwnerSlot, PrimaryCid, &Io, &OwnerCloseCalls]
    {
        ++OwnerCloseCalls;
        Net::post(Io, [OwnerSlot, PrimaryCid] { RemoveClosedOwner(OwnerSlot, PrimaryCid); });
    };
    const auto Server = std::make_shared<Prism::Quic::Server>(std::move(Options));
    ASSERT_TRUE(
        Owners->Register({Registry::Cid(PrimaryCid.begin(), PrimaryCid.end()), MakeLease(Server), Peer}));
    ASSERT_TRUE(Owners->Register({Registry::Cid(AliasCid.begin(), AliasCid.end()), MakeLease(Server), Peer}));
    ASSERT_EQ(Owners->Size(), 2U);

    Server->Close();
    Io.run();

    EXPECT_TRUE(Server->Health().Closed);
    EXPECT_EQ(OwnerCloseCalls, 1U);
    EXPECT_EQ(Owners->Size(), 0U);
}

TEST(QuicConnectionRegistry, RetainsExactRejectedReceiptAndRetriesWithoutBlockingOtherOwners)
{
    Registry Owners(MakeRegistryOptions());
    const auto FirstPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const auto SecondPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4434);
    const std::array<std::byte, 4> FirstCid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    const std::array<std::byte, 4> SecondCid{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};
    const Prism::Fault::Failure OriginalFailure{Prism::Fault::Code::Blocked,
        std::make_error_code(std::errc::operation_not_permitted)};
    const Prism::Fault::Failure LaterFailure{Prism::Fault::Code::IoError,
        std::make_error_code(std::errc::io_error)};
    auto RejectedOwner =
        std::make_shared<RetryCloseOwner>(std::vector<Prism::Fault::Failure>{OriginalFailure, LaterFailure});
    auto RejectedLease = std::make_shared<Prism::Contract::QuicConnectionLease>(RejectedOwner);
    auto IndependentOwner = std::make_shared<RetryCloseOwner>(std::vector<Prism::Fault::Failure>{});
    auto IndependentLease = std::make_shared<Prism::Contract::QuicConnectionLease>(IndependentOwner);
    ASSERT_TRUE(Owners.Register({Registry::Cid(FirstCid.begin(), FirstCid.end()), RejectedLease, FirstPeer}));
    ASSERT_TRUE(
        Owners.Register({Registry::Cid(SecondCid.begin(), SecondCid.end()), IndependentLease, SecondPeer}));

    const auto FirstDrain = Owners.Drain();
    ASSERT_FALSE(FirstDrain);
    EXPECT_EQ(FirstDrain.error().Code, OriginalFailure.Code);
    EXPECT_EQ(FirstDrain.error().Native, OriginalFailure.Native);
    EXPECT_FALSE(RejectedOwner->State().Closed);
    EXPECT_EQ(Owners.Size(), 1U);
    EXPECT_EQ(RejectedOwner->Attempts(), 1U);
    EXPECT_EQ(IndependentOwner->Attempts(), 1U);

    const auto RetryDrain = Owners.Close();
    ASSERT_FALSE(RetryDrain);
    EXPECT_EQ(RetryDrain.error().Code, OriginalFailure.Code);
    EXPECT_EQ(RetryDrain.error().Native, OriginalFailure.Native);
    EXPECT_FALSE(RejectedOwner->State().Closed);
    EXPECT_EQ(Owners.Size(), 1U);
    EXPECT_EQ(RejectedOwner->Attempts(), 2U);

    ASSERT_TRUE(Owners.Close());
    EXPECT_TRUE(RejectedOwner->State().Closed);
    EXPECT_EQ(Owners.Size(), 0U);
    EXPECT_EQ(RejectedOwner->Attempts(), 3U);
}

TEST(QuicConnectionRegistry, SharedBudgetRejectsBeforeFactoryAndReturnsAfterRetryDrain)
{
    Net::io_context Io;
    const auto Budget = MakeBudget(1U);
    auto Gateway =
        std::make_shared<Prism::Boundary::QuicGateway>(Prism::Boundary::QuicPacketGatewayOptions{Budget});
    const auto FirstFailure = Prism::Fault::Failure{Prism::Fault::Code::Blocked,
        std::make_error_code(std::errc::operation_not_permitted)};
    const auto SecondFailure =
        Prism::Fault::Failure{Prism::Fault::Code::IoError, std::make_error_code(std::errc::io_error)};
    const auto Factory = std::make_shared<BudgetAdmissionFactory>(
        std::vector<Prism::Fault::Failure>{FirstFailure, SecondFailure});
    Registry::Options Options;
    Options.AdmissionBudget = Budget;
    auto Owners = std::make_shared<Registry>(std::move(Options));
    const auto Ingress = Prism::Testing::Quic::MakeIngress(Factory);
    const auto Selection = Prism::Testing::Quic::MakeSelection(Ingress);
    std::size_t FallbackCalls = 0;
    Prism::Boundary::DatagramDispatch Dispatcher(
        {Gateway, [&FallbackCalls](BoundaryPacket) { ++FallbackCalls; },
            [Owners](const BoundaryPacketView& Packet,
                const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>& Snapshot)
            { return Owners->Handle(Packet, Snapshot); }});
    const auto FirstPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4433);
    const auto SecondPeer = Udp::endpoint(Net::ip::address_v4::loopback(), 4434);
    const std::array<std::byte, 4> FirstCid{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    const std::array<std::byte, 4> SecondCid{std::byte{5}, std::byte{6}, std::byte{7}, std::byte{8}};

    Dispatcher.Dispatch(MakeUnknownQuicPacket(FirstCid, FirstPeer), Selection);
    Dispatcher.Dispatch(MakeUnknownQuicPacket(FirstCid, FirstPeer), Selection);
    Dispatcher.Dispatch(MakeUnknownQuicPacket(FirstCid, FirstPeer), Selection);
    for (std::size_t Index = 3U; Index < 65537U; ++Index)
        Dispatcher.Dispatch(MakeUnknownQuicPacket(FirstCid, FirstPeer), Selection);
    EXPECT_EQ(Factory->Calls(), 1U);
    EXPECT_EQ(Owners->Size(), 2U);
    EXPECT_EQ(Owners->ActiveConnectionCount(), 1U);
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 1U);
    EXPECT_EQ(Budget->AcceptedPackets(), 65537U);
    EXPECT_EQ(Gateway->Health().Connections, 1U);
    EXPECT_EQ(Gateway->Health().Packets, 65537U);
    EXPECT_EQ(FallbackCalls, 0U);

    Dispatcher.Dispatch(MakeUnknownQuicPacket(SecondCid, SecondPeer), Selection);
    EXPECT_EQ(Factory->Calls(), 1U);
    EXPECT_EQ(Budget->ActiveConnections(), 1U);
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 1U);
    EXPECT_EQ(FallbackCalls, 0U);

    const auto InitialClose = Owners->Drain();
    ASSERT_FALSE(InitialClose);
    EXPECT_EQ(InitialClose.error().Native, FirstFailure.Native);
    EXPECT_EQ(Budget->ActiveConnections(), 1U);
    EXPECT_EQ(Factory->Owner()->Attempts(), 1U);

    const auto FirstRetry = Owners->Close();
    ASSERT_FALSE(FirstRetry);
    EXPECT_EQ(FirstRetry.error().Native, FirstFailure.Native);
    EXPECT_EQ(Budget->ActiveConnections(), 1U);
    EXPECT_EQ(Factory->Owner()->Attempts(), 2U);

    ASSERT_TRUE(Owners->Close());
    EXPECT_EQ(Owners->Size(), 0U);
    EXPECT_FALSE(Owners->IsRetired());
    EXPECT_EQ(Budget->ActiveConnections(), 1U);
    EXPECT_EQ(Factory->Owner()->Attempts(), 3U);

    std::optional<std::expected<void, Prism::Fault::Failure>> DrainResult;
    std::exception_ptr DrainException;
    Net::co_spawn(Io, Factory->Owner()->Drain(),
        [&DrainResult, &DrainException](std::exception_ptr Error,
            std::expected<void, Prism::Fault::Failure> Result)
        {
            DrainException = std::move(Error);
            DrainResult = std::move(Result);
        });
    Io.run();

    ASSERT_FALSE(DrainException);
    ASSERT_TRUE(DrainResult);
    ASSERT_TRUE(*DrainResult);
    EXPECT_EQ(Budget->ActiveConnections(), 0U);
    EXPECT_EQ(Gateway->Health().Connections, 0U);
    EXPECT_TRUE(Owners->IsRetired());
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);
    Factory->ReleaseOwner();
    EXPECT_EQ(Ingress->UseState()->Outstanding(), 0U);

    std::size_t GatewayCalls = 0;
    ASSERT_TRUE(Gateway->RegisterConnection(SecondCid,
        [&GatewayCalls](const BoundaryPacketView&)
        {
            ++GatewayCalls;
            return true;
        }));
    const auto ReplacementFactory =
        std::make_shared<BudgetAdmissionFactory>(std::vector<Prism::Fault::Failure>{});
    auto ReplacementOptions = MakeRegistryOptions();
    ReplacementOptions.AdmissionBudget = Budget;
    Registry Replacement(std::move(ReplacementOptions));
    const auto ReplacementIngress = Prism::Testing::Quic::MakeIngress(ReplacementFactory);
    const auto ReplacementSelection = Prism::Testing::Quic::MakeSelection(ReplacementIngress);
    Prism::Boundary::DatagramDispatch QuotaDispatcher(
        {Gateway, [&FallbackCalls](BoundaryPacket) { ++FallbackCalls; },
            [&Replacement](const BoundaryPacketView& Packet,
                const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>& Snapshot)
            { return Replacement.Handle(Packet, Snapshot); }});
    QuotaDispatcher.Dispatch(MakeUnknownQuicPacket(SecondCid, SecondPeer), ReplacementSelection);
    EXPECT_EQ(GatewayCalls, 0U);
    EXPECT_EQ(FallbackCalls, 0U);
    EXPECT_EQ(QuotaDispatcher.Snapshot().RejectedPackets, 1U);
    EXPECT_TRUE(Gateway->OnConnectionClosed(SecondCid));
    EXPECT_EQ(Budget->ActiveConnections(), 0U);

    EXPECT_EQ(Replacement.Handle(MakePacket(SecondCid, SecondPeer), ReplacementIngress),
        Prism::Boundary::QuicAdmissionDisposition::Accepted);
    EXPECT_EQ(ReplacementFactory->Calls(), 1U);
    EXPECT_EQ(Budget->ActiveConnections(), 1U);
}
