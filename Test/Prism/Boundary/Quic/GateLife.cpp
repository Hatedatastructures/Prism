/**
 * @file GateLife.cpp
 * @brief QUIC 网关分阶段就绪与有界数据包接纳测试。
 */

#include <Prism/Boundary/Quic/QuicGate.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <utility>

namespace
{

    using Cid = std::array<std::byte, 4>;

    /**
     * @brief 构造带连接容量预算的网关选项。
     * @param MaxConnections 预算允许的最大活动连接数。
     * @return 持有新预算的网关选项。
     */
    [[nodiscard]] auto MakeGatewayOptions(const std::size_t MaxConnections = 4096U)
        -> Prism::Boundary::QuicPacketGatewayOptions
    {
        auto Budget = std::make_shared<Prism::Boundary::QuicBudget>(
            Prism::Boundary::QuicAdmissionBudgetLimits{MaxConnections});
        return Prism::Boundary::QuicPacketGatewayOptions{.AdmissionBudget = std::move(Budget)};
    }

    /**
     * @brief 构造固定前三字节的测试 CID。
     * @param Last 测试 CID 的最后一个字节。
     * @return 长度为四字节的连接标识。
     */
    [[nodiscard]] auto MakeCid(const std::uint8_t Last)
        -> Cid
    {
        return {std::byte{0x01}, std::byte{0x02}, std::byte{0x03}, std::byte{Last}};
    }

    /**
     * @brief 为测试数据包设置 QUIC 分类及连接标识。
     * @param[in,out] Packet 要更新分类信息的数据包。
     * @param Value 同步借用的测试 CID。
     * @param Route 要写入的分类路由。
     */
    auto SetCid(Prism::Boundary::BoundaryPacket& Packet, const Cid& Value,
                const Prism::Boundary::DatagramRoute Route)
        -> void
    {
        Packet.Classification.Kind = Prism::Boundary::DatagramKind::Quic;
        Packet.Classification.Route = Route;
        (void)Packet.Classification.ConnectionIdBytes.assign(Value.begin(), Value.end());
    }

    TEST(QuicPacketGatewayLifecycle, SocketAndReceiveReadyDoNotImplyProtocolHealth)
    {
        Prism::Boundary::QuicGate Gateway(MakeGatewayOptions());

        Gateway.MarkSocketReady();
        Gateway.MarkReceiveLoopReady();

        const auto Health = Gateway.Health();
        EXPECT_TRUE(Health.SocketReady);
        EXPECT_TRUE(Health.ReceiveLoopReady);
        EXPECT_FALSE(Health.Healthy());
    }

    TEST(QuicPacketGatewayLifecycle, PacketCounterDoesNotImplyProtocolHealth)
    {
        std::size_t CallbackCount = 0;
        auto Options = MakeGatewayOptions(4U);
        Options.OnPacket = [&CallbackCount](const Prism::Boundary::BoundaryPacketView&) { ++CallbackCount; };
        Prism::Boundary::QuicGate Gateway(std::move(Options));
        Gateway.MarkSocketReady();
        Gateway.MarkReceiveLoopReady();
        const auto RegisteredCid = MakeCid(7);
        ASSERT_TRUE(Gateway.RegisterConnection(
            std::span<const std::byte>(RegisteredCid),
            [&RegisteredCid](const Prism::Boundary::BoundaryPacketView& Packet)
            {
                return Packet.Payload.size() == 8U &&
                    Packet.Classification.ConnectionIdBytes.size() == RegisteredCid.size() &&
                    std::equal(RegisteredCid.begin(), RegisteredCid.end(),
                               Packet.Classification.ConnectionIdBytes.begin());
            }));

        Prism::Boundary::BoundaryPacket Packet;
        Packet.Payload.resize(8);
        SetCid(Packet, RegisteredCid, Prism::Boundary::DatagramRoute::RegisteredCid);

        ASSERT_TRUE(Gateway.Handle(Packet));
        EXPECT_EQ(CallbackCount, 1U);
        EXPECT_EQ(Gateway.Health().Packets, 1U);
        EXPECT_FALSE(Gateway.Health().Healthy());
    }

    TEST(QuicPacketGatewayLifecycle, UnknownCidDoesNotCreateConnectionOrConsumeCapacity)
    {
        Prism::Boundary::QuicGate Gateway(MakeGatewayOptions(1U));
        const auto UnknownCid = MakeCid(9);

        Prism::Boundary::BoundaryPacket UnknownPacket;
        UnknownPacket.Payload = {std::byte{0xee}};
        SetCid(UnknownPacket, UnknownCid, Prism::Boundary::DatagramRoute::UnknownCid);

        EXPECT_FALSE(Gateway.Handle(UnknownPacket));
        EXPECT_EQ(Gateway.ConnectionCount(), 0U);
        EXPECT_FALSE(Gateway.Health().BoundedFailure);
        EXPECT_EQ(std::to_integer<std::uint8_t>(UnknownPacket.Payload.front()), 0xeeU);
        EXPECT_EQ(UnknownPacket.Classification.Route, Prism::Boundary::DatagramRoute::UnknownCid);
        EXPECT_EQ(UnknownPacket.Classification.ConnectionIdBytes.size(), UnknownCid.size());
        EXPECT_TRUE(std::equal(UnknownCid.begin(), UnknownCid.end(),
                               UnknownPacket.Classification.ConnectionIdBytes.begin()));

        ASSERT_TRUE(Gateway.RegisterConnection(
            std::span<const std::byte>(UnknownCid),
            [&UnknownCid](const Prism::Boundary::BoundaryPacketView& Packet)
            {
                return Packet.Classification.ConnectionIdBytes.size() == UnknownCid.size() &&
                    std::equal(UnknownCid.begin(), UnknownCid.end(),
                               Packet.Classification.ConnectionIdBytes.begin());
            }));
        EXPECT_EQ(Gateway.ConnectionCount(), 1U);

        Prism::Boundary::BoundaryPacket RegisteredPacket;
        SetCid(RegisteredPacket, UnknownCid, Prism::Boundary::DatagramRoute::RegisteredCid);
        EXPECT_TRUE(Gateway.Handle(RegisteredPacket));
    }

    TEST(QuicPacketGatewayLifecycle, ProtocolReadyRequiresHandshakeReady)
    {
        Prism::Boundary::QuicGate Gateway(MakeGatewayOptions());
        Gateway.MarkSocketReady();
        Gateway.MarkReceiveLoopReady();

        Gateway.MarkProtocolReady();
        EXPECT_FALSE(Gateway.Health().ProtocolReady);
        EXPECT_FALSE(Gateway.Health().Healthy());

        Gateway.MarkHandshakeReady();
        EXPECT_TRUE(Gateway.Health().HandshakeReady);
        EXPECT_FALSE(Gateway.Health().ProtocolReady);
        EXPECT_FALSE(Gateway.Health().Healthy());

        Gateway.MarkProtocolReady();
        EXPECT_TRUE(Gateway.Health().ProtocolReady);
        EXPECT_TRUE(Gateway.Health().Healthy());
    }

    TEST(QuicPacketGatewayLifecycle, ExplicitDirectRegistrationRoutesToHandler)
    {
        Prism::Boundary::QuicGate Gateway(MakeGatewayOptions());
        std::size_t Handled = 0;
        const auto RegisteredCid = MakeCid(41);
        ASSERT_TRUE(Gateway.RegisterConnection(std::span<const std::byte>(RegisteredCid),
                                               [&Handled](const Prism::Boundary::BoundaryPacketView& Packet)
                                               {
                                                   ++Handled;
                                                   return !Packet.Classification.ConnectionIdBytes.empty();
                                               }));

        Prism::Boundary::BoundaryPacket Packet;
        SetCid(Packet, RegisteredCid, Prism::Boundary::DatagramRoute::RegisteredCid);
        EXPECT_TRUE(Gateway.Handle(Packet));
        EXPECT_EQ(Handled, 1U);

        EXPECT_TRUE(Gateway.OnConnectionClosed(std::span<const std::byte>(RegisteredCid)));
        EXPECT_FALSE(Gateway.OnConnectionClosed(std::span<const std::byte>(RegisteredCid)));
    }

    TEST(QuicPacketGatewayLifecycle, CloseReleasesDirectRegistrationProbe)
    {
        auto Budget = std::make_shared<Prism::Boundary::QuicBudget>(
            Prism::Boundary::QuicAdmissionBudgetLimits{1U});
        Prism::Boundary::QuicGate Gateway(
            Prism::Boundary::QuicPacketGatewayOptions{.AdmissionBudget = Budget});
        const auto Cid = MakeCid(43);
        ASSERT_TRUE(
            Gateway.RegisterConnection(Cid, [](const Prism::Boundary::BoundaryPacketView&) { return true; }));
        EXPECT_EQ(Budget->ActiveConnections(), 1U);

        Gateway.Close();

        EXPECT_EQ(Budget->ActiveConnections(), 0U);
        EXPECT_EQ(Gateway.ConnectionCount(), 0U);
    }

} // namespace
