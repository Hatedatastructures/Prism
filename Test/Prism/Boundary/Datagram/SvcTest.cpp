/**
 * @file SvcTest.cpp
 * @brief 验证数据报分类、QUIC 网关和监听器停止行为。
 */

#include <boost/asio/this_coro.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <memory>
#include <span>
#include <utility>

#include <Prism/Boundary/Contract/DgramDisp.hpp>
#include <Prism/Boundary/Datagram/Classifier.hpp>
#include <Prism/Boundary/Datagram/Listener.hpp>
#include <Prism/Boundary/Quic/QuicGate.hpp>
#include <Prism/Protocols/Quic/Native.hpp>
#include <TestSupport/Fixtures/RunHelp.hpp>

namespace
{
    namespace Net = boost::asio;
    using Prism::Testing::RunCoro;

    /**
     * @brief 创建带独立连接容量预算的网关选项。
     * @param MaxConnections 预算允许的最大连接数。
     * @return 持有新建准入预算的网关选项。
     */
    [[nodiscard]] auto MakeGatewayOptions(const std::size_t MaxConnections = 4096U)
        -> Prism::Boundary::QuicPacketGatewayOptions
    {
        auto Budget = std::make_shared<Prism::Boundary::QuicBudget>(
            Prism::Boundary::QuicAdmissionBudgetLimits{MaxConnections});
        return Prism::Boundary::QuicPacketGatewayOptions{.AdmissionBudget = std::move(Budget)};
    }

    /** @brief 保存监听停止场景的启动、排空和超时观察结果。 */
    struct DatagramStopResult final
    {
        /** @brief 监听器启动结果。 */
        Prism::Boundary::DatagramStartResult Start;
        /** @brief 排空先完成时记录其完成标记。 */
        bool DrainCompleted{false};
        /** @brief 20 毫秒看门狗先完成时为真。 */
        bool WatchdogWon{false};
    };

    /**
     * @brief 启动监听器，请求停止后比较排空与定时器。
     * @param Listener 协程持有的监听器。
     * @param Result 协程写入的启动和竞速结果。
     * @return 等待启动失败或排空、20 毫秒定时器之一完成。
     */
    auto StopAndDrain(std::shared_ptr<Prism::Boundary::DatagramListener> Listener,
                      std::shared_ptr<DatagramStopResult> Result)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto Demux = std::make_shared<Prism::Boundary::DatagramClassifier>();
        Result->Start = co_await Listener->Start(Prism::Boundary::DatagramListener::StartRequest{
            Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0),
            Demux,
            [](const Prism::Boundary::BoundaryPacketView&) {},
            {}});
        if (!Result->Start.Succeeded())
        {
            co_return;
        }

        Listener->Stop(Prism::Boundary::DatagramListener::StopRequest{false});
        Net::steady_timer Watchdog(Executor);
        Watchdog.expires_after(std::chrono::milliseconds(20));
        const auto Race = co_await Net::experimental::awaitable_operators::operator||(
            Listener->Drain(), Watchdog.async_wait(Net::use_awaitable));
        if (Race.index() == 0U)
        {
            Result->DrainCompleted = std::get<0>(Race).Completed;
        }
        else
        {
            Result->WatchdogWon = true;
        }
    }
} // namespace

TEST(DatagramClassifier, KeepsRegisteredDestinationCidAffinityAcrossHeaderForms)
{
    Prism::Boundary::DatagramClassifier Demux;
    const std::array<std::byte, 13> LongHeader{
        std::byte{0xc0}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x01},
        std::byte{0x04}, std::byte{0x01}, std::byte{0x02}, std::byte{0x03}, std::byte{0x04},
        std::byte{0x00}, std::byte{0x00}, std::byte{0x00}};
    const auto LongClassification = Demux.Classify(LongHeader);
    ASSERT_EQ(LongClassification.ConnectionIdBytes.size(), 4U);
    ASSERT_EQ(Demux.TryRegisterQuicCid(LongClassification.ConnectionIdBytes),
              Prism::Boundary::QuicCidRegistration::Inserted);
    EXPECT_EQ(Demux.TryRegisterQuicCid(LongClassification.ConnectionIdBytes),
              Prism::Boundary::QuicCidRegistration::AlreadyRegistered);
    EXPECT_EQ(Demux.TryRegisterQuicCid(std::span<const std::byte>{}),
              Prism::Boundary::QuicCidRegistration::Invalid);
    EXPECT_EQ(Demux.QuicCidCount(), 1U);

    const std::array<std::byte, 6> ShortHeader{std::byte{0x41}, std::byte{0x01}, std::byte{0x02},
                                               std::byte{0x03}, std::byte{0x04}, std::byte{0xaa}};
    const auto ShortClassification = Demux.Classify(ShortHeader);

    EXPECT_EQ(ShortClassification.Kind, Prism::Boundary::DatagramKind::Quic);
    EXPECT_EQ(ShortClassification.ConnectionId, LongClassification.ConnectionId);
}

TEST(DatagramClassifier, ExposesUnknownRegisteredAndMalformedQuicBoundaries)
{
    Prism::Boundary::DatagramClassifier Demux;
    const auto Empty = Demux.Classify(std::span<const std::byte>{});
    EXPECT_EQ(Empty.Kind, Prism::Boundary::DatagramKind::Invalid);
    EXPECT_EQ(Empty.Route, Prism::Boundary::DatagramRoute::Malformed);
    EXPECT_EQ(Empty.Error, Prism::Boundary::QuicHeaderError::Empty);

    const std::array<std::byte, 13> ValidLong{
        std::byte{0xc0}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x01},
        std::byte{0x04}, std::byte{0x01}, std::byte{0x02}, std::byte{0x03}, std::byte{0x04},
        std::byte{0x00}, std::byte{0x00}, std::byte{0x00}};

    const auto Unknown = Demux.Classify(ValidLong);
    EXPECT_EQ(Unknown.Kind, Prism::Boundary::DatagramKind::Quic);
    EXPECT_EQ(Unknown.Route, Prism::Boundary::DatagramRoute::UnknownCid);
    EXPECT_EQ(Unknown.Error, Prism::Boundary::QuicHeaderError::None);
    ASSERT_EQ(Unknown.ConnectionIdBytes.size(), 4U);

    ASSERT_EQ(Demux.TryRegisterQuicCid(Unknown.ConnectionIdBytes),
              Prism::Boundary::QuicCidRegistration::Inserted);
    const auto Registered = Demux.Classify(ValidLong);
    EXPECT_EQ(Registered.Route, Prism::Boundary::DatagramRoute::RegisteredCid);
    EXPECT_EQ(Registered.ConnectionIdBytes, Unknown.ConnectionIdBytes);

    auto MissingFixedBit = ValidLong;
    MissingFixedBit[0] = std::byte{0x80};
    const auto FixedBit = Demux.Classify(MissingFixedBit);
    EXPECT_EQ(FixedBit.Kind, Prism::Boundary::DatagramKind::Ordinary);
    EXPECT_EQ(FixedBit.Route, Prism::Boundary::DatagramRoute::Malformed);
    EXPECT_EQ(FixedBit.Error, Prism::Boundary::QuicHeaderError::FixedBit);

    auto UnsupportedVersion = ValidLong;
    UnsupportedVersion[4] = std::byte{0x02};
    const auto Version = Demux.Classify(UnsupportedVersion);
    EXPECT_EQ(Version.Route, Prism::Boundary::DatagramRoute::Malformed);
    EXPECT_EQ(Version.Error, Prism::Boundary::QuicHeaderError::UnsupportedVersion);

    auto ReservedBits = ValidLong;
    ReservedBits[0] = std::byte{0xcc};
    const auto Reserved = Demux.Classify(ReservedBits);
    EXPECT_EQ(Reserved.Route, Prism::Boundary::DatagramRoute::RegisteredCid);
    EXPECT_EQ(Reserved.Error, Prism::Boundary::QuicHeaderError::None);

    auto InvalidPacketType = ValidLong;
    InvalidPacketType[0] = std::byte{0xf1};
    const auto PacketType = Demux.Classify(InvalidPacketType);
    EXPECT_EQ(PacketType.Route, Prism::Boundary::DatagramRoute::RegisteredCid);
    EXPECT_EQ(PacketType.Error, Prism::Boundary::QuicHeaderError::None);

    const std::array<std::byte, 4> UnknownShort{std::byte{0x41}, std::byte{0xaa}, std::byte{0xbb},
                                                std::byte{0xcc}};
    const auto Short = Demux.Classify(UnknownShort);
    EXPECT_EQ(Short.Kind, Prism::Boundary::DatagramKind::Quic);
    EXPECT_EQ(Short.Route, Prism::Boundary::DatagramRoute::UnknownCid);
}

TEST(QuicPacketGateway, RoutesOnlyTheRegisteredExactConnectionId)
{
    Prism::Boundary::QuicGate Gateway(MakeGatewayOptions(1U));
    const std::array<std::byte, 4> RegisteredCid{std::byte{0x01}, std::byte{0x02}, std::byte{0x03},
                                                 std::byte{0x04}};
    std::size_t Handled = 0;
    ASSERT_TRUE(Gateway.RegisterConnection(std::span<const std::byte>(RegisteredCid),
                                           [&Handled](const Prism::Boundary::BoundaryPacketView&)
                                           {
                                               ++Handled;
                                               return true;
                                           }));

    Prism::Boundary::BoundaryPacket RegisteredPacket;
    RegisteredPacket.Classification.Kind = Prism::Boundary::DatagramKind::Quic;
    RegisteredPacket.Classification.Route = Prism::Boundary::DatagramRoute::RegisteredCid;
    (void)RegisteredPacket.Classification.ConnectionIdBytes.assign(RegisteredCid.begin(),
                                                                   RegisteredCid.end());
    EXPECT_TRUE(Gateway.Handle(RegisteredPacket));

    Prism::Boundary::BoundaryPacket DifferentPacket;
    DifferentPacket.Classification.Kind = Prism::Boundary::DatagramKind::Quic;
    DifferentPacket.Classification.Route = Prism::Boundary::DatagramRoute::UnknownCid;
    DifferentPacket.Classification.ConnectionIdBytes = {std::byte{0x01}, std::byte{0x02}, std::byte{0x03},
                                                        std::byte{0x05}};
    EXPECT_FALSE(Gateway.Handle(DifferentPacket));
    EXPECT_EQ(Handled, 1U);
}

TEST(QuicPacketGateway, ReadinessIsMonotonicAndDrainIsTerminal)
{
    Prism::Boundary::QuicGate Gateway(MakeGatewayOptions());

    Gateway.MarkProtocolReady();
    EXPECT_EQ(Gateway.Readiness(), Prism::Boundary::QuicReadiness::Offline);

    Gateway.MarkSocketReady();
    Gateway.MarkReceiveLoopReady();
    Gateway.MarkHandshakeReady();
    Gateway.MarkProtocolReady();
    EXPECT_EQ(Gateway.Readiness(), Prism::Boundary::QuicReadiness::Protocol);
    EXPECT_TRUE(Gateway.Health().Healthy());

    Gateway.MarkSocketReady();
    EXPECT_EQ(Gateway.Readiness(), Prism::Boundary::QuicReadiness::Protocol);

    Gateway.Drain();
    EXPECT_EQ(Gateway.Readiness(), Prism::Boundary::QuicReadiness::Draining);
    Gateway.MarkSocketReady();
    Gateway.MarkReceiveLoopReady();
    Gateway.MarkHandshakeReady();
    Gateway.MarkProtocolReady();
    EXPECT_EQ(Gateway.Readiness(), Prism::Boundary::QuicReadiness::Draining);
    EXPECT_FALSE(Gateway.Health().Healthy());

    Gateway.Close();
    EXPECT_EQ(Gateway.Readiness(), Prism::Boundary::QuicReadiness::Closed);
}

TEST(BoundaryDispatcher, FallsBackToOrdinaryHandlerWhenQuicCidUnclaimed)
{
    auto Gateway = std::make_shared<Prism::Boundary::QuicGate>(MakeGatewayOptions());
    std::size_t OrdinaryPackets = 0;
    Prism::Boundary::DgramDisp Dispatcher(Prism::Boundary::DgramDisp::Options{
        .Quic = Gateway,
        .Datagram = [&OrdinaryPackets](Prism::Boundary::BoundaryPacket) { ++OrdinaryPackets; }});
    Prism::Boundary::DatagramClassifier Demux;

    const std::array<std::byte, 6> Malformed{std::byte{0x80}, std::byte{0x00}, std::byte{0x00},
                                             std::byte{0x00}, std::byte{0x01}, std::byte{0x04}};
    Prism::Boundary::BoundaryPacket Ordinary;
    Ordinary.Classification = Demux.Classify(Malformed);
    Dispatcher.Dispatch(std::move(Ordinary), {});

    const std::array<std::byte, 13> UnknownPayload{
        std::byte{0xc0}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x01},
        std::byte{0x04}, std::byte{0x01}, std::byte{0x02}, std::byte{0x03}, std::byte{0x04},
        std::byte{0x00}, std::byte{0x00}, std::byte{0x00}};
    Prism::Boundary::BoundaryPacket Unknown;
    Unknown.Classification = Demux.Classify(UnknownPayload);
    Dispatcher.Dispatch(std::move(Unknown), {});

    const auto Snapshot = Dispatcher.Snapshot();
    EXPECT_EQ(OrdinaryPackets, 2U);
    EXPECT_EQ(Snapshot.DatagramPackets, 2U);
    EXPECT_EQ(Snapshot.QuicPackets, 0U);
    EXPECT_EQ(Snapshot.RejectedPackets, 0U);
}

TEST(DatagramListener, StopWithoutCloseStillCompletesOwnerHeldReceiveLoop)
{
    Net::io_context Io;
    auto Listener = std::make_shared<Prism::Boundary::DatagramListener>(Io.get_executor());
    auto Result = std::make_shared<DatagramStopResult>();

    RunCoro(Io, StopAndDrain(Listener, Result));

    EXPECT_TRUE(Result->Start.Succeeded());
    EXPECT_TRUE(Result->DrainCompleted);
    EXPECT_FALSE(Result->WatchdogWon);
}

TEST(NativeQuicReadiness, HandshakeDoesNotImplyProtocolReady)
{
    Prism::Quic::NativeConnectionHealth Health;
    Health.SocketReady = true;
    Health.ReceiveLoopReady = true;
    Health.HandshakeReady = true;

    EXPECT_FALSE(Health.ProtocolReady);
    EXPECT_FALSE(Health.Healthy());

    Health.ProtocolReady = true;
    EXPECT_TRUE(Health.Healthy());
}
