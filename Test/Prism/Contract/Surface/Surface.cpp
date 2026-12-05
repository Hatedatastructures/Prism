/**
 * @file Surface.cpp
 * @brief 类型化数据面及协议线格式契约测试。
 */

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include <Prism/Contract/Ingress/DataPlane.hpp>
#include <Prism/Protocols/Hysteria2/Datagram/Fragments.hpp>
#include <Prism/Protocols/Tuic/Codec.hpp>
#include <TestSupport/Prism/MockTrans.hpp>

#include <boost/asio/io_context.hpp>

/** @brief 检查 Hysteria2 数据报编码的固定字节序列。 */
TEST(Task9Contract, Hysteria2UdpGoldenVectorRemainsStable)
{
    constexpr std::string_view Target{"example.com:443"};
    const std::array<std::uint8_t, 2> Payload{0xAA, 0x55};
    const Prism::Hysteria2::Detail::ReferenceUdpBuildInput Input{
        0x01020304, 0x0506, 0, 1, Target, Payload};
    std::vector<std::uint8_t> Wire;
    ASSERT_TRUE(Prism::Hysteria2::Detail::BuildReferenceUdpFragment(Input, Wire));

    const std::vector<std::uint8_t> Expected{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x00, 0x01, 0x0F,
                                             'e',  'x',  'a',  'm',  'p',  'l',  'e',  '.',  'c',
                                             'o',  'm',  ':',  '4',  '4',  '3',  0xAA, 0x55};
    EXPECT_EQ(Wire, Expected);
}

/** @brief 检查 TUIC 数据报编码的固定字节序列。 */
TEST(Task9Contract, TuicPacketGoldenVectorRemainsStable)
{
    const Prism::Tuic::Message Packet{
        Prism::Tuic::CmdPacket,
        7,
        9,
        1,
        0,
        2,
        Prism::Tuic::Address{Prism::Tuic::AddressType::Domain, "example.com", 443},
        Prism::Tuic::DatagramPayload{'o', 'k'}};

    const std::vector<std::uint8_t> Expected{0x05, 0x02, 0x00, 0x07, 0x00, 0x09, 0x01, 0x00, 0x00,
                                             0x02, 0x00, 0x0B, 'e',  'x',  'a',  'm',  'p',  'l',
                                             'e',  '.',  'c',  'o',  'm',  0x01, 0xBB, 'o',  'k'};
    EXPECT_EQ(Prism::Tuic::Build(Packet), Expected);
}

/** @brief 检查移动接入结果后传输和目标的交接状态。 */
TEST(Task9Contract, CanonicalOutcomeMovesTheOnlyTransportOwner)
{
    boost::asio::io_context Io;
    Prism::Contract::ProtocolDataPlane Plane;
    auto Transport = std::make_shared<Prism::MockTrans>(Io.get_executor());
    Plane.Root = Prism::Contract::StreamDataPlane{Transport};
    Plane.Target.Host = *Prism::Network::ParseHost("127.0.0.1");
    Plane.Target.Port = 443;
    Prism::Contract::AcceptOutcome Accepted(std::move(Plane));
    ASSERT_TRUE(Accepted);
    auto Handoff = std::move(*Accepted);
    EXPECT_EQ(Handoff.Transport(), Transport);
    EXPECT_EQ(Handoff.Target.Host, *Prism::Network::ParseHost("127.0.0.1"));
    EXPECT_FALSE(Accepted->HasTransport());
    EXPECT_FALSE(std::is_copy_constructible_v<Prism::Contract::ProtocolDataPlane>);
}

/** @brief 检查认证拒绝结果的领域错误和原生错误。 */
TEST(Task9Contract, RejectedOutcomeHasNoForwardablePayload)
{
    Prism::Contract::AcceptOutcome Rejected(
        std::unexpected(Prism::Contract::FailureFromProtocolError(Prism::Error::BadAuth)));
    EXPECT_FALSE(Rejected);
    EXPECT_EQ(Rejected.error().Code, Prism::Fault::Code::AuthFailed);
    EXPECT_FALSE(Rejected.error().Native);
}
