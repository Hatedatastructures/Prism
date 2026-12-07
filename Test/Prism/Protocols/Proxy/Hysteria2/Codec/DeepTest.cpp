/**
 * @file DeepTest.cpp
 * @brief Hysteria2 地址和解析器边界测试。
 */

#include <Prism/Network/Host.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Detail/StreamWire.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Packet/Fragments.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace
{
    namespace Hysteria2 = Prism::Hysteria2;
    namespace StreamWire = Prism::Hysteria2::StreamDetail;
} // namespace

TEST(Hysteria2StreamCodec, ParsesIpv6AddressAndRejectsTruncation)
{
    constexpr std::array<std::byte, 12> Wire{std::byte{0x44}, std::byte{0x01}, std::byte{0x08},
        std::byte{0x5b}, std::byte{0x3a}, std::byte{0x3a}, std::byte{0x31}, std::byte{0x5d}, std::byte{0x3a},
        std::byte{0x38}, std::byte{0x30}, std::byte{0x00}};
    StreamWire::RawRequest Request;
    EXPECT_EQ(StreamWire::ParseRawRequest(std::span(Wire).first(3), Request),
        StreamWire::ParseResult::NeedMore);
    EXPECT_EQ(StreamWire::ParseRawRequest(std::span(Wire).first(7), Request),
        StreamWire::ParseResult::NeedMore);
    EXPECT_EQ(StreamWire::ParseRawRequest(std::span(Wire).first(11), Request),
        StreamWire::ParseResult::NeedMore);
    ASSERT_EQ(StreamWire::ParseRawRequest(Wire, Request), StreamWire::ParseResult::Ready);
    const auto Host = Prism::Network::ParseHost("::1");
    ASSERT_TRUE(Host);
    EXPECT_EQ(Request.Target.Host, *Host);
    EXPECT_EQ(Request.Target.Port, 80U);
    EXPECT_EQ(Request.Consumed, Wire.size());
}

TEST(Hysteria2DatagramCodec, EmptyAddressIsRejectedAndOutputIsCleared)
{
    const Hysteria2::Detail::ReferenceUdpBuildInput Input{0, 0, 0, 1, {}, {}};
    std::vector<std::uint8_t> Wire{0xAA};
    EXPECT_FALSE(Hysteria2::Detail::BuildReferenceUdpFragment(Input, Wire));
    EXPECT_TRUE(Wire.empty());
}

TEST(Hysteria2StreamCodec, RejectsDifferentFrameType)
{
    StreamWire::RawRequest Request;
    constexpr std::array<std::byte, 2> Wire{std::byte{0x44}, std::byte{0x02}};
    EXPECT_EQ(StreamWire::ParseRawRequest(Wire, Request), StreamWire::ParseResult::Invalid);
}

TEST(Hysteria2StreamCodec, RejectsWrongTypeAndWaitsForTruncatedAddress)
{
    StreamWire::RawRequest Request;
    constexpr std::array<std::byte, 3> Truncated{std::byte{0x44}, std::byte{0x01}, std::byte{0x0a}};
    EXPECT_EQ(StreamWire::ParseRawRequest(Truncated, Request), StreamWire::ParseResult::NeedMore);
    constexpr std::array<std::byte, 1> Invalid{std::byte{0x01}};
    EXPECT_EQ(StreamWire::ParseRawRequest(Invalid, Request), StreamWire::ParseResult::Invalid);
}

TEST(Hysteria2StreamCodec, RejectsEmptyAddressWithoutWaiting)
{
    StreamWire::RawRequest Request;
    constexpr std::array<std::byte, 3> Wire{std::byte{0x44}, std::byte{0x01}, std::byte{0x00}};
    EXPECT_EQ(StreamWire::ParseRawRequest(Wire, Request), StreamWire::ParseResult::Invalid);
}

TEST(Hysteria2StreamCodec, ValidatesPortBounds)
{
    StreamWire::RawRequest Request;
    constexpr std::array<std::byte, 7> Zero{std::byte{0x44}, std::byte{0x01}, std::byte{0x03},
        std::byte{0x61}, std::byte{0x3a}, std::byte{0x30}, std::byte{0x00}};
    constexpr std::array<std::byte, 11> Maximum{std::byte{0x44}, std::byte{0x01}, std::byte{0x07},
        std::byte{0x61}, std::byte{0x3a}, std::byte{0x36}, std::byte{0x35}, std::byte{0x35}, std::byte{0x33},
        std::byte{0x35}, std::byte{0x00}};
    constexpr std::array<std::byte, 11> Excess{std::byte{0x44}, std::byte{0x01}, std::byte{0x07},
        std::byte{0x61}, std::byte{0x3a}, std::byte{0x36}, std::byte{0x35}, std::byte{0x35}, std::byte{0x33},
        std::byte{0x36}, std::byte{0x00}};
    EXPECT_EQ(StreamWire::ParseRawRequest(Zero, Request), StreamWire::ParseResult::Invalid);
    ASSERT_EQ(StreamWire::ParseRawRequest(Maximum, Request), StreamWire::ParseResult::Ready);
    EXPECT_EQ(Request.Target.Port, 65535U);
    EXPECT_EQ(StreamWire::ParseRawRequest(Excess, Request), StreamWire::ParseResult::Invalid);
}
