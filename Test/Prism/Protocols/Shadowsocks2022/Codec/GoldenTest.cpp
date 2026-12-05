/**
 * @file GoldenTest.cpp
 * @brief Shadowsocks 2022 固定头、地址和数据包往返测试。
 */

#include <gtest/gtest.h>
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Shadowsocks2022/ChunkCodec.hpp>
#include <Prism/Protocols/Shadowsocks2022/KeyDerive.hpp>
#include <Prism/Protocols/Shadowsocks2022/Parser.hpp>
#include <Prism/Protocols/Shadowsocks2022/ReqWire.hpp>
#include <Prism/Protocols/Shadowsocks2022/RespCodec.hpp>
#include <Prism/Protocols/Shadowsocks2022/Types.hpp>

namespace
{
    namespace Shadowsocks2022 = Prism::Shadowsocks2022;
    using Prism::Error;
    using Prism::make_error_code;

} // namespace

TEST(GoldenVector, SS2022FixedHeaderRoundtrip)
{
    const auto Wire =
        Shadowsocks2022::ParseFixedHeader(Shadowsocks2022::HeaderTypeClient, 1700000000ULL, 32u);
    ASSERT_EQ(Wire.size(), 11u);
    Shadowsocks2022::FixedHeader Header{};
    EXPECT_EQ(Shadowsocks2022::ParseFixedHeader(Wire, Header), Error::None);
    EXPECT_EQ(Header.Type, Shadowsocks2022::HeaderTypeClient);
    EXPECT_EQ(Header.TimeSec, 1700000000ULL);
    EXPECT_EQ(Header.VarLen, 32u);
}

TEST(GoldenVector, SS2022AddressRoundtrip)
{
    const Shadowsocks2022::Address Target{Shadowsocks2022::AddressType::Domain, "example.com", 443};
    const auto Wire = Shadowsocks2022::EncodeAddress(Target);
    ASSERT_FALSE(Wire.empty());
    Shadowsocks2022::Address Parsed;
    std::size_t Offset = 0;
    EXPECT_EQ(Shadowsocks2022::ParseAddress(Wire, Parsed, Offset), Error::None);
    EXPECT_EQ(Parsed.Type, Shadowsocks2022::AddressType::Domain);
    EXPECT_EQ(Parsed.Host, "example.com");
    EXPECT_EQ(Parsed.Port, 443u);
    EXPECT_EQ(Offset, Wire.size());
}

TEST(GoldenVector, SS2022BoundaryPacketRoundtrip)
{
    const std::array<std::uint8_t, 16> Psk = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                                              0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F};
    const std::array<std::uint8_t, 16> Salt = {0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
                                               0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF};
    const auto Key = Shadowsocks2022::SessionKey(Psk, Salt, 16);
    const Shadowsocks2022::Address Target{Shadowsocks2022::AddressType::Ipv4, "8.8.8.8", 53};
    const std::vector<std::uint8_t> Payload = {0xDE, 0xAD, 0xBE, 0xEF};
    const auto Packet = Shadowsocks2022::BuildUdpPacket({Key, 1, &Target, Payload});
    ASSERT_FALSE(Packet.empty());
    Shadowsocks2022::Address ParsedTarget;
    std::vector<std::uint8_t> Parsed;
    EXPECT_EQ(Shadowsocks2022::ParseUdpPacket({Key, Packet, &ParsedTarget, &Parsed}), Error::None);
    EXPECT_EQ(ParsedTarget.Type, Shadowsocks2022::AddressType::Ipv4);
    EXPECT_EQ(ParsedTarget.Host, "8.8.8.8");
    EXPECT_EQ(ParsedTarget.Port, 53u);
    ASSERT_EQ(Parsed.size(), Payload.size());
    EXPECT_TRUE(std::equal(Parsed.begin(), Parsed.end(), Payload.begin()));
}
