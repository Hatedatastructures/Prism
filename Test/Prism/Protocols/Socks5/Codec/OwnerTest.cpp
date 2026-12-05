/**
 * @file OwnerTest.cpp
 * @brief SOCKS5 拆分编解码 owner 的直接包含测试
 */

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <vector>

#include <Prism/Protocols/Socks5/AddrCodec.hpp>
#include <Prism/Protocols/Socks5/AuthCodec.hpp>
#include <Prism/Protocols/Socks5/MsgCodec.hpp>

namespace
{
    namespace Socks5 = Prism::Socks5;

    TEST(Socks5CodecOwner, DirectHeadersKeepWireOwnersUsable)
    {
        Socks5::Address Target;
        Target.Type = Socks5::AddressType::Ipv4;
        Target.Host = "127.0.0.1";
        Target.Port = 8080;

        std::vector<std::uint8_t> AddressWire;
        ASSERT_TRUE(Socks5::EncodeAddress(Target, AddressWire));
        ASSERT_EQ(AddressWire.size(), 7U);
        EXPECT_EQ(AddressWire[0], 0x01U);

        Socks5::Request Request;
        Request.Target = Target;
        const auto RequestWire = Socks5::BuildRequest(Request);
        ASSERT_EQ(RequestWire.size(), 10U);
        EXPECT_EQ(RequestWire[1], 0x01U);

        std::vector<std::uint8_t> UserpassWire;
        Socks5::BuildUserpass("alice", "secret", UserpassWire);
        ASSERT_EQ(UserpassWire.size(), 14U);
        const std::array<std::uint8_t, 2> UserpassReply{0x01, 0x00};
        EXPECT_EQ(Socks5::ParseUserpassReply(UserpassReply), Prism::Error::None);
    }

} // namespace
