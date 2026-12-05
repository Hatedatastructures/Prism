/**
 * @file RoundTest.cpp
 * @brief Hysteria2 实际 TCP 请求、UDP 分片与认证请求测试。
 */

#include <Prism/Net/Host.hpp>
#include <Prism/Protocols/Hysteria2/Codec.hpp>
#include <Prism/Protocols/Hysteria2/Datagram/Fragments.hpp>
#include <Prism/Protocols/Hysteria2/Detail/StreamWire.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace
{
    namespace StreamWire = Prism::Hysteria2::StreamDetail;

    TEST(Hysteria2StreamCodec, ParsesTcpRequestAndPreservesTail)
    {
        constexpr std::array<std::uint8_t, 20> Wire{
            0x44, 0x01, 0x0e, '1', '2', '7', '.', '0', '.', '0', '.', '1', ':', '8', '0', '8', '0',
            0x00, 'h', 'i'};
        const auto Bytes = std::as_bytes(std::span{Wire});
        StreamWire::RawRequest Request;
        ASSERT_EQ(StreamWire::ParseRawRequest(Bytes, Request), StreamWire::ParseResult::Ready);
        const auto Host = Prism::Network::ParseHost("127.0.0.1");
        ASSERT_TRUE(Host);
        EXPECT_EQ(Request.Target.Host, *Host);
        EXPECT_EQ(Request.Target.Port, 8080U);
        ASSERT_EQ(Request.Consumed, 18U);
        EXPECT_EQ(Bytes[Request.Consumed], std::byte{0x68});
        EXPECT_EQ(Bytes[Request.Consumed + 1U], std::byte{0x69});
    }

    TEST(Hysteria2DatagramCodec, StandardUdpFragmentRoundtrip)
    {
        constexpr std::string_view Target{"example.com:53"};
        constexpr std::array<std::uint8_t, 3> Payload{'d', 'n', 's'};
        const Prism::Hysteria2::Detail::ReferenceUdpBuildInput Input{
            0x11223344, 7, 0, 1, Target, Payload};
        std::vector<std::uint8_t> Wire;
        ASSERT_TRUE(Prism::Hysteria2::Detail::BuildReferenceUdpFragment(Input, Wire));

        const auto Parsed = Prism::Hysteria2::Detail::ParseReferenceUdpFragment(Wire);
        ASSERT_TRUE(Parsed);
        EXPECT_EQ(Parsed->SessionId, 0x11223344U);
        EXPECT_EQ(Parsed->PacketId, 7U);
        EXPECT_EQ(Parsed->FragmentId, 0U);
        EXPECT_EQ(Parsed->FragmentCount, 1U);
        EXPECT_EQ(Parsed->Address, Target);
        EXPECT_TRUE(std::ranges::equal(Parsed->Payload, Payload));
    }

    TEST(Hysteria2Beast, AuthRequest)
    {
        const auto Auth =
            Prism::Hysteria2::MakeAuthRequest("hysteria2_password");
        EXPECT_FALSE(Auth.empty());
        EXPECT_EQ(static_cast<std::uint8_t>(Auth[0]), 0x01);
    }
} // namespace
