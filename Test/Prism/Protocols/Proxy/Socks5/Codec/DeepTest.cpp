/**
 * @file DeepTest.cpp
 * @brief Socks5 编解码器序列化、解析和边界测试。
 */

#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/Proxy/Socks5/Address.hpp>
#include <Prism/Protocols/Proxy/Socks5/Messages.hpp>
#include <Prism/Protocols/Proxy/Socks5/Types.hpp>

#include <gtest/gtest.h>

#include <cstdint>
#include <initializer_list>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace
{
    namespace Socks5 = Prism::Socks5;
    using Prism::Error;

    auto MakeBytes(std::initializer_list<std::uint8_t> List)
        -> std::vector<std::uint8_t>
    {
        return std::vector<std::uint8_t>(List);
    }

} // namespace

TEST(CommonAddress, RejectsInvalidIpv6AndAcceptsBinaryIpv6)
{
    Socks5::Address Address{Socks5::AddressType::Ipv6, "not-an-ipv6", 443};
    std::vector<std::uint8_t> Wire;
    EXPECT_FALSE(Socks5::EncodeAddress(Address, Wire));
    EXPECT_TRUE(Wire.empty());

    Address.Host.assign(16, '\x5A');
    ASSERT_TRUE(Socks5::EncodeAddress(Address, Wire));
    ASSERT_EQ(Wire.size(), 19u);
    EXPECT_EQ(Wire[0], static_cast<std::uint8_t>(Socks5::AddressType::Ipv6));
    EXPECT_EQ(Wire[1], 0x5Au);
}

TEST(Socks5Codec, MethodReplyAndAddresses)
{
    Socks5::MethodReply MethodReply{};
    // need_more
    EXPECT_EQ(Socks5::ParseMethodReply(std::span<const std::uint8_t>(MakeBytes({0x05})), MethodReply),
        Error::NeedMore);
    // bad_magic
    EXPECT_EQ(Socks5::ParseMethodReply(std::span<const std::uint8_t>(MakeBytes({0x04, 0x00})), MethodReply),
        Error::BadMagic);
    // 成功
    EXPECT_EQ(Socks5::ParseMethodReply(std::span<const std::uint8_t>(MakeBytes({0x05, 0x00})), MethodReply),
        Error::None);
    EXPECT_EQ(MethodReply.Ver, 5u);
    EXPECT_EQ(MethodReply.Method, Socks5::AuthMethod::NoAuth);

    Socks5::Address Address{};
    std::size_t Consumed = 0;
    // 空输入
    EXPECT_EQ(Socks5::ParseAddress(std::span<const std::uint8_t>{}, Address, Consumed), Error::NeedMore);
    // ipv4 不足
    EXPECT_EQ(Socks5::ParseAddress(std::span<const std::uint8_t>(MakeBytes({0x01, 1, 2})), Address, Consumed),
        Error::NeedMore);
    // ipv6 不足
    EXPECT_EQ(Socks5::ParseAddress(std::span<const std::uint8_t>(MakeBytes({0x04, 1})), Address, Consumed),
        Error::NeedMore);
    // ipv6 成功
    std::vector<std::uint8_t> V6{0x04};
    V6.insert(V6.end(), 16, 0x42);
    V6.push_back(0x1F);
    V6.push_back(0x90);
    EXPECT_EQ(Socks5::ParseAddress(V6, Address, Consumed), Error::None);
    EXPECT_EQ(Address.Type, Socks5::AddressType::Ipv6);
    EXPECT_EQ(Address.Host, std::string(16, '\x42'));
    EXPECT_EQ(Address.Port, 8080u);
    // domain 缺长度字节
    EXPECT_EQ(Socks5::ParseAddress(std::span<const std::uint8_t>(MakeBytes({0x03})), Address, Consumed),
        Error::NeedMore);
    // domain 不足
    EXPECT_EQ(
        Socks5::ParseAddress(std::span<const std::uint8_t>(MakeBytes({0x03, 5, 'a'})), Address, Consumed),
        Error::NeedMore);
    // domain 成功
    std::vector<std::uint8_t> Domain{0x03, 7};
    const std::string_view Name = "example";
    Domain.insert(Domain.end(), Name.begin(), Name.end());
    Domain.push_back(0x00);
    Domain.push_back(0x50);
    EXPECT_EQ(Socks5::ParseAddress(Domain, Address, Consumed), Error::None);
    EXPECT_EQ(Address.Host, "example");
    EXPECT_EQ(Address.Port, 80u);
    // 非法类型
    EXPECT_EQ(
        Socks5::ParseAddress(std::span<const std::uint8_t>(MakeBytes({0x7F, 0, 0, 0, 0})), Address, Consumed),
        Error::BadMessage);
}

TEST(Socks5Codec, AddressPortAndMaximumDomainBoundaries)
{
    Socks5::Address Address{};
    std::size_t Consumed = 0;
    const auto V4 = MakeBytes({0x01, 192, 168, 1, 10, 0, 0});
    EXPECT_EQ(Socks5::ParseAddress(V4, Address, Consumed), Error::None);
    EXPECT_EQ(Address.Host, "192.168.1.10");
    EXPECT_EQ(Address.Port, 0U);
    EXPECT_EQ(Consumed, V4.size());
    EXPECT_EQ(Socks5::ParseAddress(std::span{V4}.first(V4.size() - 1), Address, Consumed), Error::NeedMore);

    std::vector<std::uint8_t> Domain{0x03, 255};
    Domain.insert(Domain.end(), 255, 'a');
    Domain.push_back(0xFF);
    Domain.push_back(0xFF);
    EXPECT_EQ(Socks5::ParseAddress(Domain, Address, Consumed), Error::None);
    EXPECT_EQ(Address.Host, std::string(255, 'a'));
    EXPECT_EQ(Address.Port, 65535U);
    EXPECT_EQ(Consumed, Domain.size());
    EXPECT_EQ(Socks5::ParseAddress(MakeBytes({0x03, 0, 0, 0}), Address, Consumed), Error::BadMessage);
}

TEST(Socks5Codec, ReplyAndGreeting)
{
    // Reply 解析
    Socks5::Reply Reply{};
    std::size_t Consumed = 0;
    EXPECT_EQ(Socks5::ParseReply(std::span<const std::uint8_t>(MakeBytes({0x05})), Reply, Consumed),
        Error::NeedMore);
    std::vector<std::uint8_t> ReplyWire{0x05, 0x00, 0x00, 0x01, 8, 8, 8, 8, 0x00, 0x35};
    EXPECT_EQ(Socks5::ParseReply(ReplyWire, Reply, Consumed), Error::None);
    EXPECT_EQ(Reply.Code, Socks5::ReplyCode::Success);
    EXPECT_EQ(Reply.Bind.Host, "8.8.8.8");
    EXPECT_EQ(Reply.Bind.Port, 53u);

    // Greeting：版本不匹配
    Socks5::Greeting Greeting{};
    EXPECT_EQ(Socks5::ParseGreeting(std::span<const std::uint8_t>(MakeBytes({0x04, 0x01, 0x00})), Greeting,
                  Consumed),
        Error::BadMagic);
    // Greeting：方法列表不足
    EXPECT_EQ(Socks5::ParseGreeting(std::span<const std::uint8_t>(MakeBytes({0x05, 0x02, 0x00})), Greeting,
                  Consumed),
        Error::NeedMore);
    // Greeting 成功
    EXPECT_EQ(Socks5::ParseGreeting(std::span<const std::uint8_t>(MakeBytes({0x05, 0x02, 0x00, 0x02})),
                  Greeting, Consumed),
        Error::None);
    EXPECT_EQ(Greeting.Methods.size(), 2u);
    std::vector<std::uint8_t> GreetingWire;
    Socks5::BuildGreeting(Greeting, GreetingWire);
    EXPECT_EQ(GreetingWire.size(), 4u);

    // userpass 响应
    EXPECT_EQ(Socks5::ParseUserpassReply(std::span<const std::uint8_t>(MakeBytes({0x01}))), Error::NeedMore);
    EXPECT_EQ(Socks5::ParseUserpassReply(std::span<const std::uint8_t>(MakeBytes({0x02, 0x00}))),
        Error::BadMagic);
    EXPECT_EQ(Socks5::ParseUserpassReply(std::span<const std::uint8_t>(MakeBytes({0x01, 0x00}))),
        Error::None);
    EXPECT_EQ(Socks5::ParseUserpassReply(std::span<const std::uint8_t>(MakeBytes({0x01, 0x01}))),
        Error::BadAuth);
    std::vector<std::uint8_t> Userpass;
    Socks5::BuildUserpass("user", "pass", Userpass);
    EXPECT_EQ(Userpass.size(), 11u);
}

TEST(CommonAddress, PropertyIpv4EncodeFormatParseRoundtrip)
{
    std::mt19937_64 Rng(0x49505634ULL);
    for (int Case = 0; Case < 400; ++Case)
    {
        const std::array<std::uint8_t, 4> Raw{static_cast<std::uint8_t>(Rng()),
            static_cast<std::uint8_t>(Rng()), static_cast<std::uint8_t>(Rng()),
            static_cast<std::uint8_t>(Rng())};
        std::string Formatted;
        Prism::Protocol::Common::FormatIpv4(Raw, Formatted);
        std::array<std::uint8_t, 4> ParsedText{};
        ASSERT_TRUE(Prism::Protocol::Common::ParseIpv4Text(Formatted, ParsedText));
        EXPECT_EQ(ParsedText, Raw);

        const auto Port = static_cast<std::uint16_t>(Rng());
        const Socks5::Address Original{Socks5::AddressType::Ipv4, Formatted, Port};
        std::vector<std::uint8_t> Wire;
        ASSERT_TRUE(Socks5::EncodeAddress(Original, Wire));
        ASSERT_EQ(Wire.size(), 7U);

        Socks5::Address Decoded{};
        std::size_t Consumed = 0U;
        ASSERT_EQ(Socks5::ParseAddress(Wire, Decoded, Consumed), Error::None);
        EXPECT_EQ(Consumed, Wire.size());
        EXPECT_EQ(Decoded.Type, Socks5::AddressType::Ipv4);
        EXPECT_EQ(Decoded.Host, Formatted);
        EXPECT_EQ(Decoded.Port, Port);
    }
}
