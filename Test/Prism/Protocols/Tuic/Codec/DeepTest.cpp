/**
 * @file DeepTest.cpp
 * @brief TUIC 地址和解析器边界测试。
 */

#include <gtest/gtest.h>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Tuic/Codec.hpp>

namespace
{
    namespace Tuic = Prism::Tuic;
    using Prism::Error;

    /**
     * @brief 将测试字节列表复制为序列。
     * @param List 待复制的字节。
     * @return 拥有字节的序列。
     */
    auto MakeBytes(std::initializer_list<std::uint8_t> List)
        -> std::vector<std::uint8_t>
    {
        return std::vector<std::uint8_t>(List);
    }
} // namespace

TEST(TuicCodecDeep, ParseAddressBranches)
{
    Tuic::Address Address{};
    std::size_t Consumed = 0;
    // ipv4 不足
    EXPECT_EQ(Tuic::ParseAddress(std::span<const std::uint8_t>(MakeBytes({0x01, 1, 2})), Address, Consumed),
              Error::NeedMore);
    // ipv6 不足
    EXPECT_EQ(Tuic::ParseAddress(std::span<const std::uint8_t>(MakeBytes({0x02, 1})), Address, Consumed),
              Error::NeedMore);
    // ipv6 成功
    std::vector<std::uint8_t> V6{0x02};
    V6.insert(V6.end(), 16, 0x42);
    V6.push_back(0x00);
    V6.push_back(0x50);
    EXPECT_EQ(Tuic::ParseAddress(V6, Address, Consumed), Error::None);
    EXPECT_EQ(Address.Host, "4242:4242:4242:4242:4242:4242:4242:4242");
    EXPECT_EQ(Address.Port, 80u);
    EXPECT_EQ(Tuic::EncodeAddress(Address), V6);
    // domain 缺长度
    EXPECT_EQ(Tuic::ParseAddress(std::span<const std::uint8_t>(MakeBytes({0x00})), Address, Consumed),
              Error::NeedMore);
    // domain 不足
    EXPECT_EQ(Tuic::ParseAddress(std::span<const std::uint8_t>(MakeBytes({0x00, 3, 'a'})), Address, Consumed),
              Error::NeedMore);
    // domain 成功
    std::vector<std::uint8_t> Domain{0x00, 3};
    const std::string_view Name = "abc";
    Domain.insert(Domain.end(), Name.begin(), Name.end());
    Domain.push_back(0x01);
    Domain.push_back(0xBB);
    EXPECT_EQ(Tuic::ParseAddress(Domain, Address, Consumed), Error::None);
    EXPECT_EQ(Address.Host, "abc");
    EXPECT_EQ(Address.Port, 443u);
}

TEST(TuicCodecDeep, ParseFrameErrorsAndSuccess)
{
    Tuic::Message Message{};
    std::size_t Consumed = 0;
    std::vector<std::uint8_t> Bad{0x05, 0x02, 0, 0, 0, 0, 1, 0, 0, 0, 0x00, 0x0A, 'a', 'b'};
    EXPECT_EQ(Tuic::Parse(Bad, Message, Consumed), Error::NeedMore);
    EXPECT_EQ(Consumed, 0U);
    EXPECT_EQ(Tuic::Parse(MakeBytes({0x05}), Message, Consumed), Error::NeedMore);
    EXPECT_EQ(Consumed, 0U);
    EXPECT_EQ(Tuic::Parse(MakeBytes({0x03, 0x02, 0, 0, 0, 0, 1, 0, 0, 0}), Message, Consumed),
        Error::BadMagic);
    EXPECT_EQ(Consumed, 0U);
    std::vector<std::uint8_t> Ok{0x05, 0x02, 0, 0, 0, 1, 1, 0, 0, 1, 0x01, 8, 8, 8, 8, 0x00, 0x35, 'x'};
    ASSERT_EQ(Tuic::Parse(Ok, Message, Consumed), Error::None);
    EXPECT_EQ(Consumed, Ok.size());
    EXPECT_EQ(Message.Cmd, Tuic::CmdPacket);
    EXPECT_EQ(Message.PktId, 1u);
    EXPECT_EQ(Message.dst.Host, "8.8.8.8");
}
