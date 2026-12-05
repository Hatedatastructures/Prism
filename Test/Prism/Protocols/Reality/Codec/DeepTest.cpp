/**
 * @file DeepTest.cpp
 * @brief Reality 编解码器 Base64 和短 ID 边界测试。
 */

#include <gtest/gtest.h>
#include <array>
#include <cstdint>
#include <string>
#include <vector>
#include <Prism/Protocols/Reality/Detail/SessionId.hpp>
#include <Prism/Protocols/Reality/Detail/KeyMat.hpp>

namespace
{
    namespace Reality = Prism::Reality;
} // namespace

TEST(RealityCodecDeep, Base64UrlDecodesKnownVectors)
{
    EXPECT_EQ(Reality::Detail::Base64urlDecode("AQIDBA"),
              (std::vector<std::uint8_t>{1, 2, 3, 4}));
    EXPECT_EQ(Reality::Detail::Base64urlDecode("YWI"),
              (std::vector<std::uint8_t>{'a', 'b'}));
    EXPECT_EQ(Reality::Detail::Base64urlDecode("AQIDBAU"),
              (std::vector<std::uint8_t>{1, 2, 3, 4, 5}));
    EXPECT_EQ(Reality::Detail::Base64urlDecode("VVVVVVVVVVU"),
              (std::vector<std::uint8_t>(8, 0x55)));
    EXPECT_EQ(Reality::Detail::Base64urlDecode("-___"),
              (std::vector<std::uint8_t>{0xfb, 0xff, 0xff}));

    // 非法字符解码 → 空
    EXPECT_TRUE(Reality::Detail::Base64urlDecode("a!b").empty());
    // 大写字母解码分支
    const auto Uppercase = Reality::Detail::Base64urlDecode("QUJD");
    EXPECT_EQ(Uppercase.size(), 3u);
    EXPECT_EQ(Uppercase[0], 'A');
    // 数字与小写分支
    const auto Lowercase = Reality::Detail::Base64urlDecode("YWJj");
    EXPECT_EQ(Lowercase.size(), 3u);
    EXPECT_EQ(Lowercase[0], 'a');

    // ParseShortId：大写 hex 分支 + 非法长度 + 成功
    std::array<std::uint8_t, Reality::MaxShortIdLen> ShortId{};
    EXPECT_FALSE(Reality::Detail::ParseShortId("ABCD1234", ShortId));
    EXPECT_EQ(ShortId[0], 0xAB);
    EXPECT_TRUE(Reality::Detail::ParseShortId("ABC", ShortId));
    EXPECT_TRUE(Reality::Detail::ParseShortId("ZZ", ShortId));
}

TEST(RealityCodecDeep, EmptyShortIdDecodesToZeroFilledBytes)
{
    std::array<std::uint8_t, Reality::MaxShortIdLen> ShortId{};
    ShortId.fill(0xA5);
    EXPECT_FALSE(Reality::Detail::ParseShortId("", ShortId));
    EXPECT_EQ(ShortId, (std::array<std::uint8_t, Reality::MaxShortIdLen>{}));
}
