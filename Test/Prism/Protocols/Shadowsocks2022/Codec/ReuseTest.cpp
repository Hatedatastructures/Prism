/** @file ReuseTest.cpp @brief SS2022 分块编码复用与独立 AEAD 输出验证。 */
#include <Prism/Protocols/Shadowsocks2022/ChunkCodec.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Shadowsocks = Prism::Shadowsocks2022;

namespace
{
    /**
     * @brief 将测试字节编码为大写十六进制文本。
     * @param Bytes 调用期间借用的字节。
     * @return 编码后的文本。
     */
    [[nodiscard]] auto Hex(std::span<const std::uint8_t> Bytes)
        -> std::string
    {
        constexpr std::string_view Digits = "0123456789ABCDEF";
        std::string Result;
        Result.reserve(Bytes.size() * 2U);
        for (const auto Value : Bytes)
        {
            Result.push_back(Digits[Value >> 4U]);
            Result.push_back(Digits[Value & 0x0FU]);
        }
        return Result;
    }
} // namespace

TEST(Ss2022CodecDeep, ChunkSealReusesOutputAndMatchesIndependentAead)
{
    const std::array<std::uint8_t, 16> Key{0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
                                           0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE};
    const std::array<std::uint8_t, 5> FirstPayload{0x10, 0x20, 0x30, 0x40, 0x50};
    const std::array<std::uint8_t, 3> SecondPayload{0xA1, 0xB2, 0xC3};
    const std::array<std::uint8_t, 2> AfterEmptyPayload{0x55, 0xAA};
    const std::array<std::span<const std::uint8_t>, 4> Payloads{
        std::span<const std::uint8_t>(FirstPayload), std::span<const std::uint8_t>(SecondPayload),
        std::span<const std::uint8_t>{}, std::span<const std::uint8_t>(AfterEmptyPayload)};
    // 独立由 Windows CNG 的 AES-GCM 生成，nonce 从零开始按小端递增。
    constexpr std::array<std::string_view, 4> ExpectedWire{
        "8D60032E63386ED152508AFC3FCA04A57354B26A30D3662E5F7879C9685A624A2CD21F66573751",
        "C9C9C7111B5BB107E977079F6A10B8AE4670883CCB3F260BD825325B8B95374BEDB81B6A19",
        "8BA759EBC0D48D3C084372C7028708B6D0C8DCAEB35DB09B028AA43091C3E271C412",
        "B70ED82D375C8B91A963A5F9BD4691BFBE1936CA703B89D693E83A47137FB084378C8606"};
    Shadowsocks::ChunkCodec Encoder(Key);
    Shadowsocks::ChunkCodec Decoder(Key);
    std::array<std::uint8_t, 12> Nonce{};
    std::vector<std::uint8_t> Output{0xEE, 0xFF};
    Output.reserve(64);
    const auto Capacity = Output.capacity();

    std::size_t Index = 0;
    for (const auto Plain : Payloads)
    {
        const std::array<std::uint8_t, 2> Length{static_cast<std::uint8_t>(Plain.size() >> 8U),
                                                 static_cast<std::uint8_t>(Plain.size())};
        auto Expected = Shadowsocks::detail::AeadSeal(Shadowsocks::detail::AeadInput{Key, Nonce, Length});
        ASSERT_EQ(Expected.size(), Shadowsocks::LenBlockSize);
        Shadowsocks::detail::IncNonce(Nonce);
        const auto Body = Shadowsocks::detail::AeadSeal(Shadowsocks::detail::AeadInput{Key, Nonce, Plain});
        ASSERT_EQ(Body.size(), Plain.size() + Shadowsocks::AeadTagLen);
        Expected.insert(Expected.end(), Body.begin(), Body.end());
        Shadowsocks::detail::IncNonce(Nonce);

        EXPECT_EQ(Encoder.Seal(Plain, Output), Expected.size());
        EXPECT_EQ(Output, Expected);
        EXPECT_EQ(Hex(Output), ExpectedWire[Index++]);
        EXPECT_EQ(Output.capacity(), Capacity);
        std::size_t Consumed = 0;
        const auto Decoded = Decoder.Open(Output, Consumed);
        EXPECT_EQ(Consumed, Expected.size());
        EXPECT_EQ(Decoded, std::vector<std::uint8_t>(Plain.begin(), Plain.end()));
    }
}

TEST(Ss2022CodecDeep, ReusedContextRetriesAuthenticationAndMovesWithNonce)
{
    const std::array<std::uint8_t, 16> Key{0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
                                           0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE};
    const std::array<std::uint8_t, 3> First{0x11, 0x22, 0x33};
    const std::array<std::uint8_t, 2> Second{0x44, 0x55};
    Shadowsocks::ChunkCodec Encoder(Key);
    Shadowsocks::ChunkCodec Decoder(Key);
    const auto FirstWire = Encoder.Seal(First);
    const auto SecondWire = Encoder.Seal(Second);
    auto Corrupt = FirstWire;
    ASSERT_FALSE(Corrupt.empty());
    Corrupt.back() ^= 1U;
    std::size_t Consumed = 99;
    EXPECT_TRUE(Decoder.Open(Corrupt, Consumed).empty());
    EXPECT_EQ(Consumed, 0U);
    EXPECT_EQ(Decoder.Open(FirstWire, Consumed), (std::vector<std::uint8_t>{First.begin(), First.end()}));
    EXPECT_EQ(Consumed, FirstWire.size());
    auto Moved = std::move(Decoder);
    EXPECT_EQ(Moved.Open(SecondWire, Consumed), (std::vector<std::uint8_t>{Second.begin(), Second.end()}));
    EXPECT_EQ(Consumed, SecondWire.size());

    const std::array<std::uint8_t, 1> Third{0x66};
    const auto EmptyWire = Encoder.Seal(std::span<const std::uint8_t>{});
    const auto ThirdWire = Encoder.Seal(Third);
    auto CorruptEmpty = EmptyWire;
    ASSERT_FALSE(CorruptEmpty.empty());
    CorruptEmpty.back() ^= 1U;
    EXPECT_TRUE(Moved.Open(CorruptEmpty, Consumed).empty());
    EXPECT_EQ(Consumed, 0U);
    EXPECT_TRUE(Moved.Open(EmptyWire, Consumed).empty());
    EXPECT_EQ(Consumed, EmptyWire.size());
    EXPECT_EQ(Moved.Open(ThirdWire, Consumed), (std::vector<std::uint8_t>{Third.begin(), Third.end()}));
    EXPECT_EQ(Consumed, ThirdWire.size());
}
