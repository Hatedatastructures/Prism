/**
 * @file DeepTest.cpp
 * @brief AnyTLS 编解码器认证帧边界测试。
 */

#include <gtest/gtest.h>
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <utility>
#include <vector>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Anytls/Codec.hpp>
#include <Prism/Protocols/Anytls/Frame.hpp>

namespace
{
    namespace Anytls = Prism::Anytls;
    using Prism::Error;

    /**
     * @brief 将测试字节列表复制为缓冲。
     * @param List 待复制的字节。
     * @return 拥有这些字节的缓冲。
     */
    auto MakeBytes(std::initializer_list<std::uint8_t> List)
        -> std::vector<std::uint8_t>
    {
        return std::vector<std::uint8_t>(List);
    }
} // namespace

TEST(AnyTlsCodecDeep, ParseAuthFrameShort)
    {
        std::array<std::uint8_t, 32> Hash{};
        std::uint16_t PadLen = 0;
        // 帧头不足
        EXPECT_EQ(Anytls::ParseAuthFrame(std::span<const std::uint8_t>(MakeBytes({0x01})), Hash, PadLen),
                  Error::BadLength);
        // 头长足够但 padding 不足
        std::vector<std::uint8_t> ShortPad(34, 0);
        ShortPad[32] = 0x01; // PadLen = 256
        EXPECT_EQ(Anytls::ParseAuthFrame(ShortPad, Hash, PadLen), Error::BadLength);
        // 成功
        std::vector<std::uint8_t> Ok(34 + 5, 0);
        EXPECT_EQ(Anytls::ParseAuthFrame(Ok, Hash, PadLen), Error::None);
    }

    TEST(AnyTlsFrameEncoding, BorrowedPayloadPreservesWireAndInput)
    {
        constexpr std::array<std::size_t, 5> PayloadSizes{0U, 1U, 255U, 256U, 65535U};
        constexpr std::size_t HeaderSize = 7U;
        for (const auto PayloadSize : PayloadSizes)
        {
            std::vector<std::byte> Payload(PayloadSize);
            for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            {
                Payload[Index] = static_cast<std::byte>(Index);
            }
            const auto OriginalPayload = Payload;
            const auto Wire =
                Anytls::EncodeView(Anytls::FrameView{Anytls::Command::Push, 0x12345678U, Payload});
            ASSERT_EQ(Wire.size(), HeaderSize + PayloadSize);
            const std::array<std::byte, HeaderSize> ExpectedHeader{std::byte{0x02}, std::byte{0x12},
                std::byte{0x34}, std::byte{0x56}, std::byte{0x78}, static_cast<std::byte>(PayloadSize >> 8U),
                static_cast<std::byte>(PayloadSize)};
            EXPECT_TRUE(std::equal(ExpectedHeader.begin(), ExpectedHeader.end(), Wire.begin()));
            EXPECT_TRUE(std::equal(Payload.begin(), Payload.end(), Wire.begin() + HeaderSize));
            EXPECT_EQ(Payload, OriginalPayload);
        }

        const std::vector<std::byte> OversizedPayload(65536U);
        EXPECT_TRUE(
            Anytls::EncodeView(Anytls::FrameView{Anytls::Command::Push, 0x12345678U, OversizedPayload})
                .empty());
    }

    TEST(AnyTlsFrameEncoding, OwnedPayloadUsesReservedHeaderSpace)
    {
        constexpr std::size_t PayloadSize = 256U;
        constexpr std::size_t HeaderSize = 7U;
        std::vector<std::byte> Payload;
        Payload.reserve(PayloadSize + HeaderSize);
        Payload.resize(PayloadSize, std::byte{0x5A});
        const auto ReservedCapacity = Payload.capacity();
        const auto Wire =
            Anytls::Encode(Anytls::Frame{Anytls::Command::Push, 0x12345678U, std::move(Payload)});
        ASSERT_EQ(Wire.size(), PayloadSize + HeaderSize);
        EXPECT_EQ(Wire.capacity(), ReservedCapacity);
        EXPECT_EQ(Wire[5], std::byte{0x01});
        EXPECT_EQ(Wire[6], std::byte{0x00});
        EXPECT_TRUE(std::all_of(Wire.begin() + HeaderSize, Wire.end(),
            [](const std::byte Value) { return Value == std::byte{0x5A}; }));
    }
