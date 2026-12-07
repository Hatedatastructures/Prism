/**
 * @file FrameTest.cpp
 * @brief Gun gRPC 帧与 varint 编解码值测试。
 */

#include <Prism/Protocols/Transport/Gun/Wire.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <span>
#include <string>

namespace
{

    namespace Gun = Prism::Gun;

    TEST(GunBeast, FrameRoundtrip)
    {
        const std::string Payload = "hello gun grpc";
        const auto Frame = Gun::EncodeFrame(std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(Payload.data()), Payload.size()));

        Gun::FrameHeader Header{};
        EXPECT_TRUE(Gun::ParseFrameHeader(
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(Frame.data()), Frame.size()),
            Header));
        EXPECT_EQ(Header.PayloadLen, Payload.size());
        EXPECT_EQ(Header.HeaderLen + Header.PayloadLen, Frame.size());

        // varint 编解码
        std::array<std::uint8_t, 5> Encoded{};
        const auto EncodedBytes = Gun::EncodeVarint(300, Encoded);
        std::uint32_t Value = 0;
        EXPECT_EQ(Gun::DecodeVarint(std::span<const std::uint8_t>(Encoded).first(EncodedBytes), Value),
            EncodedBytes);
        EXPECT_EQ(Value, 300u);
    }

} // namespace
