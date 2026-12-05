/**
 * @file Accept.cpp
 * @brief WebSocket Accept 值与帧头编解码测试。
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <Prism/Protocols/Ws/Detail/Codec.hpp>
#include <gtest/gtest.h>

namespace
{

    namespace Ws = Prism::Ws;

    TEST(WsBeast, AcceptAndFrame)
    {
        // Sec-WebSocket-Accept 标准测试向量（RFC 6455 示例）
        const auto Accept = Ws::Detail::ComputeAccept("dGhlIHNhbXBsZSBub25jZQ==");
        EXPECT_EQ(Accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");

        // 帧编解码往返
        const std::string Payload = "hello websocket";
        std::array<std::byte, 128> Output{};
        const auto Written = Ws::Detail::EncodeFrame(
            Ws::Detail::FrameInput{Ws::Detail::Opcode::Binary, true,
                                   std::span<const std::byte>(
                                       reinterpret_cast<const std::byte*>(Payload.data()), Payload.size())},
            Output);
        EXPECT_GT(Written, 0u);

        Ws::Detail::FrameHeader Header{};
        EXPECT_TRUE(Ws::Detail::ParseFrameHeader(std::span<const std::byte>(Output).first(Written), Header));
        EXPECT_TRUE(Header.Fin);
        EXPECT_EQ(Header.Opcode, static_cast<std::uint8_t>(Ws::Detail::Opcode::Binary));
        EXPECT_FALSE(Header.Masked);
        EXPECT_EQ(Header.PayloadLen, Payload.size());
        EXPECT_EQ(Header.HeaderLen, 2u);
    }

} // namespace
