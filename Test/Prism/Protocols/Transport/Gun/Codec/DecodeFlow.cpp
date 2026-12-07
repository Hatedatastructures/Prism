/**
 * @file DecodeFlow.cpp
 * @brief 验证 gRPC message decoder 的流式分段、多消息和错误边界。
 */

#include <Prism/Protocols/Transport/Gun/GrpcApi.hpp>
#include <Prism/Protocols/Transport/Gun/MessageParser.hpp>

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace
{
    /**
     * @brief 复制文本字节，用作消息载荷。
     * @param Value 调用期间借用的文本。
     * @return 包含相同字节的独立缓冲。
     */
    [[nodiscard]] auto Bytes(const std::string_view Value)
        -> std::vector<std::byte>
    {
        return std::vector<std::byte>(reinterpret_cast<const std::byte*>(Value.data()),
            reinterpret_cast<const std::byte*>(Value.data() + Value.size()));
    }

    /**
     * @brief 将输入字节追加到测试缓冲。
     * @param[in,out] Output 接收追加字节的缓冲。
     * @param Input 调用期间借用的输入字节。
     */
    auto Append(std::vector<std::byte>& Output, const std::span<const std::byte> Input)
        -> void
    {
        Output.insert(Output.end(), Input.begin(), Input.end());
    }
} // namespace

TEST(GunCodecDeep, DecodesPrefixAndPayloadAcrossSingleByteSegments)
{
    constexpr std::string_view Payload{"streamed-grpc-payload"};
    const auto PayloadBytes = Bytes(Payload);
    const auto Wire = Prism::Gun::Grpc::EncodeMessage(PayloadBytes);
    Prism::Gun::Grpc::MsgDecoder Decoder;
    std::vector<std::vector<std::byte>> Messages;

    for (std::size_t Index = 0; Index < Wire.size(); ++Index)
    {
        ASSERT_TRUE(Decoder.Feed(std::span<const std::byte>(Wire).subspan(Index, 1U), Messages));
        if (Index + 1U < Wire.size())
        {
            EXPECT_TRUE(Messages.empty());
            EXPECT_FALSE(Decoder.Empty());
        }
    }

    ASSERT_EQ(Messages.size(), 1U);
    EXPECT_EQ(Messages.front(), PayloadBytes);
    EXPECT_TRUE(Decoder.Empty());
}

TEST(GunCodecDeep, PreservesEmptyAndMultipleMessagesWithTrailingPartial)
{
    const auto Empty = Prism::Gun::Grpc::EncodeMessage({});
    const auto FirstBytes = Bytes("first-message");
    const auto SecondBytes = Bytes("second-message");
    const auto TrailingBytes = Bytes("trailing-message");
    const auto First = Prism::Gun::Grpc::EncodeMessage(FirstBytes);
    const auto Second = Prism::Gun::Grpc::EncodeMessage(SecondBytes);
    const auto Trailing = Prism::Gun::Grpc::EncodeMessage(TrailingBytes);
    std::vector<std::byte> Input;
    Append(Input, Empty);
    Append(Input, First);
    Append(Input, Second);
    Append(Input, std::span<const std::byte>(Trailing).first(3U));

    Prism::Gun::Grpc::MsgDecoder Decoder;
    std::vector<std::vector<std::byte>> Messages;
    ASSERT_TRUE(Decoder.Feed(Input, Messages));
    ASSERT_EQ(Messages.size(), 3U);
    EXPECT_TRUE(Messages[0].empty());
    EXPECT_EQ(Messages[1], FirstBytes);
    EXPECT_EQ(Messages[2], SecondBytes);
    EXPECT_FALSE(Decoder.Empty());

    ASSERT_TRUE(Decoder.Feed(std::span<const std::byte>(Trailing).subspan(3U), Messages));
    ASSERT_EQ(Messages.size(), 4U);
    EXPECT_EQ(Messages[3], TrailingBytes);
    EXPECT_TRUE(Decoder.Empty());
}

TEST(GunCodecDeep, RejectsCompressedAndOversizedMessagesWithoutPartialOutput)
{
    auto Compressed = Prism::Gun::Grpc::EncodeMessage(Bytes("compressed"));
    Compressed[0] = std::byte{1};
    Prism::Gun::Grpc::MsgDecoder CompressedDecoder;
    std::vector<std::vector<std::byte>> Messages;
    EXPECT_FALSE(CompressedDecoder.Feed(Compressed, Messages));
    EXPECT_TRUE(Messages.empty());

    constexpr std::size_t MaxMessageBytes = 8U;
    const std::array<std::byte, 5> Oversized{std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
        static_cast<std::byte>(MaxMessageBytes + 1U)};
    Prism::Gun::Grpc::MsgDecoder OversizedDecoder(MaxMessageBytes);
    EXPECT_FALSE(OversizedDecoder.Feed(Oversized, Messages));
    EXPECT_TRUE(Messages.empty());
}

TEST(GunCodecDeep, KeepsTruncatedPrefixAndPayloadPending)
{
    const auto Payload = Bytes("pending-payload");
    const auto Wire = Prism::Gun::Grpc::EncodeMessage(Payload);
    Prism::Gun::Grpc::MsgDecoder Decoder;
    std::vector<std::vector<std::byte>> Messages;

    ASSERT_TRUE(Decoder.Feed(std::span<const std::byte>(Wire).first(3U), Messages));
    EXPECT_TRUE(Messages.empty());
    EXPECT_FALSE(Decoder.Empty());
    ASSERT_TRUE(Decoder.Feed(std::span<const std::byte>(Wire).subspan(3U, Wire.size() - 4U), Messages));
    EXPECT_TRUE(Messages.empty());
    EXPECT_FALSE(Decoder.Empty());
    ASSERT_TRUE(Decoder.Feed(std::span<const std::byte>(Wire).last(1U), Messages));
    ASSERT_EQ(Messages.size(), 1U);
    EXPECT_EQ(Messages.front(), Payload);
    EXPECT_TRUE(Decoder.Empty());
}
