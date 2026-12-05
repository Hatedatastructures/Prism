/**
 * @file RoundTest.cpp
 * @brief TUIC connect、packet 与 heartbeat 编解码测试。
 */

#include <Prism/Protocols/Tuic/Codec.hpp>
#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

namespace
{
    using TuicAddressType = Prism::Tuic::AddressType;
    using TuicMessage = Prism::Tuic::Message;

    /**
     * @brief 复制测试文本为数据报载荷。
     * @param Text 调用期间借用的文本。
     * @return 按值拥有的载荷字节。
     */
    [[nodiscard]] auto MakePayload(const std::string_view Text)
        -> Prism::Tuic::DatagramPayload
    {
        const auto* Data = reinterpret_cast<const std::uint8_t*>(Text.data());
        return {Data, Data + Text.size()};
    }

    /**
     * @brief 将载荷字节借用为文本视图。
     * @param Payload 须在使用返回视图期间保持有效的载荷。
     * @return 指向载荷存储的文本视图。
     */
    [[nodiscard]] auto PayloadText(const Prism::Tuic::DatagramPayload& Payload)
        -> std::string_view
    {
        return {reinterpret_cast<const char*>(Payload.data()), Payload.size()};
    }

    TEST(TuicCodec, ConnectRoundtrip)
    {
        TuicMessage Message;
        Message.Cmd = Prism::Tuic::CmdConnect;
        Message.dst.Type = TuicAddressType::Ipv4;
        Message.dst.Host = "127.0.0.1";
        Message.dst.Port = 8080;

        const auto Wire = Prism::Tuic::Build(Message);
        const std::vector<std::uint8_t> Expected{0x05, 0x01, 0x01, 127, 0, 0, 1, 0x1f, 0x90};
        ASSERT_EQ(Wire, Expected);
        TuicMessage Result;
        std::size_t Consumed = 0;
        ASSERT_EQ(Prism::Tuic::Parse(Wire, Result, Consumed), Prism::Error::None);
        EXPECT_EQ(Consumed, Wire.size());
        EXPECT_EQ(Result.Cmd, Prism::Tuic::CmdConnect);
        EXPECT_EQ(Result.dst.Host, "127.0.0.1");
        EXPECT_EQ(Result.dst.Port, 8080);
    }

    TEST(TuicCodec, PacketRoundtrip)
    {
        TuicMessage Message;
        Message.Cmd = Prism::Tuic::CmdPacket;
        Message.AssocId = 3;
        Message.PktId = 9;
        Message.dst.Type = TuicAddressType::Ipv4;
        Message.dst.Host = "8.8.8.8";
        Message.dst.Port = 53;
        Message.payload = MakePayload("dns payload");

        const auto Wire = Prism::Tuic::Build(Message);
        const std::vector<std::uint8_t> Expected{
            0x05, 0x02, 0x00, 0x03, 0x00, 0x09, 0x01, 0x00, 0x00, 0x0b,
            0x01, 8, 8, 8, 8, 0x00, 0x35, 'd', 'n', 's', ' ', 'p', 'a', 'y', 'l', 'o', 'a', 'd'};
        ASSERT_EQ(Wire, Expected);
        TuicMessage Result;
        std::size_t Consumed = 0;
        ASSERT_EQ(Prism::Tuic::Parse(Wire, Result, Consumed), Prism::Error::None);
        EXPECT_EQ(Consumed, Wire.size());
        EXPECT_EQ(Result.Cmd, Prism::Tuic::CmdPacket);
        EXPECT_EQ(Result.AssocId, 3);
        EXPECT_EQ(Result.PktId, 9);
        EXPECT_EQ(Result.dst.Host, "8.8.8.8");
        EXPECT_EQ(PayloadText(Result.payload), "dns payload");
    }

    TEST(TuicCodec, Heartbeat)
    {
        TuicMessage Message;
        Message.Cmd = Prism::Tuic::CmdHeartbeat;
        const auto Wire = Prism::Tuic::Build(Message);
        const std::vector<std::uint8_t> Expected{0x05, 0x04};
        ASSERT_EQ(Wire, Expected);
        TuicMessage Result;
        std::size_t Consumed = 0;
        ASSERT_EQ(Prism::Tuic::Parse(Wire, Result, Consumed), Prism::Error::None);
        EXPECT_EQ(Consumed, Wire.size());
        EXPECT_EQ(Result.Cmd, Prism::Tuic::CmdHeartbeat);
    }
} // namespace
