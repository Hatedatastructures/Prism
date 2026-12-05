/**
 * @file FrameTest.cpp
 * @brief Yamux 帧构造与解析值测试。
 */

#include <cstdint>
#include <span>
#include <string>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Mux/Yamux/Yamux.hpp>
#include <gtest/gtest.h>

namespace
{

    namespace Yamux = Prism::Mux::Yamux;
    using Prism::Error;

    TEST(YamuxFrame, BuildDataRoundtrip)
    {
        const std::string Payload = "yamux Data";
        const auto Wire =
            Yamux::Detail::BuildData(Yamux::Flags::Ack, 7,
                std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(Payload.data()), Payload.size()));
        Yamux::FrameHeader Header{};
        EXPECT_EQ(Yamux::Detail::ParseHeader(std::span<const std::uint8_t>(Wire), Header), Error::None);
        EXPECT_EQ(Header.Type, Yamux::MessageType::Data);
        EXPECT_TRUE(Yamux::HasFlag(Header.flag, Yamux::Flags::Ack));
        EXPECT_EQ(Header.StreamId, 7u);
    }

} // namespace
