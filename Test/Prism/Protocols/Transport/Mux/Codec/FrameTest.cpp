/**
 * @file FrameTest.cpp
 * @brief Smux 帧构造与解析值测试。
 */

#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/Transport/Mux/Smux/Smux.hpp>

#include <gtest/gtest.h>

#include <cstdint>
#include <span>
#include <string>

namespace
{

    namespace Smux = Prism::Mux::Smux;
    using Prism::Error;

    TEST(SmuxFrame, BuildPushRoundtrip)
    {
        const std::string Payload = "smux Data";
        const auto Wire = Smux::Detail::BuildPush(42,
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(Payload.data()),
                Payload.size()));
        Smux::FrameHeader Header{};
        EXPECT_EQ(Smux::Detail::ParseHeader(std::span<const std::uint8_t>(Wire), Header), Error::None);
        EXPECT_EQ(Header.cmd, Smux::Command::Push);
        EXPECT_EQ(Header.StreamId, 42u);
        EXPECT_EQ(
            std::string(reinterpret_cast<const char*>(Wire.data() + Smux::FrameHdrsize), Payload.size()),
            Payload);
    }

} // namespace
