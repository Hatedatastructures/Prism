/** @file TcpFrame.cpp @brief DNS TCP 帧编码边界测试。 */

#include <Prism/Network/Dns/Detail/Message/Wire.hpp>

#include <boost/system/errc.hpp>
#include <gtest/gtest.h>

#include <cstdint>
#include <vector>

/** @brief 验证最大 TCP 帧可编码且超限返回 message_size。 */
TEST(DnsTransport, RejectsOversizedTcpFrameBeforeLengthEncoding)
{
    const std::vector<std::uint8_t> Maximum(Prism::Network::Dns::Detail::MaxFrameBytes, 0xA5);
    const std::vector<std::uint8_t> Oversized(Prism::Network::Dns::Detail::MaxFrameBytes + 1, 0xA5);

    const auto MaxFrame = Prism::Network::Dns::Detail::MakeTcpFrame(Maximum);
    ASSERT_TRUE(MaxFrame.has_value());
    EXPECT_EQ(MaxFrame->size(), Maximum.size() + 2);

    const auto OversizedFrame = Prism::Network::Dns::Detail::MakeTcpFrame(Oversized);
    ASSERT_FALSE(OversizedFrame.has_value());
    EXPECT_EQ(OversizedFrame.error(),
        boost::system::errc::make_error_code(boost::system::errc::message_size));
}
