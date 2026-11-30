/**
 * @file FrameSizeSettingsTest.cpp
 * @brief HTTP/2 对端帧大小设置与本地接收项测试。
 */

#include <Prism/Protocols/Http2/Detail/Frame.hpp>
#include <Prism/Protocols/Http2/Session.hpp>

#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <system_error>
#include <vector>

namespace
{
    namespace H2 = Prism::Http2;
    namespace Net = boost::asio;
    using H2::Detail::FrameType;

    constexpr std::uint32_t WideDataBytes = 65'536U;
    constexpr std::array WideSettings{H2::SettingsEntry{H2::SettingsMaxFrameSize, WideDataBytes},
        H2::SettingsEntry{H2::SettingsInitialWindowSize, WideDataBytes}};

    TEST(H2Session, SentFrameAndWindowSettingsAcceptSingle64KiBReceiveItem)
    {
        Net::io_context IoContext;
        auto Client = std::make_shared<H2::Session>(IoContext.get_executor(), false);
        Client->SendSettings(WideSettings);
        const auto Opened = Client->OpenStream({{":method", "POST"}, {":path", "/"}}, false);
        ASSERT_TRUE(Opened);
        std::size_t Received = 0U;
        std::size_t DataItems = 0U;
        Client->OnData = [&Received, &DataItems](std::int32_t, std::span<const std::byte> Data)
        {
            ++DataItems;
            Received += Data.size();
        };
        const std::vector<std::byte> Payload(WideDataBytes, std::byte{0x42});
        const auto Wide =
            H2::Detail::BuildFrame({FrameType::Data, 0, static_cast<std::uint32_t>(*Opened), Payload});
        std::error_code ErrorCode;
        ASSERT_TRUE(Client->Feed(Wide, ErrorCode));
        EXPECT_FALSE(ErrorCode);
        EXPECT_EQ(Received, Payload.size());
        EXPECT_EQ(DataItems, 1U);
    }

    TEST(H2Session, PeerFrameAndWindowSettingsAllowSingle64KiBSubmission)
    {
        Net::io_context IoContext;
        H2::Session Client(IoContext.get_executor(), false);
        H2::Session Server(IoContext.get_executor(), true);
        Client.SendSettings(WideSettings);
        Server.SendSettings(WideSettings);

        std::vector<std::byte> Wire;
        std::error_code ErrorCode;
        ASSERT_TRUE(Client.Collect(Wire));
        ASSERT_TRUE(Server.Feed(Wire, ErrorCode));
        EXPECT_FALSE(ErrorCode);
        Wire.clear();
        ASSERT_TRUE(Server.Collect(Wire));
        ASSERT_TRUE(Client.Feed(Wire, ErrorCode));
        EXPECT_FALSE(ErrorCode);

        const auto Opened = Client.OpenStream({{":method", "POST"}, {":path", "/"}}, false);
        ASSERT_TRUE(Opened);
        Wire.clear();
        ASSERT_TRUE(Client.Collect(Wire));
        ASSERT_TRUE(Server.Feed(Wire, ErrorCode));
        ASSERT_FALSE(ErrorCode);

        const std::vector<std::byte> Payload(WideDataBytes, std::byte{0x43});
        EXPECT_EQ(Client.SubmitData(*Opened, Payload, false), H2::SubmitDataStatus::Accepted);
        Wire.clear();
        ASSERT_TRUE(Client.Collect(Wire));
        const auto Header = H2::Detail::ParseFrameHeader(Wire);
        ASSERT_TRUE(Header);
        EXPECT_EQ(Header->Type, FrameType::Data);
        EXPECT_EQ(Header->Length, WideDataBytes);
        EXPECT_EQ(Wire.size(), H2::Detail::FrameHeaderSize + WideDataBytes);

        std::size_t Received = 0U;
        std::size_t DataItems = 0U;
        Server.OnData = [&Received, &DataItems](std::int32_t, std::span<const std::byte> Data)
        {
            ++DataItems;
            Received += Data.size();
        };
        ASSERT_TRUE(Server.Feed(Wire, ErrorCode));
        EXPECT_FALSE(ErrorCode);
        EXPECT_EQ(Received, Payload.size());
        EXPECT_EQ(DataItems, 1U);
    }
} // namespace
