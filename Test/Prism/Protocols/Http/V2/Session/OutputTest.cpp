/** @file OutputTest.cpp @brief 验证 HTTP/2 连接输出的顺序、计数和所有权。 */

#include <Prism/Protocols/Http/V2/Detail/ConnectionState.hpp>
#include <Prism/Protocols/Http/V2/Wire/Frame.hpp>

#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <span>
#include <string_view>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace H2Detail = Prism::Http2::Detail;

    /**
     * @brief 将帧字节追加到预期输出。
     * @param[in,out] Output 接收追加字节的缓冲。
     * @param Bytes 调用期间借用的帧字节。
     */
    auto Append(std::vector<std::byte>& Output, const std::span<const std::byte> Bytes)
        -> void
    {
        Output.insert(Output.end(), Bytes.begin(), Bytes.end());
    }

    TEST(ConnectionStateOutput, AppendsFramesInOrderAndResetsPendingCounts)
    {
        Net::io_context Context;
        H2Detail::ConnState Connection(Context.get_executor(), true);
        const std::array<std::byte, 8> Ping{std::byte{0x11}};
        const std::array<std::byte, 3> Data{std::byte{0x21}, std::byte{0x22}, std::byte{0x23}};
        const H2Detail::FrameParameters First{H2Detail::FrameType::Ping, H2Detail::FlagNone,
            H2Detail::ConnectionStreamId, Ping};
        const H2Detail::FrameParameters Second{H2Detail::FrameType::Data, H2Detail::FlagNone, 1, Data};
        const auto FirstWire = H2Detail::BuildFrame(First);
        const auto SecondWire = H2Detail::BuildFrame(Second);
        Connection.QueueFrame(First);
        Connection.QueueFrame(Second);
        EXPECT_EQ(Connection.PendingOutputBytes(), FirstWire.size() + SecondWire.size());
        EXPECT_EQ(Connection.PendingControlBytes(), FirstWire.size());

        std::vector<std::byte> Expected{std::byte{0x7f}};
        Append(Expected, FirstWire);
        Append(Expected, SecondWire);
        std::vector<std::byte> Output{std::byte{0x7f}};
        EXPECT_TRUE(Connection.Collect(Output));
        EXPECT_EQ(Output, Expected);
        EXPECT_EQ(Connection.PendingOutputBytes(), 0U);
        EXPECT_EQ(Connection.PendingControlBytes(), 0U);
        EXPECT_FALSE(Connection.Collect(Output));
        EXPECT_EQ(Output, Expected);

        Connection.QueueFrame(Second);
        std::vector<std::byte> Next;
        EXPECT_TRUE(Connection.Collect(Next));
        EXPECT_EQ(Next, SecondWire);
        EXPECT_EQ(Output, Expected);
    }

    TEST(ConnectionStateOutput, ClientPrefaceIsPrependedExactlyOnce)
    {
        Net::io_context Context;
        H2Detail::ConnState Connection(Context.get_executor(), false);
        std::vector<std::byte> Output{std::byte{0x7f}};
        EXPECT_FALSE(Connection.Collect(Output));
        const std::array<std::byte, 8> Ping{std::byte{0x42}};
        const H2Detail::FrameParameters Frame{H2Detail::FrameType::Ping, H2Detail::FlagNone,
            H2Detail::ConnectionStreamId, Ping};
        const auto Wire = H2Detail::BuildFrame(Frame);
        Connection.QueueFrame(Frame);
        EXPECT_EQ(Connection.PendingOutputBytes(), Wire.size());
        EXPECT_EQ(Connection.PendingControlBytes(), Wire.size());
        constexpr std::string_view Preface{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"};
        std::vector<std::byte> Expected{std::byte{0x7f}};
        Append(Expected, std::as_bytes(std::span{Preface.data(), Preface.size()}));
        Append(Expected, Wire);
        EXPECT_TRUE(Connection.Collect(Output));
        EXPECT_EQ(Output, Expected);
        EXPECT_EQ(Connection.PendingOutputBytes(), 0U);
        EXPECT_EQ(Connection.PendingControlBytes(), 0U);
        Connection.QueueFrame(Frame);
        std::vector<std::byte> Next;
        EXPECT_TRUE(Connection.Collect(Next));
        EXPECT_EQ(Next, Wire);
        EXPECT_EQ(Output, Expected);
    }

    TEST(ConnectionStateOutput, QueueOwnsPayloadAfterSubmission)
    {
        Net::io_context Context;
        H2Detail::ConnState Connection(Context.get_executor(), true);
        std::array<std::byte, 3> Data{std::byte{0x21}, std::byte{0x22}, std::byte{0x23}};
        const H2Detail::FrameParameters Frame{H2Detail::FrameType::Data, H2Detail::FlagNone, 1, Data};
        const auto Expected = H2Detail::BuildFrame(Frame);
        Connection.QueueFrame(Frame);
        Data.fill(std::byte{0});
        std::vector<std::byte> Output;
        EXPECT_TRUE(Connection.Collect(Output));
        EXPECT_EQ(Output, Expected);
    }

    TEST(ConnectionStateOutput, OversizedQueuedFrameRetainsEmptyEntrySemantics)
    {
        Net::io_context Context;
        const std::vector<std::byte> TooLarge(0x1000000U);
        const H2Detail::FrameParameters Frame{H2Detail::FrameType::Data, H2Detail::FlagNone, 1, TooLarge};
        H2Detail::ConnState Server(Context.get_executor(), true);
        Server.QueueFrame(Frame);
        EXPECT_EQ(Server.PendingOutputBytes(), 0U);
        EXPECT_EQ(Server.PendingControlBytes(), 0U);
        std::vector<std::byte> Output;
        EXPECT_TRUE(Server.Collect(Output));
        EXPECT_TRUE(Output.empty());
        EXPECT_FALSE(Server.Collect(Output));

        H2Detail::ConnState Client(Context.get_executor(), false);
        Client.QueueFrame(Frame);
        EXPECT_TRUE(Client.Collect(Output));
        constexpr std::string_view Preface{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"};
        const auto Expected = std::as_bytes(std::span{Preface.data(), Preface.size()});
        EXPECT_EQ(Output.size(), Expected.size());
        EXPECT_TRUE(std::ranges::equal(Output, Expected));
        EXPECT_FALSE(Client.Collect(Output));
    }
} // namespace
