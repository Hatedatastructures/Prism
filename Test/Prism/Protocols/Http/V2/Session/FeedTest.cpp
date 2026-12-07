/**
 * @file FeedTest.cpp
 * @brief HTTP/2 ConnState::Feed 的跨读缓冲、前导码和重试行为测试。
 */

#include <Prism/Protocols/Http/V2/Detail/ConnectionState.hpp>
#include <Prism/Protocols/Http/V2/Wire/Frame.hpp>

#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace
{
    namespace H2Detail = Prism::Http2::Detail;
    namespace Net = boost::asio;

    /** @brief 记录帧分发尝试及成功结果的测试接收器。 */
    class FrameSink final
    {
    public:
        /** @brief 拥有一次帧分发的帧头与载荷副本。 */
        struct DispatchRecord final
        {
            H2Detail::FrameHeader Header;
            std::vector<std::byte> Payload;
        };

        [[nodiscard]] auto ValidateHeaderSequence(const H2Detail::FrameHeader&, std::error_code&)
            -> bool
        {
            return true;
        }

        [[nodiscard]] auto Dispatch(const H2Detail::FrameHeader& Header,
            const std::span<const std::byte> Payload, std::error_code& ErrorCode)
            -> bool
        {
            DispatchRecord Record{Header, std::vector<std::byte>(Payload.begin(), Payload.end())};
            Attempted_.push_back(Record);
            if (Attempted_.size() == ThrowOnAttempt_)
            {
                throw std::runtime_error("Synthetic dispatch failure");
            }
            if (Attempted_.size() == FailOnAttempt_)
            {
                ErrorCode = Prism::make_error_code(Prism::Error::ProtocolError);
                return false;
            }
            Committed_.push_back(std::move(Record));
            return true;
        }

        auto SetThrowOnAttempt(const std::size_t Attempt) noexcept
            -> void
        {
            ThrowOnAttempt_ = Attempt;
        }

        auto SetFailOnAttempt(const std::size_t Attempt) noexcept
            -> void
        {
            FailOnAttempt_ = Attempt;
        }

        [[nodiscard]] auto Attempted() const noexcept
            -> const std::vector<DispatchRecord>&
        {
            return Attempted_;
        }

        [[nodiscard]] auto Committed() const noexcept
            -> const std::vector<DispatchRecord>&
        {
            return Committed_;
        }

    private:
        std::vector<DispatchRecord> Attempted_;
        std::vector<DispatchRecord> Committed_;
        std::size_t ThrowOnAttempt_{0U};
        std::size_t FailOnAttempt_{0U};
    };

    /**
     * @brief 将字符串视图转换为只读字节视图。
     * @param Text 借用的字符串视图。
     * @return 指向原字符串缓冲的字节视图；使用期间原缓冲须保持有效。
     */
    [[nodiscard]] auto BytesOf(const std::string_view Text)
        -> std::span<const std::byte>
    {
        return std::as_bytes(std::span<const char>{Text.data(), Text.size()});
    }

    auto ExpectPingRecord(const FrameSink::DispatchRecord& Record, const std::span<const std::byte> Payload)
        -> void
    {
        EXPECT_EQ(Record.Header.Type, H2Detail::FrameType::Ping);
        EXPECT_EQ(Record.Header.StreamId, H2Detail::ConnectionStreamId);
        ASSERT_EQ(Record.Header.Length, static_cast<std::uint32_t>(Payload.size()));
        ASSERT_EQ(Record.Payload.size(), Payload.size());
        EXPECT_TRUE(std::ranges::equal(Record.Payload, Payload));
    }

    TEST(ConnectionStateFeed, ServerFragmentedPingDispatchesInOrder)
    {
        Net::io_context IoContext;
        H2Detail::ConnState Connection(IoContext.get_executor(), true);
        FrameSink Sink;
        std::error_code ErrorCode;
        constexpr std::string_view Preface{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"};
        const std::array<std::byte, 8> FirstPayload{std::byte{0x01}, std::byte{0x02}, std::byte{0x03},
            std::byte{0x04}, std::byte{0x05}, std::byte{0x06}, std::byte{0x07}, std::byte{0x08}};
        const std::array<std::byte, 8> SecondPayload{std::byte{0x11}, std::byte{0x12}, std::byte{0x13},
            std::byte{0x14}, std::byte{0x15}, std::byte{0x16}, std::byte{0x17}, std::byte{0x18}};
        const auto FirstFrame = H2Detail::BuildFrame(
            {H2Detail::FrameType::Ping, H2Detail::FlagNone, H2Detail::ConnectionStreamId, FirstPayload});
        const auto SecondFrame = H2Detail::BuildFrame(
            {H2Detail::FrameType::Ping, H2Detail::FlagNone, H2Detail::ConnectionStreamId, SecondPayload});

        for (const auto Value : BytesOf(Preface))
        {
            ErrorCode = Prism::make_error_code(Prism::Error::ProtocolError);
            ASSERT_TRUE(Connection.Feed(std::span<const std::byte>(&Value, 1U), ErrorCode, Sink));
            ASSERT_FALSE(ErrorCode);
            EXPECT_TRUE(Sink.Attempted().empty());
        }

        for (std::size_t Index = 0; Index < FirstFrame.size(); ++Index)
        {
            ErrorCode = Prism::make_error_code(Prism::Error::ProtocolError);
            ASSERT_TRUE(
                Connection.Feed(std::span<const std::byte>(FirstFrame).subspan(Index, 1U), ErrorCode, Sink));
            ASSERT_FALSE(ErrorCode);
            auto ExpectedAttempts = 0U;
            if (Index + 1U == FirstFrame.size())
            {
                ExpectedAttempts = 1U;
            }
            ASSERT_EQ(Sink.Attempted().size(), ExpectedAttempts);
        }
        ASSERT_EQ(Sink.Committed().size(), 1U);
        ExpectPingRecord(Sink.Committed().front(), FirstPayload);

        for (std::size_t Index = 0; Index < SecondFrame.size(); ++Index)
        {
            ErrorCode = Prism::make_error_code(Prism::Error::ProtocolError);
            ASSERT_TRUE(
                Connection.Feed(std::span<const std::byte>(SecondFrame).subspan(Index, 1U), ErrorCode, Sink));
            ASSERT_FALSE(ErrorCode);
            auto ExpectedAttempts = 1U;
            if (Index + 1U == SecondFrame.size())
            {
                ExpectedAttempts = 2U;
            }
            ASSERT_EQ(Sink.Attempted().size(), ExpectedAttempts);
        }
        ASSERT_EQ(Sink.Committed().size(), 2U);
        ExpectPingRecord(Sink.Committed()[0], FirstPayload);
        ExpectPingRecord(Sink.Committed()[1], SecondPayload);
    }

    TEST(ConnectionStateFeed, RejectsCorruptedPrefaceWithoutDispatch)
    {
        Net::io_context IoContext;
        H2Detail::ConnState Connection(IoContext.get_executor(), true);
        FrameSink Sink;
        std::error_code ErrorCode;
        constexpr std::string_view Preface{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"};
        const auto PrefaceBytes = BytesOf(Preface);
        const auto Half = PrefaceBytes.size() / 2U;
        std::vector<std::byte> Corrupted(PrefaceBytes.begin(), PrefaceBytes.end());
        Corrupted[Half] = std::byte{0xFF};

        ErrorCode = Prism::make_error_code(Prism::Error::ProtocolError);
        ASSERT_TRUE(Connection.Feed(PrefaceBytes.first(Half), ErrorCode, Sink));
        EXPECT_FALSE(ErrorCode);
        EXPECT_TRUE(Sink.Attempted().empty());

        EXPECT_FALSE(Connection.Feed(std::span<const std::byte>(Corrupted).subspan(Half), ErrorCode, Sink));
        EXPECT_EQ(ErrorCode, Prism::make_error_code(Prism::Error::ProtocolError));
        EXPECT_TRUE(Sink.Attempted().empty());
        EXPECT_TRUE(Sink.Committed().empty());
    }

    TEST(ConnectionStateFeed, ClientRetriesOnlyUncommittedFrameAfterDispatchThrow)
    {
        Net::io_context IoContext;
        H2Detail::ConnState Connection(IoContext.get_executor(), false);
        FrameSink Sink;
        Sink.SetThrowOnAttempt(2U);
        std::error_code ErrorCode;
        const std::array<std::byte, 8> FirstPayload{std::byte{0x21}, std::byte{0x22}, std::byte{0x23},
            std::byte{0x24}, std::byte{0x25}, std::byte{0x26}, std::byte{0x27}, std::byte{0x28}};
        const std::array<std::byte, 8> SecondPayload{std::byte{0x31}, std::byte{0x32}, std::byte{0x33},
            std::byte{0x34}, std::byte{0x35}, std::byte{0x36}, std::byte{0x37}, std::byte{0x38}};
        const auto FirstFrame = H2Detail::BuildFrame(
            {H2Detail::FrameType::Ping, H2Detail::FlagNone, H2Detail::ConnectionStreamId, FirstPayload});
        const auto SecondFrame = H2Detail::BuildFrame(
            {H2Detail::FrameType::Ping, H2Detail::FlagNone, H2Detail::ConnectionStreamId, SecondPayload});
        std::vector<std::byte> Batch;
        Batch.reserve(FirstFrame.size() + SecondFrame.size());
        Batch.insert(Batch.end(), FirstFrame.begin(), FirstFrame.end());
        Batch.insert(Batch.end(), SecondFrame.begin(), SecondFrame.end());

        EXPECT_THROW((void)Connection.Feed(Batch, ErrorCode, Sink), std::runtime_error);
        ASSERT_EQ(Sink.Attempted().size(), 2U);
        ASSERT_EQ(Sink.Committed().size(), 1U);
        ExpectPingRecord(Sink.Attempted()[0], FirstPayload);
        ExpectPingRecord(Sink.Attempted()[1], SecondPayload);
        ExpectPingRecord(Sink.Committed()[0], FirstPayload);

        ErrorCode = Prism::make_error_code(Prism::Error::ProtocolError);
        EXPECT_TRUE(Connection.Feed(std::span<const std::byte>{}, ErrorCode, Sink));
        EXPECT_FALSE(ErrorCode);
        ASSERT_EQ(Sink.Attempted().size(), 3U);
        ASSERT_EQ(Sink.Committed().size(), 2U);
        ExpectPingRecord(Sink.Attempted()[0], FirstPayload);
        ExpectPingRecord(Sink.Attempted()[1], SecondPayload);
        ExpectPingRecord(Sink.Attempted()[2], SecondPayload);
        ExpectPingRecord(Sink.Committed()[0], FirstPayload);
        ExpectPingRecord(Sink.Committed()[1], SecondPayload);
    }

    TEST(ConnectionStateFeed, FailedDispatchConsumesItsFrameAndKeepsLaterBytes)
    {
        Net::io_context IoContext;
        H2Detail::ConnState Connection(IoContext.get_executor(), false);
        FrameSink Sink;
        Sink.SetFailOnAttempt(2U);
        std::error_code ErrorCode;
        const std::array<std::byte, 8> FirstPayload{std::byte{0x01}};
        const std::array<std::byte, 8> SecondPayload{std::byte{0x02}};
        const std::array<std::byte, 8> ThirdPayload{std::byte{0x03}};
        const auto FirstFrame = H2Detail::BuildFrame(
            {H2Detail::FrameType::Ping, H2Detail::FlagNone, H2Detail::ConnectionStreamId, FirstPayload});
        const auto SecondFrame = H2Detail::BuildFrame(
            {H2Detail::FrameType::Ping, H2Detail::FlagNone, H2Detail::ConnectionStreamId, SecondPayload});
        const auto ThirdFrame = H2Detail::BuildFrame(
            {H2Detail::FrameType::Ping, H2Detail::FlagNone, H2Detail::ConnectionStreamId, ThirdPayload});
        ASSERT_TRUE(Connection.Feed(std::span<const std::byte>(FirstFrame).first(1U), ErrorCode, Sink));
        std::vector<std::byte> Batch(FirstFrame.begin() + 1, FirstFrame.end());
        Batch.insert(Batch.end(), SecondFrame.begin(), SecondFrame.end());
        Batch.insert(Batch.end(), ThirdFrame.begin(), ThirdFrame.end());

        EXPECT_FALSE(Connection.Feed(Batch, ErrorCode, Sink));
        EXPECT_EQ(ErrorCode, Prism::make_error_code(Prism::Error::ProtocolError));
        ASSERT_EQ(Sink.Attempted().size(), 2U);
        ASSERT_EQ(Sink.Committed().size(), 1U);
        ExpectPingRecord(Sink.Attempted()[0], FirstPayload);
        ExpectPingRecord(Sink.Attempted()[1], SecondPayload);
        EXPECT_TRUE(Connection.Feed(std::span<const std::byte>{}, ErrorCode, Sink));
        EXPECT_FALSE(ErrorCode);
        ASSERT_EQ(Sink.Attempted().size(), 3U);
        ASSERT_EQ(Sink.Committed().size(), 2U);
        ExpectPingRecord(Sink.Attempted()[2], ThirdPayload);
        ExpectPingRecord(Sink.Committed()[1], ThirdPayload);
    }
} // namespace
