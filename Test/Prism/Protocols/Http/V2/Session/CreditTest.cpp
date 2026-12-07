/** @file CreditTest.cpp @brief 接收额度随实际消费、丢弃及流退休归还。 */
#include <Prism/Protocols/Http/V2/Detail/StreamControl.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Http/V2/Wire/Frame.hpp>

#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <system_error>
#include <vector>

namespace
{
    namespace H2 = Prism::Http2;
    namespace Net = boost::asio;

    TEST(H2ClosedStreamHistory, MergesOutOfOrderIdsWithoutClosingGaps)
    {
        H2::Detail::ClosedStreamHistory History;
        for (std::uint32_t Id = 1; Id < 20000; Id += 4)
            History.Record(Id);
        EXPECT_EQ(History.RangeCount(), 5000U);
        EXPECT_FALSE(History.Contains(3));
        for (std::uint32_t Id = 3; Id < 20000; Id += 4)
            History.Record(Id);
        EXPECT_EQ(History.RangeCount(), 1U);
        for (std::uint32_t Id = 1; Id < 20000; Id += 2)
            EXPECT_TRUE(History.Contains(Id));
        EXPECT_FALSE(History.Contains(20001));
        EXPECT_FALSE(History.Contains(2));
        History.Record(4);
        History.Record(2);
        History.Record(4);
        EXPECT_EQ(History.RangeCount(), 2U);
        EXPECT_TRUE(History.Contains(2));
        EXPECT_TRUE(History.Contains(4));
        EXPECT_FALSE(History.Contains(6));
    }

    /** @brief 装配 HTTP/2 接收信用测试的上下文与服务端会话。 */
    struct ReceiveFixture final
    {
        Net::io_context Io;
        H2::Session Server;
        std::error_code Error;
        std::size_t Received{0};

        explicit ReceiveFixture(const H2::ReceiveCreditPolicy Policy = H2::ReceiveCreditPolicy::Deferred)
            : Server(Io.get_executor(), true, Policy)
        {
        }

        [[nodiscard]] auto Start()
            -> bool
        {
            Server.OnData = [this](std::int32_t, const std::span<const std::byte> Data)
            { Received += Data.size(); };
            Server.SendSettings();
            std::vector<std::byte> Initial;
            if (!Server.Collect(Initial))
                return false;
            constexpr std::string_view Preface{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"};
            if (!Server.Feed(std::as_bytes(std::span(Preface)), Error))
                return false;
            const auto Headers =
                H2::Detail::BuildFrame({H2::Detail::FrameType::Headers, H2::Detail::FlagEndHeaders, 1, {}});
            return Server.Feed(Headers, Error);
        }

        [[nodiscard]] auto FeedDataForStream(const std::uint32_t StreamId, const std::uint8_t Flags = 0)
            -> bool
        {
            const std::vector<std::byte> Body(16U * 1024U, std::byte{0x42});
            const auto Frame = H2::Detail::BuildFrame({H2::Detail::FrameType::Data, Flags, StreamId, Body});
            return Server.Feed(Frame, Error);
        }

        [[nodiscard]] auto FeedData(const std::uint8_t Flags = 0)
            -> bool
        {
            return FeedDataForStream(1, Flags);
        }
    };

    /** @brief 指定连接与流窗口更新次数和增量的预期。 */
    struct ReceiveUpdateExpectation final
    {
        std::size_t ConnectionUpdates{1};
        std::size_t StreamUpdates{1};
        std::size_t Increment{16384U};
    };

    auto ExpectUpdates(const std::vector<std::byte>& Wire, const ReceiveUpdateExpectation& Expected = {})
        -> void
    {
        std::size_t Offset = 0;
        std::size_t ConnectionCount = 0;
        std::size_t StreamCount = 0;
        while (Offset < Wire.size())
        {
            const auto Remaining = std::span<const std::byte>(Wire).subspan(Offset);
            const auto Header = H2::Detail::ParseFrameHeader(Remaining);
            ASSERT_TRUE(Header);
            ASSERT_EQ(Header->Type, H2::Detail::FrameType::WindowUpdate);
            ASSERT_EQ(Header->Length, 4U);
            ASSERT_LE(H2::Detail::FrameHeaderSize + Header->Length, Remaining.size());
            EXPECT_EQ(H2::Detail::DecodeU31(Remaining.subspan(H2::Detail::FrameHeaderSize, 4)),
                Expected.Increment);
            if (Header->StreamId == 0)
                ++ConnectionCount;
            else
            {
                EXPECT_EQ(Header->StreamId, 1U);
                ++StreamCount;
            }
            Offset += H2::Detail::FrameHeaderSize + Header->Length;
        }
        EXPECT_EQ(ConnectionCount, Expected.ConnectionUpdates);
        EXPECT_EQ(StreamCount, Expected.StreamUpdates);
    }

    TEST(H2ReceiveCredit, ReturnsBatchedCreditOnlyAfterConsumption)
    {
        ReceiveFixture Fixture;
        ASSERT_TRUE(Fixture.Start());
        ASSERT_TRUE(Fixture.FeedData());
        EXPECT_EQ(Fixture.Received, 16384U);
        std::vector<std::byte> Wire;
        EXPECT_FALSE(Fixture.Server.Collect(Wire));
        EXPECT_FALSE(Fixture.Server.ConsumeData(1, 8192));
        EXPECT_FALSE(Fixture.Server.Collect(Wire));
        EXPECT_FALSE(Fixture.Server.ConsumeData(1, 8192));
        ASSERT_TRUE(Fixture.FeedData());
        EXPECT_TRUE(Fixture.Server.ConsumeData(1, 16384));
        ASSERT_TRUE(Fixture.Server.Collect(Wire));
        ExpectUpdates(Wire, {1, 1, 32768U});
        Wire.clear();
        EXPECT_FALSE(Fixture.Server.ConsumeData(1, 16384));
        EXPECT_FALSE(Fixture.Server.Collect(Wire));
    }

    TEST(H2ReceiveCredit, TwoMaximumFramesShareOneLowConcurrencyRestore)
    {
        ReceiveFixture Fixture;
        ASSERT_TRUE(Fixture.Start());
        ASSERT_TRUE(Fixture.FeedData());
        ASSERT_TRUE(Fixture.FeedData());

        EXPECT_FALSE(Fixture.Server.ConsumeData(1, 16384U));
        std::vector<std::byte> Wire;
        EXPECT_FALSE(Fixture.Server.Collect(Wire));

        ASSERT_TRUE(Fixture.Server.ConsumeData(1, 16384U));
        ASSERT_TRUE(Fixture.Server.Collect(Wire));
        ExpectUpdates(Wire, {1, 1, 32768U});
    }

    TEST(H2ReceiveCredit, AutomaticPolicyRestoresEachMaximumFrame)
    {
        ReceiveFixture Fixture{H2::ReceiveCreditPolicy::Automatic};
        ASSERT_TRUE(Fixture.Start());
        ASSERT_TRUE(Fixture.FeedData());
        ASSERT_TRUE(Fixture.FeedData());
        EXPECT_EQ(Fixture.Received, 32768U);

        std::vector<std::byte> Wire;
        ASSERT_TRUE(Fixture.Server.Collect(Wire));
        ExpectUpdates(Wire, {2, 2, 16384U});
    }

    TEST(H2ReceiveCredit, UnconsumedStreamCannotExceedAdvertisedWindow)
    {
        ReceiveFixture Fixture;
        ASSERT_TRUE(Fixture.Start());
        ASSERT_TRUE(Fixture.FeedData());
        ASSERT_TRUE(Fixture.FeedData());
        ASSERT_TRUE(Fixture.FeedData());
        EXPECT_FALSE(Fixture.FeedData());
        EXPECT_TRUE(Fixture.Error);
        EXPECT_EQ(Fixture.Received, 3U * 16384U);
    }

    TEST(H2ReceiveCredit, ManyStreamsBatchConsumedCreditAndContinueReceiving)
    {
        ReceiveFixture Fixture;
        ASSERT_TRUE(Fixture.Start());
        for (std::uint32_t Id = 3; Id <= 31U; Id += 2U)
        {
            const auto Headers =
                H2::Detail::BuildFrame({H2::Detail::FrameType::Headers, H2::Detail::FlagEndHeaders, Id, {}});
            ASSERT_TRUE(Fixture.Server.Feed(Headers, Fixture.Error));
            ASSERT_FALSE(Fixture.Error);
        }
        ASSERT_TRUE(Fixture.FeedData());
        ASSERT_TRUE(Fixture.FeedData());
        EXPECT_EQ(Fixture.Received, 32768U);
        std::vector<std::byte> Wire;
        for (std::size_t Index = 0; Index < 3U; ++Index)
        {
            EXPECT_FALSE(Fixture.Server.ConsumeData(1, 8192U));
            EXPECT_FALSE(Fixture.Server.Collect(Wire));
        }
        ASSERT_TRUE(Fixture.Server.ConsumeData(1, 8192U));
        ASSERT_TRUE(Fixture.Server.Collect(Wire));
        ExpectUpdates(Wire, {1, 1, 32768U});

        ASSERT_TRUE(Fixture.FeedData());
        ASSERT_TRUE(Fixture.FeedData());
        EXPECT_EQ(Fixture.Received, 65536U);
        Wire.clear();
        ASSERT_TRUE(Fixture.Server.ConsumeData(1, 32768U));
        ASSERT_TRUE(Fixture.Server.Collect(Wire));
        ExpectUpdates(Wire, {1, 1, 32768U});
        EXPECT_FALSE(Fixture.Error);
    }

    TEST(H2ReceiveCredit, DecreasingStreamCountRetainsPendingCredit)
    {
        ReceiveFixture Fixture;
        ASSERT_TRUE(Fixture.Start());
        for (std::uint32_t Id = 3; Id <= 31U; Id += 2U)
        {
            const auto Headers =
                H2::Detail::BuildFrame({H2::Detail::FrameType::Headers, H2::Detail::FlagEndHeaders, Id, {}});
            ASSERT_TRUE(Fixture.Server.Feed(Headers, Fixture.Error));
        }
        ASSERT_TRUE(Fixture.FeedData());
        ASSERT_TRUE(Fixture.FeedData());
        EXPECT_FALSE(Fixture.Server.ConsumeData(1, 16384U));
        std::vector<std::byte> Wire;
        EXPECT_FALSE(Fixture.Server.Collect(Wire));
        const auto Reset = H2::Detail::BuildFrame(
            {H2::Detail::FrameType::RstStream, 0, 31, H2::Detail::EncodeRstStream(H2::ErrorCancel)});
        ASSERT_TRUE(Fixture.Server.Feed(Reset, Fixture.Error));
        EXPECT_FALSE(Fixture.Server.Collect(Wire));
        ASSERT_TRUE(Fixture.Server.ConsumeData(1, 16384U));
        ASSERT_TRUE(Fixture.Server.Collect(Wire));
        ExpectUpdates(Wire, {1, 1, 32768U});
        ASSERT_TRUE(Fixture.FeedData());
        EXPECT_EQ(Fixture.Received, 49152U);
        EXPECT_FALSE(Fixture.Error);
    }

    TEST(H2ReceiveCredit, PaddingIsCreditedWithoutWaitingForApplicationConsumption)
    {
        ReceiveFixture Fixture;
        ASSERT_TRUE(Fixture.Start());
        std::vector<std::byte> Body(16384, std::byte{0x42});
        Body.front() = std::byte{255};
        const auto Frame =
            H2::Detail::BuildFrame({H2::Detail::FrameType::Data, H2::Detail::FlagPadded, 1, Body});
        ASSERT_TRUE(Fixture.Server.Feed(Frame, Fixture.Error));
        EXPECT_EQ(Fixture.Received, 16128U);
        std::vector<std::byte> Wire;
        EXPECT_FALSE(Fixture.Server.Collect(Wire));
        EXPECT_FALSE(Fixture.Server.ConsumeData(1, Fixture.Received));
        ASSERT_TRUE(Fixture.FeedData());
        EXPECT_TRUE(Fixture.Server.ConsumeData(1, 16384U));
        ASSERT_TRUE(Fixture.Server.Collect(Wire));
        ExpectUpdates(Wire, {1, 1, 32768U});
    }

    TEST(H2ReceiveCredit, RetiredStreamReturnsOutstandingConnectionCredit)
    {
        ReceiveFixture Fixture;
        ASSERT_TRUE(Fixture.Start());
        ASSERT_TRUE(Fixture.Server.SubmitHeaders(1, {{":status", "200"}}, true));
        std::vector<std::byte> Wire;
        ASSERT_TRUE(Fixture.Server.Collect(Wire));
        Wire.clear();
        ASSERT_TRUE(Fixture.FeedData(H2::Detail::FlagEndStream));
        EXPECT_FALSE(Fixture.Server.Collect(Wire));
        EXPECT_FALSE(Fixture.Server.ConsumeData(1, 16384));
        EXPECT_FALSE(Fixture.Server.Collect(Wire));
        const auto Headers =
            H2::Detail::BuildFrame({H2::Detail::FrameType::Headers, H2::Detail::FlagEndHeaders, 3, {}});
        ASSERT_TRUE(Fixture.Server.Feed(Headers, Fixture.Error));
        ASSERT_TRUE(Fixture.FeedDataForStream(3));
        EXPECT_TRUE(Fixture.Server.ConsumeData(3, 16384));
        ASSERT_TRUE(Fixture.Server.Collect(Wire));
        ExpectUpdates(Wire, {1, 0, 32768U});
        EXPECT_FALSE(Fixture.Server.ConsumeData(1, 16384));
        EXPECT_FALSE(Fixture.Server.Collect(Wire));
    }

    TEST(H2ReceiveCredit, ResetDiscardsOutstandingConnectionCredit)
    {
        ReceiveFixture Fixture;
        ASSERT_TRUE(Fixture.Start());
        ASSERT_TRUE(Fixture.FeedData());
        const auto Reset = H2::Detail::BuildFrame(
            {H2::Detail::FrameType::RstStream, 0, 1, H2::Detail::EncodeRstStream(H2::ErrorCancel)});
        ASSERT_TRUE(Fixture.Server.Feed(Reset, Fixture.Error));
        std::vector<std::byte> Wire;
        EXPECT_FALSE(Fixture.Server.Collect(Wire));
        const auto Headers =
            H2::Detail::BuildFrame({H2::Detail::FrameType::Headers, H2::Detail::FlagEndHeaders, 3, {}});
        ASSERT_TRUE(Fixture.Server.Feed(Headers, Fixture.Error));
        ASSERT_TRUE(Fixture.FeedDataForStream(3));
        EXPECT_TRUE(Fixture.Server.ConsumeData(3, 16384));
        ASSERT_TRUE(Fixture.Server.Collect(Wire));
        ExpectUpdates(Wire, {1, 0, 32768U});
        EXPECT_FALSE(Fixture.Server.ConsumeData(1, 16384));
        EXPECT_FALSE(Fixture.Server.Collect(Wire));
    }
} // namespace
