/**
 * @file CloseTest.cpp
 * @brief HTTP/2 流接收关闭类型的分类测试。
 */
#include <Prism/Protocols/Http/V2/Detail/StreamControl.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include <cstdint>
#include <optional>
#include <random>
#include <set>
#include <system_error>
#include <vector>

namespace
{
    namespace Net = boost::asio;
}

TEST(Http2ReceiveClosure, ResetWithNoErrorCodeRemainsReset)
{
    Net::io_context Io;
    auto Sender = std::make_shared<Prism::Http2::Session>(Io.get_executor(), false);
    auto Receiver = std::make_shared<Prism::Http2::Session>(Io.get_executor(), true);
    std::optional<Prism::Http2::StreamReceiveClosure> Closure;
    Receiver->OnStreamClose = [&Closure](const Prism::Http2::StreamReceiveClosure& Value)
    { Closure = Value; };
    Sender->SendSettings();
    const auto OpenedStream = Sender->OpenStream(
        Prism::Http2::HeaderList{{":method", "CONNECT"}, {":authority", "example.test:443"}}, false);
    ASSERT_TRUE(OpenedStream);
    const auto StreamId = *OpenedStream;
    std::vector<std::byte> Wire;
    ASSERT_TRUE(Sender->Collect(Wire));
    std::error_code Error;
    ASSERT_TRUE(Receiver->Feed(Wire, Error));
    ASSERT_FALSE(Error);

    ASSERT_TRUE(Sender->ResetStream(StreamId, Prism::Http2::ErrorNoError));
    Wire.clear();
    ASSERT_TRUE(Sender->Collect(Wire));
    Error.clear();
    ASSERT_TRUE(Receiver->Feed(Wire, Error));
    ASSERT_FALSE(Error);
    ASSERT_TRUE(Closure.has_value());
    EXPECT_EQ(Closure->StreamId, StreamId);
    EXPECT_EQ(Closure->Kind, Prism::Http2::StreamReceiveClosureKind::Reset);
    EXPECT_EQ(Closure->ErrorCode, Prism::Http2::ErrorNoError);
}

TEST(Http2ReceiveClosure, ClosedStreamHistoryCoalescesOddAndEvenIntervalsLikeSetOracle)
{
    for (const auto Seed : {11U, 53U})
    {
        SCOPED_TRACE(Seed);
        std::mt19937 Random(Seed);
        Prism::Http2::Detail::ClosedStreamHistory History;
        std::set<std::uint32_t> Oracle;
        for (std::size_t Step = 0; Step < 400; ++Step)
        {
            const auto Id = static_cast<std::uint32_t>((Random() % 64U) + 1U);
            History.Record(Id);
            Oracle.insert(Id);

            std::size_t ExpectedRanges = 0U;
            for (const std::uint32_t Parity : {0U, 1U})
            {
                std::optional<std::uint32_t> Previous;
                for (const auto Value : Oracle)
                {
                    if ((Value & 1U) != Parity)
                    {
                        continue;
                    }
                    if (!Previous || *Previous + 2U != Value)
                    {
                        ++ExpectedRanges;
                    }
                    Previous = Value;
                }
            }
            ASSERT_EQ(History.RangeCount(), ExpectedRanges);
            for (std::uint32_t Probe = 1U; Probe <= 65U; ++Probe)
            {
                ASSERT_EQ(History.Contains(Probe), Oracle.contains(Probe));
            }
        }
    }
}
