/** @file XudpBufferedReaderTest.cpp @brief XUDP 有界预读的碎片和终态契约。 */
#include <Prism/Protocols/Vless/Xudp/Detail/FrameReader.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <memory>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Fault = Prism::Fault;
    namespace Xudp = Prism::Vless::Xudp;

    class ChunkedInput final : public Prism::Transmission
    {
    public:
        ChunkedInput(Net::any_io_executor Executor, std::vector<std::byte> Bytes,
            const std::size_t Chunk, Fault::Failure Terminal)
            : Prism::Transmission(std::move(Executor)), Bytes_(std::move(Bytes)), Chunk_(Chunk),
              Terminal_(std::move(Terminal))
        {
        }

        [[nodiscard]] auto Reads() const noexcept -> std::size_t { return Reads_; }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler) -> void override
        {
            ++Reads_;
            const auto Count = (std::min)({Buffer.size(), Chunk_, Bytes_.size() - Offset_});
            if (Count != 0U)
                std::memcpy(Buffer.data(), Bytes_.data() + Offset_, Count);
            Offset_ += Count;
            const auto Failure = Offset_ == Bytes_.size() ? Terminal_ : Fault::Failure{};
            PostResult(Executor(), std::move(Handler), {Count, Failure});
        }
        auto StartWrite(std::span<const std::byte>, Completion Handler) -> void override
        {
            PostResult(Executor(), std::move(Handler), {0U, {Fault::Code::NotSupported}});
        }
        auto StartWriteShutdown(Completion Handler) -> void override
        {
            PostResult(Executor(), std::move(Handler), {});
        }
        [[nodiscard]] auto OnClose() -> ControlResult override { return {}; }
        [[nodiscard]] auto OnCancel() -> ControlResult override { return {}; }

    private:
        std::vector<std::byte> Bytes_;
        std::size_t Chunk_;
        Fault::Failure Terminal_;
        std::size_t Offset_{0U};
        std::size_t Reads_{0U};
    };

    [[nodiscard]] auto KeepFrame(const std::uint16_t Id, const std::vector<std::uint8_t>& Payload)
        -> std::vector<std::byte>
    {
        std::vector<std::byte> Result{std::byte{0}, std::byte{4},
            std::byte{static_cast<std::uint8_t>(Id >> 8U)}, std::byte{static_cast<std::uint8_t>(Id)},
            std::byte{2}, std::byte{1}, std::byte{static_cast<std::uint8_t>(Payload.size() >> 8U)},
            std::byte{static_cast<std::uint8_t>(Payload.size())}};
        for (const auto Byte : Payload)
            Result.push_back(std::byte{Byte});
        return Result;
    }

    struct Observation final
    {
        std::vector<Xudp::Frame> Frames;
        Fault::Failure Terminal;
        std::size_t Reads{0U};
        bool Drained{false};
    };

    auto RunReader(std::shared_ptr<ChunkedInput> Carrier, Observation& Result) -> Net::awaitable<void>
    {
        Xudp::BufferedFrameInput Input(Carrier);
        while (true)
        {
            auto Frame = co_await Xudp::ReadBufferedFrame(Input);
            if (!Frame)
            {
                Result.Terminal = Frame.error();
                break;
            }
            Result.Frames.push_back(std::move(*Frame));
        }
        Result.Reads = Carrier->Reads();
        const auto Closed = Carrier->Close();
        const auto Drained = co_await Carrier->Activity()->Drain();
        Result.Drained = Closed.has_value() && Drained.has_value();
    }

    [[nodiscard]] auto Observe(std::vector<std::byte> Wire, const std::size_t Chunk, Fault::Failure Terminal)
        -> Observation
    {
        Net::io_context Io;
        auto Carrier = std::make_shared<ChunkedInput>(Io.get_executor(), std::move(Wire), Chunk, Terminal);
        Observation Result;
        std::exception_ptr Failure;
        Net::co_spawn(Io, RunReader(Carrier, Result), [&Failure](std::exception_ptr Error)
            { Failure = std::move(Error); });
        Io.run();
        EXPECT_FALSE(Failure);
        EXPECT_TRUE(Result.Drained);
        return Result;
    }

    TEST(XudpBufferedReader, MultipleFramesPrecedeEofInSameRead)
    {
        auto Wire = KeepFrame(1U, {1U, 2U, 3U});
        const auto Second = KeepFrame(2U, {4U, 5U});
        Wire.insert(Wire.end(), Second.begin(), Second.end());
        const auto Result = Observe(std::move(Wire), 4096U, {Fault::Code::Eof});
        ASSERT_EQ(Result.Frames.size(), 2U);
        EXPECT_EQ(Result.Frames[0].SessionId, 1U);
        EXPECT_EQ(Result.Frames[0].Payload, (std::vector<std::uint8_t>{1U, 2U, 3U}));
        EXPECT_EQ(Result.Frames[1].SessionId, 2U);
        EXPECT_EQ(Result.Frames[1].Payload, (std::vector<std::uint8_t>{4U, 5U}));
        EXPECT_EQ(Result.Terminal.Code, Fault::Code::Eof);
        EXPECT_EQ(Result.Reads, 1U);
    }

    auto ReadIndependentFrames(std::shared_ptr<ChunkedInput> Carrier, Observation& Result)
        -> Net::awaitable<void>
    {
        auto First = co_await Xudp::ReadFrame(Carrier);
        auto Second = co_await Xudp::ReadFrame(Carrier);
        if (First)
            Result.Frames.push_back(std::move(*First));
        if (Second)
            Result.Frames.push_back(std::move(*Second));
        const auto Closed = Carrier->Close();
        const auto Drained = co_await Carrier->Activity()->Drain();
        Result.Drained = Closed.has_value() && Drained.has_value();
    }

    TEST(XudpBufferedReader, IndependentReadFrameCallsDoNotConsumeFollowingFrame)
    {
        auto Wire = KeepFrame(1U, {1U});
        const auto Second = KeepFrame(2U, {2U});
        Wire.insert(Wire.end(), Second.begin(), Second.end());
        Net::io_context Io;
        auto Carrier = std::make_shared<ChunkedInput>(Io.get_executor(), std::move(Wire), 4096U,
            Fault::Failure{Fault::Code::Eof});
        Observation Result;
        std::exception_ptr Failure;
        Net::co_spawn(Io, ReadIndependentFrames(Carrier, Result),
            [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        ASSERT_FALSE(Failure);
        ASSERT_EQ(Result.Frames.size(), 2U);
        EXPECT_EQ(Result.Frames[0].SessionId, 1U);
        EXPECT_EQ(Result.Frames[1].SessionId, 2U);
        EXPECT_TRUE(Result.Drained);
    }

    TEST(XudpBufferedReader, OneByteFragmentsAndTruncatedFrame)
    {
        auto Wire = KeepFrame(3U, {7U, 8U, 9U});
        const auto Partial = KeepFrame(4U, {10U, 11U});
        Wire.insert(Wire.end(), Partial.begin(), Partial.end() - 1);
        const auto Result = Observe(std::move(Wire), 1U, {Fault::Code::Eof});
        ASSERT_EQ(Result.Frames.size(), 1U);
        EXPECT_EQ(Result.Frames[0].Payload, (std::vector<std::uint8_t>{7U, 8U, 9U}));
        EXPECT_EQ(Result.Terminal.Code, Fault::Code::BadMessage);
    }

    TEST(XudpBufferedReader, CompleteFramePrecedesNativeReset)
    {
        const auto Reset = std::make_error_code(std::errc::connection_reset);
        const auto Result = Observe(KeepFrame(5U, {42U}), 4096U, {Fault::Code::ConnectionReset, Reset});
        ASSERT_EQ(Result.Frames.size(), 1U);
        EXPECT_EQ(Result.Frames[0].Payload, (std::vector<std::uint8_t>{42U}));
        EXPECT_EQ(Result.Terminal.Code, Fault::Code::ConnectionReset);
        EXPECT_EQ(Result.Terminal.Native, Reset);
    }

    TEST(XudpBufferedReader, MaximumPayloadCrossesBoundedBuffer)
    {
        const std::vector<std::uint8_t> Payload(65535U, 0xA5U);
        const auto Result = Observe(KeepFrame(6U, Payload), 4096U, {Fault::Code::Eof});
        ASSERT_EQ(Result.Frames.size(), 1U);
        EXPECT_EQ(Result.Frames[0].Payload, Payload);
        EXPECT_EQ(Result.Terminal.Code, Fault::Code::Eof);
        EXPECT_GT(Result.Reads, 1U);
    }

    TEST(XudpBufferedReader, TruncatedImmediatelyAfterHeaderIsBadMessage)
    {
        const std::vector<std::byte> Header{std::byte{0}, std::byte{4}, std::byte{0},
            std::byte{1}, std::byte{2}, std::byte{1}};
        const auto Result = Observe(Header, 4096U, {Fault::Code::Eof});
        EXPECT_TRUE(Result.Frames.empty());
        EXPECT_EQ(Result.Terminal.Code, Fault::Code::BadMessage);
    }
}
