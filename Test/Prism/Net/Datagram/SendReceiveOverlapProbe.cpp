/**
 * @file SendReceiveOverlapProbe.cpp
 * @brief T404 real UDP send/receive submission overlap discriminator.
 */

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <memory>
#include <string_view>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Udp = Net::ip::udp;
    using Clock = std::chrono::steady_clock;

    constexpr std::size_t PayloadSize{512U};
    constexpr std::size_t WarmupExchanges{32U};
    constexpr std::size_t MeasuredExchanges{256U};
    constexpr std::size_t Rounds{8U};

    struct ExchangeObservation final
    {
        Clock::time_point Started;
        Clock::time_point SendCompleted;
        Clock::time_point ReplySubmitted;
        Clock::time_point ReceiveCompleted;
        bool RequestExact{false};
        bool ReplyExact{false};
        bool SourceExact{false};
    };

    struct RoundResult final
    {
        std::size_t Round{0};
        bool SequentialFirst{true};
        double SequentialMedianNanoseconds{0.0};
        double OverlapMedianNanoseconds{0.0};
        double SymmetricMedianRatio{0.0};
        double SequentialReplyBeforeSendFraction{0.0};
        double OverlapReplyBeforeSendFraction{0.0};
        bool PayloadAndSourceExact{false};
    };

    struct ModeResult final
    {
        double MedianNanoseconds{0.0};
        double ReplyBeforeSendFraction{0.0};
        bool PayloadAndSourceExact{false};
    };

    struct OperationContext final
    {
        Udp::socket& Socket;
        const Udp::endpoint& Target;
        std::vector<std::uint8_t>& Buffer;
        const std::array<std::uint8_t, PayloadSize>& Request;
        ExchangeObservation& Observation;
    };

    auto RunIo(Net::io_context& Io, Net::awaitable<void> Operation) -> void
    {
        std::exception_ptr Failure;
        Net::co_spawn(Io, std::move(Operation),
            [&Failure, &Io](std::exception_ptr Error)
            {
                Failure = std::move(Error);
                Io.stop();
            });
        Io.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    [[nodiscard]] auto IsExact(const std::vector<std::uint8_t>& Left,
        const std::array<std::uint8_t, PayloadSize>& Right) -> bool
    {
        return Left.size() == Right.size() && std::equal(Left.begin(), Left.end(), Right.begin());
    }

    [[nodiscard]] auto MakeRequest(const std::size_t Stride) -> std::array<std::uint8_t, PayloadSize>
    {
        std::array<std::uint8_t, PayloadSize> Value{};
        for (std::size_t Index = 0; Index < Value.size(); ++Index)
        {
            Value[Index] = static_cast<std::uint8_t>((Index + Stride) & 0xFFU);
        }
        return Value;
    }

    [[nodiscard]] auto MakeReply(const std::array<std::uint8_t, PayloadSize>& Request)
        -> std::array<std::uint8_t, PayloadSize>
    {
        auto Reply = Request;
        std::ranges::reverse(Reply);
        return Reply;
    }

    [[nodiscard]] auto Median(std::vector<double> Values) -> double
    {
        std::ranges::sort(Values);
        return Values[Values.size() / 2U];
    }

    auto RunServer(Udp::socket& Socket, std::vector<ExchangeObservation>& Observed)
        -> Net::awaitable<std::size_t>
    {
        std::vector<std::uint8_t> Buffer(PayloadSize);
        std::size_t Count = 0U;
        for (auto& Observation : Observed)
        {
            Udp::endpoint Peer;
            const auto Received =
                co_await Socket.async_receive_from(Net::buffer(Buffer), Peer, Net::use_awaitable);
            const auto Request = MakeRequest(Count);
            Observation.RequestExact = Received == Buffer.size() &&
                std::equal(Buffer.begin(), Buffer.end(), Request.begin(), Request.end());
            const auto Reply = MakeReply(Request);
            (void)co_await Socket.async_send_to(Net::buffer(Reply), Peer, Net::use_awaitable);
            Observation.ReplySubmitted = Clock::now();
            ++Count;
        }
        co_return Count;
    }

    [[nodiscard]] auto SendOperation(OperationContext& Context) -> Net::awaitable<std::size_t>
    {
        const auto Uploaded = co_await Context.Socket.async_send_to(Net::buffer(Context.Request),
            Context.Target, Net::use_awaitable);
        Context.Observation.SendCompleted = Clock::now();
        co_return Uploaded;
    }

    [[nodiscard]] auto ReceiveOperation(OperationContext& Context) -> Net::awaitable<std::size_t>
    {
        for (;;)
        {
            Udp::endpoint Peer;
            const auto Received = co_await Context.Socket.async_receive_from(Net::buffer(Context.Buffer),
                Peer, Net::use_awaitable);
            if (Peer != Context.Target)
            {
                continue;
            }
            const auto Reply = MakeReply(Context.Request);
            Context.Observation.ReplyExact = Received == Reply.size() &&
                std::equal(Context.Buffer.begin(), Context.Buffer.begin() + Received, Reply.begin());
            Context.Observation.SourceExact = true;
            Context.Observation.ReceiveCompleted = Clock::now();
            co_return Received;
        }
    }

    auto RunClient(const Udp::endpoint& Target, const bool Overlap,
        std::vector<ExchangeObservation>& Observed) -> Net::awaitable<std::size_t>
    {
        std::size_t Count = 0U;
        for (auto& Observation : Observed)
        {
            const auto Request = MakeRequest(Count);
            std::vector<std::uint8_t> Buffer(PayloadSize);
            const auto Executor = co_await Net::this_coro::executor;
            Udp::socket Socket(Executor);
            Socket.open(Target.protocol());
            Observation.Started = Clock::now();
            OperationContext Context{Socket, Target, Buffer, Request, Observation};

            std::size_t Uploaded = 0U;
            std::size_t Received = 0U;
            if (Overlap)
            {
                using Net::experimental::awaitable_operators::operator&&;
                std::tie(Uploaded, Received) = co_await (SendOperation(Context) && ReceiveOperation(Context));
            }
            else
            {
                Uploaded = co_await SendOperation(Context);
                Received = co_await ReceiveOperation(Context);
            }
            EXPECT_EQ(Uploaded, Request.size());
            EXPECT_EQ(Received, PayloadSize);

            boost::system::error_code CloseError;
            Socket.close(CloseError);
            EXPECT_FALSE(CloseError);
            ++Count;
        }
        co_return Count;
    }

    auto RunMode(const bool Overlap) -> ModeResult
    {
        Net::io_context Io;
        Udp::socket Server(Io);
        Server.open(Udp::v4());
        Server.bind(Udp::endpoint(Net::ip::make_address_v4("127.0.0.1"), 0U));
        const auto Target = Server.local_endpoint();
        const auto TotalExchanges = WarmupExchanges + MeasuredExchanges;
        std::vector<ExchangeObservation> Observed(TotalExchanges);

        RunIo(Io,
            [&]() -> Net::awaitable<void>
            {
                using Net::experimental::awaitable_operators::operator&&;
                const auto [ClientCount, ServerCount] =
                    co_await (RunClient(Target, Overlap, Observed) && RunServer(Server, Observed));
                EXPECT_EQ(ClientCount, TotalExchanges);
                EXPECT_EQ(ServerCount, TotalExchanges);
            }());

        std::vector<double> Durations;
        Durations.reserve(MeasuredExchanges);
        std::size_t ReplyBeforeSend = 0U;
        bool Exact = true;
        for (std::size_t Index = WarmupExchanges; Index < Observed.size(); ++Index)
        {
            const auto& Observation = Observed[Index];
            Durations.push_back(
                std::chrono::duration<double, std::nano>(Observation.ReceiveCompleted - Observation.Started)
                    .count());
            ReplyBeforeSend += Observation.ReplySubmitted < Observation.SendCompleted ? 1U : 0U;
            Exact = Exact && Observation.RequestExact && Observation.ReplyExact && Observation.SourceExact;
        }
        return ModeResult{.MedianNanoseconds = Median(std::move(Durations)),
            .ReplyBeforeSendFraction =
                static_cast<double>(ReplyBeforeSend) / static_cast<double>(MeasuredExchanges),
            .PayloadAndSourceExact = Exact};
    }

    auto RunRound(const std::size_t Round, const bool SequentialFirst) -> RoundResult
    {
        const auto First = RunMode(!SequentialFirst);
        const auto Second = RunMode(SequentialFirst);
        const auto& Sequential = SequentialFirst ? First : Second;
        const auto& Overlap = SequentialFirst ? Second : First;
        return RoundResult{.Round = Round,
            .SequentialFirst = SequentialFirst,
            .SequentialMedianNanoseconds = Sequential.MedianNanoseconds,
            .OverlapMedianNanoseconds = Overlap.MedianNanoseconds,
            .SymmetricMedianRatio = Overlap.MedianNanoseconds / Sequential.MedianNanoseconds,
            .SequentialReplyBeforeSendFraction = Sequential.ReplyBeforeSendFraction,
            .OverlapReplyBeforeSendFraction = Overlap.ReplyBeforeSendFraction,
            .PayloadAndSourceExact = Sequential.PayloadAndSourceExact && Overlap.PayloadAndSourceExact};
    }

    auto PrintResult(const RoundResult& Result) -> void
    {
        std::printf("T404_EXCHANGE round=%zu sequential_first=%d sequential_p50_ns=%.3f "
                    "overlap_p50_ns=%.3f symmetric_ratio=%.9f sequential_reply_before_send=%.9f "
                    "overlap_reply_before_send=%.9f exact=%d\n",
            Result.Round, Result.SequentialFirst ? 1 : 0, Result.SequentialMedianNanoseconds,
            Result.OverlapMedianNanoseconds, Result.SymmetricMedianRatio,
            Result.SequentialReplyBeforeSendFraction, Result.OverlapReplyBeforeSendFraction,
            Result.PayloadAndSourceExact ? 1 : 0);
    }

    TEST(DatagramSendReceiveOverlapProbe, RealUdpAbabRounds)
    {
        for (std::size_t Round = 1U; Round <= Rounds; ++Round)
        {
            const bool SequentialFirst = (Round & 1U) != 0U;
            const auto Result = RunRound(Round, SequentialFirst);
            PrintResult(Result);
            EXPECT_TRUE(Result.PayloadAndSourceExact);
            EXPECT_GT(Result.SequentialMedianNanoseconds, 0.0);
            EXPECT_GT(Result.OverlapMedianNanoseconds, 0.0);
            EXPECT_TRUE(std::isfinite(Result.SymmetricMedianRatio));
        }
    }
} // namespace
