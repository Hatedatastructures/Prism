/**
 * @file NonBlockingSendProbe.cpp
 * @brief T405 real UDP nonblocking send fast-path discriminator.
 */

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>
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
#include <tuple>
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

    enum class SendMode
    {
        Async,
        NonBlocking,
    };

    struct Observation final
    {
        Clock::time_point ExchangeStarted;
        Clock::time_point SendCompleted;
        Clock::time_point ReceiveCompleted;
        bool RequestExact{false};
        bool ReplyExact{false};
        bool SourceExact{false};
        bool WouldBlock{false};
    };

    struct ModeSummary final
    {
        double ExchangeP50Nanoseconds{0.0};
        double SendP50Nanoseconds{0.0};
        double SendP95Nanoseconds{0.0};
        double SendP99Nanoseconds{0.0};
        std::size_t WouldBlockCount{0};
        bool PayloadAndSourceExact{false};
    };

    struct RoundResult final
    {
        std::size_t Round{0};
        bool AsyncFirst{true};
        ModeSummary Async;
        ModeSummary NonBlocking;
        double ExchangeP50Ratio{0.0};
    };

    struct TransferContext final
    {
        Udp::socket& Socket;
        const Udp::endpoint& Target;
        const std::array<std::uint8_t, PayloadSize>& Request;
        std::vector<std::uint8_t>& Buffer;
        Observation& Observation;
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

    [[nodiscard]] auto Percentile(std::vector<double> Values, const double Fraction) -> double
    {
        std::ranges::sort(Values);
        const auto Position =
            static_cast<std::size_t>(std::ceil(Fraction * static_cast<double>(Values.size())) - 1.0);
        return Values[(std::min)(Position, Values.size() - 1U)];
    }

    auto RunServer(Udp::socket& Socket, std::vector<Observation>& Observed) -> Net::awaitable<std::size_t>
    {
        std::vector<std::uint8_t> Buffer(PayloadSize);
        std::size_t Count = 0U;
        for (auto& Observation : Observed)
        {
            Udp::endpoint Peer;
            const auto Received =
                co_await Socket.async_receive_from(Net::buffer(Buffer), Peer, Net::use_awaitable);
            const auto Request = MakeRequest(Count);
            Observation.RequestExact =
                Received == Buffer.size() && std::equal(Buffer.begin(), Buffer.end(), Request.begin());
            const auto Reply = MakeReply(Request);
            (void)co_await Socket.async_send_to(Net::buffer(Reply), Peer, Net::use_awaitable);
            ++Count;
        }
        co_return Count;
    }

    auto ReceiveReply(TransferContext& Context) -> Net::awaitable<std::size_t>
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

    auto SendAsync(TransferContext& Context) -> Net::awaitable<std::size_t>
    {
        const auto Uploaded = co_await Context.Socket.async_send_to(Net::buffer(Context.Request),
            Context.Target, Net::use_awaitable);
        Context.Observation.SendCompleted = Clock::now();
        co_return Uploaded;
    }

    [[nodiscard]] auto SendNonBlocking(TransferContext& Context) -> Net::awaitable<std::size_t>
    {
        boost::system::error_code ErrorValue;
        const auto Uploaded =
            Context.Socket.send_to(Net::buffer(Context.Request), Context.Target, 0, ErrorValue);
        Context.Observation.SendCompleted = Clock::now();
        if (!ErrorValue)
        {
            co_return Uploaded;
        }
        if (ErrorValue != Net::error::would_block && ErrorValue != Net::error::try_again)
        {
            throw boost::system::system_error(ErrorValue);
        }
        Context.Observation.WouldBlock = true;
        co_return co_await Context.Socket.async_send_to(Net::buffer(Context.Request), Context.Target,
            Net::use_awaitable);
    }

    auto RunClient(const Udp::endpoint& Target, const SendMode Mode, std::vector<Observation>& Observed)
        -> Net::awaitable<std::size_t>
    {
        std::size_t Count = 0U;
        for (auto& Observation : Observed)
        {
            const auto Request = MakeRequest(Count);
            std::vector<std::uint8_t> Buffer(PayloadSize);
            const auto Executor = co_await Net::this_coro::executor;
            Udp::socket Socket(Executor);
            Socket.open(Target.protocol());
            if (Mode == SendMode::NonBlocking)
            {
                Socket.non_blocking(true);
            }
            TransferContext Context{Socket, Target, Request, Buffer, Observation};
            Observation.ExchangeStarted = Clock::now();
            const auto Uploaded = Mode == SendMode::NonBlocking ? co_await SendNonBlocking(Context)
                                                                : co_await SendAsync(Context);
            const auto Received = co_await ReceiveReply(Context);
            EXPECT_EQ(Uploaded, Request.size());
            EXPECT_EQ(Received, PayloadSize);
            ++Count;
        }
        co_return Count;
    }

    [[nodiscard]] auto Summarize(const std::vector<Observation>& Observed) -> ModeSummary
    {
        std::vector<double> ExchangeDurations;
        std::vector<double> SendDurations;
        ExchangeDurations.reserve(MeasuredExchanges);
        SendDurations.reserve(MeasuredExchanges);
        std::size_t WouldBlockCount = 0U;
        bool Exact = true;
        for (std::size_t Index = WarmupExchanges; Index < Observed.size(); ++Index)
        {
            const auto& Observation = Observed[Index];
            ExchangeDurations.push_back(std::chrono::duration<double, std::nano>(
                Observation.ReceiveCompleted - Observation.ExchangeStarted)
                    .count());
            SendDurations.push_back(std::chrono::duration<double, std::nano>(
                Observation.SendCompleted - Observation.ExchangeStarted)
                    .count());
            WouldBlockCount += Observation.WouldBlock ? 1U : 0U;
            Exact = Exact && Observation.RequestExact && Observation.ReplyExact && Observation.SourceExact;
        }
        return ModeSummary{.ExchangeP50Nanoseconds = Percentile(ExchangeDurations, 0.50),
            .SendP50Nanoseconds = Percentile(SendDurations, 0.50),
            .SendP95Nanoseconds = Percentile(SendDurations, 0.95),
            .SendP99Nanoseconds = Percentile(SendDurations, 0.99),
            .WouldBlockCount = WouldBlockCount,
            .PayloadAndSourceExact = Exact};
    }

    auto RunMode(const SendMode Mode) -> ModeSummary
    {
        Net::io_context Io;
        Udp::socket Server(Io);
        Server.open(Udp::v4());
        Server.bind(Udp::endpoint(Net::ip::make_address_v4("127.0.0.1"), 0U));
        const auto Target = Server.local_endpoint();
        std::vector<Observation> Observed(WarmupExchanges + MeasuredExchanges);
        RunIo(Io,
            [&]() -> Net::awaitable<void>
            {
                using Net::experimental::awaitable_operators::operator&&;
                const auto [ClientCount, ServerCount] =
                    co_await (RunClient(Target, Mode, Observed) && RunServer(Server, Observed));
                EXPECT_EQ(ClientCount, Observed.size());
                EXPECT_EQ(ServerCount, Observed.size());
            }());
        return Summarize(Observed);
    }

    auto RunRound(const std::size_t Round, const bool AsyncFirst) -> RoundResult
    {
        const auto First = RunMode(AsyncFirst ? SendMode::Async : SendMode::NonBlocking);
        const auto Second = RunMode(AsyncFirst ? SendMode::NonBlocking : SendMode::Async);
        const auto& Async = AsyncFirst ? First : Second;
        const auto& NonBlocking = AsyncFirst ? Second : First;
        return RoundResult{.Round = Round,
            .AsyncFirst = AsyncFirst,
            .Async = Async,
            .NonBlocking = NonBlocking,
            .ExchangeP50Ratio = NonBlocking.ExchangeP50Nanoseconds / Async.ExchangeP50Nanoseconds};
    }

    auto PrintResult(const RoundResult& Result) -> void
    {
        std::printf("T405_SEND round=%zu async_first=%d async_exchange_p50_ns=%.3f "
                    "nonblocking_exchange_p50_ns=%.3f exchange_ratio=%.9f async_send_p50_ns=%.3f "
                    "nonblocking_send_p50_ns=%.3f nonblocking_send_p99_ns=%.3f would_block=%zu exact=%d\n",
            Result.Round, Result.AsyncFirst ? 1 : 0, Result.Async.ExchangeP50Nanoseconds,
            Result.NonBlocking.ExchangeP50Nanoseconds, Result.ExchangeP50Ratio,
            Result.Async.SendP50Nanoseconds, Result.NonBlocking.SendP50Nanoseconds,
            Result.NonBlocking.SendP99Nanoseconds, Result.NonBlocking.WouldBlockCount,
            Result.Async.PayloadAndSourceExact && Result.NonBlocking.PayloadAndSourceExact ? 1 : 0);
    }

    TEST(DatagramNonBlockingSendProbe, RealUdpAbabRounds)
    {
        for (std::size_t Round = 1U; Round <= Rounds; ++Round)
        {
            const bool AsyncFirst = (Round & 1U) != 0U;
            const auto Result = RunRound(Round, AsyncFirst);
            PrintResult(Result);
            EXPECT_TRUE(Result.Async.PayloadAndSourceExact);
            EXPECT_TRUE(Result.NonBlocking.PayloadAndSourceExact);
            EXPECT_GT(Result.Async.ExchangeP50Nanoseconds, 0.0);
            EXPECT_GT(Result.NonBlocking.ExchangeP50Nanoseconds, 0.0);
            EXPECT_TRUE(std::isfinite(Result.ExchangeP50Ratio));
        }
    }
} // namespace
