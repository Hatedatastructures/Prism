/**
 * @file SingMuxFirstResponsePerf.cpp
 * @brief Measures first and later short SingMux children on one real target acceptor.
 */

#include <Prism/Protocols/Mux/Smux/Smux.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <memory>
#include <span>
#include <string>
#include <TestSupport/Fixtures/MuxRoot.hpp>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace F = Prism::Testing::MuxRoot;
    namespace Smux = Prism::Mux::Smux;
    using Clock = std::chrono::steady_clock;

    inline constexpr std::size_t RootRounds = 6U;
    inline constexpr std::size_t ChildrenPerRoot = 8U;

    struct ChildTiming final
    {
        std::size_t Root{0};
        std::size_t Child{0};
        double OpenMs{0.0};
        double WriteMs{0.0};
        double FirstResponseMs{0.0};
        double CompletionMs{0.0};
        double TotalMs{0.0};
    };

    struct NativeTiming final
    {
        double ConnectMs{0.0};
        double WriteMs{0.0};
        double EchoMs{0.0};
        double TotalMs{0.0};
    };

    struct RejectTiming final
    {
        std::size_t Root{0};
        std::size_t Child{0};
        double OpenMs{0.0};
        double WriteMs{0.0};
        double FirstResponseMs{0.0};
        double CompletionMs{0.0};
        double TotalMs{0.0};
    };

    [[nodiscard]] inline auto Milliseconds(const Clock::time_point Begin, const Clock::time_point End)
        -> double
    {
        return std::chrono::duration<double, std::milli>(End - Begin).count();
    }

    [[nodiscard]] inline auto MakeShortRequest(const std::shared_ptr<F::State>& State)
        -> std::vector<std::byte>
    {
        const auto Port = State->Acceptor.local_endpoint().port();
        std::vector<std::byte> Request{std::byte{0}, std::byte{0}, std::byte{1}, std::byte{127}, std::byte{0},
            std::byte{0}, std::byte{1}, std::byte{static_cast<std::uint8_t>(Port >> 8U)},
            std::byte{static_cast<std::uint8_t>(Port)}};
        const auto Literal = std::as_bytes(std::span(F::Literal));
        Request.insert(Request.end(), Literal.begin(), Literal.end());
        return Request;
    }

    [[nodiscard]] inline auto RunShortChild(const std::shared_ptr<F::State>& State,
        const std::shared_ptr<Smux::Client<>>& Client, const std::size_t Root, const std::size_t Child)
        -> Net::awaitable<ChildTiming>
    {
        ChildTiming Timing{.Root = Root, .Child = Child};
        const auto TotalBegin = Clock::now();

        const auto OpenBegin = Clock::now();
        auto Stream = co_await Client->OpenStream();
        const auto OpenEnd = Clock::now();
        EXPECT_NE(Stream, nullptr);
        if (!Stream)
            co_return Timing;
        Timing.OpenMs = Milliseconds(OpenBegin, OpenEnd);

        const auto Request = MakeShortRequest(State);
        const auto WriteBegin = Clock::now();
        const auto Written = co_await Stream->WriteExact(Request);
        const auto WriteEnd = Clock::now();
        EXPECT_TRUE(Written.Failure.Succeeded());
        EXPECT_EQ(Written.Bytes, Request.size());
        Timing.WriteMs = Milliseconds(WriteBegin, WriteEnd);

        std::array<std::byte, F::Literal.size() + 1U> Reply{};
        const auto ResponseBegin = Clock::now();
        const auto Read = co_await Stream->ReadExact(Reply);
        const auto ResponseEnd = Clock::now();
        EXPECT_TRUE(Read.Failure.Succeeded());
        EXPECT_EQ(Read.Bytes, Reply.size());
        EXPECT_EQ(Reply.front(), std::byte{0});
        EXPECT_TRUE(std::equal(Reply.begin() + 1, Reply.end(), Request.end() - F::Literal.size()));
        Timing.FirstResponseMs = Milliseconds(ResponseBegin, ResponseEnd);

        (void)Stream->Close();
        const auto CompletionBegin = Clock::now();
        EXPECT_TRUE(co_await F::Wait(State->Reported));
        const auto CompletionEnd = Clock::now();
        Timing.CompletionMs = Milliseconds(CompletionBegin, CompletionEnd);
        Timing.TotalMs = Milliseconds(TotalBegin, CompletionEnd);
        co_return Timing;
    }

    [[nodiscard]] inline auto RunRejectedChild(const std::shared_ptr<F::State>& State,
        const std::shared_ptr<Smux::Client<>>& Client, const std::size_t Root, const std::size_t Child)
        -> Net::awaitable<RejectTiming>
    {
        RejectTiming Timing{.Root = Root, .Child = Child};
        const auto TotalBegin = Clock::now();
        const auto OpenBegin = Clock::now();
        auto Stream = co_await Client->OpenStream();
        const auto OpenEnd = Clock::now();
        EXPECT_NE(Stream, nullptr);
        if (!Stream)
            co_return Timing;
        Timing.OpenMs = Milliseconds(OpenBegin, OpenEnd);

        auto Request = MakeShortRequest(State);
        Request[1] = std::byte{1};
        const auto WriteBegin = Clock::now();
        const auto Written = co_await Stream->WriteExact(Request);
        const auto WriteEnd = Clock::now();
        EXPECT_TRUE(Written.Failure.Succeeded());
        EXPECT_EQ(Written.Bytes, Request.size());
        Timing.WriteMs = Milliseconds(WriteBegin, WriteEnd);

        const auto ResponseBegin = Clock::now();
        std::array<std::byte, 1> Status{};
        const auto Read = co_await Stream->ReadExact(Status);
        const auto ResponseEnd = Clock::now();
        EXPECT_TRUE(Read.Failure.Succeeded());
        EXPECT_EQ(Read.Bytes, Status.size());
        EXPECT_EQ(Status.front(), std::byte{1});
        Timing.FirstResponseMs = Milliseconds(ResponseBegin, ResponseEnd);

        std::array<std::byte, 1> Tail{};
        const auto TailRead = co_await Stream->ReadSome(Tail);
        EXPECT_EQ(TailRead.Bytes, 0U);
        EXPECT_EQ(TailRead.Failure.Code, Prism::Fault::Code::Eof);
        (void)Stream->Close();
        const auto CompletionBegin = Clock::now();
        EXPECT_TRUE(co_await F::Wait(State->Reported));
        const auto CompletionEnd = Clock::now();
        Timing.CompletionMs = Milliseconds(CompletionBegin, CompletionEnd);
        Timing.TotalMs = Milliseconds(TotalBegin, CompletionEnd);
        co_return Timing;
    }

    [[nodiscard]] inline auto RunRootSequence(const std::shared_ptr<F::State>& State, const std::size_t Root,
        std::vector<ChildTiming>& Timings, std::vector<RejectTiming>& Rejects) -> Net::awaitable<void>
    {
        const auto Peer = co_await F::Start(State);
        const auto Client = co_await F::Connect<Smux::Client<>>(Peer, Prism::Mux::Mode::Smux);
        for (std::size_t Child = 1U; Child <= ChildrenPerRoot; ++Child)
        {
            const auto Timing = co_await RunShortChild(State, Client, Root, Child);
            if (Timing.TotalMs > 0.0)
                Timings.push_back(Timing);
            EXPECT_EQ(State->Record->Runtime()->ActiveStreams(), 0U);
        }
        for (std::size_t Child = 1U; Child <= ChildrenPerRoot; ++Child)
        {
            const auto Timing = co_await RunRejectedChild(State, Client, Root, Child);
            if (Timing.TotalMs > 0.0)
                Rejects.push_back(Timing);
            EXPECT_EQ(State->Record->Runtime()->ActiveStreams(), 0U);
        }
        EXPECT_EQ(State->Dials, ChildrenPerRoot);
        EXPECT_EQ(State->Reports.size(), ChildrenPerRoot * 2U);
        co_await F::Close(Client);
        EXPECT_TRUE(co_await F::Wait(Peer->Done));
        co_await F::Finish(State);
    }

    [[nodiscard]] inline auto RunNativeChild(const std::shared_ptr<F::State>& State)
        -> Net::awaitable<NativeTiming>
    {
        NativeTiming Timing;
        const auto TotalBegin = Clock::now();
        boost::system::error_code Error;
        F::Tcp::socket Socket(co_await Net::this_coro::executor);
        const auto Endpoint =
            F::Tcp::endpoint(Net::ip::address_v4::loopback(), State->Acceptor.local_endpoint().port());
        const auto ConnectBegin = Clock::now();
        co_await Socket.async_connect(Endpoint, Net::redirect_error(Net::use_awaitable, Error));
        const auto ConnectEnd = Clock::now();
        EXPECT_FALSE(Error) << "native TCP connect: " << Error.message();
        Timing.ConnectMs = Milliseconds(ConnectBegin, ConnectEnd);
        if (Error)
            co_return Timing;

        std::array<std::byte, F::Literal.size()> Outbound{};
        std::array<std::byte, F::Literal.size()> Inbound{};
        Outbound.fill(std::byte{0x35});
        const auto WriteBegin = Clock::now();
        co_await Net::async_write(Socket, Net::buffer(Outbound),
            Net::redirect_error(Net::use_awaitable, Error));
        const auto WriteEnd = Clock::now();
        EXPECT_FALSE(Error) << "native TCP write: " << Error.message();
        Timing.WriteMs = Milliseconds(WriteBegin, WriteEnd);
        if (Error)
            co_return Timing;

        const auto EchoBegin = Clock::now();
        co_await Net::async_read(Socket, Net::buffer(Inbound),
            Net::redirect_error(Net::use_awaitable, Error));
        const auto EchoEnd = Clock::now();
        EXPECT_FALSE(Error) << "native TCP read: " << Error.message();
        EXPECT_EQ(Inbound, Outbound);
        Timing.EchoMs = Milliseconds(EchoBegin, EchoEnd);
        Socket.close(Error);
        Timing.TotalMs = Milliseconds(TotalBegin, EchoEnd);
        co_return Timing;
    }

    [[nodiscard]] inline auto RunNativeControl(std::vector<NativeTiming>& Timings) -> Net::awaitable<void>
    {
        auto State = F::Make(co_await Net::this_coro::executor, Prism::Mux::Mode::Smux);
        for (std::size_t Child = 0U; Child < RootRounds * ChildrenPerRoot; ++Child)
        {
            auto Timing = co_await RunNativeChild(State);
            Timings.push_back(Timing);
            if (Timing.ConnectMs == 0.0 || Timing.WriteMs == 0.0 || Timing.EchoMs == 0.0)
                break;
        }
        State->Stop();
        EXPECT_TRUE(co_await State->Tasks->Drain());
        EXPECT_EQ(State->Tasks->Stats().Active, 0U);
    }

    [[nodiscard]] inline auto Median(std::vector<double> Values) -> double
    {
        if (Values.empty())
            return 0.0;
        std::sort(Values.begin(), Values.end());
        const auto Middle = Values.size() / 2U;
        if (Values.size() % 2U == 0U)
            return (Values[Middle - 1U] + Values[Middle]) / 2.0;
        return Values[Middle];
    }

    [[nodiscard]] inline auto Select(const std::vector<ChildTiming>& Timings, const auto& Predicate)
        -> std::vector<double>
    {
        std::vector<double> Values;
        for (const auto& Timing : Timings)
        {
            if (Predicate(Timing.Child))
                Values.push_back(Timing.TotalMs);
        }
        return Values;
    }

    TEST(SingMuxFirstResponsePerf, SequentialShortChildren)
    {
        std::vector<ChildTiming> Timings;
        std::vector<RejectTiming> Rejects;
        Timings.reserve(RootRounds * ChildrenPerRoot);
        Rejects.reserve(RootRounds * ChildrenPerRoot);
        for (std::size_t Root = 1U; Root <= RootRounds; ++Root)
        {
            F::Scenario(Prism::Mux::Mode::Smux,
                [Root, &Timings, &Rejects](const std::shared_ptr<F::State>& State) -> Net::awaitable<void>
                { co_await RunRootSequence(State, Root, Timings, Rejects); });
        }

        ASSERT_EQ(Timings.size(), RootRounds * ChildrenPerRoot);
        ASSERT_EQ(Rejects.size(), RootRounds * ChildrenPerRoot);
        for (const auto& Timing : Timings)
        {
            EXPECT_GT(Timing.OpenMs, 0.0);
            EXPECT_GT(Timing.WriteMs, 0.0);
            EXPECT_GT(Timing.FirstResponseMs, 0.0);
            EXPECT_GT(Timing.TotalMs, Timing.FirstResponseMs);
            std::printf("t395-singmux-first-response root=%zu child=%zu open_ms=%.6f write_ms=%.6f "
                        "first_response_ms=%.6f completion_ms=%.6f total_ms=%.6f\n",
                Timing.Root, Timing.Child, Timing.OpenMs, Timing.WriteMs, Timing.FirstResponseMs,
                Timing.CompletionMs, Timing.TotalMs);
        }

        const auto FirstTotal = Median(Select(Timings, [](const std::size_t Child) { return Child == 1U; }));
        const auto LaterTotal = Median(Select(Timings, [](const std::size_t Child) { return Child > 1U; }));
        const auto AllTotal = Median(Select(Timings, [](const std::size_t) { return true; }));
        std::vector<double> RejectTotal;
        RejectTotal.reserve(Rejects.size());
        for (const auto& Timing : Rejects)
        {
            EXPECT_GT(Timing.OpenMs, 0.0);
            EXPECT_GT(Timing.WriteMs, 0.0);
            EXPECT_GT(Timing.FirstResponseMs, 0.0);
            EXPECT_GT(Timing.TotalMs, Timing.FirstResponseMs);
            RejectTotal.push_back(Timing.TotalMs);
            std::printf("t395-singmux-reject root=%zu child=%zu open_ms=%.6f write_ms=%.6f "
                        "first_response_ms=%.6f completion_ms=%.6f total_ms=%.6f\n",
                Timing.Root, Timing.Child, Timing.OpenMs, Timing.WriteMs, Timing.FirstResponseMs,
                Timing.CompletionMs, Timing.TotalMs);
        }
        const auto RejectMedian = Median(RejectTotal);
        std::printf("t395-singmux-first-response summary roots=%zu children_per_root=%zu samples=%zu "
                    "first_total_median_ms=%.6f later_total_median_ms=%.6f all_total_median_ms=%.6f "
                    "reject_total_median_ms=%.6f later_to_first=%.6f reject_to_later=%.6f\n",
            RootRounds, ChildrenPerRoot, Timings.size(), FirstTotal, LaterTotal, AllTotal, RejectMedian,
            FirstTotal > 0.0 ? LaterTotal / FirstTotal : 0.0,
            LaterTotal > 0.0 ? RejectMedian / LaterTotal : 0.0);
        EXPECT_GT(FirstTotal, 0.0);
        EXPECT_GT(LaterTotal, 0.0);
    }

    TEST(SingMuxFirstResponsePerf, NativeTcpControl)
    {
        Net::io_context Context;
        std::vector<NativeTiming> Timings;
        Timings.reserve(RootRounds * ChildrenPerRoot);
        std::exception_ptr Failure;
        Net::co_spawn(Context, RunNativeControl(Timings),
            [&Failure](const std::exception_ptr Error) { Failure = Error; });
        Context.run();
        if (Failure)
            std::rethrow_exception(Failure);

        ASSERT_EQ(Timings.size(), RootRounds * ChildrenPerRoot);
        std::vector<double> Connect;
        std::vector<double> Write;
        std::vector<double> Echo;
        std::vector<double> Total;
        for (const auto& Timing : Timings)
        {
            EXPECT_GT(Timing.ConnectMs, 0.0);
            EXPECT_GT(Timing.WriteMs, 0.0);
            EXPECT_GT(Timing.EchoMs, 0.0);
            EXPECT_GT(Timing.TotalMs, 0.0);
            Connect.push_back(Timing.ConnectMs);
            Write.push_back(Timing.WriteMs);
            Echo.push_back(Timing.EchoMs);
            Total.push_back(Timing.TotalMs);
        }
        std::printf("t395-native-tcp-control samples=%zu connect_median_ms=%.6f write_median_ms=%.6f "
                    "echo_median_ms=%.6f total_median_ms=%.6f\n",
            Timings.size(), Median(Connect), Median(Write), Median(Echo), Median(Total));
    }
} // namespace
