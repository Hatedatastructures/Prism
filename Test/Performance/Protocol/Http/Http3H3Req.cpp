/**
 * @file Http3H3Req.cpp
 * @brief 真实 UDP/TLS/QUIC/HTTP3 session 的大 header 请求吞吐基准。
 */

#include <Prism/Protocols/Http/V3/Header/Loopback.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "Http3H3Bench.hpp"

namespace
{
    constexpr std::size_t WarmupConnections = 8U;
    constexpr std::size_t WorkloadVariants = 64U;
    constexpr std::size_t WorkloadRepeats = 8U;
    constexpr std::size_t LargeHeaderConnections = WorkloadVariants;
    constexpr std::size_t SessionConnections = WorkloadVariants * WorkloadRepeats;

    auto MeasureConnectionRetirement(Loopback& Fixture, Http3RequestResult& Result)
        -> Net::awaitable<bool>
    {
        const auto Drain = co_await DrainConnection(Fixture);
        Result.ServerRequests += Drain.ServerRequests;
        Result.MalformedRequests += Drain.MalformedRequests;
        co_return Drain.Clean;
    }

    auto RunWarmupConnections(Net::io_context& Io, std::vector<std::unique_ptr<Loopback>>& Fixtures,
        std::shared_ptr<H3TlsBundle> TlsBundle)
        -> Net::awaitable<void>;

    auto RunWarmupConnections(Net::io_context& Io, std::vector<std::unique_ptr<Loopback>>& Fixtures)
        -> Net::awaitable<void>
    {
        co_await RunWarmupConnections(Io, Fixtures, {});
    }

    auto RunWarmupConnections(Net::io_context& Io)
        -> Net::awaitable<void>
    {
        std::vector<std::unique_ptr<Loopback>> Fixtures;
        Fixtures.reserve(WarmupConnections);
        co_await RunWarmupConnections(Io, Fixtures);
    }

    auto RunWarmupConnections(Net::io_context& Io, std::vector<std::unique_ptr<Loopback>>& Fixtures,
        std::shared_ptr<H3TlsBundle> TlsBundle)
        -> Net::awaitable<void>
    {
        for (std::size_t Index = 0U; Index < WarmupConnections; ++Index)
        {
            Fixtures.push_back(std::make_unique<Loopback>(Io, TlsBundle));
            auto& Fixture = *Fixtures.back();
            co_await PrepareConnection(Fixture);
            const auto Exchange = co_await SendRequestOnce(Fixture.Session, Index);
            if (!Exchange)
            {
                throw std::runtime_error("HTTP/3 warmup request failed");
            }
            const auto Final =
                co_await Http3::Detail::Http3ReadLoopTestAccess::AwaitResponseDone(*Fixture.Session);
            if (!Final)
            {
                throw std::runtime_error("HTTP/3 warmup response completion failed");
            }
            Http3RequestResult DrainResult;
            if (!co_await MeasureConnectionRetirement(Fixture, DrainResult))
            {
                throw std::runtime_error("HTTP/3 warmup drain failed");
            }
            Fixtures.pop_back();
        }
    }

    auto RunFreshSessionWorkload(Net::io_context& Io, std::vector<std::unique_ptr<Loopback>>& Fixtures,
        std::shared_ptr<H3TlsBundle> TlsBundle)
        -> Net::awaitable<Http3RequestResult>
    {
        Fixtures.reserve(SessionConnections);
        // 只启动并等待选中的工作负载，保留该分支的协程生命周期。
        Http3RequestResult Result;
        Result.RequestCpuIntervals.reserve(SessionConnections);
        const auto WallStarted = std::chrono::steady_clock::now();
        const auto CpuStarted = ReadProcessCpuSample();
        for (std::size_t Index = 0U; Index < SessionConnections; ++Index)
        {
            Fixtures.push_back(std::make_unique<Loopback>(Io, TlsBundle));
            auto& Fixture = *Fixtures.back();
            ++Result.Connections;
            co_await PrepareConnection(Fixture);
            const auto RequestCpuStarted = ReadProcessCpuSample();
            const auto Exchange = co_await SendRequestOnce(Fixture.Session, Index % WorkloadVariants);
            AccumulateRequestCpu(Result, RequestCpuStarted, ReadProcessCpuSample());
            if (!Exchange)
            {
                Result.FailureIndex = Index;
                Result.Failure = Exchange.error().Code;
                break;
            }
            const auto Final =
                co_await Http3::Detail::Http3ReadLoopTestAccess::AwaitResponseDone(*Fixture.Session);
            if (!Final)
            {
                Result.FailureIndex = Index;
                Result.Failure = Final.error().Code;
                break;
            }
            ++Result.Requests;
            Result.RequestHeaderBytes += Exchange->RequestHeaderBytes;
            Result.ResponseHeaderBytes += Exchange->ResponseHeaderBytes;
            Result.CleanConnections =
                co_await MeasureConnectionRetirement(Fixture, Result) && Result.CleanConnections;
            Fixtures.pop_back();
            if (!Result.CleanConnections)
            {
                Result.FailureIndex = Index;
                break;
            }
        }
        Result.FinalDone = Result.Requests == SessionConnections;
        Result.Bytes = Result.RequestHeaderBytes + Result.ResponseHeaderBytes;
        Result.WallSeconds =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - WallStarted).count();
        FinalizeLifecycleCpu(Result, CpuStarted, ReadProcessCpuSample());
        Result.Success = Result.Failure == Prism::Fault::Code::Success && Result.CleanConnections &&
            Result.FinalDone && Result.ServerRequests == SessionConnections &&
            Result.MalformedRequests == 0U && Result.Connections == SessionConnections;
        co_return Result;
    }

    auto RunReuseSessionWorkload(Net::io_context& Io, std::vector<std::unique_ptr<Loopback>>& Fixtures,
        std::shared_ptr<H3TlsBundle> TlsBundle)
        -> Net::awaitable<Http3RequestResult>
    {
        Http3RequestResult Result;
        Result.RequestCpuIntervals.reserve(SessionConnections);
        const auto WallStarted = std::chrono::steady_clock::now();
        const auto CpuStarted = ReadProcessCpuSample();
        Fixtures.push_back(std::make_unique<Loopback>(Io, TlsBundle));
        auto& Fixture = *Fixtures.back();
        Result.Connections = 1U;
        co_await PrepareConnection(Fixture);
        for (std::size_t Index = 0U; Index < SessionConnections; ++Index)
        {
            const auto RequestCpuStarted = ReadProcessCpuSample();
            const auto Exchange = co_await SendRequestOnce(Fixture.Session, Index % WorkloadVariants);
            AccumulateRequestCpu(Result, RequestCpuStarted, ReadProcessCpuSample());
            if (!Exchange)
            {
                Result.FailureIndex = Index;
                Result.Failure = Exchange.error().Code;
                break;
            }
            const auto Final =
                co_await Http3::Detail::Http3ReadLoopTestAccess::AwaitResponseDone(*Fixture.Session);
            if (!Final)
            {
                Result.FailureIndex = Index;
                Result.Failure = Final.error().Code;
                break;
            }
            ++Result.Requests;
            Result.RequestHeaderBytes += Exchange->RequestHeaderBytes;
            Result.ResponseHeaderBytes += Exchange->ResponseHeaderBytes;
        }
        Result.FinalDone = Result.Requests == SessionConnections;
        Result.CleanConnections = co_await MeasureConnectionRetirement(Fixture, Result);
        Fixtures.pop_back();
        Result.Bytes = Result.RequestHeaderBytes + Result.ResponseHeaderBytes;
        Result.WallSeconds =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - WallStarted).count();
        FinalizeLifecycleCpu(Result, CpuStarted, ReadProcessCpuSample());
        Result.Success = Result.Failure == Prism::Fault::Code::Success && Result.CleanConnections &&
            Result.FinalDone && Result.ServerRequests == SessionConnections &&
            Result.MalformedRequests == 0U && Result.Connections == 1U;
        co_return Result;
    }

    /**
     * @brief 获取会话负载使用的模式名称。
     * @param Reuse 是否复用连接。
     * @return 指向静态的模式名称。
     */
    [[nodiscard]] auto SessionModeName(const bool Reuse) noexcept
        -> const char*
    {
        if (Reuse)
        {
            return "reuse";
        }
        return "fresh";
    }

    /**
     * @brief 将布尔值表示为 JSON 字面量。
     * @param Value 待表示的布尔值。
     * @return 指向静态的 true 或 false 字面量。
     */
    [[nodiscard]] auto JsonBoolean(const bool Value) noexcept
        -> const char*
    {
        if (Value)
        {
            return "true";
        }
        return "false";
    }

    /**
     * @brief 获取会话负载预期的连接数。
     * @param Reuse 是否复用连接。
     * @return 复用时返回一，否则返回会话连接数。
     */
    [[nodiscard]] auto ExpectedSessionConnections(const bool Reuse) noexcept
        -> std::size_t
    {
        if (Reuse)
        {
            return 1U;
        }
        return SessionConnections;
    }

    auto RunSessionMode(Net::io_context& Io, std::vector<std::unique_ptr<Loopback>>& Fixtures,
        const bool Reuse)
        -> Net::awaitable<Http3RequestResult>
    {
        const auto TlsBundle = MakeH3TlsBundle();
        BenchmarkMarkerSequence Markers(SessionModeName(Reuse));
        Markers.Emit(BenchmarkMarkerStep::Ready);
        co_await Markers.WaitForGo(Io, ExchangeTimeout);
        Markers.Emit(BenchmarkMarkerStep::WarmupStart);
        co_await RunWarmupConnections(Io, Fixtures, TlsBundle);
        Markers.Emit(BenchmarkMarkerStep::WarmupEnd);
        Markers.Emit(BenchmarkMarkerStep::MeasurementStart);
        co_await Markers.WaitForAck(Io, BenchmarkMarkerStep::MeasurementStart, ExchangeTimeout);
        Http3RequestResult Result;
        if (Reuse)
        {
            Result = co_await RunReuseSessionWorkload(Io, Fixtures, TlsBundle);
        }
        else
        {
            Result = co_await RunFreshSessionWorkload(Io, Fixtures, TlsBundle);
        }
        Markers.Emit(BenchmarkMarkerStep::MeasurementEnd);
        co_await Markers.WaitForAck(Io, BenchmarkMarkerStep::MeasurementEnd, ExchangeTimeout);
        FinalizeSessionMetrics(Result);
        Markers.Emit(BenchmarkMarkerStep::Completed,
            "\"success\":" + std::string(JsonBoolean(Result.Success)) + ",\"requests\":" +
                std::to_string(Result.Requests) + ",\"connections\":" + std::to_string(Result.Connections));
        co_return Result;
    }

    auto RunMeasuredConnections(Net::io_context& Io, std::vector<std::unique_ptr<Loopback>>& Fixtures)
        -> Net::awaitable<Http3RequestResult>
    {
        Fixtures.reserve(LargeHeaderConnections);
        Http3RequestResult Result;
        std::optional<Prism::Fault::Failure> RequestFailure;
        for (std::size_t Index = 0U; Index < LargeHeaderConnections; ++Index)
        {
            auto Fixture = std::make_unique<Loopback>(Io);
            co_await PrepareConnection(*Fixture);
            Fixtures.push_back(std::move(Fixture));
            const auto WallStarted = std::chrono::steady_clock::now();
            const auto CpuStarted = ProcessCpuSeconds();
            const auto Exchange = co_await SendRequestOnce(Fixtures.back()->Session, Index);
            Result.CpuSeconds += std::max(0.0, ProcessCpuSeconds() - CpuStarted);
            Result.WallSeconds +=
                std::chrono::duration<double>(std::chrono::steady_clock::now() - WallStarted).count();
            if (!Exchange)
            {
                RequestFailure = Exchange.error();
                std::fprintf(stderr, "T188_HTTP3_REQUEST_FAILURE index=%zu code=%u\n", Index,
                    static_cast<unsigned int>(Exchange.error().Code));
            }
            else
            {
                ++Result.Requests;
                Result.RequestHeaderBytes += Exchange->RequestHeaderBytes;
                Result.ResponseHeaderBytes += Exchange->ResponseHeaderBytes;
            }
            Result.CleanConnections =
                co_await MeasureConnectionRetirement(*Fixtures.back(), Result) && Result.CleanConnections;
            if (RequestFailure)
            {
                break;
            }
        }
        Result.Bytes = Result.RequestHeaderBytes + Result.ResponseHeaderBytes;
        Result.Success = !RequestFailure && Result.Requests == LargeHeaderConnections && Result.Bytes != 0U &&
            Result.CleanConnections && Result.ServerRequests == LargeHeaderConnections &&
            Result.MalformedRequests == 0U;
        co_return Result;
    }

    /**
     * @brief 预热并测量大头部请求。
     * @param Io 驱动请求的事件循环，须保持有效至协程结束。
     * @param[in,out] Fixtures 接收待清理的连接，须保持有效至协程结束。
     * @return 等待预热和请求测量结束，返回汇总结果。
     */
    auto RunBenchmark(Net::io_context& Io, std::vector<std::unique_ptr<Loopback>>& Fixtures)
        -> Net::awaitable<Http3RequestResult>
    {
        co_await RunWarmupConnections(Io);
        auto Result = co_await RunMeasuredConnections(Io, Fixtures);
        Result.RequestsPerSecond = static_cast<double>(Result.Requests) / Result.WallSeconds;
        Result.ThroughputMiBPerSecond =
            static_cast<double>(Result.Bytes) / (1024.0 * 1024.0) / Result.WallSeconds;
        const auto GiB = static_cast<double>(Result.Bytes) / (1024.0 * 1024.0 * 1024.0);
        if (GiB > 0.0)
        {
            Result.CpuSecondsPerGiB = Result.CpuSeconds / GiB;
        }
        else
        {
            Result.CpuSecondsPerGiB = 0.0;
        }
        co_return Result;
    }

    auto CloseFixtures(std::vector<std::unique_ptr<Loopback>>& Fixtures) noexcept
        -> void
    {
        for (auto& Fixture : Fixtures)
        {
            if (Fixture)
            {
                Fixture->Close();
            }
        }
    }
} // namespace

TEST(Http3RequestPerf, LargeHeaderRoundTrip)
{
    Net::io_context Io;
    std::vector<std::unique_ptr<Loopback>> Fixtures;
    Http3RequestResult Result;
    RunLoopback(
        Io,
        [&Io, &Fixtures, &Result]() -> Net::awaitable<void> { Result = co_await RunBenchmark(Io, Fixtures); },
        LoopbackLifecycle{[&Fixtures] { CloseFixtures(Fixtures); }, [&Fixtures] { CloseFixtures(Fixtures); },
            ExchangeTimeout});
    std::printf("T188_HTTP3_REQUEST requests=%zu header_fields=%zu header_value_bytes=%zu total_bytes=%zu "
                "server_requests=%zu malformed=%zu wall_s=%.6f requests_s=%.3f mib_s=%.3f "
                "cpu_s=%.6f cpu_s_per_gib=%.6f clean=%d success=%d\n",
        Result.Requests, HeaderFieldCount, HeaderValueBytes, Result.Bytes, Result.ServerRequests,
        Result.MalformedRequests, Result.WallSeconds, Result.RequestsPerSecond, Result.ThroughputMiBPerSecond,
        Result.CpuSeconds, Result.CpuSecondsPerGiB, static_cast<int>(Result.CleanConnections),
        static_cast<int>(Result.Success));
    ASSERT_TRUE(Result.Success) << "real HTTP/3 request workload failed";
}

TEST(Http3RequestPerf, SessionWorkloadAB)
{
#if !defined(_WIN32)
    GTEST_SKIP() << "T200 process-cycle measurement is Windows-only";
#endif
    const char* ArmValue = std::getenv("PRISM_HTTP3_ARM");
    if (!ArmValue)
    {
        GTEST_SKIP() << "PRISM_HTTP3_ARM is required";
    }
    const std::string_view Arm(ArmValue);
    if (Arm != "fresh" && Arm != "reuse")
    {
        FAIL() << "PRISM_HTTP3_ARM must be fresh or reuse";
    }

    Net::io_context Io;
    std::vector<std::unique_ptr<Loopback>> Fixtures;
    Http3RequestResult Result;
    const bool Reuse = Arm == "reuse";
    RunLoopback(
        Io, [&Io, &Fixtures, &Result, Reuse]() -> Net::awaitable<void>
        { Result = co_await RunSessionMode(Io, Fixtures, Reuse); },
        LoopbackLifecycle{[&Fixtures] { CloseFixtures(Fixtures); }, [&Fixtures] { CloseFixtures(Fixtures); },
            ExchangeTimeout});
    if (const char* TracePath = std::getenv("PRISM_HTTP3_CPU_TRACE_PATH"))
    {
        AppendHttp3CpuTrace(TracePath, Arm, Result);
    }
    std::printf("T200_HTTP3_MODE arm=%.*s requests=%zu server_requests=%zu connections=%zu shared_tls=1 "
                "malformed=%zu bytes=%zu "
                "failure_index=%zu failure=%u final_done=%d wall_s=%.6f requests_s=%.3f mib_s=%.3f "
                "cpu_s=%.6f cpu_s_per_gib=%.6f request_cpu_s=%.6f request_cpu_s_per_gib=%.6f "
                "cpu_cycles=%llu request_cpu_cycles=%llu cpu_cycles_per_gib=%.6f "
                "request_cpu_cycles_per_gib=%.6f clean=%d success=%d\n",
        static_cast<int>(Arm.size()), Arm.data(), Result.Requests, Result.ServerRequests, Result.Connections,
        Result.MalformedRequests, Result.Bytes, Result.FailureIndex,
        static_cast<unsigned int>(Result.Failure), static_cast<int>(Result.FinalDone), Result.WallSeconds,
        Result.RequestsPerSecond, Result.ThroughputMiBPerSecond, Result.CpuSeconds, Result.CpuSecondsPerGiB,
        Result.RequestCpuSeconds, Result.RequestCpuSecondsPerGiB,
        static_cast<unsigned long long>(Result.ProcessCpuCycles),
        static_cast<unsigned long long>(Result.RequestCpuCycles), Result.CpuCyclesPerGiB,
        Result.RequestCpuCyclesPerGiB, static_cast<int>(Result.CleanConnections),
        static_cast<int>(Result.Success));
    ASSERT_EQ(Result.Requests, SessionConnections);
    ASSERT_EQ(Result.Connections, ExpectedSessionConnections(Reuse));
    ASSERT_EQ(Result.Failure, Prism::Fault::Code::Success);
    ASSERT_EQ(Result.ServerRequests, SessionConnections);
    ASSERT_EQ(Result.MalformedRequests, 0U);
    ASSERT_EQ(Result.Bytes, 58866096U);
    ASSERT_EQ(Result.RequestCpuIntervals.size(), SessionConnections);
    ASSERT_GT(Result.ProcessCpuCycles, 0U);
    ASSERT_GT(Result.RequestCpuCycles, 0U);
    ASSERT_TRUE(Result.FinalDone);
    ASSERT_TRUE(Result.CleanConnections);
    ASSERT_TRUE(Result.Success);
}
