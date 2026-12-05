/** @file ClientSrv.cpp @brief 测量 Hysteria2 客户端与服务端的吞吐和延迟。 */
#include "PeerKit.hpp"

namespace
{
    TEST(Hysteria2ClientServer, ThroughputLatency)
    {
        constexpr std::size_t ThroughputTotal = 64 * 1024 * 1024;
        constexpr std::size_t ThroughputBlock = 64 * 1024;
        constexpr std::size_t LatencyTotal = 1000 * 4 * 1024;
        constexpr std::size_t LatencyBlock = 4 * 1024;

        Net::io_context IoContext;
        BenchReport ThroughputReport{};
        BenchReport LatencyReport{};
        auto Coroutine = RunBenchmarks(
            IoContext,
            ThroughputReport,
            LatencyReport);
        RunCoroutine(IoContext, std::move(Coroutine));

        BenchOptions ThroughputOptions;
        ThroughputOptions.Total = ThroughputTotal;
        ThroughputOptions.Block = ThroughputBlock;
        BenchOptions LatencyOptions;
        LatencyOptions.Total = LatencyTotal;
        LatencyOptions.Block = LatencyBlock;

        EXPECT_EQ(ThroughputReport.Bytes, ThroughputTotal);
        EXPECT_EQ(
            ThroughputReport.Samples,
            ExpectedSamples(ThroughputOptions));
        EXPECT_GT(ThroughputReport.MiBPerSecond, 0.0);
        EXPECT_EQ(LatencyReport.Bytes, LatencyTotal);
        EXPECT_EQ(
            LatencyReport.Samples,
            ExpectedSamples(LatencyOptions));
        EXPECT_GT(LatencyReport.Samples, 0u);
        std::printf(
            "hysteria2 throughput: %.1f Mbps (%.1f MiB/s) bytes=%zu | latency(ms): "
            "avg %.3f p50 %.3f p95 %.3f p99 %.3f (min %.3f max %.3f) "
            "bytes=%zu samples=%zu\n",
            ThroughputReport.MegabitsPerSecond(), ThroughputReport.MiBPerSecond,
            ThroughputReport.Bytes,
            LatencyReport.LatencyAvg,
            LatencyReport.LatencyP50,
            LatencyReport.LatencyP95,
            LatencyReport.LatencyP99,
            LatencyReport.LatencyMin,
            LatencyReport.LatencyMax,
            LatencyReport.Bytes,
            LatencyReport.Samples);
    }

} // namespace
