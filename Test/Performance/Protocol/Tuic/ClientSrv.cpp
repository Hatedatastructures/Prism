/** @file ClientSrv.cpp @brief TUIC 客户端与服务端吞吐和延迟测量用例。 */
#include <Prism/Protocols/Tuic/Support/PairHelp.hpp>

namespace
{
    TEST(TuicClientServer, Transfer100MB)
    {
        Net::io_context IoContext;
        RunTransfer(IoContext, 100 * 1024 * 1024);
    }

    TEST(TuicClientServer, ThroughputLatency)
    {
        Net::io_context IoContext;
        BenchReport ThroughputReport{};
        BenchReport LatencyReport{};
        auto Coroutine = RunBenchmarks(
            IoContext,
            ThroughputReport,
            LatencyReport);
        RunCoroutine(IoContext, std::move(Coroutine));

        EXPECT_EQ(ThroughputReport.Bytes, 64u * 1024u * 1024u);
        EXPECT_EQ(LatencyReport.Bytes, 1000u * 4u * 1024u);
        EXPECT_GT(ThroughputReport.MiBPerSecond, 0.0);
        EXPECT_GT(LatencyReport.Samples, 0u);
        std::printf(
            "tuic throughput: %.1f Mbps (%.1f MiB/s) | latency(ms): avg %.3f p50 %.3f "
            "p95 %.3f p99 %.3f (min %.3f max %.3f) samples=%zu\n",
            ThroughputReport.MegabitsPerSecond(), ThroughputReport.MiBPerSecond,
            LatencyReport.LatencyAvg,
            LatencyReport.LatencyP50,
            LatencyReport.LatencyP95,
            LatencyReport.LatencyP99,
            LatencyReport.LatencyMin,
            LatencyReport.LatencyMax,
            LatencyReport.Samples);
    }

} // namespace
