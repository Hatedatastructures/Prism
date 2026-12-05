/**
 * @file Observe.cpp
 * @brief 测试直方图和采样追踪。
 * @details 覆盖分位数和采样环读取。
 */

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>

#include <Prism/Foundation/Utility/Diagnose/Observe.hpp>

namespace
{

    TEST(HdrHistogram, RecordAndCount)
    {
        Prism::Diagnose::HdrHist h(1024);
        EXPECT_EQ(h.Count(), 0);

        h.Record(0);
        h.Record(1);
        h.Record(2);
        h.Record(500);
        h.Record(1000);
        EXPECT_EQ(h.Count(), 5);
    }

    TEST(HdrHistogram, Percentiles)
    {
        Prism::Diagnose::HdrHist h(1024);
        // 均匀分布 0..100
        for (std::uint64_t v = 0; v <= 100; ++v)
        {
            h.Record(v);
        }
        // P50 约 50，P90 约 90（指数桶近似）
        EXPECT_GE(h.Percentile(50), 30);
        EXPECT_LE(h.Percentile(50), 64);
        EXPECT_GE(h.Percentile(90), 56);
        EXPECT_LE(h.Percentile(90), 128);
        EXPECT_LE(h.Percentile(100), 1024);
    }

    TEST(HdrHistogram, ClampAtMax)
    {
        Prism::Diagnose::HdrHist h(16);
        h.Record(999999); // 超限 → 封顶末桶
        EXPECT_EQ(h.Count(), 1);
        EXPECT_EQ(h.Percentile(100), 999999); // P100为真实输入，配置上限只控制桶归属
    }

    TEST(HdrHistogram, EmptyPercentileZero)
    {
        Prism::Diagnose::HdrHist h(64);
        EXPECT_EQ(h.Percentile(50), 0);
        EXPECT_EQ(h.Percentile(0), 0);
        EXPECT_EQ(h.Percentile(101), 0);
    }

    TEST(SampleTracer, FullSampling)
    {
        Prism::Diagnose::SampleRing tracer(1); // 全采样
        for (std::uint64_t i = 0; i < 10; ++i)
        {
            tracer.Sample(i);
        }
        EXPECT_EQ(tracer.SampledCount(), 10);
        EXPECT_EQ(tracer.TotalCount(), 10);
    }

    TEST(SampleTracer, RatioSampling)
    {
        Prism::Diagnose::SampleRing tracer(4); // 1/4
        for (std::uint64_t i = 0; i < 400; ++i)
        {
            tracer.Sample(i);
        }
        EXPECT_EQ(tracer.SampledCount(), 100);
        EXPECT_EQ(tracer.TotalCount(), 400);
    }

    TEST(SampleTracer, RingDrain)
    {
        Prism::Diagnose::SampleRing tracer(1, 16); // 小环
        for (std::uint64_t i = 0; i < 100; ++i)
        {
            tracer.Sample(i);
        }
        EXPECT_EQ(tracer.SampledCount(), 100); // 覆盖最旧，计数仍准

        std::array<std::uint64_t, 8> out{};
        const auto n = tracer.Drain(out);
        EXPECT_GT(n, 0);
        // 最新样本是 99
        EXPECT_EQ(out[0], 99);
    }

    TEST(SampleTracer, NormalizesInvalidRingSize)
    {
        Prism::Diagnose::SampleRing tracer(1, 3);
        tracer.Sample(0);
        tracer.Sample(1);
        tracer.Sample(2);

        std::array<std::uint64_t, 8> out{};
        ASSERT_EQ(tracer.Drain(out), 3U);
        EXPECT_EQ(out[0], 2U);
    }

    TEST(SampleTracer, CapsOversizedRingSize)
    {
        Prism::Diagnose::SampleRing tracer(1, 1U << 20);
        EXPECT_EQ(tracer.Capacity(), Prism::Diagnose::SampleRing::MaxRingSize);
    }

} // namespace
