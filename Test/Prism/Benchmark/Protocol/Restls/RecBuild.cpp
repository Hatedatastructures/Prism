/**
 * @file RecBuild.cpp
 * @brief ReSTLS fresh-frame 与会话复用缓冲构造的机制探针。
 */

#include <Prism/Protocols/Restls/Detail/Codec.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>
#include <utility>
#include <vector>

#include <TestSupport/Benchmark/PerfAlloc.hpp>
#include <Prism/Protocols/Restls/Support/FrameBuild.hpp>

namespace
{
    namespace Restls = Prism::Restls;

    using Clock = std::chrono::steady_clock;

    constexpr std::size_t AllocationIterations{1024U};
    constexpr std::size_t TimingIterations{256U};
    constexpr std::size_t TimingRounds{7U};

    /** @brief 保存记录构造的分配统计及校验值。 */
    struct BuildResult final
    {
        std::size_t Calls{0};
        std::size_t Bytes{0};
        std::uint64_t Hash{0};
    };

    /** @brief 保存记录构造的单次耗时及校验值。 */
    struct TimingResult final
    {
        double NanosecondsPerRecord{0.0};
        std::uint64_t Hash{0};
    };

    [[nodiscard]] auto MakeRandom()
        -> std::array<std::uint8_t, 32>
    {
        std::array<std::uint8_t, 32> Random{};
        for (std::size_t Index = 0; Index < Random.size(); ++Index)
            Random[Index] = static_cast<std::uint8_t>(0x40U + Index);
        return Random;
    }

    [[nodiscard]] auto MakePayload()
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Payload(Restls::MaxDataLength);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<std::uint8_t>((Index * 131U + 29U) & 0xFFU);
        return Payload;
    }

    [[nodiscard]] auto Hash(const std::span<const std::uint8_t> Bytes)
        -> std::uint64_t
    {
        std::uint64_t Value = 1469598103934665603ULL;
        for (const auto Byte : Bytes)
            Value = (Value * 1099511628211ULL) ^ Byte;
        return Value;
    }

    [[nodiscard]] auto Options(const Restls::Detail::FrameOptions& Template,
                               const std::span<const std::uint8_t> Payload, const std::uint64_t Counter)
        -> Restls::Detail::FrameOptions
    {
        return Restls::Detail::FrameOptions{
            .Secret = Template.Secret,
            .ServerRandom = Template.ServerRandom,
            .Direction = Restls::FlowDirection::ToServer,
            .Counter = Counter,
            .ClientFinished = {},
            .Data = Payload,
            .PaddingLength = 0,
            .Command = Restls::CmdTypeNoop,
            .CommandArgument = 0,
        };
    }

    [[nodiscard]] auto CurrentAllocations(const Restls::Detail::FrameOptions& Input)
        -> BuildResult
    {
        std::uint64_t Result = 0;
        {
            PrismMuxPerfAllocation::Scope Scope;
            for (std::size_t Index = 0; Index < AllocationIterations; ++Index)
            {
                std::vector<std::uint8_t> Data(Input.Data.begin(), Input.Data.end());
                const auto [BuildError, Wire] = Restls::Detail::BuildFrame(Options(Input, Data, Index));
                EXPECT_EQ(BuildError, Prism::Error::None);
                Result ^= Hash(Wire);
            }
        }
        return {PrismMuxPerfAllocation::OrdinaryCalls.load(std::memory_order_relaxed),
                PrismMuxPerfAllocation::OrdinaryBytes.load(std::memory_order_relaxed), Result};
    }

    [[nodiscard]] auto CachedAllocations(const Restls::Detail::FrameOptions& Input)
        -> BuildResult
    {
        std::vector<std::uint8_t> Wire;
        Wire.reserve(Restls::TlsHdrlen + Restls::MaxRecordPayload);
        EXPECT_EQ(Restls::Detail::TestSupport::BuildFrameInto(Options(Input, Input.Data, 0U), Wire),
                  Prism::Error::None);
        std::uint64_t Result = 0;
        {
            PrismMuxPerfAllocation::Scope Scope;
            for (std::size_t Index = 0; Index < AllocationIterations; ++Index)
            {
                EXPECT_EQ(
                    Restls::Detail::TestSupport::BuildFrameInto(Options(Input, Input.Data, Index), Wire),
                    Prism::Error::None);
                Result ^= Hash(Wire);
            }
        }
        return {PrismMuxPerfAllocation::OrdinaryCalls.load(std::memory_order_relaxed),
                PrismMuxPerfAllocation::OrdinaryBytes.load(std::memory_order_relaxed), Result};
    }

    [[nodiscard]] auto CurrentTiming(const Restls::Detail::FrameOptions& Input)
        -> TimingResult
    {
        std::uint64_t Result = 0;
        const auto Begin = Clock::now();
        for (std::size_t Index = 0; Index < TimingIterations; ++Index)
        {
            std::vector<std::uint8_t> Data(Input.Data.begin(), Input.Data.end());
            const auto [BuildError, Wire] = Restls::Detail::BuildFrame(Options(Input, Data, Index));
            EXPECT_EQ(BuildError, Prism::Error::None);
            Result ^= Hash(Wire);
        }
        const auto Elapsed = Clock::now() - Begin;
        return {std::chrono::duration<double, std::nano>(Elapsed).count() /
                    static_cast<double>(TimingIterations),
                Result};
    }

    [[nodiscard]] auto CachedTiming(const Restls::Detail::FrameOptions& Input)
        -> TimingResult
    {
        std::vector<std::uint8_t> Wire;
        Wire.reserve(Restls::TlsHdrlen + Restls::MaxRecordPayload);
        std::uint64_t Result = 0;
        const auto Begin = Clock::now();
        for (std::size_t Index = 0; Index < TimingIterations; ++Index)
        {
            EXPECT_EQ(Restls::Detail::TestSupport::BuildFrameInto(Options(Input, Input.Data, Index), Wire),
                      Prism::Error::None);
            Result ^= Hash(Wire);
        }
        const auto Elapsed = Clock::now() - Begin;
        return {std::chrono::duration<double, std::nano>(Elapsed).count() /
                    static_cast<double>(TimingIterations),
                Result};
    }

    [[nodiscard]] auto Median(std::vector<double> Values)
        -> double
    {
        std::sort(Values.begin(), Values.end());
        const auto Middle = Values.size() / 2U;
        if ((Values.size() % 2U) == 1U)
            return Values[Middle];
        return (Values[Middle - 1U] + Values[Middle]) / 2.0;
    }

    TEST(RestlsRecordBuildProbe, ReusedWireRemovesTemporaryAllocations)
    {
        const auto Secret = Restls::Detail::DeriveSecret("restls-record-build-probe");
        const auto ServerRandom = MakeRandom();
        const auto Payload = MakePayload();
        const Restls::Detail::FrameOptions Template{
            .Secret = Secret,
            .ServerRandom = ServerRandom,
        };
        const auto Input = Options(Template, Payload, 0U);

        const auto Current = CurrentAllocations(Input);
        const auto Cached = CachedAllocations(Input);
        EXPECT_EQ(Current.Hash, Cached.Hash);
        EXPECT_GT(Current.Calls, 0U);
        EXPECT_GT(Current.Bytes, 0U);
        EXPECT_EQ(Cached.Calls, 0U);
        EXPECT_EQ(Cached.Bytes, 0U);

        std::vector<double> CurrentSamples;
        std::vector<double> CachedSamples;
        CurrentSamples.reserve(TimingRounds);
        CachedSamples.reserve(TimingRounds);
        for (std::size_t Round = 0; Round < TimingRounds; ++Round)
        {
            TimingResult CurrentValue;
            TimingResult CachedValue;
            if ((Round % 2U) == 0U)
            {
                CurrentValue = CurrentTiming(Input);
                CachedValue = CachedTiming(Input);
            }
            else
            {
                CachedValue = CachedTiming(Input);
                CurrentValue = CurrentTiming(Input);
            }
            EXPECT_EQ(CurrentValue.Hash, CachedValue.Hash);
            CurrentSamples.push_back(CurrentValue.NanosecondsPerRecord);
            CachedSamples.push_back(CachedValue.NanosecondsPerRecord);
        }
        const auto CurrentNs = Median(std::move(CurrentSamples));
        const auto CachedNs = Median(std::move(CachedSamples));
        std::printf("RESTLS_RECORD_BUILD payload_bytes=%zu current_ns=%.3f cached_ns=%.3f "
                    "current_alloc=%zu cached_alloc=%zu current_alloc_bytes=%zu "
                    "cached_alloc_bytes=%zu hash=%llu\n",
                    Payload.size(), CurrentNs, CachedNs, Current.Calls, Cached.Calls, Current.Bytes,
                    Cached.Bytes, static_cast<unsigned long long>(Current.Hash));
    }

} // namespace
