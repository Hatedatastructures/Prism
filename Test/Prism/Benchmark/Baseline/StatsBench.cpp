/**
 * @file StatsBench.cpp
 * @brief SparseCnt、FlowDelta 和 EventRing 的独立基准。
 * @details 基准只使用统计值模型。
 * @note 不启动线程或创建网络连接。
 */

#include <Prism/Telemetry/Statistics/Analysis/Snapshots.hpp>
#include <Prism/Telemetry/Statistics/EventRing.hpp>
#include <Prism/Telemetry/Statistics/FlowDelta.hpp>
#include <Prism/Telemetry/Statistics/FlowHistogram.hpp>
#include <Prism/Telemetry/Statistics/SparseCounter.hpp>
#include <Prism/Telemetry/Statistics/Types.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <utility>

namespace
{

    /** @brief 记录统计基准的迭代、刷新、事件和耗时结果。 */
    struct Metrics final
    {
        std::uint64_t Iterations{0};
        std::uint64_t Flushes{0};
        std::uint64_t Events{0};
        std::uint64_t Dropped{0};
        double NanosecondsPerIteration{0};
    };

    auto Run(const std::size_t Iterations)
        -> Metrics
    {
        Prism::Statistics::SparseCnt Counters;
        Prism::Statistics::EventRing Events(Prism::Statistics::EventRing::Options{Iterations, 32});

        Metrics Result;
        const auto Start = std::chrono::steady_clock::now();
        for (std::size_t Index = 0; Index < Iterations; ++Index)
        {
            Prism::Statistics::FlowDelta Delta(Prism::WorkerId{1});
            (void)Delta.Add(
                {Prism::Statistics::Scope::Account, static_cast<std::uint64_t>(Index % 64 + 1), 1024, 2048});
            if (Delta.Flush(Counters))
            {
                ++Result.Flushes;
            }

            Prism::Statistics::DetailedEvent Event;
            Event.Correlation = Prism::RequestId{static_cast<std::uint64_t>(Index + 1)};
            Event.ScopeValue = Prism::Statistics::Scope::Account;
            Event.Account = Prism::AccountId{static_cast<std::uint64_t>(Index % 64 + 1)};
            Event.Kind = Prism::Statistics::EventKind::Data;
            if (Events.Append(std::move(Event)))
            {
                ++Result.Events;
            }
        }
        const auto Elapsed =
            std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - Start);
        Result.Iterations = Iterations;
        Result.Dropped = Events.Counts().Dropped;
        Result.NanosecondsPerIteration = 0.0;
        if (Iterations != 0U)
        {
            Result.NanosecondsPerIteration = Elapsed.count() / static_cast<double>(Iterations);
        }
        return Result;
    }

} // namespace

auto main()
    -> int
{
    constexpr std::size_t Iterations{100'000};
    const auto Result = Run(Iterations);
    std::cout << "statistics.iterations=" << Result.Iterations << '\n'
              << "statistics.flushes=" << Result.Flushes << '\n'
              << "statistics.events=" << Result.Events << '\n'
              << "statistics.dropped=" << Result.Dropped << '\n'
              << "statistics.ns_per_iteration=" << Result.NanosecondsPerIteration << '\n';
    if (Result.Flushes == Iterations && Result.Events + Result.Dropped == Iterations)
    {
        return 0;
    }
    return 1;
}
