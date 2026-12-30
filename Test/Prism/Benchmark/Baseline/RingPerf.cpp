/**
 * @file RingPerf.cpp
 * @brief 测量不同终态前缀下事件环的稳态写入。
 */
#include <Prism/Telemetry/Statistics/EventRing.hpp>

#include <benchmark/benchmark.h>

#include <cstddef>

namespace
{
    namespace Stats = Prism::Statistics;

    auto BM_EventRingAppend(benchmark::State& State)
        -> void
    {
        const auto Capacity = static_cast<std::size_t>(State.range(0));
        const auto Terminals = static_cast<std::size_t>(State.range(1));
        Stats::EventRing Ring({.Capacity = Capacity, .TerminalReservation = 16});
        for (std::size_t Index = 0; Index < Capacity; ++Index)
        {
            if (!Ring.Append({.Terminal = Index < Terminals}))
            {
                State.SkipWithError("prefill rejected");
                return;
            }
        }
        const bool Terminal = Terminals == Capacity;
        for (auto Iteration : State)
        {
            auto Result = Ring.Append({.Terminal = Terminal});
            benchmark::DoNotOptimize(Result);
        }
        if (Ring.Counts().Dropped != 0 || Ring.Counts().TerminalDropped != 0)
        {
            State.SkipWithError("steady-state append rejected");
        }
        State.SetItemsProcessed(State.iterations());
    }

    auto BM_EventRingPage(benchmark::State& State)
        -> void
    {
        const auto Capacity = static_cast<std::size_t>(State.range(0));
        Stats::EventRing Ring({.Capacity = Capacity, .TerminalReservation = 0});
        for (std::size_t Index = 0; Index < Capacity; ++Index)
        {
            if (!Ring.Append({}))
            {
                State.SkipWithError("prefill rejected");
                return;
            }
        }
        const auto Cursor = Capacity - static_cast<std::size_t>(State.range(1));
        for (auto Iteration : State)
        {
            auto Page = Ring.Page(Cursor, 1);
            benchmark::DoNotOptimize(Page);
        }
        State.SetItemsProcessed(State.iterations());
    }

    BENCHMARK(BM_EventRingPage)
        ->Args({16, 0})
        ->Args({1024, 0})
        ->Args({4096, 0})
        ->Args({1024, 1})
        ->Args({1024, 1024});
    BENCHMARK(BM_EventRingAppend)
        ->Args({1024, 0})
        ->Args({1024, 16})
        ->Args({1024, 1023})
        ->Args({1024, 1024})
        ->Args({4096, 4095});
} // namespace
