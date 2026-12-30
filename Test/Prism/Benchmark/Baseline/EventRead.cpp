/**
 * @file EventRead.cpp
 * @brief 测量管理查询在不同筛选密度与详情长度下的分页开销。
 */
#include <Prism/Application/Commands/Query/Admin.hpp>

#include <benchmark/benchmark.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <variant>

namespace
{
    namespace Queries = Prism::Application::OperationsManagementQueries;
    namespace Stats = Prism::Statistics;

    auto BM_EventRead(benchmark::State& State)
        -> void
    {
        constexpr std::uint64_t Capacity = 1024;
        const auto Stride = static_cast<std::uint64_t>(State.range(0));
        const auto Limit = static_cast<std::size_t>(State.range(1));
        const auto DetailSize = static_cast<std::size_t>(State.range(2));
        const auto Cursor = static_cast<std::uint64_t>(State.range(3));
        const bool Details = State.range(4) != 0;
        auto Runtime = std::make_shared<Queries::RuntimeState>(Queries::RuntimeState::Options{});
        Runtime->Events = std::make_shared<Stats::EventRing>(Stats::EventRing::Options{Capacity, 0});
        Prism::Operations::EventsRead Read{.Page = {Cursor, Limit}, .IncludeDetails = Details};
        if (Stride != 1)
        {
            Read.Account = Prism::AccountId{1};
        }
        std::size_t Matches = 0;
        for (std::uint64_t Id = 1; Id <= Capacity; ++Id)
        {
            Stats::DetailedEvent Event;
            if (Stride != 0 && Id % Stride == 0)
            {
                Event.Account = Prism::AccountId{1};
                Matches += static_cast<std::size_t>(Id > Cursor);
            }
            Event.Detail.assign(DetailSize, 'x');
            if (!Runtime->Events->Append(std::move(Event)))
            {
                State.SkipWithError("event prefill failed");
                return;
            }
        }
        const auto Check = Queries::MakeEvents(Runtime, Read, {});
        const auto* Page = std::get_if<Stats::EventPage>(&Check.Value);
        if (!Page || Page->Items.size() != (std::min)(Matches, Limit) || Page->HasMore != (Matches > Limit))
        {
            State.SkipWithError("unexpected filtered page");
            return;
        }
        for (auto Iteration : State)
        {
            auto Result = Queries::MakeEvents(Runtime, Read, {});
            benchmark::DoNotOptimize(Result);
        }
        State.SetItemsProcessed(State.iterations());
    }

    BENCHMARK(BM_EventRead)
        ->ArgNames({"stride", "limit", "bytes", "cursor", "details"})
        ->Args({1, 1, 2048, 0, 0})
        ->Args({128, 4, 2048, 0, 0})
        ->Args({128, 4, 2048, 0, 1})
        ->Args({0, 4, 2048, 0, 0})
        ->Args({1, 256, 2048, 0, 1})
        ->Args({1, 1, 0, 1023, 1});
} // namespace
