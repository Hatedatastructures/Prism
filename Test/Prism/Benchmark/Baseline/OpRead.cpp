/**
 * @file OpRead.cpp
 * @brief 测量管理操作列表面对不同事件密度和分页位置的查询开销。
 */
#include <Prism/Application/Commands/Query/Admin.hpp>

#include <benchmark/benchmark.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <utility>
#include <variant>

namespace
{
    namespace Queries = Prism::Application::OperationsManagementQueries;
    namespace Ops = Prism::Operations;
    namespace Stats = Prism::Statistics;

    auto BM_OperationsRead(benchmark::State& State)
        -> void
    {
        constexpr std::uint64_t Capacity = 1024;
        const auto Stride = static_cast<std::uint64_t>(State.range(0));
        const auto Keys = static_cast<std::uint64_t>(State.range(1));
        const auto Detail = static_cast<std::size_t>(State.range(2));
        const auto KeyOrder = static_cast<std::uint64_t>(State.range(5));
        const Ops::OperationsRead Read{
            {static_cast<std::uint64_t>(State.range(3)), static_cast<std::size_t>(State.range(4))}};
        auto Runtime = std::make_shared<Queries::RuntimeState>(Queries::RuntimeState::Options{});
        Runtime->Events = std::make_shared<Stats::EventRing>(Stats::EventRing::Options{Capacity, 0});
        std::uint64_t Operations = 0;
        for (std::uint64_t Id = 1; Id <= Capacity; ++Id)
        {
            Stats::DetailedEvent Event;
            if (Stride != 0 && Id % Stride == 0)
            {
                Event.Operation = Operations * KeyOrder % Keys + 1;
                ++Operations;
                Event.Kind = Stats::EventKind::OperationCompleted;
            }
            Event.Detail.assign(Detail, 'x');
            if (!Runtime->Events->Append(std::move(Event)))
            {
                State.SkipWithError("event prefill failed");
                return;
            }
        }
        const auto Unique = (std::min)(Keys, Operations);
        const auto Start = (std::min)(Read.Page.Cursor, Unique);
        const auto Count = (std::min<std::uint64_t>)(Read.Page.BoundedLimit(), Unique - Start);
        const auto Check = Queries::MakeOperations(Runtime, Read, {});
        const auto& Page =
            std::get<Ops::Page<Ops::OperationSnapshot>>(std::get<Ops::ManagementPayload>(Check.Value));
        if (Page.Items.size() != Count || Page.NextCursor != Start + Count ||
            Page.HasMore != (Start + Count < Unique))
        {
            State.SkipWithError("unexpected operation page");
            return;
        }
        for (auto Iteration : State)
        {
            auto Result = Queries::MakeOperations(Runtime, Read, {});
            benchmark::DoNotOptimize(Result);
        }
        State.SetItemsProcessed(State.iterations());
    }

    BENCHMARK(BM_OperationsRead)
        ->ArgNames({"stride", "keys", "bytes", "cursor", "limit", "key_step"})
        ->Args({0, 1, 2048, 0, 4, 1})
        ->Args({128, 8, 2048, 0, 4, 1})
        ->Args({1, 1, 2048, 0, 1, 1})
        ->Args({1, 1024, 0, 0, 1, 1})
        ->Args({1, 1024, 0, 768, 256, 1})
        ->Args({1, 1024, 0, 0, 1, 73})
        ->Args({1, 1024, 0, 768, 256, 73})
        ->Args({1, 32, 0, 0, 8, 13});
} // namespace
