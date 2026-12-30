/**
 * @file HistogramSeries.cpp
 * @brief 历史窗口聚合与缺测区间实现。
 */
#include <Prism/Telemetry/Statistics/Analysis/HistogramSeries.hpp>

#include <algorithm>
#include <cstdint>
#include <limits>
#include <map>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace Prism::Statistics
{
    auto ValidHistoryQuery(const HistoryQuery& Query) noexcept
        -> bool
    {
        return Query.From < Query.To && Query.MaxPoints > 0 && Query.MaxPoints <= 1'200U;
    }

    auto HistoryResolution(const HistoryQuery& Query, std::uint64_t Now) noexcept
        -> std::uint64_t
    {
        if (!ValidHistoryQuery(Query))
        {
            return 0;
        }
        auto Age = std::uint64_t{0};
        if (Now > Query.From)
        {
            Age = Now - Query.From;
        }
        auto Base = 900'000U;
        if (Age <= HistoryMemoryRetention)
        {
            Base = 1'000U;
        }
        else if (Age <= HistoryTenSecondRetention)
        {
            Base = 10'000U;
        }
        else if (Age <= HistoryMinuteRetention)
        {
            Base = 60'000U;
        }
        const auto Width = Query.To - Query.From;
        const auto Needed = Width / Query.MaxPoints + (Width % Query.MaxPoints != 0U);
        const auto Multiple = Needed / Base + (Needed % Base != 0U);
        return Base * (std::max)(Multiple, std::uint64_t{1});
    }

    auto MergeHistoryRecord(HistoryRecord& Target, const HistoryRecord& Value) noexcept
        -> bool
    {
        constexpr auto Limit = (std::numeric_limits<std::uint64_t>::max)();
        if (Value.UpBytes > Limit - Target.UpBytes || Value.DownBytes > Limit - Target.DownBytes ||
            Value.Events > Limit - Target.Events || Value.Errors > Limit - Target.Errors ||
            Value.ObservedMilliseconds > Limit - Target.ObservedMilliseconds ||
            Value.Quality.Dropped > Limit - Target.Quality.Dropped ||
            Value.Quality.AggregationFailures > Limit - Target.Quality.AggregationFailures ||
            !Target.Latency.Merge(Value.Latency))
        {
            Target.Quality.Incomplete = true;
            return false;
        }
        Target.UpBytes += Value.UpBytes;
        Target.DownBytes += Value.DownBytes;
        Target.Events += Value.Events;
        Target.Errors += Value.Errors;
        Target.ObservedMilliseconds += Value.ObservedMilliseconds;
        Target.Active = Value.Active;
        Target.Quality.Dropped += Value.Quality.Dropped;
        Target.Quality.AggregationFailures += Value.Quality.AggregationFailures;
        Target.Quality.Incomplete = Target.Quality.Incomplete || Value.Quality.Incomplete;
        return true;
    }

    auto AggregateHistory(std::vector<HistoryRecord> Records, std::uint64_t Resolution)
        -> std::vector<HistoryRecord>
    {
        if (Resolution == 0)
        {
            return {};
        }
        using Key = std::tuple<std::uint64_t, HistoryScope, std::string, std::string, std::string,
            std::uint64_t, HistoryMetric>;
        std::map<Key, HistoryRecord> Values;
        std::stable_sort(Records.begin(), Records.end(),
            [](const auto& Left, const auto& Right) { return Left.Timestamp < Right.Timestamp; });
        for (auto& Record : Records)
        {
            Record.Timestamp -= Record.Timestamp % Resolution;
            Record.ResolutionMilliseconds = Resolution;
            Key Identity{Record.Timestamp, Record.Scope, Record.Key, Record.InstanceKey, Record.Incarnation,
                Record.Generation, Record.Metric};
            const auto [It, Inserted] = Values.try_emplace(std::move(Identity), Record);
            if (!Inserted)
            {
                (void)MergeHistoryRecord(It->second, Record);
            }
        }
        std::vector<HistoryRecord> Result;
        Result.reserve(Values.size());
        for (auto& [Identity, Record] : Values)
        {
            (void)Identity;
            Result.push_back(std::move(Record));
        }
        return Result;
    }

    auto FindHistoryGaps(HistoryResult& Result)
        -> void
    {
        auto Cursor = Result.From;
        std::string Incarnation;
        for (const auto& Value : Result.Items)
        {
            if (Value.Timestamp > Cursor)
            {
                Result.Gaps.push_back({Cursor, Value.Timestamp, "not_sampled"});
            }
            if (!Incarnation.empty() && Incarnation != Value.Incarnation)
            {
                Result.Gaps.push_back({Value.Timestamp, Value.Timestamp, "process_restart"});
            }
            Incarnation = Value.Incarnation;
            auto End = (std::numeric_limits<std::uint64_t>::max)();
            if (Value.Timestamp <= End - Value.ResolutionMilliseconds)
            {
                End = Value.Timestamp + Value.ResolutionMilliseconds;
            }
            Cursor = (std::max)(Cursor, End);
            if (Value.Quality.Incomplete)
            {
                Result.Gaps.push_back({Value.Timestamp, End, "observation_incomplete"});
            }
        }
        if (Cursor < Result.To)
        {
            Result.Gaps.push_back({Cursor, Result.To, "not_sampled"});
        }
    }
} // namespace Prism::Statistics
