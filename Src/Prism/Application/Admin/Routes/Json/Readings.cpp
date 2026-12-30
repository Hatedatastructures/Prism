/**
 * @file Readings.cpp
 * @brief 只输出资源历史、账本和目录结果的公开字段。
 */
#include <Prism/Application/Admin/Routes/Json/Admin.hpp>
#include <Prism/Application/Admin/Routes/Json/Flow.hpp>

namespace Prism::Operations::HttpDetail
{
    namespace
    {
        [[nodiscard]] auto AppendPoint(JsonWriter& Writer, const Prism::Statistics::HistoryRecord& Value)
            -> bool
        {
            if (!Writer.Append("{\"time\":") || !AppendUtcTimestamp(Writer, Value.Timestamp) ||
                !Writer.Append(",\"observed_ms\":") || !Writer.Decimal(Value.ObservedMilliseconds))
            {
                return false;
            }
            if (Value.Metric == Prism::Statistics::HistoryMetric::Traffic)
            {
                if (!Writer.Append(",\"up_bytes\":") || !Writer.Decimal(Value.UpBytes) ||
                    !Writer.Append(",\"down_bytes\":") || !Writer.Decimal(Value.DownBytes))
                {
                    return false;
                }
            }
            else
            {
                if (!Writer.Append(",\"p50_us\":") || !AppendOptionalDecimal(Writer, Value.Latency.Percentile(50)) ||
                    !Writer.Append(",\"p95_us\":") || !AppendOptionalDecimal(Writer, Value.Latency.Percentile(95)) ||
                    !Writer.Append(",\"p99_us\":") || !AppendOptionalDecimal(Writer, Value.Latency.Percentile(99)))
                {
                    return false;
                }
            }
            std::string_view Quality = "ok";
            if (Value.Quality.Incomplete)
            {
                Quality = "incomplete";
            }
            auto SampleCount = Value.Events;
            if (Value.Metric != Prism::Statistics::HistoryMetric::Traffic)
            {
                SampleCount = Value.Latency.Count();
            }
            return Writer.Append(",\"sample_count\":") && Writer.Decimal(SampleCount) &&
                Writer.Append(",\"errors\":") && Writer.Decimal(Value.Errors) &&
                Writer.Append(",\"quality\":") && Writer.String(Quality) && Writer.Append("}");
        }

        [[nodiscard]] auto AppendWindow(JsonWriter& Writer, const Prism::Statistics::HistoryResult& Value)
            -> bool
        {
            const bool Header = Writer.Append("{\"generation\":") && Writer.Decimal(Value.Generation) &&
                Writer.Append(",\"key\":") && Writer.String(Value.Key) && Writer.Append(",\"sampled_at\":") &&
                AppendUtcTimestamp(Writer, Value.SampledAt) &&
                Writer.Append(",\"from\":") && AppendUtcTimestamp(Writer, Value.From) &&
                Writer.Append(",\"to\":") && AppendUtcTimestamp(Writer, Value.To) &&
                Writer.Append(",\"resolution_ms\":") && Writer.Decimal(Value.ResolutionMilliseconds) &&
                Writer.Append(",\"coverage\":") && Writer.String(Value.Coverage) &&
                Writer.Append(",\"gaps\":[");
            if (!Header)
            {
                return false;
            }
            bool First = true;
            for (const auto& Gap : Value.Gaps)
            {
                const bool Written = AppendComma(Writer, First) && Writer.Append("{\"from\":") &&
                    AppendUtcTimestamp(Writer, Gap.From) && Writer.Append(",\"to\":") &&
                    AppendUtcTimestamp(Writer, Gap.To) && Writer.Append(",\"reason\":") &&
                    Writer.String(Gap.Reason) && Writer.Append("}");
                if (!Written)
                {
                    return false;
                }
            }
            if (!Writer.Append("],\"items\":["))
            {
                return false;
            }
            First = true;
            for (const auto& Item : Value.Items)
            {
                if (!AppendComma(Writer, First) || !AppendPoint(Writer, Item))
                {
                    return false;
                }
            }
            return Writer.Append("]}");
        }
    } // namespace

    auto AppendHistoryWindows(JsonWriter& Writer, const HistoryWindows& Value)
        -> bool
    {
        if (!Value.Values || Value.Values->empty())
        {
            return false;
        }
        const auto& Items = *Value.Values;
        if (Items.size() == 1U)
        {
            return AppendWindow(Writer, Items.front());
        }
        if (Items.size() % 2U || !Writer.Append("{\"items\":["))
        {
            return false;
        }
        bool First = true;
        for (std::size_t Index = 0U; Index < Items.size(); Index += 2U)
        {
            const bool Written = AppendComma(Writer, First) && Writer.Append("{\"key\":") &&
                Writer.String(Items[Index].Key) && Writer.Append(",\"generation\":") &&
                Writer.Decimal(Items[Index].Generation) && Writer.Append(",\"traffic\":") &&
                AppendWindow(Writer, Items[Index]) && Writer.Append(",\"recognition_admission\":") &&
                AppendWindow(Writer, Items[Index + 1U]) && Writer.Append("}");
            if (!Written)
            {
                return false;
            }
        }
        return Writer.Append("]}");
    }

    auto AppendUsageView(JsonWriter& Writer, const UsageView& Value)
        -> bool
    {
        return Writer.Append("{\"account_key\":") && Writer.String(Value.Key) &&
            Writer.Append(",\"cycle_start\":") && AppendUtcTimestamp(Writer, Value.Start) &&
            Writer.Append(",\"cycle_end\":") && AppendOptionalUtcTimestamp(Writer, Value.End) &&
            Writer.Append(",\"revision\":") && Writer.Decimal(Value.Revision) &&
            Writer.Append(",\"limit_bytes\":") && AppendOptionalDecimal(Writer, Value.Limit) &&
            Writer.Append(",\"additional_bytes\":") && Writer.Decimal(Value.Additional) &&
            Writer.Append(",\"settled_bytes\":") && Writer.Decimal(Value.Settled) &&
            Writer.Append(",\"reserved_bytes\":") && Writer.Decimal(Value.Reserved) &&
            Writer.Append(",\"uncertain_bytes\":") && Writer.Decimal(Value.Uncertain) &&
            Writer.Append(",\"remaining_bytes\":") && AppendOptionalDecimal(Writer, Value.Remaining) &&
            Writer.Append(",\"overage_bytes\":") && Writer.Decimal(Value.Overage) &&
            Writer.Append(",\"available\":true,\"failure\":null}");
    }

    auto AppendSearchResults(JsonWriter& Writer, const SearchResults& Value)
        -> bool
    {
        if (!Writer.Append("{\"items\":["))
        {
            return false;
        }
        bool First = true;
        for (const auto& Item : Value.Items)
        {
            const bool Written = AppendComma(Writer, First) && Writer.Append("{\"kind\":") &&
                Writer.String(Item.Kind) && Writer.Append(",\"id\":") && Writer.String(Item.Id) &&
                Writer.Append(",\"label\":") && Writer.String(Item.Label) &&
                Writer.Append(",\"detail\":") && Writer.String(Item.Detail);
            if (!Written)
            {
                return false;
            }
            if (Item.Process != 0U)
            {
                const bool Identity = Writer.Append(",") && Writer.Key("process") &&
                    Writer.Decimal(Item.Process) && Writer.Append(",") && Writer.Key("generation") &&
                    Writer.Decimal(Item.Generation) && Writer.Append(",") && Writer.Key("worker") &&
                    Writer.Decimal(Item.Worker) && (Item.Account == 0U ||
                        (Writer.Append(",") && Writer.Key("account") && Writer.Decimal(Item.Account)));
                if (!Identity)
                {
                    return false;
                }
            }
            if (!Writer.Append("}"))
            {
                return false;
            }
        }
        return Writer.Append("]}");
    }
} // namespace Prism::Operations::HttpDetail
