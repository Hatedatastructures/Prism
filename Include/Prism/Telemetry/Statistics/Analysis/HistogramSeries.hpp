/**
 * @file HistogramSeries.hpp
 * @brief 历史窗口合并、保留分辨率与缺测区间计算。
 */
#pragma once

#include <Prism/Telemetry/Statistics/Analysis/HistogramModels.hpp>

#include <cstdint>
#include <vector>

namespace Prism::Statistics
{
    /**
     * @brief 检查历史查询的时间范围和点数预算。
     * @param Query 待检查的查询。
     * @return 时间范围有效且点数在 1 至 1200 之间时返回 true，否则返回 false。
     */
    [[nodiscard]] auto ValidHistoryQuery(const HistoryQuery& Query) noexcept
        -> bool;

    /**
     * @brief 按存储保留层级和点数预算计算分辨率。
     * @param Query 历史查询。
     * @param Now 当前 Unix 时间，单位为毫秒。
     * @return 无效查询返回零；其他情况返回计算出的分辨率，单位为毫秒。
     */
    [[nodiscard]] auto HistoryResolution(const HistoryQuery& Query, std::uint64_t Now) noexcept
        -> std::uint64_t;

    /**
     * @brief 将一条历史记录的统计值合并到目标记录。
     * @param[in,out] Target 接收统计值的记录；失败时标记为不完整。
     * @param Value 待合并的记录。
     * @return 合并成功返回 true，计数或直方图溢出时返回 false。
     * @note 调用方负责确认两条记录属于同一统计范围。
     */
    [[nodiscard]] auto MergeHistoryRecord(HistoryRecord& Target, const HistoryRecord& Value) noexcept
        -> bool;

    /**
     * @brief 按时间窗口和统计身份合并历史记录。
     * @param Records 按值接收的原始记录。
     * @param Resolution 合并窗口的宽度，单位为毫秒。
     * @return 合并后的记录；分辨率为零时返回空列表。
     * @details 进程实例和配置代次分别分组。
     */
    [[nodiscard]] auto AggregateHistory(std::vector<HistoryRecord> Records, std::uint64_t Resolution)
        -> std::vector<HistoryRecord>;

    /**
     * @brief 根据记录的覆盖范围标记缺测和进程重启。
     * @param[in,out] Result 查询范围及按时间排列的记录；发现的缺口追加到 Gaps。
     */
    auto FindHistoryGaps(HistoryResult& Result)
        -> void;
} // namespace Prism::Statistics
