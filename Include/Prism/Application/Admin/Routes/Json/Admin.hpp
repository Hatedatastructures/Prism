/**
 * @file Admin.hpp
 * @brief 新增管理查询的有界 owning JSON 序列化接口。
 */
#pragma once

#include <Prism/Application/Admin/Http/JsonWriter.hpp>
#include <Prism/Application/Admin/Model/Admin.hpp>
#include <Prism/Telemetry/Statistics/Analysis/Snapshots.hpp>
#include <Prism/Telemetry/Statistics/Types.hpp>

#include <cstdint>
#include <optional>
#include <string_view>

namespace Prism::Operations::HttpDetail
{
    /**
     * @brief 获取管理健康状态的 JSON 名称。
     * @param Value 要转换的健康状态。
     * @return 对应的静态名称；未知枚举值返回 unknown。
     */
    [[nodiscard]] auto ManagementHealthName(const Prism::Statistics::HealthStatus Value)
        -> std::string_view;

    /**
     * @brief 写入管理健康状态、检查时间和活动及错误计数。
     * @param[in,out] Writer 接收 JSON 的有界写入器。
     * @param Value 同步借用的健康快照。
     * @return 完整写入时为 true，否则为 false；失败时可能留下部分内容。
     */
    [[nodiscard]] auto AppendManagementHealth(JsonWriter& Writer,
        const Prism::Statistics::HealthSnapshot& Value)
        -> bool;

    /**
     * @brief 写入管理流量的上传、下载和事件及错误计数。
     * @param[in,out] Writer 接收 JSON 的有界写入器。
     * @param Value 同步借用的流量值。
     * @return 完整写入时为 true，否则为 false；失败时可能留下部分内容。
     */
    [[nodiscard]] auto AppendManagementTraffic(JsonWriter& Writer,
        const Prism::Statistics::TrafficValue& Value)
        -> bool;

    /**
     * @brief 写入概览使用的流量及速率字段。
     * @param[in,out] Writer 接收 JSON 的有界写入器。
     * @param Value 同步借用的概览快照。
     * @return 完整写入时为 true，否则为 false；失败时可能留下部分内容。
     */
    [[nodiscard]] auto AppendOverviewTraffic(JsonWriter& Writer,
        const Prism::Operations::OverviewSnapshot& Value)
        -> bool;

    /**
     * @brief 写入可选无符号数，无值时写入 JSON null。
     * @param[in,out] Writer 接收 JSON 的有界写入器。
     * @param Value 同步借用的可选无符号数。
     * @return 完整写入时为 true，否则为 false；失败时可能留下部分内容。
     */
    [[nodiscard]] auto AppendOptionalDecimal(JsonWriter& Writer, const std::optional<std::uint64_t>& Value)
        -> bool;

    /**
     * @brief 写入延迟样本数、分位数及可选 worker 和协议。
     * @param[in,out] Writer 接收 JSON 的有界写入器。
     * @param Value 同步借用的延迟摘要。
     * @return 完整写入时为 true，否则为 false；失败时可能留下部分内容。
     */
    [[nodiscard]] auto AppendLatencySummary(JsonWriter& Writer,
        const Prism::Operations::LatencySummary& Value)
        -> bool;

    /**
     * @brief 写入内存池容量、使用量和分配计数。
     * @param[in,out] Writer 接收 JSON 的有界写入器。
     * @param Value 同步借用的内存池快照。
     * @return 完整写入时为 true，否则为 false；失败时可能留下部分内容。
     */
    [[nodiscard]] auto AppendMemoryPool(JsonWriter& Writer,
        const Prism::Operations::MemoryPoolSnapshot& Value)
        -> bool;

    /**
     * @brief 写入内存分配使用量、峰值和覆盖范围。
     * @param[in,out] Writer 接收 JSON 的有界写入器。
     * @param Value 同步借用的内存分配快照。
     * @return 完整写入时为 true，否则为 false；失败时可能留下部分内容。
     */
    [[nodiscard]] auto AppendMemoryAllocation(JsonWriter& Writer,
        const Prism::Operations::MemoryAllocationSnapshot& Value)
        -> bool;

    /**
     * @brief 写入入口地址、就绪状态及协议和承载列表。
     * @param[in,out] Writer 接收 JSON 的有界写入器。
     * @param Value 同步借用的入口快照。
     * @return 完整写入时为 true，否则为 false；失败时可能留下部分内容。
     */
    [[nodiscard]] auto AppendIngress(JsonWriter& Writer, const Prism::Operations::IngressSnapshot& Value)
        -> bool;

    /**
     * @brief 写入账户组身份、账户数、会话数和流量。
     * @param[in,out] Writer 接收 JSON 的有界写入器。
     * @param Value 同步借用的账户组快照。
     * @return 完整写入时为 true，否则为 false；失败时可能留下部分内容。
     */
    [[nodiscard]] auto AppendGroup(JsonWriter& Writer, const Prism::Operations::GroupSnapshot& Value)
        -> bool;

    /**
     * @brief 写入协议身份、绑定数量、会话和延迟信息。
     * @param[in,out] Writer 接收 JSON 的有界写入器。
     * @param Value 同步借用的协议快照。
     * @return 完整写入时为 true，否则为 false；失败时可能留下部分内容。
     */
    [[nodiscard]] auto AppendProtocol(JsonWriter& Writer, const Prism::Operations::ProtocolSnapshot& Value)
        -> bool;

    /**
     * @brief 写入操作身份、状态、消息及关联目标。
     * @param[in,out] Writer 接收 JSON 的有界写入器。
     * @param Value 同步借用的操作快照。
     * @return 完整写入时为 true，否则为 false；失败时可能留下部分内容。
     */
    [[nodiscard]] auto AppendOperation(JsonWriter& Writer, const Prism::Operations::OperationSnapshot& Value)
        -> bool;

    /**
     * @brief 写入 trace span 身份、时间和阶段属性。
     * @param[in,out] Writer 接收 JSON 的有界写入器。
     * @param Value 同步借用的trace span 快照。
     * @return 完整写入时为 true，否则为 false；失败时可能留下部分内容。
     */
    [[nodiscard]] auto AppendTraceSpan(JsonWriter& Writer, const Prism::Operations::TraceSpanSnapshot& Value)
        -> bool;

    /**
     * @brief 写入进程、健康、计数、流量、延迟和内存概览。
     * @param[in,out] Writer 接收 JSON 的有界写入器。
     * @param Value 同步借用的概览快照。
     * @return 完整写入时为 true，否则为 false；失败时可能留下部分内容。
     */
    [[nodiscard]] auto AppendOverview(JsonWriter& Writer, const Prism::Operations::OverviewSnapshot& Value)
        -> bool;

    /**
     * @brief 写入 trace 条目、多 worker 游标和丢失区间。
     * @param[in,out] Writer 接收 JSON 的有界写入器。
     * @param Page 同步借用的trace 页面。
     * @return 完整写入时为 true，否则为 false；失败时可能留下部分内容。
     */
    [[nodiscard]] auto AppendTracePage(JsonWriter& Writer, const Prism::Operations::TracePageSnapshot& Page)
        -> bool;

    /**
     * @brief 输出当前代次的单条或批量历史。
     * @param[in,out] Writer 有界 JSON 写入器。
     * @param Value 同步借用的查询结果。
     * @return 完整写入返回 true，容量不足或格式无效返回 false。
     */
    [[nodiscard]] auto AppendHistoryWindows(JsonWriter& Writer, const HistoryWindows& Value)
        -> bool;

    /**
     * @brief 输出当前周期的用量和修订号。
     * @param[in,out] Writer 有界 JSON 写入器。
     * @param Value 同步借用的查询结果。
     * @return 完整写入返回 true，容量不足或格式无效返回 false。
     */
    [[nodiscard]] auto AppendUsageView(JsonWriter& Writer, const UsageView& Value)
        -> bool;

    /**
     * @brief 输出已脱敏的目录命中项。
     * @param[in,out] Writer 有界 JSON 写入器。
     * @param Value 同步借用的查询结果。
     * @return 完整写入返回 true，容量不足或格式无效返回 false。
     */
    [[nodiscard]] auto AppendSearchResults(JsonWriter& Writer, const SearchResults& Value)
        -> bool;

    /**
     * @brief 按负载的实际类型写入对应管理 JSON。
     * @param[in,out] Writer 接收 JSON 的有界写入器。
     * @param Payload 同步借用的管理负载。
     * @return 完整写入时为 true，否则为 false；失败时可能留下部分内容。
     */
    [[nodiscard]] auto AppendManagementPayload(JsonWriter& Writer,
        const Prism::Operations::ManagementPayload& Payload)
        -> bool;
} // namespace Prism::Operations::HttpDetail
