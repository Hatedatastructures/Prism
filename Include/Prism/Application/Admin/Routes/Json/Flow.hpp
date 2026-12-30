/**
 * @file Flow.hpp
 * @brief 管理响应中可复用的流量快照 JSON owner。
 */
#pragma once

#include <Prism/Application/Admin/Http/JsonWriter.hpp>
#include <Prism/Telemetry/Statistics/Analysis/Snapshots.hpp>

#include <cstdint>
#include <optional>

namespace Prism::Operations::HttpDetail
{
    /**
     * @brief 输出下一个数组项的分隔符；不持有 writer 之外的状态。
     * @param[in,out] Writer 接收分隔符的 JSON 写入器。
     * @param[in,out] First 是否为首项；成功后置为 false。
     * @return 写入成功或无需分隔符时为 true，写入失败时为 false。
     */
    [[nodiscard]] auto AppendComma(JsonWriter& Writer, bool& First)
        -> bool;

    /**
     * @brief 以明确的 UTC 毫秒精度输出 ISO-8601 时间；非法范围输出 null。
     * @param[in,out] Writer 接收 JSON 值的写入器。
     * @param Milliseconds 自 Unix epoch 起的毫秒数。
     * @return 时间或 null 写入成功时为 true，否则为 false。
     */
    [[nodiscard]] auto AppendUtcTimestamp(JsonWriter& Writer, const std::uint64_t Milliseconds)
        -> bool;

    /**
     * @brief 零值表示未记录时间，不伪造 epoch 时间。
     * @param[in,out] Writer 接收 JSON 值的写入器。
     * @param Milliseconds 自 Unix epoch 起的毫秒数；零表示未记录。
     * @return 时间或 null 写入成功时为 true，否则为 false。
     */
    [[nodiscard]] auto AppendOptionalUtcTimestamp(JsonWriter& Writer, const std::uint64_t Milliseconds)
        -> bool;

    /**
     * @brief 写入可选 UTC 时间；无值输出 null。
     * @param[in,out] Writer 接收 JSON 值的写入器。
     * @param Milliseconds 可选的 epoch 毫秒数；有值的零仍按 epoch 输出。
     * @return 时间或 null 写入成功时为 true，否则为 false。
     */
    [[nodiscard]] auto AppendOptionalUtcTimestamp(JsonWriter& Writer,
        const std::optional<std::uint64_t> Milliseconds)
        -> bool;

    /**
     * @brief 写入上传、下载、事件和错误计数。
     * @param[in,out] Writer 接收 JSON 对象的写入器。
     * @param Value 同步借用的流量快照。
     * @return 完整写入时为 true，否则为 false；失败时可能留下部分内容。
     */
    [[nodiscard]] auto AppendTraffic(JsonWriter& Writer, const Prism::Statistics::TrafficValue& Value)
        -> bool;
} // namespace Prism::Operations::HttpDetail
