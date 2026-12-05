/** @file MetricJson.hpp @brief 真实采样与观察计数的有界 JSON 序列化接口。 */
#pragma once

#include <Prism/Operations/Http/JsonWriter.hpp>
#include <Prism/Operations/Metrics.hpp>
#include <Prism/Statistics/Snapshots.hpp>
#include <Prism/Statistics/FlowHist.hpp>

#include <cstdint>
#include <optional>
#include <vector>

namespace Prism::Operations::HttpDetail
{
    /**
     * @brief 只序列化 owner 交付的实际历史；不会补零、插值或生成占位点。
     * @param[in,out] Writer 接收历史数组的写入器。
     * @param Samples 同步借用的真实采样序列。
     * @return 写入成功为 true；样本超过容量或写入失败为 false。
     */
    [[nodiscard]] auto AppendHistory(JsonWriter& Writer,
                                     const std::vector<Prism::Statistics::TrafficSample>& Samples)
        -> bool;

    /**
     * @brief 分别呈现入队、聚合、丢弃与退休失败，不能把观察失败计入业务 Errors。
     * @param[in,out] Writer 接收计数对象的写入器。
     * @param Value 同步借用的指标快照。
     * @return 完整写入时为 true，否则为 false。
     */
    [[nodiscard]] auto AppendObservations(JsonWriter& Writer, const MetricsSnapshot& Value)
        -> bool;

    /**
     * @brief 无样本时明确输出 JSON null，不用零值冒充实际分位数。
     * @param[in,out] Writer 接收 JSON 值的写入器。
     * @param Value 可选的微秒数；无值输出 null。
     * @return 写入成功时为 true，否则为 false。
     */
    [[nodiscard]] auto AppendOptionalMicroseconds(JsonWriter& Writer,
                                                  const std::optional<std::uint64_t> Value)
        -> bool;

    /**
     * @brief 写入指定代次真实样本、近似分位数和已发布的近期值。
     * @param[in,out] Writer 接收延迟对象的写入器。
     * @param Value 同步借用的识别延迟快照。
     * @return 完整写入时为 true；近期样本数量无效或写入失败时为 false。
     */
    [[nodiscard]] auto AppendRecognitionLatency(JsonWriter& Writer,
                                                const Prism::Statistics::RecognitionLatencySnapshot& Value)
        -> bool;

    /**
     * @brief 拒绝跨代、虚构无样本分位数或超出真实样本边界的快照。
     * @param Value 待校验的识别延迟快照。
     * @param Generation 期望的配置代次。
     * @return 所有边界满足时为 true，否则为 false。
     */
    [[nodiscard]] auto IsValidRecognitionLatency(const Prism::Statistics::RecognitionLatencySnapshot& Value,
                                                 const Prism::GenerationId Generation) noexcept
        -> bool;

    /**
     * @brief 值快照输出，不保存输入引用；空历史明确 history_ready=false。
     * @param[in,out] Writer 接收指标对象的写入器。
     * @param Value 同步借用的指标快照。
     * @return 快照校验并写入成功时为 true，否则为 false；失败时可能已有部分写入。
     */
    [[nodiscard]] auto AppendMetrics(JsonWriter& Writer, const MetricsSnapshot& Value)
        -> bool;
}
