/**
 * @file Metrics.hpp
 * @brief 进程实际流量、观察队列与有界采样的管理值契约。
 */
#pragma once

#include <Prism/Infra/Support/EntityId.hpp>
#include <Prism/Telemetry/Statistics/Analysis/Snapshots.hpp>
#include <Prism/Telemetry/Statistics/FlowHistogram.hpp>

#include <cstdint>
#include <vector>

namespace Prism::Operations
{
    /** @brief 控制 executor 上一次查询的自有值；不保活业务 session、stream 或代次资源。 */
    struct MetricsSnapshot final
    {
        /** @brief 统计所属的 Prism 进程标识。 */
        Prism::ProcessId Process{};
        /** @brief 查询时唯一发布代次；累计流量包括仍有预约的退休代次。 */
        Prism::GenerationId Generation{};
        /** @brief 本次实际读取的 Unix 毫秒，不合成缺失历史。 */
        std::uint64_t CheckedAt{0};
        /** @brief 进程范围的累计流量统计值。 */
        Prism::Statistics::TrafficValue Traffic{};
        /** @brief 实际进入数值观察队列的事件数。 */
        std::uint64_t AcceptedObservations{0};
        /** @brief 实际从队列取出的事件数，包含另外呈现的聚合失败。 */
        std::uint64_t ConsumedObservations{0};
        /** @brief 入队拒绝数，与聚合失败独立。 */
        std::uint64_t DroppedObservations{0};
        /** @brief 出队后的预算或聚合失败数。 */
        std::uint64_t AggregationFailures{0};
        /** @brief 识别延迟样本入队拒绝数，包含在 DroppedObservations 中。 */
        std::uint64_t RecognitionLatencyQueueDrops{0};
        /** @brief 识别延迟样本无法分配或归属代次槽的次数。 */
        std::uint64_t RecognitionLatencyAggregationFailures{0};
        /** @brief 会话、流和任务统计键的退休失败计数，不代表业务关闭失败。 */
        Prism::Statistics::RetirementFailureSnapshot RetirementFailures{};
        /** @brief 进程统计采样定时器的实际周期，单位为毫秒。 */
        std::uint64_t SampleIntervalMilliseconds{0};
        /** @brief 实际已写入的历史样本，最多 1024 项。 */
        std::vector<Prism::Statistics::TrafficSample> History{};
        /** @brief 与 Generation 严格匹配的接入识别延迟样本。 */
        Prism::Statistics::RecognitionLatencySnapshot RecognitionLatency{};
    };

    /** @brief 只读进程统计查询；Correlation 是响应关联值，无取消或关闭业务资源的能力。 */
    struct MetricsQuery final
    {
        /** @brief 与查询响应关联的请求标识。 */
        Prism::RequestId Correlation{};
    };
} // namespace Prism::Operations
