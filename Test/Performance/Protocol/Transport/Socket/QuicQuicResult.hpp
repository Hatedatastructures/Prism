/** @file QuicQuicResult.hpp @brief Hysteria2 性能轮次与传输结果。 */
#pragma once

#include <cstddef>
#include <vector>

namespace
{
    /** @brief 保存一轮传输的流控、字节、性能和错误观察。 */
    struct RoundResult final
    {
        /** @brief 该轮传输及适用的采样、清理检查是否成功。 */
        bool Success{false};
        /** @brief 采样期间是否观察到待流控唤醒的任务。 */
        bool SawPendingFlowWaiter{false};
        /** @brief 是否采到唤醒增量；未采到时，观察到等待且传输成功也置真。 */
        bool SawFlowWakeIncrease{false};
        /** @brief 采样到的待流控唤醒任务数量最大值。 */
        std::size_t MaxPendingFlowWaiters{0U};
        /** @brief 各流唤醒次数相对初始值的增量之和的采样最大值。 */
        std::size_t MaxFlowWakeIncrease{0U};
        /** @brief 按流数和每流负载计算的单向目标字节数。 */
        std::size_t Bytes{0U};
        /** @brief 外部入口泵接收并交给服务端的数据报数量。 */
        std::size_t ExternalPackets{0U};
        /** @brief 外部入口泵交包时服务端拒绝的数据报数量。 */
        std::size_t ExternalRejected{0U};
        /** @brief 该轮传输及适用采样的墙钟秒数。 */
        double WallSeconds{0.0};
        /** @brief 该轮测量窗口消耗的进程 CPU 秒数。 */
        double CpuSeconds{0.0};
        /** @brief 按单向目标字节和墙钟秒数计算的 MiB/s。 */
        double ThroughputMiBPerSecond{0.0};
        /** @brief 每 GiB 单向目标字节对应的 CPU 秒数。 */
        double CpuSecondsPerGiB{0.0};
        /** @brief 未观察到等待者而因超时放行读取端时为真。 */
        bool ReaderReleaseTimedOut{false};
        /** @brief 各流读写任务记录的毫秒耗时；共用下标时后写者覆盖。 */
        std::vector<double> StreamLatencyMilliseconds;
    };

    /** @brief 保存传输成功状态及各流延迟。 */
    struct TransferResult final
    {
        /** @brief 任务无错误且读写字节均达到目标时为真。 */
        bool Success{false};
        /** @brief 各流读写任务记录的毫秒耗时；共用下标时后写者覆盖。 */
        std::vector<double> StreamLatencyMilliseconds;
    };

    /**
     * @brief 关闭每个流对中的客户端和服务端连接。
     * @tparam StreamPair 提供 Client 与 Server 成员的流记录类型。
     * @param Streams 按建立顺序保存的流对。
     */
    template <class StreamPair>
    auto CloseHysteria2Streams(const std::vector<StreamPair>& Streams)
        -> void
    {
        for (const auto& Stream : Streams)
        {
            if (Stream.Client)
            {
                (void)Stream.Client->Close();
            }
            if (Stream.Server)
            {
                (void)Stream.Server->Close();
            }
        }
    }
} // namespace
