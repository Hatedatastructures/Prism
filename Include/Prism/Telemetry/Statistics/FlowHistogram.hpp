/**
 * @file FlowHistogram.hpp
 * @brief 控制 executor 记录的真实有界流量历史。
 */
#pragma once

#include <Prism/Telemetry/Statistics/Types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace Prism::Statistics
{
    /** @brief 一次流量统计采样。 */
    struct TrafficSample final
    {
        /** @brief 采样时间，单位为 Unix 毫秒。 */
        std::uint64_t Timestamp{0};
        /** @brief 采样时的累计统计值。 */
        TrafficValue Value{};
    };

    /** @brief 单控制 executor 拥有固定 1024 槽；公开查询复制值，不保活业务。 */
    class FlowHist final
    {
    public:
        /** @brief 可保存的最大样本数。 */
        static constexpr std::size_t Capacity = 1024;

        /**
         * @brief 按时间保存一条流量样本。
         * @param Sample 待保存样本；早于最新样本时丢弃，相同时替换最新样本。
         * @details 容量已满时覆盖最旧样本。
         */
        auto Append(TrafficSample Sample) noexcept
            -> void;

        /**
         * @brief 复制已保存的时间序列。
         * @return 按时间从旧到新排列的样本副本。
         */
        [[nodiscard]] auto Snapshot() const
            -> std::vector<TrafficSample>;

        /**
         * @brief 查询已保存的样本数量。
         * @return 当前样本数。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t
        {
            return Size_;
        }

    private:
        /** @brief 固定容量的样本存储。 */
        std::array<TrafficSample, Capacity> Samples_{};
        /** @brief 最旧样本所在的槽位。 */
        std::size_t Head_{0};
        /** @brief 已保存的样本数。 */
        std::size_t Size_{0};
    };
} // namespace Prism::Statistics
