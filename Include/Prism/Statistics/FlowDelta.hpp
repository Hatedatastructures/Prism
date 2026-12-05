/**
 * @file FlowDelta.hpp
 * @brief 工作线程流量增量的收集与刷新。
 */

#pragma once

#include <Prism/Statistics/SparseCnt.hpp>

#include <Prism/Foundation/Identifier/Id.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace Prism::Statistics
{

    /** @brief 一个统计范围的上下行流量增量。 */
    struct FlowDeltaEntry final
    {
        /** @brief 增量所属的统计范围。 */
        Scope ScopeValue{Scope::Account};
        /** @brief 统计范围内的标识。 */
        NumericId Id{0};
        /** @brief 上行流量增量，单位为字节。 */
        std::uint64_t UpBytes{0};
        /** @brief 下行流量增量，单位为字节。 */
        std::uint64_t DownBytes{0};
    };

    /**
     * @brief 汇集一个工作线程的流量增量并尝试刷新一次。
     * @details 最多保存 64 个统计范围。
     */
    class FlowDelta final
    {
    public:
        /**
         * @brief 创建流量增量集合。
         * @param WorkerValue 所属工作线程的标识。
         */
        explicit FlowDelta(const Prism::WorkerId WorkerValue = {}) noexcept : Worker_(WorkerValue)
        {
        }

        /**
         * @brief 查询所属工作线程。
         * @return 构造时指定的工作线程标识。
         */
        [[nodiscard]] auto Worker() const noexcept
            -> Prism::WorkerId
        {
            return Worker_;
        }

        /**
         * @brief 保存或合并一个统计范围的流量增量。
         * @param Entry 按值接收的流量增量。
         * @return 保存成功返回 true；刷新后、新范围超过容量或累加溢出时返回 false。
         * @details 拒绝时已保存的增量不变。
         */
        [[nodiscard]] auto Add(FlowDeltaEntry Entry) noexcept
            -> bool;

        /**
         * @brief 将增量写入计数器。
         * @param[in,out] Counters 控制执行域中同步借用的计数器，接收增量。
         * @return 首次刷新成功返回 true；已刷新或计数器处理失败时返回 false。
         * @details 首次尝试后不再接受增量或重试。
         * @note 条目准备成功后若数值检查失败，计数表可能保留新建的零值条目。
         */
        [[nodiscard]] auto Flush(SparseCnt& Counters) noexcept
            -> bool;

        /**
         * @brief 查询是否已尝试刷新。
         * @return 调用过 Flush 时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsFlushed() const noexcept
            -> bool
        {
            return Flushed_;
        }

        /**
         * @brief 复制已收集的流量增量。
         * @return 已使用条目的副本。
         */
        [[nodiscard]] auto Entries() const
            -> std::vector<FlowDeltaEntry>;

    private:
        /**
         * @brief 查找指定统计范围的增量。
         * @param ScopeValue 统计范围。
         * @param IdValue 范围内的标识。
         * @return 找到的条目，未找到时返回已使用范围的末尾迭代器。
         */
        [[nodiscard]] auto Find(const Scope ScopeValue, const NumericId IdValue)
            -> std::array<FlowDeltaEntry, 64>::iterator;

        /** @brief 所属工作线程的标识。 */
        Prism::WorkerId Worker_{};
        /** @brief 已收集的流量增量及其固定容量存储。 */
        std::array<FlowDeltaEntry, 64> Entries_{};
        /** @brief 已使用的条目数。 */
        std::size_t Size_{0};
        /** @brief 是否已尝试刷新。 */
        bool Flushed_{false};
    };

} // namespace Prism::Statistics
