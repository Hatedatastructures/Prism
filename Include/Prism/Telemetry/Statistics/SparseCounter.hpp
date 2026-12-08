/** @file SparseCounter.hpp @brief 按需分配、值准入和按真实 scope 退休的唯一计数表。 */
#pragma once

#include <Prism/Telemetry/Statistics/Types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

namespace Prism::Statistics
{
    /** @brief 标识要退休的统计范围。 */
    struct CounterScope final
    {
        /** @brief 统计范围类别。 */
        Scope ScopeValue;
        /** @brief 范围内的数值标识。 */
        NumericId Id;
        /** @brief 流所属的父会话；其他范围通常为空。 */
        Prism::SessionId ParentSession{};
    };

    class FlowDelta;

    /** @brief 只由控制 executor 使用；扩容失败保留原数据，退休不分配。 */
    class SparseCnt final
    {
        friend class FlowDelta;

    public:
        /** @brief 计数表的容量选项。 */
        struct Options final
        {
            /** @brief 最大有效条目数；零表示使用默认上限。 */
            std::size_t MaxEntries{65536};
        };

        /**
         * @brief 使用默认容量创建计数表。
         * @throws std::bad_alloc 分配初始槽位失败。
         */
        SparseCnt();

        /**
         * @brief 按指定容量创建计数表。
         * @param Value 计数表容量选项。
         * @throws Prism::Exception::Deviant 容量计算溢出。
         * @throws std::bad_alloc 分配初始槽位失败。
         */
        explicit SparseCnt(Options Value);

        /**
         * @brief 为一组键准备计数条目。
         * @param Keys 同步借用的键集合。
         * @return 准备成功返回 true；容量不足或分配失败时返回 false。
         * @details 失败时不创建部分条目。
         */
        [[nodiscard]] auto Prepare(std::span<const CounterKey> Keys) noexcept
            -> bool;

        /**
         * @brief 向计数键累加数值；键不存在时尝试创建。
         * @param Key 待更新的计数键。
         * @param Delta 要累加的数值。
         * @return 累加成功返回 true；容量不足、分配失败或数值溢出时返回 false。
         */
        [[nodiscard]] auto Add(CounterKey Key, std::uint64_t Delta) noexcept
            -> bool;

        /**
         * @brief 设置计数键的数值；键不存在时尝试创建。
         * @param Key 待更新的计数键。
         * @param Value 要保存的数值。
         * @return 设置成功返回 true；容量不足或分配失败时返回 false。
         */
        [[nodiscard]] auto Set(CounterKey Key, std::uint64_t Value) noexcept
            -> bool;

        /**
         * @brief 查询计数键的数值。
         * @param Key 待查询的计数键。
         * @return 已保存的数值；键不存在时返回零。
         */
        [[nodiscard]] auto Get(CounterKey Key) const noexcept
            -> std::uint64_t;

        /**
         * @brief 检查累加数值是否会溢出。
         * @param Key 待更新的计数键。
         * @param Delta 要累加的数值。
         * @return 不会溢出时返回 true，否则返回 false。
         * @note 此检查不预留条目容量。
         */
        [[nodiscard]] auto CanAdd(CounterKey Key, std::uint64_t Delta) const noexcept
            -> bool;

        /**
         * @brief 复制当前有效计数条目。
         * @return 各键及其数值的副本。
         */
        [[nodiscard]] auto Snapshot() const
            -> std::vector<CounterEntry>;

        /**
         * @brief 退休指定范围在默认代次下的内建指标。
         * @param Owner 待退休的范围、标识及父会话。
         */
        auto Retire(CounterScope Owner) noexcept
            -> void;

        /**
         * @brief 查询有效计数条目数。
         * @return 当前有效条目数。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t
        {
            return Size_;
        }

        /**
         * @brief 查询因容量或分配失败而丢弃的更新数。
         * @return 丢弃次数。
         */
        [[nodiscard]] auto Dropped() const noexcept
            -> std::uint64_t
        {
            return Dropped_;
        }

        /**
         * @brief 查询因数值溢出而拒绝的累加次数。
         * @return 溢出次数。
         */
        [[nodiscard]] auto Overflow() const noexcept
            -> std::uint64_t
        {
            return Overflow_;
        }

        /** @brief 清空计数条目及丢弃、溢出统计。 */
        auto Clear() noexcept
            -> void;

        /** @brief 控制域周期调用；连续低负载后回收多余表空间，失败保留原表。 */
        auto TrimIdle() noexcept
            -> void;

    private:
        /** @brief 哈希表槽位的状态。 */
        enum class SlotState : std::uint8_t
        {
            /** @brief 槽位尚未使用。 */
            Empty,
            /** @brief 槽位保存有效计数。 */
            Live,
            /** @brief 槽位已退休，保留探测链。 */
            Retired,
        };

        /** @brief 哈希表中的一个槽位。 */
        struct Entry final
        {
            /** @brief 槽位的计数键。 */
            CounterKey Key{};
            /** @brief 槽位保存的数值。 */
            std::uint64_t Value{0};
            /** @brief 槽位的使用状态。 */
            SlotState State{SlotState::Empty};
        };

        /**
         * @brief 计算计数键的初始槽位。
         * @param Key 待计算的键。
         * @return 初始槽位索引。
         */
        [[nodiscard]] auto Hash(CounterKey Key) const noexcept
            -> std::size_t;

        /**
         * @brief 查找有效计数键。
         * @param Key 待查找的键。
         * @return 槽位索引；不存在时返回 Capacity_。
         */
        [[nodiscard]] auto Find(CounterKey Key) const noexcept
            -> std::size_t;

        /**
         * @brief 插入一个新的计数键。
         * @param Key 待插入的键。
         * @return 槽位索引；无法插入时返回 Capacity_。
         */
        [[nodiscard]] auto Insert(CounterKey Key) noexcept
            -> std::size_t;

        /**
         * @brief 确保表能容纳指定数量的有效条目。
         * @param Required 所需有效条目数。
         * @return 容量可用时返回 true，否则返回 false。
         */
        [[nodiscard]] auto EnsureCapacity(std::size_t Required) noexcept
            -> bool;

        /**
         * @brief 按指定槽位数重建表。
         * @param Capacity 新的槽位数。
         * @return 重建成功返回 true；分配失败时保留原表并返回 false。
         */
        [[nodiscard]] auto Rebuild(std::size_t Capacity) noexcept
            -> bool;

        /**
         * @brief 批量写入互不重复的计数键，避免重复查找和检查。
         * @param Keys 调用方保证互不重复的计数键。
         * @param Deltas 与 Keys 等长的无符号增量。
         * @return 全部写入成功返回 true；容量不足、分配失败或任意键溢出时返回 false 且不写入部分结果。
         */
        [[nodiscard]] auto FlushBatch(std::span<const CounterKey> Keys,
            std::span<const std::uint64_t> Deltas) noexcept
            -> bool;

        /** @brief 允许的最大有效条目数。 */
        std::size_t MaxEntries_{65536};
        /** @brief 当前分配的槽位数。 */
        std::size_t Capacity_{1};
        /** @brief 当前有效条目数。 */
        std::size_t Size_{0};
        /** @brief 当前退休槽位数。 */
        std::size_t Retired_{0};
        /** @brief 连续低负载采样次数。 */
        std::size_t IdleSamples_{0};
        /** @brief 计数表的槽位存储。 */
        std::unique_ptr<Entry[]> Values_;
        /** @brief 因容量或分配失败而丢弃的更新数。 */
        std::uint64_t Dropped_{0};
        /** @brief 被拒绝的溢出累加次数。 */
        std::uint64_t Overflow_{0};
    };
} // namespace Prism::Statistics
