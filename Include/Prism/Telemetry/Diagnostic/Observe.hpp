/**
 * @file Observe.hpp
 * @brief 提供直方图和有界采样环。
 */

#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

namespace Prism::Diagnose
{

    /**
     * @brief 使用按 2 的幂次划分的桶记录数值分布。
     */
    class HdrHist
    {
    public:
        /**
         * @brief 创建直方图并按上限分配原子计数桶。
         * @param MaxValue 观测值上限。传入 0 时使用 1；更大的观测值归入末桶。
         */
        explicit HdrHist(std::uint64_t MaxValue);

        /**
         * @brief 将一次观测计入对应桶。
         * @param Value 观测值；大于配置上限的值归入末桶。
         */
        auto Record(std::uint64_t Value)
            -> void;

        /**
         * @brief 返回所有桶中当前记录数之和。
         * @return 当前可见的观测总数；各桶独立读取，并发记录时不是事务性快照。
         */
        [[nodiscard]] auto Count() const
            -> std::uint64_t;

        /** @brief 仅在 owner 确认没有并发 Record 后清空本代分布。 */
        auto Reset() noexcept
            -> void;

        /**
         * @brief 查询指定百分位所在桶的代表值。
         * @param Percent 百分位，范围为 (0, 100]；非有限数或范围外的值返回 0。
         * @return nearest-rank 所在桶的下边界（近似）；P100 返回观察最大值，无记录返回 0。
         * @note 并发记录时桶计数和最大值不是同一时刻的快照。
         */
        [[nodiscard]] auto Percentile(double Percent) const
            -> std::uint64_t;

        /**
         * @brief 返回构造时采用的观测上限。
         * @return 构造时采用的配置值；传入零时为 1。
         * @note 超过该值的观测归入末桶；P100 仍使用实测最大值。
         */
        [[nodiscard]] auto MaxValue() const
            -> std::uint64_t
        {
            return MaxValue_;
        }

    private:
        /**
         * @brief 根据数值的二进制位宽计算桶索引，并将超出范围的索引封顶。
         * @param Value 待映射的观测值。
         * @return 有效桶索引。
         */
        [[nodiscard]] auto BucketOf(std::uint64_t Value) const
            -> std::size_t;

        /**
         * @brief 返回桶索引对应的指数分桶代表值。
         * @param Index 桶索引。
         * @return 索引 0 对应 0；其他索引对应相应的 2 的幂次。
         */
        [[nodiscard]] auto BucketValue(std::size_t Index) const
            -> std::uint64_t;

        /** @brief 封顶值。 */
        std::uint64_t MaxValue_{1};
        /** @brief 真实观察最大值，不以配置上限替代样本。 */
        std::atomic<std::uint64_t> ObservedMaximum_{0};
        /** @brief 桶数。 */
        std::size_t BucketCount_{0};
        /** @brief 原子桶。 */
        std::unique_ptr<std::atomic<std::uint64_t>[]> Buckets_;
    };

    /**
     * @brief 并发地按固定比例抽样，并在有界环中保留近期样本。
     * @details 环满后成功写入的新样本覆盖旧槽位。
     */
    class SampleRing
    {
        /** @brief 保存采样环中单个槽位的序号和值。 */
        struct SampleSlot final
        {
            /** @brief 排除同一槽位的并发写入。 */
            std::atomic_flag Editing = ATOMIC_FLAG_INIT;
            /** @brief 已发布样本的票号加一；零表示空槽或正在写入。 */
            std::atomic<std::uint64_t> Sequence{0};
            /** @brief 槽位最近一次发布的采样值。 */
            std::atomic<std::uint64_t> Value{0};
        };

    public:
        /** @brief 采样环允许的最大容量。 */
        static constexpr std::size_t MaxRingSize = 1U << 16;

        /**
         * @brief 创建采样器并分配固定容量的原子样本环。
         * @param Ratio 采样分母；0 按 1 处理，1 表示每次观测都采样。
         * @param RingSize 请求的环容量。必须是 2 的幂；否则使用默认容量，超出上限时封顶。
         */
        explicit SampleRing(std::uint64_t Ratio = 1, std::size_t RingSize = 256);

        /**
         * @brief 记录一次观测，并在命中采样比例时写入环。
         * @param Value 本次观测值；序号能被采样分母整除时尝试写入。
         * @note 序号预约竞争、槽竞争或序号耗尽可能导致命中的观察丢弃。
         */
        auto Sample(std::uint64_t Value)
            -> void;

        /**
         * @brief 返回自创建或最近一次重置以来写入环的样本总数。
         * @return 成功写入的样本数，不受环槽位覆盖影响。
         */
        [[nodiscard]] auto SampledCount() const
            -> std::uint64_t
        {
            return Sampled_.load(std::memory_order_relaxed);
        }

        /**
         * @brief 返回自创建或最近一次重置以来收到的观测总数。
         * @return 调用 Sample() 的累计次数。
         */
        [[nodiscard]] auto TotalCount() const
            -> std::uint64_t
        {
            return Counter_.load(std::memory_order_relaxed);
        }

        /**
         * @brief 返回当前采样分母。
         * @return 每 N 次观测采样一次时的 N；1 表示全采样。
         */
        [[nodiscard]] auto Ratio() const
            -> std::uint64_t
        {
            return Ratio_;
        }

        /**
         * @brief 返回样本环容量。
         * @return 可保存的原子样本槽位数。
         */
        [[nodiscard]] auto Capacity() const noexcept
            -> std::size_t
        {
            return RingSize_;
        }

        /**
         * @brief 按从新到旧的顺序复制最多8个实际已发布样本。
         * @param Output 接收样本值的固定长度数组。
         * @return 实际写入数量；未发布或被并发改写的槽跳过，不用默认零值虚构样本。
         * @note 并发读取是有界近似快照；合法零样本仍有非零发布序号。
         */
        [[nodiscard]] auto Drain(std::array<std::uint64_t, 8>& Output) const
            -> std::size_t;

        /** @brief 仅在所属聚合 executor 没有并发 Sample/Drain 时重置代次样本环。 */
        auto Reset() noexcept
            -> void;

        /**
         * @brief 查询因竞争或序号耗尽而丢弃的命中样本数。
         * @return 已记录的丢弃次数，与业务错误分离。
         */
        [[nodiscard]] auto DroppedCount() const noexcept
            -> std::uint64_t
        {
            return Dropped_.load(std::memory_order_relaxed);
        }

    private:
        /** @brief 容量参数无效时采用的默认槽位数。 */
        static constexpr std::size_t DefaultRingSize = 256;

        /**
         * @brief 有限CAS预约单调采样序号；耗尽不回绕，竞争不足直接计观察丢弃。
         * @return 预约成功返回序号；序号耗尽或有限次竞争失败时返回空值。
         */
        [[nodiscard]] auto ReserveTicket() noexcept
            -> std::optional<std::uint64_t>;

        /**
         * @brief 将请求的容量规范化为支持按位取模的 2 的幂。
         * @param Size 请求的环容量。
         * @return 非零且为 2 的幂时返回不超过 MaxRingSize 的容量；其他值返回默认容量。
         */
        [[nodiscard]] static auto NormalizeRingSize(std::size_t Size) noexcept
            -> std::size_t;

        /** @brief 采样分母。 */
        std::uint64_t Ratio_{1};
        /** @brief 环容量。 */
        std::size_t RingSize_{DefaultRingSize};
        /** @brief 带发布序号的有界样本环。 */
        std::vector<SampleSlot> Ring_;
        /** @brief 观测计数。 */
        std::atomic<std::uint64_t> Counter_{0};
        /** @brief 写索引。 */
        std::atomic<std::uint64_t> WriteIdx_{0};
        /** @brief 已采样数。 */
        std::atomic<std::uint64_t> Sampled_{0};
        /** @brief 未形成真实样本的观察失败。 */
        std::atomic<std::uint64_t> Dropped_{0};
    };

} // namespace Prism::Diagnose
