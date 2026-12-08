/**
 * @file RecognitionLatency.hpp
 * @brief 按代次有界聚合协议识别耗时。
 */
#pragma once

#include <Prism/Runtime/Control/GenerationPublish.hpp>
#include <Prism/Telemetry/Diagnostic/Observe.hpp>
#include <Prism/Telemetry/Statistics/Analysis/Snapshots.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <utility>

namespace Prism::Runtime::Detail
{
    /**
     * @brief 固定容量的协议识别准入耗时聚合器。
     * @details 记录与快照仅在控制执行器上调用。
     * @note 提供发布器时只复用不再保留的旧代次槽位；未提供发布器时旧槽可被复用。
     */
    class RecLatency final
    {
    public:
        /** @brief 识别耗时直方图的预期上界，单位为微秒。 */
        static constexpr std::uint64_t HistogramMaximumMicroseconds{300'000'000U};
        /** @brief 每个代次保留的最近识别耗时样本数上限。 */
        static constexpr std::size_t RecentSampleCapacity{256U};

        /**
         * @brief 创建按已发布代次保留识别耗时的聚合器。
         * @param Publication 用于判断旧代次是否仍被保留的共享发布状态，可以为空。
         */
        explicit RecLatency(std::shared_ptr<GenPublish> Publication) : Publication_(std::move(Publication))
        {
        }

        /**
         * @brief 将已消费样本聚合到对应代次。
         * @param Generation 观察所属的配置代次。
         * @param DurationMicroseconds 识别耗时，单位为微秒。
         * @return 成功找到或分配槽位并记录直方图时为 true；代次无效或无可复用槽时为 false。
         * @note 采样环可能丢弃单个样本，超出直方图预期上界的次数单独累计。
         */
        auto Record(const Prism::GenerationId Generation, const std::uint64_t DurationMicroseconds) noexcept
            -> bool;

        /**
         * @brief 复制指定代次的识别耗时分布。
         * @param Generation 待查询的配置代次。
         * @return 对应代次的快照；没有槽位时返回该代次的空快照。
         * @note 内部环最多保留 256 个样本，单次快照最多复制最近 8 个。
         */
        [[nodiscard]] auto Snapshot(const Prism::GenerationId Generation) const
            -> Prism::Statistics::RecognitionLatencySnapshot;

    private:
        /** @brief 保存一个代次的识别时延直方图和采样。 */
        struct Owner final
        {
            /** @brief 创建空的直方图和最近样本槽。 */
            Owner();

            /**
             * @brief 清空原样本并将槽位分配给指定代次。
             * @param Value 新的配置代次。
             */
            auto Reset(const Prism::GenerationId Value) noexcept
                -> void;

            /** @brief 当前占用槽位的配置代次。 */
            Prism::GenerationId Generation{};
            /** @brief 当前代次的识别耗时直方图。 */
            Prism::Diagnose::HdrHist Histogram;
            /** @brief 当前代次最近的识别耗时样本。 */
            Prism::Diagnose::SampleRing Samples;
            /** @brief 超过直方图预期上界的样本数。 */
            std::uint64_t RangeExceeded{0U};
        };

        /**
         * @brief 查找代次槽位，必要时复用未保留的槽位。
         * @param Generation 需要记录的配置代次。
         * @return 借用的槽位指针；代次为零或没有可复用槽位时为空，槽位复用或对象销毁后内容不再代表原代次。
         */
        [[nodiscard]] auto Find(const Prism::GenerationId Generation) noexcept
            -> Owner*;

        /** @brief 用于判断代次是否仍被保留的发布状态。 */
        std::shared_ptr<GenPublish> Publication_;
        /** @brief 固定容量的代次统计槽位。 */
        std::array<Owner, GenPublish::MaxRetainedGenerations> Owners_{};
    };
} // namespace Prism::Runtime::Detail
