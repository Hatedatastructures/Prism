/**
 * @file HistoryGather.hpp
 * @brief 在控制线程按资源和时间窗口收集观测。
 */
#pragma once

#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Telemetry/Statistics/Analysis/HistogramCatalog.hpp>
#include <Prism/Telemetry/Statistics/Analysis/HistogramSeries.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace Prism::Runtime::Detail
{
    /** @brief 控制线程独占的当前代次统计。每条序列只保留受容量约束的近期窗口。 */
    class HistGather final
    {
    public:
        /** @brief 刷新前允许的不同序列数量。 */
        static constexpr std::size_t MaxPendingSeries{16'384U};
        /** @brief 全部精度合计的默认窗口数量上限。 */
        static constexpr std::size_t MaxMemoryRecords{65'536U};
        /** @brief 受字节预算约束时的最低总记录预算，确保四档均有最小容量。 */
        static constexpr std::size_t MinMemoryRecords{64U};
        /** @brief 按单条窗口桶与索引开销折算的每条记录估算字节数。 */
        static constexpr std::size_t EstimatedBytesPerRecord{256U};

        /**
         * @brief 在配置发布时建立索引并开始新的采样周期。
         * @param Catalog 当前代次的配置身份，空目录关闭历史采集。
         * @param Now 当前 Unix 毫秒时间。
         */
        auto Configure(Prism::Statistics::HistogramCatalog Catalog, std::uint64_t Now)
            -> void;

        /**
         * @brief 按数值身份合并已消费的增量。
         * @param Event 仅在本次调用期间借用。
         * @return 忽略未启用或其他代次的观察也算成功，分配异常返回 false。
         */
        [[nodiscard]] auto Record(const Prism::Foundation::TrafficEvent& Event) noexcept
            -> bool;

        /**
         * @brief 关闭当前观察窗口，标记采样丢失或失败。
         * @param Now 当前 Unix 毫秒时间。
         * @param Quality 距上一次采样的观测损失。
         */
        auto Sample(std::uint64_t Now, Prism::Statistics::HistoryQuality Quality) noexcept
            -> void;

        /**
         * @brief 在指定资源序列上读取左闭右开的时间范围。
         * @param Request 当前进程和代次内的查询条件。
         * @param Now 查询时的 Unix 毫秒时间。
         * @return 有界聚合结果，空窗口由缺测范围表示。
         */
        [[nodiscard]] auto Query(const Prism::Statistics::HistoryQuery& Request, std::uint64_t Now) const
            -> Prism::Statistics::HistoryResult;

        /**
         * @brief 读取账户最近一次完整采样的上下行字节速率。
         * @param Account 进程内账户标识。
         * @return 尚未采样或观察不完整时为空，完整窗口没有流量时为零。
         */
        [[nodiscard]] auto Rate(Prism::AccountId Account) const noexcept
            -> std::optional<Prism::Statistics::HistoryRate>;

        /**
         * @brief 读取本代次已归属于协议类型的准入延迟分布。
         * @param Type 协议类型编号。
         * @return 同步借用直方图，无样本时为空，下一次配置发布时失效。
         */
        [[nodiscard]] auto ProtocolLatency(const std::uint64_t Type) const noexcept
            -> const Prism::Statistics::LatencyHistogram*
        {
            const auto It = Latencies_.find(Type);
            if (It == Latencies_.end())
            {
                return nullptr;
            }
            return &It->second;
        }

        /**
         * @brief 读取当前生效的内存历史总记录预算。
         * @return 由配置字节预算或默认上限推导的总记录预算。
         */
        [[nodiscard]] auto RecordBudget() const noexcept
            -> std::size_t
        {
            return RecordBudget_;
        }

    private:
        using Scope = Prism::Statistics::HistoryScope;
        using Metric = Prism::Statistics::HistoryMetric;
        using RecordValue = Prism::Statistics::HistoryRecord;
        using Key = std::tuple<Scope, std::uint64_t, Metric>;

        /** @brief 一次真实采样的公共时段，空闲资源共享覆盖时间和质量。 */
        struct Window final
        {
            /** @brief 当前精度对齐后的起始 Unix 毫秒。 */
            std::uint64_t Start{0};
            /** @brief 实际累计的观测毫秒数。 */
            std::uint64_t Width{0};
            /** @brief 本时段在淘汰队列中的连续记录数。 */
            std::uint32_t Records{0};
            /** @brief 采样缺损时不能解释为正常空闲。 */
            bool Incomplete{false};
        };

        /** @brief 只保留非空首尾桶之间的计数，使用原直方图的索引和精度。 */
        struct StoredLatency final
        {
            /** @brief 原分布中第一个被保存的桶下标。 */
            std::size_t First{0};
            /** @brief 连续桶的计数，包含区间内的零值。 */
            std::vector<std::uint64_t> Counts;
            /** @brief 真实最大样本，不能从桶边界推断。 */
            std::uint64_t Maximum{0};
            /** @brief 超出预期范围的观测数。 */
            std::uint64_t RangeExceeded{0};

            /**
             * @brief 去掉首尾的空桶后保存完整分布。
             * @param Value 借用本次已完成合并的直方图。
             */
            auto Store(const Prism::Statistics::LatencyHistogram& Value)
                -> void;

            /**
             * @brief 将计数放回原来的桶位置。
             * @return 可直接用于合并和分位数查询的完整值。
             */
            [[nodiscard]] auto Restore() const noexcept
                -> Prism::Statistics::LatencyHistogram;
        };

        /** @brief 当前采样和已保存时间桶共有的标量计数。 */
        struct Counters
        {
            /** @brief 起始 Unix 毫秒，保存时按档位对齐。 */
            std::uint64_t Start{0};
            /** @brief 实际覆盖的毫秒数。 */
            std::uint64_t Width{0};
            /** @brief 上行字节增量。 */
            std::uint64_t Up{0};
            /** @brief 下行字节增量。 */
            std::uint64_t Down{0};
            /** @brief 完成事件或延迟样本数。 */
            std::uint64_t Events{0};
            /** @brief 失败事件数。 */
            std::uint64_t Errors{0};
            /** @brief 窗口是否有已知损失。 */
            bool Incomplete{false};
        };

        /** @brief 正在收集的间隔，直接按下标更新直方图。 */
        struct PendingBucket final : Counters
        {
            /** @brief 仅延迟观测会分配直方图。 */
            std::unique_ptr<Prism::Statistics::LatencyHistogram> Latency;
        };

        /** @brief 已保存的增量，查询和跨间隔合并时恢复分布。 */
        struct Bucket final : Counters
        {
            /** @brief 流量时间桶不分配延迟分布。 */
            std::unique_ptr<StoredLatency> Latency;

            /**
             * @brief 合并同一序列内一个完整采样间隔的观察。
             * @param Value 同一采样间隔的增量。
             */
            auto Merge(const PendingBucket& Value)
                -> void;

            /**
             * @brief 将真实增量合入已计入观察时长的查询点。
             * @param[in,out] Point 当前输出点，溢出时标记缺损。
             */
            auto Accumulate(RecordValue& Point) const noexcept
                -> void;
        };

        /** @brief 按序列索引并按最老时间淘汰的一档历史。 */
        struct Tier final
        {
            /** @brief 桶宽，单位为毫秒。 */
            std::uint64_t Width;
            /** @brief 最长保留毫秒数。 */
            std::uint64_t Retention;
            /** @brief 本档最多保留的时间桶数。 */
            std::size_t Limit;
            /** @brief 各数值身份的有序时间桶。 */
            std::map<Key, std::deque<Bucket>> Series;
            /** @brief 按时段分组的淘汰顺序，每个真实时间桶占一项。 */
            std::deque<Key> Order;
            /** @brief 本档共享的采样时段，与真实时间桶共用容量上限。 */
            std::deque<Window> Windows;

            /**
             * @brief 只记录一次本次采样覆盖的时长和质量。
             * @param Span 真实采样区间，起始时刻未对齐。
             */
            auto Cover(const Window& Span)
                -> void;

            /**
             * @brief 合并一个采样间隔。
             * @param Identity 数值资源身份。
             * @param Value 采样值。
             */
            auto Append(const Key& Identity, const PendingBucket& Value)
                -> void;

            /**
             * @brief 清理超龄或超出容量的时间桶。
             * @param Now 当前 Unix 毫秒时间。
             */
            auto Trim(std::uint64_t Now)
                -> void;
        };

        /**
         * @brief 累计单个观察到对应序列。
         * @param Identity 资源范围、标识和采样指标。
         * @param Event 控制执行域正在处理的观察。
         */
        auto Add(const Key& Identity, const Prism::Foundation::TrafficEvent& Event)
            -> void;

        /**
         * @brief 写入一个完整采样间隔。
         * @param Now 当前 Unix 毫秒时间。
         * @param Quality 自上次采样起的观测质量。
         */
        auto SampleOwned(std::uint64_t Now, Prism::Statistics::HistoryQuality Quality)
            -> void;

        /**
         * @brief 查询当前目录中的资源身份。
         * @param Request 历史请求。
         * @return 支持且存在时返回数值身份，其他情况为空。
         */
        [[nodiscard]] auto Resolve(const Prism::Statistics::HistoryQuery& Request) const
            -> std::optional<Key>;

        /**
         * @brief 在输出分辨率下追加或延续一个观测点。
         * @param Request 指定资源和时间范围。
         * @param[in,out] Result 保存已经按时间排序的查询结果。
         * @param Span 本次合入的实际观测时段。
         * @return 供调用者累加增量的末尾元素，下一次追加后可能失效。
         */
        [[nodiscard]] auto Observe(const Prism::Statistics::HistoryQuery& Request,
            Prism::Statistics::HistoryResult& Result, const Window& Span) const
            -> RecordValue&;

        /** @brief 当前发布的配置目录。 */
        Prism::Statistics::HistogramCatalog Catalog_;
        /** @brief 具名资源的外部标识到数值标识的映射。 */
        std::map<std::pair<Scope, std::string>, std::uint64_t> Names_;
        /** @brief 账户所属组的数值标识。 */
        std::unordered_map<std::uint64_t, std::uint64_t> Groups_;
        /** @brief 确认有完整计数器的低基数序列。 */
        std::vector<Key> Monitored_;
        /** @brief 自上次采样后发生变化的序列。 */
        std::map<Key, PendingBucket> Pending_;
        /** @brief 当前代次已识别协议的累计准入延迟，按类型共享。 */
        std::map<std::uint64_t, Prism::Statistics::LatencyHistogram> Latencies_;
        /** @brief 上次有流量的账户速率。 */
        std::unordered_map<std::uint64_t, Prism::Statistics::HistoryRate> Rates_;
        /** @brief 从细到粗的内存历史，各档独立淘汰。 */
        std::array<Tier, 4> Tiers_{{
            {1'000U, Prism::Statistics::HistoryMemoryRetention, MaxMemoryRecords / 2U, {}, {}, {}},
            {10'000U, Prism::Statistics::HistoryTenSecondRetention, MaxMemoryRecords / 4U, {}, {}, {}},
            {60'000U, Prism::Statistics::HistoryMinuteRetention, MaxMemoryRecords / 8U, {}, {}, {}},
            {900'000U, Prism::Statistics::HistoryRetention, MaxMemoryRecords / 8U, {}, {}, {}},
        }};
        /** @brief 当前生效的内存历史四档总记录预算。 */
        std::size_t RecordBudget_{MaxMemoryRecords};
        /** @brief 上次采样结束的 Unix 毫秒时间。 */
        std::uint64_t LastSample_{0};
        /** @brief 最近一次账户速率是否有效。 */
        bool RatesReady_{false};
        /** @brief 当前采样间隔是否有无法归集的观察。 */
        bool PendingFailure_{false};
    };
} // namespace Prism::Runtime::Detail
