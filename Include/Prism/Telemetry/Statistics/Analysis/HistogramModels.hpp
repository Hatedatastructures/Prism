/**
 * @file HistogramModels.hpp
 * @brief 观测历史存储与查询的唯一值契约。
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace Prism::Statistics
{
    /** @brief 控制 executor 串行拥有；桶下界是近似值，最大值保留真实样本。 */
    struct LatencyHistogram final
    {
        /** @brief 预期延迟范围的上界，单位为微秒。 */
        static constexpr std::uint64_t MaximumMicroseconds{300'000'000U};
        /** @brief 按数值位宽划分的延迟样本计数。 */
        std::array<std::uint64_t, 65> Buckets{};
        /** @brief 已记录的最大延迟，单位为微秒。 */
        std::uint64_t Maximum{0};
        /** @brief 超出预期上界的样本数。 */
        std::uint64_t RangeExceeded{0};

        /**
         * @brief 记录一个延迟样本。
         * @param Value 延迟值，单位为微秒。
         */
        auto Record(std::uint64_t Value) noexcept
            -> void;

        /**
         * @brief 统计各桶中的样本数。
         * @return 样本数之和；相加溢出时返回整数上限。
         */
        [[nodiscard]] auto Count() const noexcept
            -> std::uint64_t;

        /**
         * @brief 合并另一个延迟直方图。
         * @param Other 待合并的直方图。
         * @return 合并成功返回 true，计数溢出时返回 false 且不修改当前值。
         */
        [[nodiscard]] auto Merge(const LatencyHistogram& Other) noexcept
            -> bool;

        /**
         * @brief 按最近秩次查询延迟分位值。
         * @param Percent 分位百分比，取值为 1 至 100。
         * @return 桶的下界；100 返回真实最大值，无法计算时返回空值。单位为微秒。
         */
        [[nodiscard]] auto Percentile(unsigned Percent) const noexcept
            -> std::optional<std::uint64_t>;
    };

    /** @brief 历史记录的统计范围。 */
    enum class HistoryScope : std::uint8_t
    {
        /** @brief 进程。 */
        Process,
        /** @brief 工作线程。 */
        Worker,
        /** @brief 账户。 */
        Account,
        /** @brief 账户组。 */
        Group,
        /** @brief 入站入口。 */
        Ingress,
        /** @brief 协议类型。 */
        ProtocolType,
        /** @brief 协议实例。 */
        ProtocolInstance,
    };

    /** @brief 历史记录的统计指标。 */
    enum class HistoryMetric : std::uint8_t
    {
        /** @brief 流量及终态事件。 */
        Traffic,
        /** @brief 识别与准入延迟。 */
        RecognitionAdmission,
        /** @brief DNS 解析延迟。 */
        DnsResolution,
        /** @brief TCP 连接延迟。 */
        TcpConnect,
    };

    /** @brief 一个历史窗口的观测质量。 */
    struct HistoryQuality final
    {
        /** @brief 丢失的观测数量。 */
        std::uint64_t Dropped{0};
        /** @brief 聚合失败次数。 */
        std::uint64_t AggregationFailures{0};
        /** @brief 该窗口是否存在不完整的观测。 */
        bool Incomplete{false};
    };

    /** @brief 最近完整采样间隔内的上下行速率。 */
    struct HistoryRate final
    {
        /** @brief 每秒上行字节。 */
        std::uint64_t Up{0};
        /** @brief 每秒下行字节。 */
        std::uint64_t Down{0};
    };

    /** @brief 每条记录表示一个窗口的增量；禁止把累计计数重复相加。 */
    struct HistoryRecord final
    {
        /** @brief 记录所属的统计范围。 */
        HistoryScope Scope{HistoryScope::Process};
        /** @brief 范围内的资源标识。 */
        std::string Key;
        /** @brief 持久实例标识。 */
        std::string InstanceKey;
        /** @brief 本次进程启动的标识。 */
        std::string Incarnation;
        /** @brief 记录对应的配置代次。 */
        std::uint64_t Generation{0};
        /** @brief 窗口起点，单位为 Unix 毫秒。 */
        std::uint64_t Timestamp{0};
        /** @brief 窗口宽度，单位为毫秒。 */
        std::uint64_t ResolutionMilliseconds{1'000U};
        /** @brief 窗口内的上行字节数。 */
        std::uint64_t UpBytes{0};
        /** @brief 窗口内的下行字节数。 */
        std::uint64_t DownBytes{0};
        /** @brief 窗口内的事件数量。 */
        std::uint64_t Events{0};
        /** @brief 窗口内的错误数量。 */
        std::uint64_t Errors{0};
        /** @brief 活动数量；无数据时为空。 */
        std::optional<std::uint64_t> Active;
        /** @brief 窗口内的延迟样本直方图。 */
        LatencyHistogram Latency;
        /** @brief 窗口的观测质量。 */
        HistoryQuality Quality;
        /** @brief 桶内实际采样的毫秒数，零表示未提供。 */
        std::uint64_t ObservedMilliseconds{0};
        /** @brief 记录对应的统计指标。 */
        HistoryMetric Metric{HistoryMetric::Traffic};
    };

    /** @brief 半开时间范围 [From,To)，Key 为配置持久标识，非跨重启的运行时数字。 */
    struct HistoryQuery final
    {
        /** @brief 待查询的统计范围。 */
        HistoryScope Scope{HistoryScope::Process};
        /** @brief 范围内的资源标识。 */
        std::string Key;
        /** @brief 查询起点，单位为 Unix 毫秒，包含该时刻。 */
        std::uint64_t From{0};
        /** @brief 查询终点，单位为 Unix 毫秒，不包含该时刻。 */
        std::uint64_t To{0};
        /** @brief 查询期望的最大数据点数。 */
        std::size_t MaxPoints{1'200U};
        /** @brief 待查询的统计指标。 */
        HistoryMetric Metric{HistoryMetric::Traffic};
    };

    /** @brief 历史结果中的缺测或边界区间。 */
    struct HistoryGap final
    {
        /** @brief 区间起点，单位为 Unix 毫秒。 */
        std::uint64_t From{0};
        /** @brief 区间终点，单位为 Unix 毫秒。 */
        std::uint64_t To{0};
        /** @brief 缺口原因构建。 */
        std::string Reason;
    };

    /** @brief 历史查询的记录、覆盖情况和缺口。 */
    struct HistoryResult final
    {
        /** @brief 生成结果时对应的配置代次标识。 */
        std::uint64_t Generation{0};
        /** @brief 请求对应的持久资源标识。 */
        std::string Key;
        /** @brief 生成结果的时间，单位为 Unix 毫秒。 */
        std::uint64_t SampledAt{0};
        /** @brief 查询起点，单位为 Unix 毫秒。 */
        std::uint64_t From{0};
        /** @brief 查询终点，单位为 Unix 毫秒。 */
        std::uint64_t To{0};
        /** @brief 返回记录的窗口宽度，单位为毫秒。 */
        std::uint64_t ResolutionMilliseconds{0};
        /** @brief 结果的覆盖情况说明。 */
        std::string Coverage;
        /** @brief 发现的缺测或边界区间。 */
        std::vector<HistoryGap> Gaps;
        /** @brief 返回的历史记录。 */
        std::vector<HistoryRecord> Items;
        /** @brief 结果是否可用。 */
        bool Available{false};
        /** @brief 查询失败或受限的原因。 */
        std::string Failure;
    };

    /** @brief 内存历史的保留时长，单位为毫秒。 */
    inline constexpr std::uint64_t HistoryMemoryRetention{15U * 60U * 1'000U};
    /** @brief 十秒粒度历史的保留时长，单位为毫秒。 */
    inline constexpr std::uint64_t HistoryTenSecondRetention{24U * 60U * 60U * 1'000U};
    /** @brief 一分钟粒度历史的保留时长，单位为毫秒。 */
    inline constexpr std::uint64_t HistoryMinuteRetention{7U * HistoryTenSecondRetention};
    /** @brief 十五分钟粒度历史的保留时长，单位为毫秒。 */
    inline constexpr std::uint64_t HistoryRetention{30U * HistoryTenSecondRetention};
} // namespace Prism::Statistics
