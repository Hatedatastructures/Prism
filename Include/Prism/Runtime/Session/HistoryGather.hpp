/** @file HistoryGather.hpp @brief 控制执行域的真实观察窗口与分辨率聚合 owner。 */
#pragma once
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Telemetry/Statistics/Analysis/HistogramCatalog.hpp>
#include <Prism/Telemetry/Statistics/Analysis/HistogramSeries.hpp>

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <string>
#include <tuple>
#include <vector>

namespace Prism::Runtime::Detail
{
    /**
     * @brief 在控制 executor 上聚合观察与历史窗口。
     * @note 网络延迟使用最新代次目录；其他事件使用自身 Generation 对应的目录。
     */
    class HistGather final
    {
    public:
        /** @brief 单个观察窗口最多保存的序列数。 */
        static constexpr std::size_t MaxPendingSeries{65'536U};
        /** @brief 内存历史最多保存的记录数。 */
        static constexpr std::size_t MaxMemoryRecords{65'536U};
        /** @brief 待持久化批次最多保存的记录数。 */
        static constexpr std::size_t MaxPersistenceRecords{65'536U};

        /**
         * @brief 登记或替换一个代次的身份目录。
         * @param Catalog 按值接收的目录；代次为零、实例标识或运行标识为空时忽略。
         */
        auto Configure(Prism::Statistics::HistogramCatalog Catalog)
            -> void;

        /**
         * @brief 移除已退休代次的身份目录。
         * @param Generation 已退休的配置代次。
         * @note 已聚合历史继续持有其字符串值。
         */
        auto RetireGeneration(std::uint64_t Generation)
            -> void;

        /**
         * @brief 将消费到的观察加入对应的待采样序列。
         * @param Event 调用期间借用的流量或延迟观察。
         * @return 找到目录且处理未抛异常时为 true；目录缺失或处理异常时为 false。
         *         true 不保证容量耗尽时每个目标序列都已记录。
         * @note 容量不足或处理异常会标记后续窗口不完整。
         */
        [[nodiscard]] auto Record(const Prism::Foundation::TrafficEvent& Event) noexcept
            -> bool;

        /**
         * @brief 将已消费观察关闭为实际时间窗口。
         * @param Now 当前 Unix 时间，单位为毫秒。
         * @param Quality 本窗口已知的观测质量。
         * @note 延迟观察按消费时间归入窗口；时间不递增或发生异常时不保证生成窗口，并标记后续窗口不完整。
         */
        auto Sample(std::uint64_t Now, Prism::Statistics::HistoryQuality Quality) noexcept
            -> void;

        /**
         * @brief 取走已经关闭的待持久化窗口。
         * @return 本批记录；没有待处理记录时返回空数组。
         */
        [[nodiscard]] auto TakePersistenceBatch()
            -> std::vector<Prism::Statistics::HistoryRecord>;

        /**
         * @brief 在内存历史中查询并聚合指定范围。
         * @param Request 调用期间借用的查询范围和指标。
         * @param Now 查询时的 Unix 时间，单位为毫秒。
         * @return 查询结果；参数无效时带失败原因，无匹配记录时不可用，时间范围按 [From, To) 筛选。
         * @note 结果构造或聚合的分配异常向调用方传播。
         */
        [[nodiscard]] auto Query(const Prism::Statistics::HistoryQuery& Request, std::uint64_t Now) const
            -> Prism::Statistics::HistoryResult;

    private:
        /** @brief 待采样序列的代次、范围、身份和指标键。 */
        using Key = std::tuple<std::uint64_t, Prism::Statistics::HistoryScope, std::string,
            Prism::Statistics::HistoryMetric>;

        /** @brief 标识待收集的历史数据范围和键。 */
        struct Series final
        {
            /** @brief 观察所属的统计范围。 */
            Prism::Statistics::HistoryScope Scope;
            /** @brief 统计范围内的持久身份键。 */
            std::string Key;
        };

        /**
         * @brief 将一个观察累加到指定序列。
         * @param Catalog 观察对应的身份目录。
         * @param IdentityValue 待更新的统计范围与身份。
         * @param Event 待聚合的观察。
         */
        auto Add(const Prism::Statistics::HistogramCatalog& Catalog, Series IdentityValue,
            const Prism::Foundation::TrafficEvent& Event)
            -> void;

        /**
         * @brief 生成内存窗口并推进持久化窗口。
         * @param Now 当前 Unix 时间，单位为毫秒。
         * @param Quality 本窗口已知的观测质量。
         */
        auto SampleOwned(std::uint64_t Now, Prism::Statistics::HistoryQuality Quality)
            -> void;

        /**
         * @brief 将一条窗口记录合并到指定粒度的持久化窗口。
         * @param Value 待聚合的窗口记录。
         * @param Resolution 非零的持久化窗口宽度，单位为毫秒。
         */
        auto AddPersistent(const Prism::Statistics::HistoryRecord& Value, std::uint64_t Resolution)
            -> void;

        /**
         * @brief 将到期的持久化窗口转入待持久化批次。
         * @param Now 当前 Unix 时间，单位为毫秒。
         */
        auto ClosePersistent(std::uint64_t Now)
            -> void;

        /** @brief 按代次保存仍可归属观察的身份目录。 */
        std::map<std::uint64_t, Prism::Statistics::HistogramCatalog> Catalogs_;
        /** @brief 当前窗口内按序列键聚合的观察。 */
        std::map<Key, Prism::Statistics::HistoryRecord> Pending_;
        /** @brief 保留供近期查询的内存窗口。 */
        std::deque<Prism::Statistics::HistoryRecord> Memory_;
        /** @brief 按粒度、时间和序列身份聚合的未到期持久化窗口。 */
        std::map<std::tuple<std::uint64_t, std::uint64_t, std::uint64_t, Prism::Statistics::HistoryScope,
                     std::string, Prism::Statistics::HistoryMetric>,
            Prism::Statistics::HistoryRecord>
            PersistentWindows_;
        /** @brief 已到期、等待调用方取走的持久化记录。 */
        std::vector<Prism::Statistics::HistoryRecord> Persistence_;
        /** @brief 上次成功采样的 Unix 时间，单位为毫秒；零表示尚无时间。 */
        std::uint64_t LastSample_{0};
        /** @brief 后续窗口是否需要标记观测不完整。 */
        bool PendingFailure_{false};
    };
} // namespace Prism::Runtime::Detail
