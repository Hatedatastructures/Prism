/**
 * @file TrafficCounter.hpp
 * @brief 数据面有界数值观察队列与应用控制 executor 的流量计数 owner。
 */
#pragma once

#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Runtime/Control/GenerationPublish.hpp>
#include <Prism/Runtime/Session/HistoryGather.hpp>
#include <Prism/Runtime/Session/RecognitionLatency.hpp>
#include <Prism/Telemetry/Statistics/FlowHistogram.hpp>
#include <Prism/Telemetry/Statistics/SparseCounter.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/lockfree/queue.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <unordered_map>
#include <utility>
#include <vector>

namespace Prism::Runtime
{
    namespace Net = boost::asio;

    /**
     * @class TrafficCnt
     * @brief 数据面非阻塞观察与控制 executor 上的数值计数 owner。
     * @details 普通流量与 Completed 使用独立预约。
     * @note Report 不分配、不抛出或等待锁；Flush、Value、Sample 和 Finish 须在控制 executor 串行调用。
     */
    class TrafficCnt final : public Prism::Foundation::FlowSink,
                             public Prism::Foundation::RecognitionLatencySink
    {
    public:
        /** @brief 配置统计服务的进程、代次、工作线程及计数容量。 */
        struct Options final
        {
            /** @brief 被统计的进程标识。 */
            Prism::ProcessId Process{};
            /** @brief 创建计数器时的配置代次。 */
            Prism::GenerationId Generation{};
            /** @brief 判断配置代次是否保留的发布状态。 */
            std::shared_ptr<GenPublish> Publication;
            /** @brief 真实工作线程数量；另为索引零建立一个队列。 */
            std::size_t Workers{1};
            /** @brief 稀疏计数器允许的条目数上限。 */
            std::size_t MaxCounterEntries{262144};
        };

        /**
         * @brief 冷构造有界 producer 队列，并绑定应用唯一控制 executor。
         * @param Configuration 固定 worker 队列和稀疏计数容量。
         * @param ControlExecutor 应用控制 executor 的副本；调用方须保活 context 至关闭和退休完成。
         */
        explicit TrafficCnt(Options Configuration, Net::any_io_executor ControlExecutor);

        /**
         * @brief 多 producer 按数值 worker 分槽提交流量观察。
         * @param Event 按值提交的数值事件；worker 越界、入口封止、代次未保留或队列满时计为丢弃。
         * @note NetworkLatency 使用 worker 归属，不因事件代次未保留而拒绝。
         */
        auto Report(Prism::Foundation::TrafficEvent Event) noexcept
            -> void override;

        /**
         * @brief 提交可延期的中继进度。
         * @param Event 由工作线程合并的字节增量。
         * @return 队列暂满且调用方应保留进度时返回 false，其余情况返回 true。
         */
        [[nodiscard]] auto TryProgress(Prism::Foundation::TrafficEvent Event) noexcept
            -> bool override;

        /**
         * @brief 提交真实 admission 时长和数值身份。
         * @param Sample 按值提交的延迟样本；worker、代次、封止或容量不符合条件时计为观察丢弃。
         */
        auto ReportRecognitionLatency(Prism::Foundation::RecognitionLatencySample Sample) noexcept
            -> void override;

        /**
         * @brief 在应用控制 executor 刷新队列后退休一个真实动态 owner。
         * @param Owner 已完成真实关闭和 producer drain 的目标身份。
         * @return 等待后成功表示已处理目标的全部已接受报告并退休目标键；取消、调度或聚合失败返回 Failure。
         * @note 调用方须保活本对象至等待结束。开始时已取消会返回 Canceled；校验后等待屏蔽协程取消。
         */
        auto Retire(Prism::Foundation::TrafficRetirement Owner)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override;

        /** @brief 控制 executor 有界消费各队列；出队后的聚合失败计入 AggregationFailures。 */
        auto Flush() noexcept
            -> void;

        /** @brief 调用方先等待所有业务 report producer drain，再封止并最终消费；不等待自身任务。 */
        auto Finish() noexcept
            -> void;

        /**
         * @brief 只在控制 executor 读取同一数值计数器；输入不拥有外部数据，输出是值快照。
         * @param Scope 统计范围。
         * @param Id 范围内的数值身份。
         * @return 该身份的上传、下载、事件和错误计数快照。
         */
        [[nodiscard]] auto Value(Prism::Statistics::Scope Scope, std::uint64_t Id) const noexcept
            -> Prism::Statistics::TrafficValue;

        /**
         * @brief wire stream ID 按真实父 session 查询，避免不同 mux root 的同号流混计。
         * @param Parent 所属父会话身份。
         * @param Id 该会话内的流身份。
         * @return 该流的上传、下载、事件和错误计数快照。
         */
        [[nodiscard]] auto StreamValue(Prism::SessionId Parent, Prism::StreamId Id) const noexcept
            -> Prism::Statistics::TrafficValue;

        /**
         * @brief 配置实例下标仅在本代唯一，不混合热更新前后同号实例。
         * @param Generation 实例所属配置代次。
         * @param Instance 该代次内的协议实例下标。
         * @return 该实例的上传、下载、事件和错误计数快照。
         */
        [[nodiscard]] auto ProtocolInstanceValue(Prism::GenerationId Generation,
            std::uint64_t Instance) const noexcept
            -> Prism::Statistics::TrafficValue;

        /**
         * @brief 查询已接受入队的观察数。
         * @return 所有 producer 成功入队的观察总数。
         */
        [[nodiscard]] auto Accepted() const noexcept
            -> std::uint64_t
        {
            return Accepted_.load(std::memory_order_relaxed);
        }

        /**
         * @brief 返回延迟样本入队拒绝数；其值是总 Dropped 的子集。
         * @return 累计识别延迟样本入队拒绝次数。
         */
        [[nodiscard]] auto RecognitionLatencyQueueDrops() const noexcept
            -> std::uint64_t
        {
            return RecognitionLatencyQueueDrops_.load(std::memory_order_relaxed);
        }

        /**
         * @brief 返回无法分配或归属代次槽的延迟样本数。
         * @return 累计识别延迟样本聚合失败次数。
         */
        [[nodiscard]] auto RecognitionLatencyAggregationFailures() const noexcept
            -> std::uint64_t
        {
            return RecognitionLatencyAggregationFailures_.load(std::memory_order_relaxed);
        }

        /**
         * @brief 读取指定代次的已聚合实际样本；未聚合时返回真实空快照。
         * @param Generation 要查询的配置代次。
         * @return 该代次的识别延迟快照；无已聚合样本时为空快照。
         */
        [[nodiscard]] auto RecognitionLatency(Prism::GenerationId Generation) const
            -> Prism::Statistics::RecognitionLatencySnapshot
        {
            return RecognitionLatency_.Snapshot(Generation);
        }

        /**
         * @brief 返回从有界观察队列真实取出的事件总数。
         * @return 累计出队观察数。
         */
        [[nodiscard]] auto ConsumedObservations() const noexcept
            -> std::uint64_t
        {
            return ConsumedObservations_.load(std::memory_order_relaxed);
        }

        /**
         * @brief 查询入口拒绝的观察数。
         * @return 各工作线程队列及未分配队列的丢弃总数。
         */
        [[nodiscard]] auto Dropped() const noexcept
            -> std::uint64_t;

        /**
         * @brief 指定真实 worker 的入口丢弃数；不把全局计数重复填进每个 worker。
         * @param Worker 要查询的 worker 身份。
         * @return 此 worker 的累计入口丢弃数；索引越界时为零。
         */
        [[nodiscard]] auto Dropped(Prism::WorkerId Worker) const noexcept
            -> std::uint64_t
        {
            if (Worker.Value() >= Queues_.size())
                return 0U;
            return Queues_[Worker.Value()]->Dropped.load(std::memory_order_relaxed);
        }

        /**
         * @brief Completed 预约或共享队列不足时拒绝的终态总数；同时包含在 Dropped 中。
         * @return 累计终态入口拒绝数。
         */
        [[nodiscard]] auto TerminalDropped() const noexcept
            -> std::uint64_t;

        /**
         * @brief 指定 worker 的 Completed 通道入口拒绝数；不把字节事件丢弃归入该值。
         * @param Worker 要查询的 worker 身份。
         * @return 此 worker 的终态入口拒绝数；索引越界时为零。
         */
        [[nodiscard]] auto TerminalDropped(Prism::WorkerId Worker) const noexcept
            -> std::uint64_t
        {
            if (Worker.Value() >= Queues_.size())
                return 0U;
            return Queues_[Worker.Value()]->TerminalDropped.load(std::memory_order_relaxed);
        }

        /**
         * @brief 已出队但计数容量或分配失败的事件数，与入口满队列丢弃分开观察。
         * @return 累计聚合失败事件数。
         */
        [[nodiscard]] auto AggregationFailures() const noexcept
            -> std::uint64_t;

        /**
         * @brief 指定真实 worker 的计数容量/分配失败事件数，每个已出队事件至多记一次。
         * @param Worker 要查询的 worker 身份。
         * @return 此 worker 的聚合失败事件数；索引越界时为零。
         */
        [[nodiscard]] auto AggregationFailures(Prism::WorkerId Worker) const noexcept
            -> std::uint64_t
        {
            if (Worker.Value() >= Queues_.size())
                return 0U;
            return Queues_[Worker.Value()]->AggregationFailures.load(std::memory_order_relaxed);
        }

        /**
         * @brief Session 动态 scope 的统计退休失败次数；不改变业务关闭结果。
         * @return 累计会话统计退休失败次数。
         */
        [[nodiscard]] auto SessionRetirementFailures() const noexcept
            -> std::uint64_t
        {
            return SessionRetirementFailures_.load(std::memory_order_relaxed);
        }

        /**
         * @brief Stream 动态 scope 的统计退休失败次数；不改变业务关闭结果。
         * @return 累计流统计退休失败次数。
         */
        [[nodiscard]] auto StreamRetirementFailures() const noexcept
            -> std::uint64_t
        {
            return StreamRetirementFailures_.load(std::memory_order_relaxed);
        }

        /**
         * @brief Task 动态 scope 的统计退休失败次数；不改变任务业务 Outcome。
         * @return 累计任务统计退休失败次数。
         */
        [[nodiscard]] auto TaskRetirementFailures() const noexcept
            -> std::uint64_t
        {
            return TaskRetirementFailures_.load(std::memory_order_relaxed);
        }

        /**
         * @brief 所有类型统计退休失败次数；类型分项仍可独立读取。
         * @return 会话、流和任务退休失败次数之和。
         */
        [[nodiscard]] auto RetirementFailures() const noexcept
            -> std::uint64_t
        {
            return SessionRetirementFailures() + StreamRetirementFailures() + TaskRetirementFailures();
        }

        /**
         * @brief 查询统计入口是否已封止。
         * @return 已调用最终封止时为 true，否则为 false。
         */
        [[nodiscard]] auto IsSealed() const noexcept
            -> bool
        {
            return Sealed_.load(std::memory_order_acquire);
        }

        /**
         * @brief 唯一控制 timer 在真实 Flush 后记录实际累计事实，时间为 Unix 毫秒。
         * @param UnixMilliseconds 本次采样的 Unix 毫秒时间。
         * @note 此函数不调用 Flush；调用方应先在控制执行器消费队列。
         */
        auto Sample(std::uint64_t UnixMilliseconds) noexcept
            -> void;

        /**
         * @brief 复制近期流量采样。
         * @return 已保存的流量采样副本。
         */
        [[nodiscard]] auto History() const
            -> std::vector<Prism::Statistics::TrafficSample>;

        /**
         * @brief 控制执行域发布新代次的资源索引。
         * @param Catalog 以值转移配置目录。
         * @param Now 启用统计的 Unix 毫秒时间。
         */
        auto ConfigureHistory(Prism::Statistics::HistogramCatalog Catalog, const std::uint64_t Now)
            -> void
        {
            Analysis_.Configure(std::move(Catalog), Now);
        }

        /**
         * @brief 借用控制执行域中的资源历史。
         * @return 引用有效期不超过本对象，禁止跨执行域访问。
         */
        [[nodiscard]] auto Analysis() const noexcept
            -> const Detail::HistGather&
        {
            return Analysis_;
        }

    private:
        /**
         * @brief 校验代次并使用有界队列交付事件。
         * @param Event 本次入队的观察值。
         * @param CanDefer 队列暂满时是否由中继暂存。
         * @return 只在需要调用方继续持有增量时返回 false。
         */
        [[nodiscard]] auto Enqueue(const Prism::Foundation::TrafficEvent& Event, bool CanDefer) noexcept
            -> bool;

        /** @brief 动态统计项的范围与身份。 */
        using CounterScope = Prism::Statistics::CounterScope;

        /**
         * @brief 根据事件类别统计识别延迟入队拒绝。
         * @param IsLatency 观察是否为识别延迟样本。
         */
        auto RecordRecognitionLatencyQueueDrop(const bool IsLatency) noexcept
            -> void;

        /**
         * @brief 根据事件类别统计识别延迟聚合失败。
         * @param Event 聚合失败的观察。
         */
        auto RecordRecognitionLatencyAggregationFailure(const Prism::Foundation::TrafficEvent& Event) noexcept
            -> void;

        /**
         * @brief 将会话 owner 转换为统计范围。
         * @param Owner 待转换的会话身份。
         * @return 对应的会话统计范围。
         */
        [[nodiscard]] static auto ToCounterScope(const Prism::Foundation::SessionTrafficOwner& Owner) noexcept
            -> CounterScope;

        /**
         * @brief 将流 owner 转换为统计范围。
         * @param Owner 待转换的流及其父会话身份。
         * @return 对应的流统计范围。
         */
        [[nodiscard]] static auto ToCounterScope(const Prism::Foundation::StreamTrafficOwner& Owner) noexcept
            -> CounterScope;

        /**
         * @brief 将任务 owner 转换为统计范围。
         * @param Owner 待转换的任务身份。
         * @return 对应的任务统计范围。
         */
        [[nodiscard]] static auto ToCounterScope(const Prism::Foundation::TaskTrafficOwner& Owner) noexcept
            -> CounterScope;

        /**
         * @brief 将待退休 owner 转换为统计范围。
         * @param Owner 待退休的动态身份。
         * @return 对应的动态统计范围。
         */
        [[nodiscard]] static auto ToCounterScope(const Prism::Foundation::TrafficRetirement& Owner) noexcept
            -> CounterScope;

        /**
         * @brief 按 typed owner 记录一次退休失败，不改写业务结果或 TrafficValue。
         * @param Owner 统计退休失败的会话、流或任务身份。
         */
        auto RecordRetirementFailure(const Prism::Foundation::TrafficRetirement& Owner) noexcept
            -> void;

        /**
         * @brief 判断一条报告是否属于本次退休 scope 与 worker。
         * @param Event 待检查的观察事件。
         * @param Scope 要退休的动态统计范围。
         * @param Worker 要退休的 worker 身份。
         * @return worker 和动态范围均匹配为 true，否则为 false。
         */
        [[nodiscard]] static auto MatchesCounterScope(const Prism::Foundation::TrafficEvent& Event,
            CounterScope Scope, Prism::WorkerId Worker) noexcept
            -> bool;

        /**
         * @brief 在控制 executor 消费有界队列，仅目标报告聚合失败会拒绝其退休。
         * @param Scope 要退休的动态统计范围。
         * @param Worker 要退休的 worker 身份。
         * @return 本次消费的目标报告无相关聚合失败时为 true；目标非识别延迟报告聚合失败时为 false。
         */
        [[nodiscard]] auto FlushForRetirement(CounterScope Scope, Prism::WorkerId Worker) noexcept
            -> bool;

        /**
         * @brief 控制 executor 上先完成目标范围 flush，再提交稀疏键退休。
         * @param Scope 待退休的动态统计范围。
         * @param Worker 待退休的 worker 身份。
         * @param Owner 按值接收的原始退休身份，用于记录失败。
         * @return 等待结束后成功表示已刷新并退休；入口封止或目标聚合失败时返回 Blocked。
         */
        auto RetireOnControl(CounterScope Scope, Prism::WorkerId Worker,
            Prism::Foundation::TrafficRetirement Owner)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 保存单个工作线程的流量事件队列及计数。 */
        struct alignas(64) WorkerQueue final
        {
            /** @brief 普通观察可同时占用的预约数。 */
            static constexpr std::size_t EventCapacity = 4096;
            /** @brief 终态观察可同时占用的预约数。 */
            static constexpr std::size_t TerminalCapacity = 1024;
            /** @brief 按两类预约共享的有界事件队列。 */
            boost::lockfree::queue<Prism::Foundation::TrafficEvent,
                boost::lockfree::capacity<EventCapacity + TerminalCapacity>>
                Events;
            /** @brief 普通观察已占用的预约数。 */
            std::atomic<std::size_t> EventOutstanding{0};
            /** @brief 终态观察已占用的预约数。 */
            std::atomic<std::size_t> TerminalOutstanding{0};
            /** @brief 此队列入口拒绝的观察数。 */
            std::atomic<std::uint64_t> Dropped{0};
            /** @brief 此队列入口拒绝的终态观察数。 */
            std::atomic<std::uint64_t> TerminalDropped{0};
            /** @brief 此队列出队后聚合失败的观察数。 */
            std::atomic<std::uint64_t> AggregationFailures{0};
        };

        /**
         * @brief 消费一条入队报告，记录原 worker 的聚合失败；消费计数由调用方发布。
         * @param[in,out] Queue 报告所属的 worker 队列。
         * @param Event 已出队的观察事件。
         * @return 聚合成功时为 true，否则为 false。
         */
        [[nodiscard]] auto AccumulateQueuedEvent(WorkerQueue& Queue,
            const Prism::Foundation::TrafficEvent& Event) noexcept
            -> bool;

        /**
         * @brief 将单个已出队观察分发到计数器或延迟聚合器。
         * @param Event 按值接收，补全身份后供累计量和历史共用。
         * @return 聚合成功时为 true，无法处理时为 false。
         */
        [[nodiscard]] auto Accumulate(Prism::Foundation::TrafficEvent Event) noexcept
            -> bool;

        /**
         * @brief 仅补全缺失的会话归属，保留事件携带的显式身份。
         * @param[in,out] Event 控制线程当前正在消费的观察。
         */
        auto ResolveOwner(Prism::Foundation::TrafficEvent& Event) const noexcept
            -> void;

        /** @brief 保存统计对象关联的协议、入口、传输和账户标识。 */
        struct ProtocolAssociation final
        {
            /** @brief 协议类型标识。 */
            std::uint64_t Type{0};
            /** @brief 配置内的协议实例标识。 */
            std::uint64_t Instance{0};
            /** @brief 入站入口标识。 */
            std::uint64_t Ingress{0};
            /** @brief 入口使用的传输类型。 */
            Prism::Foundation::TrafficTransport Transport{Prism::Foundation::TrafficTransport::Unknown};
            /** @brief 关联的账户标识。 */
            Prism::AccountId Account{};
        };

        /** @brief 本计数器所属进程。 */
        Prism::ProcessId Process_;
        /** @brief 创建计数器时的配置代次。 */
        Prism::GenerationId Generation_;
        /** @brief 配置代次的发布与保留状态。 */
        std::shared_ptr<GenPublish> Publication_;
        /** @brief 按代次聚合的识别延迟。 */
        Prism::Runtime::Detail::RecLatency RecognitionLatency_;
        /** @brief 在控制执行器接力回收的资源 owner。 */
        std::shared_ptr<Prism::Executor::ExecutorReaper> ControlReclaimer_;
        /** @brief 工作线程及额外分槽使用的观察队列。 */
        std::vector<std::unique_ptr<WorkerQueue>> Queues_;
        /** @brief 控制执行器拥有的稀疏流量计数器。 */
        Prism::Statistics::SparseCnt Counters_;
        /** @brief 按会话标识保存的协议与入口关联。 */
        std::unordered_map<std::uint64_t, ProtocolAssociation> SessionProtocols_;
        /** @brief 近期累计流量采样。 */
        Prism::Statistics::FlowHist History_;
        /** @brief 实际观测窗口的历史聚合器。 */
        Prism::Runtime::Detail::HistGather Analysis_;
        /** @brief 上次历史采样记录的累计丢弃数。 */
        std::uint64_t PreviousHistoryDrops_{0};
        /** @brief 上次历史采样记录的累计聚合失败数。 */
        std::uint64_t PreviousHistoryFailures_{0};
        /** @brief 入口是否已封止。 */
        alignas(64) std::atomic<bool> Sealed_{false};
        /** @brief 成功入队的观察总数。 */
        alignas(64) std::atomic<std::uint64_t> Accepted_{0};
        /** @brief 已从队列取出的观察总数。 */
        alignas(64) std::atomic<std::uint64_t> ConsumedObservations_{0};
        /** @brief 未能分配到有效工作线程队列的观察丢弃数。 */
        std::atomic<std::uint64_t> UnassignedDrops_{0};
        /** @brief 入队被拒的识别延迟观察数。 */
        std::atomic<std::uint64_t> RecognitionLatencyQueueDrops_{0};
        /** @brief 出队后无法聚合的识别延迟观察数。 */
        std::atomic<std::uint64_t> RecognitionLatencyAggregationFailures_{0};
        /** @brief 会话统计退休失败次数。 */
        std::atomic<std::uint64_t> SessionRetirementFailures_{0};
        /** @brief 流统计退休失败次数。 */
        std::atomic<std::uint64_t> StreamRetirementFailures_{0};
        /** @brief 任务统计退休失败次数。 */
        std::atomic<std::uint64_t> TaskRetirementFailures_{0};
    };

} // namespace Prism::Runtime
