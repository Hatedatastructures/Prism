/**
 * @file RegistryState.hpp
 * @brief TaskRegistry 的状态模型、ID reservation 和统计快照 owner。
 */

#pragma once

#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Lifecycle/CancelTree.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Infra/Lifecycle/Task/State.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/strand.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <utility>

namespace Prism::Lifecycle
{

    /** @brief 按项读取的任务预约和累计事件统计。 */
    struct TaskStats final
    {
        /** @brief 当前持有的活动预约数。 */
        std::size_t Active{0};
        /** @brief 已记录的启动事件数。 */
        std::size_t Started{0};
        /** @brief 已记录的完成事件总数。 */
        std::size_t Completed{0};
        /** @brief 完成事件中归类为取消的次数。 */
        std::size_t Cancelled{0};
        /** @brief 完成事件中归类为失败的次数。 */
        std::size_t Failed{0};
        /** @brief 完成事件中归类为隔离的次数。 */
        std::size_t Quarantined{0};
        /** @brief 本 scope 或后代是否已报告排空阻断。 */
        bool DrainBlocked{false};
    };

    namespace Detail
    {

        struct TaskRegistryState;

        /** @brief 同一根 scope 的后代共享有限活动槽，避免每会话重复分配历史容量。 */
        struct TaskSlotPool final
        {
            /** @brief 共享池最多提供的任务槽数。 */
            static constexpr std::size_t Capacity = 16384;
            /** @brief 每段包含的任务槽数。 */
            static constexpr std::size_t SegmentSize = 64;
            /** @brief 共享池可发布的段数。 */
            static constexpr std::size_t SegmentCount = Capacity / SegmentSize;
            static_assert(SegmentSize == sizeof(std::uint64_t) * 8U);

            /** @brief 保存一个预约的归属、活动任务和隔离入口。 */
            struct Slot final
            {
                /** @brief 是否已有预约占用该槽。 */
                std::atomic<bool> Used{false};
                /** @brief 借用的所属 scope；预约释放前保持有效。 */
                std::atomic<TaskRegistryState*> Scope{nullptr};
                /** @brief 已发布的任务状态；发布前可为空。 */
                std::shared_ptr<TaskState> Task;
                /** @brief 槽隔离时可调用的回调。 */
                std::function<void()> Quarantine;
            };

            /** @brief 保存一段任务槽及其空闲位图和槽位状态锁。 */
            struct Segment final
            {
                /** @brief 1 表示可预约；清除旧 slot 后才归还对应位。 */
                std::atomic<std::uint64_t> Available{~std::uint64_t{0}};
                /** @brief 保护本段槽位内 Task 与 Quarantine 并发读写的互斥锁。 */
                mutable std::mutex Mutex;
                /** @brief 由本段持有的任务槽。 */
                std::array<Slot, SegmentSize> Slots;
            };

            /** @brief 释放已发布的段。 */
            ~TaskSlotPool();
            /**
             * @brief 获取或创建指定槽段。
             * @param Index 段索引，须小于 SegmentCount。
             * @return 槽段的借用指针；分配失败且无并发发布结果时为空。
             * @note 返回的段随共享池存活。
             */
            [[nodiscard]] auto EnsureSegment(std::size_t Index) noexcept
                -> Segment*;

            /** @brief 已发布的段随共享池保活，避免并发预约和查询时出现悬空槽。 */
            std::array<std::atomic<Segment*>, SegmentCount> Segments{};
        };

        /** @brief 保存任务 scope 的准入、取消、预约和退休状态。 */
        struct TaskRegistryState final : Prism::Executor::ClosingResource,
                                         std::enable_shared_from_this<TaskRegistryState>
        {
            /** @brief 分别累计各后代 scope 的活动预约和事件。 */
            struct DescendantStats final
            {
                /** @brief 后代当前持有的活动预约数。 */
                std::atomic<std::size_t> Active{0};
                /** @brief 后代已记录的启动事件数。 */
                std::atomic<std::size_t> Started{0};
                /** @brief 后代已记录的完成事件数。 */
                std::atomic<std::size_t> Completed{0};
                /** @brief 后代完成事件中归类为取消的次数。 */
                std::atomic<std::size_t> Cancelled{0};
                /** @brief 后代完成事件中归类为失败的次数。 */
                std::atomic<std::size_t> Failed{0};
                /** @brief 后代完成事件中归类为隔离的次数。 */
                std::atomic<std::size_t> Quarantined{0};
                /** @brief 后代是否已报告排空阻断。 */
                std::atomic<bool> DrainBlocked{false};
            };

            /**
             * @brief 创建根任务 scope。
             * @param ExecutorValue 任务使用的基础执行器。
             * @param Failure 可选的失败观察回调。
             */
            TaskRegistryState(boost::asio::any_io_executor ExecutorValue,
                std::function<void(const TaskIdentity&, Prism::Fault::Failure)> Failure);

            /**
             * @brief 创建共享父执行域和槽池的子 scope。
             * @param ExecutorValue 基础执行器。
             * @param Failure 可选的失败观察回调。
             * @param ParentState 非空的父 scope owner。
             */
            TaskRegistryState(boost::asio::any_io_executor ExecutorValue,
                std::function<void(const TaskIdentity&, Prism::Fault::Failure)> Failure,
                std::shared_ptr<TaskRegistryState> ParentState);

            /** @brief 可用时保活执行器 context；先于 service 使用者声明，最后释放。 */
            std::shared_ptr<Prism::Executor::IoContextOwner> ContextPin;
            /** @brief scope 使用的基础执行器。 */
            boost::asio::any_io_executor Executor;
            /** @brief 任务命令使用的串行执行器，子 scope 与父 scope 共用。 */
            boost::asio::any_io_executor CommandExecutor;
            /** @brief 向命令执行域投递动作的共享 owner。 */
            std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer;
            /** @brief 持有的父 scope；根 scope 为空。 */
            std::shared_ptr<TaskRegistryState> Parent;
            /** @brief 本 scope 的取消域 owner。 */
            std::shared_ptr<CancelTree> Domain;
            /** @brief 冷绑定的唯一数值统计 sink；子 scope 继承强引用至最终退休。 */
            std::shared_ptr<Prism::Foundation::FlowSink> Traffic;
            /** @brief 退役 scope 只在析构时保留实物/context；恢复投递由显式 storage Retry 发起。 */
            auto RetainClosing() noexcept
                -> void;
            /** @brief 保留未投递的退役请求；executor 恢复后允许显式 Retry 重投。 */
            auto RetainUnavailableRetirement() noexcept
                -> void;
            /** @brief 封止准入并请求投递 scope 退休命令。 */
            auto RequestRetirement()
                -> void override;
            /**
             * @brief 查询本 scope 的退休条件。
             * @return 无待处理退休、无阻断且本 scope 和后代的预约均为零时为 true，否则为 false。
             */
            [[nodiscard]] auto IsRetired() const noexcept
                -> bool override;
            /**
             * @brief 查询退休命令是否无法投递。
             * @return scope 已阻断或投递器不可用时为 true，否则为 false。
             */
            [[nodiscard]] auto IsDispatchUnavailable() const noexcept
                -> bool override;
            /** @brief 只计数本 scope 预约的排空屏障。 */
            DrainFence Barrier;
            /** @brief 保留未完成关闭对象的存储。 */
            std::shared_ptr<Prism::Executor::CloseStore> ClosingStorage;
            /** @brief scope 是否已交给关闭存储保留。 */
            std::atomic<bool> ClosingRetained{false};
            /** @brief 原 executor 退休命令尚未完成时为 true；失败事实由 Blocked 单独保留。 */
            std::atomic<bool> RetirementPending{false};
            /** @brief 尚未交付、等待 CloseStore 在 executor 恢复后重试的退休请求。 */
            std::atomic<bool> RetirementUnavailable{false};
            /** @brief 与后代 scope 共享的任务槽池。 */
            std::shared_ptr<TaskSlotPool> Pool;
            /** @brief 不包含本 scope 的后代统计。 */
            DescendantStats Descendants;

            /** @brief 本 scope 已记录的启动事件数。 */
            std::atomic<std::size_t> Started{0};
            /** @brief 本 scope 已记录的完成事件数。 */
            std::atomic<std::size_t> Completed{0};
            /** @brief 本 scope 完成事件中归类为取消的次数。 */
            std::atomic<std::size_t> Cancelled{0};
            /** @brief 本 scope 完成事件中归类为失败的次数。 */
            std::atomic<std::size_t> Failed{0};
            /** @brief 本 scope 完成事件中归类为隔离的次数。 */
            std::atomic<std::size_t> Quarantined{0};
            /** @brief 是否仍接纳新任务。 */
            std::atomic<bool> Accepting{true};
            /** @brief 是否已记录本 scope 的取消请求。 */
            std::atomic<bool> CancelRequested{false};
            /** @brief 是否已开始 scope 的退休处理。 */
            std::atomic<bool> TearingDown{false};
            /** @brief 是否已开始隔离本 scope 的任务槽。 */
            std::atomic<bool> CommandCancelled{false};
            /** @brief 本 scope 是否已阻断准入和排空。 */
            std::atomic<bool> Blocked{false};
            /** @brief 本 scope 可选的失败终态观察回调。 */
            std::function<void(const TaskIdentity&, Prism::Fault::Failure)> OnFailure;
        };

        /** @brief 选择需要更新的后代统计项。 */
        enum class AggregateMetric : std::uint8_t
        {
            /** @brief 后代活动预约数。 */
            Active,
            /** @brief 后代启动事件数。 */
            Started,
            /** @brief 后代完成事件数。 */
            Completed,
            /** @brief 后代取消事件数。 */
            Cancelled,
            /** @brief 后代失败事件数。 */
            Failed,
            /** @brief 后代隔离事件数。 */
            Quarantined,
        };

        /**
         * @brief 选择 scope 的一个后代计数器。
         * @param StateValue 拥有计数器的 scope。
         * @param Metric 要选择的统计项。
         * @return 计数器的引用，在 StateValue 存活期间有效。
         * @note 无效枚举值会终止进程。
         */
        auto AggregateCounter(TaskRegistryState& StateValue, const AggregateMetric Metric) noexcept
            -> std::atomic<std::size_t>&;

        /**
         * @brief 更新来源 scope 的各级祖先统计。
         * @param StateValue 来源 scope；为空时不处理。
         * @param Metric 要更新的统计项。
         * @param Increment 为 true 时加一，否则减一。
         */
        auto AddAggregate(const std::shared_ptr<TaskRegistryState>& StateValue, const AggregateMetric Metric,
            const bool Increment) noexcept
            -> void;

        /**
         * @brief 标记来源 scope 的各级祖先存在后代排空阻断。
         * @param StateValue 来源 scope；为空时不处理。
         */
        auto MarkAggregateBlocked(const std::shared_ptr<TaskRegistryState>& StateValue) noexcept
            -> void;

        /**
         * @brief 归还本 scope 的一次预约并更新祖先活动计数。
         * @param StateValue 持有预约的 scope。
         */
        auto LeaveTrackedTask(const std::shared_ptr<TaskRegistryState>& StateValue) noexcept
            -> void;

        /**
         * @brief 记录本 scope 的一次启动并更新祖先统计。
         * @param StateValue 所属 scope。
         */
        auto RecordStarted(const std::shared_ptr<TaskRegistryState>& StateValue) noexcept
            -> void;

        /**
         * @brief 记录一次完成并按结果更新本 scope 和祖先统计。
         * @param StateValue 所属 scope。
         * @param Outcome 用于选择分类计数的逻辑结果。
         */
        auto RecordCompleted(const std::shared_ptr<TaskRegistryState>& StateValue,
            const TaskOutcome Outcome) noexcept
            -> void;

        /**
         * @brief 将本 scope 和后代的统计累加到结果。
         * @param[in,out] Result 接收累计值的统计。
         * @param StateValue 来源 scope；为空时不处理。
         */
        auto AddTaskStats(TaskStats& Result, const std::shared_ptr<TaskRegistryState>& StateValue) noexcept
            -> void;

        /**
         * @brief 请求隔离本 scope 的活动槽；没有隔离回调时请求任务取消。
         * @param StateValue 要处理的 scope。
         */
        auto QuarantineTaskSlots(const std::shared_ptr<TaskRegistryState>& StateValue) noexcept
            -> void;

        /** @brief registry 退休命令在原 executor 被隔离时仍逐 slot 收口，不静默丢弃。 */
        struct TaskRegistryRetirementCommand final
        {
            /** @brief 保持待退休 scope 存活。 */
            std::shared_ptr<TaskRegistryState> State;

            /**
             * @brief 按值接管待退休 scope。
             * @param Value 非空的 scope owner。
             */
            explicit TaskRegistryRetirementCommand(std::shared_ptr<TaskRegistryState> Value)
                : State(std::move(Value))
            {
            }

            /** @brief 隔离活动槽并完成本轮退休命令。 */
            auto operator()() noexcept
                -> void;
            /** @brief 命令被隔离时阻断 scope 并处理活动槽。 */
            auto OnQuarantine() noexcept
                -> void;
        };

    } // namespace Detail

} // namespace Prism::Lifecycle
