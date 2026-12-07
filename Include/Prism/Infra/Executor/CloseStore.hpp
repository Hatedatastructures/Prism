/**
 * @file CloseStore.hpp
 * @brief 进程级失败关闭实物存储；所有槽位在接入前构造。
 */
#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <utility>

namespace Prism::Executor
{
    /** @brief 进程级关闭资源存储的前置声明。 */
    class CloseStore;

    /** @brief CloseStore 保留量或封止状态变化的同步、无等待通知。 */
    class ClosingProgressObserver
    {
    public:
        /** @brief 销毁关闭进度观察接口。 */
        virtual ~ClosingProgressObserver() = default;

        /**
         * @brief 接收关闭存储的进度变化。
         * @param Epoch 保留量或封止状态变化后的进度代次。
         */
        virtual auto OnProgress(std::uint64_t Epoch) noexcept
            -> void = 0;
    };

    /** @brief 原 executor 不可投递后的进程停止通知；接收者只能 weak 联系应用 owner。 */
    class ClosingFailureObserver
    {
    public:
        /** @brief 销毁关闭投递失败观察接口。 */
        virtual ~ClosingFailureObserver() = default;

        /** @brief 通知有关闭资源无法投递到原执行器。 */
        virtual auto OnDispatchUnavailable() noexcept
            -> void = 0;
    };

    /** @brief 预构造的关闭实物槽位；具体 owner 实现原 executor 回收，反向联系必须为 weak。 */
    class ClosingResource
    {
    public:
        /** @brief 销毁关闭资源接口。 */
        virtual ~ClosingResource() = default;

        /**
         * @brief 非阻塞预约或投递原执行器的回收请求。
         * @details 不得等待 I/O、future、锁或 Drain。
         */
        virtual auto RequestRetirement()
            -> void = 0;

        /**
         * @brief 查询此 owner 的退休条件是否已完成。
         * @return 已完成返回 true，否则返回 false；拥有载体时须等关闭及实际 I/O 退栈。
         * @note 此查询没有半关闭语义。
         */
        [[nodiscard]] virtual auto IsRetired() const noexcept
            -> bool = 0;

        /**
         * @brief 查询原执行器是否无法接收回收请求。
         * @return 无法投递时返回 true，否则返回 false。
         */
        [[nodiscard]] virtual auto IsDispatchUnavailable() const noexcept
            -> bool = 0;

        /**
         * @brief 查询内部依赖进展时是否允许重试此 owner。
         * @return 默认返回 true；不允许时只等待显式 Retry。
         */
        [[nodiscard]] virtual auto SupportsDependentRetry() const noexcept
            -> bool
        {
            return true;
        }

        /**
         * @brief 查询此资源是否只支撑其他关闭 owner 的退休。
         * @return 默认返回 false；返回 true 时不阻塞依赖方的退休判断。
         */
        [[nodiscard]] virtual auto IsRetirementSupport() const noexcept
            -> bool
        {
            return false;
        }

    private:
        friend class CloseStore;
        /** @brief 关闭存储链中的下一个资源。 */
        std::atomic<std::shared_ptr<ClosingResource>> Next_;
        /** @brief 资源是否已登记到关闭存储。 */
        std::atomic<bool> Registered_{false};
    };

    /**
     * @brief 只保存关闭资源的所有权，不建立任务队列；回收由资源的原执行器负责。
     * @details 不可投递的资源和上下文保留至可回收或进程终态。
     */
    class CloseStore final
    {
    public:
        /**
         * @brief 获取进程终态存储。
         * @return 进程范围内共享的存储 owner。
         * @note 不可投递实物不在线程外析构；进程结束时由操作系统接管。
         */
        [[nodiscard]] static auto ProcessStorage()
            -> std::shared_ptr<CloseStore>;

        /**
         * @brief 保留预构造的关闭资源，可在任意线程调用。
         * @param Resource 要保留的共享 owner；空指针被忽略，重复登记不增加槽位。
         * @note 登记不因容量限制丢弃实物。
         */
        auto Retain(std::shared_ptr<ClosingResource> Resource) noexcept
            -> void;

        /**
         * @brief 登记进程关闭观察者，存储只持有弱引用。
         * @param Observer 新观察者；空弱引用清除已有观察者。
         * @note 登记时不会补发已发生的不可投递通知。
         */
        auto Observe(std::weak_ptr<ClosingFailureObserver> Observer) noexcept
            -> void;

        /**
         * @brief 查询是否曾因资源不可投递而封止。
         * @return 已封止时返回 true，否则返回 false；上层负责据此停止新 admission。
         */
        [[nodiscard]] auto IsSealed() const noexcept
            -> bool
        {
            return Sealed_.load();
        }

        /**
         * @brief 请求已有资源在原执行器回收。
         * @note 并发遍历时请求可由另一遍历处理；本方法不等待 I/O 排空或启动新调度器。
         */
        auto Retry()
            -> void;

        /** @brief 仅唤醒允许环境性重试的依赖 owner；持久失败保留到显式 Retry。 */
        auto RetryDependents()
            -> void;

        /**
         * @brief 请求移除已退休的资源槽位。
         * @note 资源 owner 负责原执行器上的关闭和排空；并发遍历时收集可由另一遍历完成。
         */
        auto Collect() noexcept
            -> void;

        /**
         * @brief 查询除指定 owner 外是否仍有未退休资源。
         * @param Excluded 不计入查询的资源；空指针表示不指定排除项。
         * @return 存在未退休资源或并发修改使快照不稳定时返回 true，否则返回 false。
         * @details 仅用于支撑退休的资源不计入。
         */
        [[nodiscard]] auto HasPendingExcept(const ClosingResource* Excluded) const noexcept
            -> bool;

        /**
         * @brief 查询尚未收集的关闭资源槽位数。
         * @return 保留槽位数；可包含已退休等待收集的槽，不漏算仍保留的资源。
         */
        [[nodiscard]] auto Pending() const noexcept
            -> std::size_t
        {
            return Retained_.load();
        }

        /**
         * @brief 查询保留量或封止状态变化的进度代次。
         * @return 最近发布的单调进度代次。
         */
        [[nodiscard]] auto ProgressEpoch() const noexcept
            -> std::uint64_t
        {
            return ProgressEpoch_.load(std::memory_order_acquire);
        }

        /**
         * @brief 登记进度观察者，存储只持有弱引用。
         * @param Observer 新观察者；空弱引用清除已有观察者。
         * @note 登记时若观察者仍存活，同步通知当前进度。
         */
        auto ObserveProgress(std::weak_ptr<ClosingProgressObserver> Observer) noexcept
            -> void;

    private:
        /** @brief 待处理的依赖性重试工作位。 */
        static constexpr unsigned RetryDependentWork{1U};
        /** @brief 待处理的全量重试工作位。 */
        static constexpr unsigned RetryAllWork{2U};
        /** @brief 待处理的退休资源收集工作位。 */
        static constexpr unsigned CollectWork{4U};
        /** @brief 所有待处理工作位的掩码。 */
        static constexpr std::uint64_t WorkMask{RetryDependentWork | RetryAllWork | CollectWork};
        /** @brief 当前已有调用者遍历资源链的标记位。 */
        static constexpr std::uint64_t Traversing{8U};
        /** @brief 推进进度代次并同步通知仍存活的观察者。 */
        auto AdvanceProgress() noexcept
            -> void;

        /**
         * @brief 登记重试与收集工作，并尝试由当前调用者处理。
         * @param IncludeDeferred 是否包含不支持依赖性重试的资源。
         * @note 当前遍历遇到的首个异常会向调用方传播。
         */
        auto RetryResources(bool IncludeDeferred)
            -> void;

        /**
         * @brief 尝试领取并处理待执行的遍历工作。
         * @return 本次遍历遇到的首个异常；无异常或由其他调用者处理时为空。
         */
        [[nodiscard]] auto DrainPending() noexcept
            -> std::exception_ptr;

        /**
         * @brief 向符合条件且尚未退休的资源请求回收。
         * @param IncludeDeferred 是否包含不支持依赖性重试的资源。
         * @return 首个请求异常；没有异常时为空。
         */
        [[nodiscard]] auto VisitResources(bool IncludeDeferred) noexcept
            -> std::exception_ptr;

        /** @brief 从资源链收集已报告退休的节点并更新进度。 */
        auto CollectResources() noexcept
            -> void;
        /** @brief 遍历占用标记及尚待执行的工作位。 */
        std::atomic<std::uint64_t> TraversalState_{0};
        /** @brief 双计数记录并发链修改的开始与结束，保护只读遍历不漏报。 */
        std::atomic<std::uint64_t> MutationStarted_{0};
        /** @brief 已完成的链修改次数。 */
        std::atomic<std::uint64_t> MutationFinished_{0};
        /** @brief 最近一次保留量或封止状态变化的进度代次。 */
        std::atomic<std::uint64_t> ProgressEpoch_{0};
        /** @brief 仍由存储链保留的资源槽位数。 */
        std::atomic<std::size_t> Retained_{0};
        /** @brief 关闭资源链表头。 */
        std::atomic<std::shared_ptr<ClosingResource>> Head_;
        /** @brief 原执行器不可投递时的弱观察者。 */
        std::atomic<std::weak_ptr<ClosingFailureObserver>> Observer_;
        /** @brief 保留量或封止状态变化的弱观察者。 */
        std::atomic<std::weak_ptr<ClosingProgressObserver>> ProgressObserver_;
        /** @brief 是否曾发现无法投递的关闭资源。 */
        std::atomic<bool> Sealed_{false};
    };
} // namespace Prism::Executor
