/** @file State.hpp @brief 任务身份、值结果与稳定观察句柄。 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Lifecycle/CancelTree.hpp>
#include <Prism/Infra/Lifecycle/RetirementAck.hpp>
#include <Prism/Infra/Support/EntityId.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <utility>

namespace Prism::Lifecycle
{
    /** @brief 任务身份值；TaskState 在构造时保存其副本。 */
    struct TaskIdentity final
    {
        /** @brief 本任务的标识。 */
        Prism::TaskId TaskId{};
        /** @brief 所属会话标识。 */
        Prism::SessionId SessionId{};
        /** @brief 所属流标识。 */
        Prism::StreamId StreamId{};
        /** @brief 所属 worker 标识。 */
        Prism::WorkerId WorkerId{};
        /** @brief 所属配置代次标识。 */
        Prism::GenerationId Generation{};
        /** @brief 父任务标识。 */
        Prism::TaskId ParentTaskId{};

        /**
         * @brief 比较完整任务身份。
         * @param 1 左侧身份。
         * @param 2 右侧身份。
         * @return 全部字段相等时返回 true，否则返回 false。
         */
        friend auto operator==(const TaskIdentity&, const TaskIdentity&) noexcept -> bool = default;
    };

    /** @brief 提交上下文不接受调用者指定任务 ID；所有字段按值转移。 */
    struct TaskContext final
    {
        /** @brief 所属会话标识。 */
        Prism::SessionId SessionId{};
        /** @brief 所属流标识。 */
        Prism::StreamId StreamId{};
        /** @brief 所属 worker 标识。 */
        Prism::WorkerId WorkerId{};
        /** @brief 所属配置代次标识。 */
        Prism::GenerationId Generation{};
        /** @brief 父任务标识。 */
        Prism::TaskId ParentTaskId{};
    };

    /**
     * @brief 从父任务身份构造子任务上下文。
     * @param Parent 父任务身份。
     * @return 复制父级范围并以父任务 ID 作为父标识的上下文。
     */
    [[nodiscard]] inline auto FromParent(const TaskIdentity& Parent) noexcept
        -> TaskContext
    {
        return {Parent.SessionId, Parent.StreamId, Parent.WorkerId, Parent.Generation, Parent.TaskId};
    }

    /** @brief 在任务真正交付到原 executor 后发布分配出的身份。 */
    class TaskIdentityObserver
    {
    public:
        /** @brief 销毁身份观察者。 */
        virtual ~TaskIdentityObserver() = default;
        /**
         * @brief 通知已接纳任务的身份。
         * @param Identity 同步通知期间借用的任务身份。
         */
        virtual auto PublishIdentity(const TaskIdentity& Identity)
            -> void = 0;
    };

    /** @brief 请求任务取消的回调；注册表路径最多调用一次。 */
    using TaskCancelFn = std::function<void()>;

    /** @brief 提交任务时提供的上下文和回调。 */
    struct TaskRequest final
    {
        /** @brief 新任务的父级范围。 */
        TaskContext Context{};
        /** @brief 接纳后持有的取消回调；任务退休时释放，不代替资源关闭。 */
        TaskCancelFn Cancel;
        /** @brief 为 true 时跳过 TryStart 内的取消检查；runner 仍会检查取消。 */
        bool StartOnSubmit{false};
        /** @brief 接收已接纳任务身份的观察者。 */
        std::shared_ptr<TaskIdentityObserver> IdentityObserver;
    };

    /** @brief 任务逻辑结果的类别。 */
    enum class TaskOutcome
    {
        /** @brief 尚未发布逻辑终态。 */
        Pending,
        /** @brief 任务成功完成。 */
        Succeeded,
        /** @brief 任务以取消结束。 */
        Cancelled,
        /** @brief 任务以错误结束。 */
        Failed,
        /** @brief 任务已发布隔离终态。 */
        Quarantined,
    };

    /** @brief 任务逻辑结果及其错误。 */
    struct TaskResult final
    {
        /** @brief 当前逻辑结果类别。 */
        TaskOutcome Outcome{TaskOutcome::Pending};
        /** @brief 已发布的失败值。 */
        Prism::Fault::Failure Failure{};
    };

    /**
     * @brief 对活动任务状态的按值观察；不延长 TaskSubmission 或用户协程寿命。
     * @note 各项分别读取，可能反映不同时间点的状态。
     */
    struct TaskObservation final
    {
        /** @brief 观察的任务身份。 */
        TaskIdentity Identity{};
        /** @brief 观察到的逻辑结果。 */
        TaskResult Result{};
        /** @brief 记录的开始时间，Unix 毫秒；未记录时为零。 */
        std::uint64_t StartedAt{0};
        /** @brief 记录的结束时间，Unix 毫秒；未记录时为零。 */
        std::uint64_t CompletedAt{0};
        /** @brief 是否已记录任务启动。 */
        bool Started{false};
        /** @brief 是否已记录取消请求。 */
        bool CancelRequested{false};
        /** @brief 任务清理或取消交付是否阻断。 */
        bool DrainBlocked{false};
        /** @brief 清理阻断的错误；未阻断时为成功值。 */
        Prism::Fault::Failure DrainFailure{};
        /** @brief 当前是否有可用且尚未请求的取消回调。 */
        bool Cancellable{false};
    };

    /** @brief 任务的单调 phase；终态只能由一个原子 CAS 获胜者发布。 */
    enum class TaskPhase : std::uint8_t
    {
        /** @brief 等待启动或发布终态。 */
        Pending,
        /** @brief 已取得启动资格。 */
        Started,
        /** @brief 正在发布唯一终态。 */
        Completing,
        /** @brief 已发布完成结果。 */
        Completed,
        /** @brief 已发布隔离终态。 */
        Quarantined,
    };

    /**
     * @brief 单一任务的状态与取消回调 owner。
     * @details 逻辑终态不代表异步清理已经完成。
     * @note 取消请求可跨线程发起；注册表路径在取消域执行器上运行回调，不负责最终资源关闭。
     */
    class TaskState final : public CancellationObserver, public std::enable_shared_from_this<TaskState>
    {
        /**
         * @brief 读取当前系统时钟。
         * @return Unix 毫秒时间；时钟不晚于纪元时返回零。
         */
        [[nodiscard]] static auto CurrentTimestamp() noexcept
            -> std::uint64_t;
        /**
         * @brief 尝试取得终态发布权。
         * @return 从 Pending 或 Started 转入 Completing 时为 true，否则为 false。
         */
        [[nodiscard]] auto BeginCompletion() noexcept
            -> bool;
        /**
         * @brief 判断取消是否阻止任务取得启动资格。
         * @return 未跳过检查且取消域已请求取消时为 true，否则为 false。
         */
        [[nodiscard]] auto CancellationPreventsStart() const noexcept
            -> bool;

    public:
        /** @brief 创建任务状态所需的身份、取消域和回执。 */
        struct Options final
        {
            /** @brief 任务身份；通过 registry 提交时由 registry 分配。 */
            TaskIdentity Identity;
            /** @brief 可空的取消域 owner，不拥有任务或资源。 */
            std::shared_ptr<CancelTree> Domain;
            /** @brief 按值接管的取消 hook，不代替最终关闭。 */
            TaskCancelFn Cancel;
            /** @brief 为 true 时跳过 TryStart 内的取消检查。 */
            bool StartOnSubmit{false};
            /** @brief 接纳投递后通知的身份观察者。 */
            std::shared_ptr<TaskIdentityObserver> IdentityObserver;
            /** @brief 可空的退休回执 owner。 */
            std::shared_ptr<RetirementAck> Retirement;
        };

        /**
         * @brief 按值接管任务状态选项。
         * @param Value 身份、取消回调、取消域与可选回执。
         * @note 注册表路径中的 task/coroutine 与 drain reservation 归 TaskSubmission。
         */
        explicit TaskState(Options Value);

        /**
         * @brief 获取发布后不变的任务身份。
         * @return 任务身份副本，不借出资源或触发取消。
         */
        [[nodiscard]] auto Identity() const noexcept
            -> TaskIdentity
        {
            return Identity_;
        }

        /**
         * @brief 读取提交门控策略。
         * @return 跳过 TryStart 内的取消检查时为 true，否则为 false。
         */
        [[nodiscard]] auto StartOnSubmit() const noexcept
            -> bool
        {
            return StartOnSubmit_;
        }

        /** @brief 在绑定 executor 的已接纳命令中发布一次身份；未交付的拒绝路径绝不发布。 */
        auto PublishAcceptedIdentity()
            -> void;

        /**
         * @brief 原 executor 取得执行权；CAS 后再次检查取消，避免启动竞态。
         * @return 仅从 Pending 成功转为 Started 时为 true；已完成、取消或竞争失败为 false。
         * @note 不表示 coroutine 已退栈或资源已关闭。
         */
        [[nodiscard]] auto TryStart()
            -> bool;

        /**
         * @brief 任意线程记录取消并请求在原 executor 执行 hook。
         * @return 有 Domain 且首次发起请求时为 true，即使投递失败也为 true；已完成、已请求或无 Domain 时为 false。
         *         投递失败须通过 IsCancelDispatchFailed 观察。
         * @note 只请求取消，不执行 half-close/drain/最终关闭；资源仍归实际 owning task/resource owner。
         *       无 Domain 时返回 false，但可能已经记录取消请求。
         */
        [[nodiscard]] auto RequestCancel()
            -> bool;

        /** @brief 取消域通知到达时执行一次 hook；异常被转为可观察 dispatch failure。 */
        auto OnCancellation()
            -> void override;

        /**
         * @brief 原 executor 发布成功、取消或失败；重复发布不会覆盖第一终态。
         * @param Failure 本次运行的正式首因；默认值表示成功。
         * @return 本次赢得单一终态发布为 true；已有 Completing/终态时为 false。
         * @note 取消已记录且输入 Failure 成功时会发布 Canceled；只发布逻辑结果，不等待 completion
         *       handler 退栈或关闭资源。
         */
        [[nodiscard]] auto Complete(Prism::Fault::Failure Failure = {}) noexcept
            -> bool;

        /**
         * @brief 发布隔离终态，不调用完成回调。
         * @return 首次成功发布 Quarantined 为 true；状态已进入 Completing/终态时为 false。
         * @note 不代表资源已经关闭；注册表路径由 TaskSubmission owner 继续清理。
         */
        [[nodiscard]] auto Quarantine() noexcept
            -> bool;

        /**
         * @brief 查询是否已记录启动。
         * @return 已记录时为 true，否则为 false；不表示协程已进入或资源已退休。
         */
        [[nodiscard]] auto IsStarted() const noexcept
            -> bool
        {
            return Started_.load(std::memory_order_acquire);
        }

        /**
         * @brief 查询是否已发布观察层终态。
         * @return Completed 或 Quarantined 时为 true，否则为 false；slot 退休仍由 submission 完成。
         */
        [[nodiscard]] auto IsCompleted() const noexcept
            -> bool
        {
            const auto Phase = Phase_.load(std::memory_order_acquire);
            return Phase == TaskPhase::Completed || Phase == TaskPhase::Quarantined;
        }

        /**
         * @brief 查询是否已记录取消请求。
         * @return 已记录时为 true，否则为 false；不表示 hook 已运行或资源已关闭。
         */
        [[nodiscard]] auto IsCancelRequested() const noexcept
            -> bool
        {
            return CancelRequested_.load();
        }

        /**
         * @brief 查询取消命令或取消域的投递是否失败。
         * @return 失败或取消域已阻断时为 true，否则为 false；失败时不能提前释放 reservation。
         */
        [[nodiscard]] auto IsCancelDispatchFailed() const noexcept
            -> bool
        {
            const auto Value = Domain_.load();
            return CancelDispatchFailed_.load() || (Value && Value->IsDispatchBlocked());
        }

        /**
         * @brief 读取逻辑结果类别。
         * @return 当前 Outcome；终态不代替真实 retirement。
         */
        [[nodiscard]] auto Outcome() const noexcept
            -> TaskOutcome
        {
            return Outcome_.load(std::memory_order_acquire);
        }

        /**
         * @brief 读取任务逻辑结果。
         * @return Pending 时返回默认结果；终态时返回唯一 Outcome 与 Failure。
         */
        [[nodiscard]] auto Result() const noexcept
            -> TaskResult
        {
            if (!IsCompleted())
                return {};
            return {Outcome(), Failure_};
        }

        /**
         * @brief 观察任务终态与取消事实。
         * @return 按值读取的观察结果，不包含内部状态或活动槽引用。
         */
        [[nodiscard]] auto Observation() const noexcept
            -> TaskObservation;

        /**
         * @brief 保留真实 cleanup 失败，并发布任务仍不能退休的观察状态。
         * @param Failure 首个 cleanup/dispatch Failure；Success 会规范化为 Blocked。
         * @note 不覆盖 TaskOutcome，也不释放 TaskSubmission reservation 或资源 owner。
         */
        auto MarkDrainBlocked(Prism::Fault::Failure Failure) noexcept
            -> void;

        /**
         * @brief 获取任务提交方使用的退休回执。
         * @return 回执共享 owner；未提供回执时为空。
         */
        [[nodiscard]] auto Retirement() const noexcept
            -> std::shared_ptr<RetirementAck>
        {
            return Retirement_;
        }

        /**
         * @brief 查询终态发布次数。
         * @return 已记录的次数，最多为一；计数可能先于终态可见。
         */
        [[nodiscard]] auto CompletionCount() const noexcept
            -> std::size_t
        {
            return CompletionCount_.load(std::memory_order_acquire);
        }

        /**
         * @brief 获取取消域的共享 owner。
         * @return 取消域，可为空；不延长任务 slot 或取得资源关闭权。
         */
        [[nodiscard]] auto Domain() const noexcept
            -> std::shared_ptr<CancelTree>
        {
            return Domain_.load();
        }

        /**
         * @brief 借用取消域的 cancellation slot。
         * @return 取消域存在时返回其 slot，否则返回空 slot。
         * @note slot 不保活取消域；使用期间调用方须保证该域有效。
         */
        [[nodiscard]] auto CancellationSlot() noexcept
            -> Net::cancellation_slot
        {
            if (const auto Value = Domain_.load())
                return Value->Slot();
            return {};
        }

        /**
         * @brief 未启动输入在原 executor 退休前执行一次取消 hook。
         * @return hook 完成时成功；hook 失败返回 IoError，dispatch 失败或 hook 尚未完成返回 Blocked。
         * @note 不执行实际资源关闭；失败时调用者必须保留 TaskSubmission 与资源 owner。
         */
        [[nodiscard]] auto CancelBeforeRetirement()
            -> std::expected<void, Prism::Fault::Failure>;

        /**
         * @brief 清除本状态持有的取消闭包、取消域和身份观察者。
         * @details 不等待资源关闭或排空。
         */
        auto Retire() noexcept
            -> void;

    private:
        friend class TaskRegistry;

        /**
         * @brief 在 cleanup owner 接管状态后安装取消回调和身份观察者。
         * @param Request 按值接收的请求；只移入其回调与身份观察者。
         */
        auto Install(TaskRequest Request) noexcept
            -> void;

        /**
         * @brief 最多调用一次取消 hook，并记录抛出的异常。
         * @return 已观察到 hook 失败时为 false，否则为 true。
         * @note 重复调用不等待首次 hook 执行结束。
         */
        auto InvokeCancel() noexcept
            -> bool;

        /** @brief 发布后不变的任务身份。 */
        TaskIdentity Identity_;
        /** @brief 当前持有的取消域；退休时清空。 */
        std::atomic<std::shared_ptr<CancelTree>> Domain_;
        /** @brief 安装的取消回调；退休时清空。 */
        TaskCancelFn Cancel_;
        /** @brief 是否跳过 TryStart 内的取消检查。 */
        bool StartOnSubmit_;
        /** @brief 等待身份通知或退休时释放的观察者。 */
        std::shared_ptr<TaskIdentityObserver> IdentityObserver_;
        /** @brief 可供句柄等待的退休回执。 */
        std::shared_ptr<RetirementAck> Retirement_;
        /** @brief 是否已记录清理阻断。 */
        std::atomic<bool> DrainBlocked_{false};
        /** @brief 首个成功保存的清理阻断原因。 */
        std::atomic<std::shared_ptr<const Prism::Fault::Failure>> DrainFailure_;
        /** @brief 任务启动和逻辑终态发布阶段。 */
        std::atomic<TaskPhase> Phase_{TaskPhase::Pending};
        /** @brief 是否已记录启动。 */
        std::atomic<bool> Started_{false};
        /** @brief 是否已记录取消请求。 */
        std::atomic<bool> CancelRequested_{false};
        /** @brief 是否已取得调用取消 hook 的资格。 */
        std::atomic<bool> CancelInvoked_{false};
        /** @brief 是否安装了可用的取消 hook。 */
        std::atomic<bool> Cancellable_{false};
        /** @brief 首次取消 hook 调用是否已结束。 */
        std::atomic<bool> CancelFinished_{false};
        /** @brief 取消 hook 是否抛出异常。 */
        std::atomic<bool> CancelHookFailed_{false};
        /** @brief 取消投递或 hook 是否失败。 */
        std::atomic<bool> CancelDispatchFailed_{false};
        /** @brief 逻辑终态发布后置位的标志。 */
        std::atomic<bool> Completed_{false};
        /** @brief 记录的启动时间，单位为 Unix 毫秒。 */
        std::atomic<std::uint64_t> StartedAt_{0};
        /** @brief 记录的逻辑终态时间，单位为 Unix 毫秒。 */
        std::atomic<std::uint64_t> CompletedAt_{0};
        /** @brief 已发布的逻辑终态次数。 */
        std::atomic<std::size_t> CompletionCount_{0};
        /** @brief 已发布的逻辑结果类别。 */
        std::atomic<TaskOutcome> Outcome_{TaskOutcome::Pending};
        /** @brief 逻辑终态发布时保存的失败值。 */
        Prism::Fault::Failure Failure_{};
    };

    /**
     * @brief 持有稳定的任务观察状态。
     * @details 释放句柄不取消任务或占用已退休的槽。
     */
    class TaskHandle final
    {
    public:
        /**
         * @brief 获取不可变的任务身份。
         * @return 身份副本，不借用 executor 或延长任务 slot。
         */
        [[nodiscard]] auto Identity() const noexcept
            -> TaskIdentity
        {
            return State_->Identity();
        }

        /**
         * @brief 请求在任务执行器上运行取消回调。
         * @return 有取消域且首次请求时为 true；已完成、已请求或无取消域时为 false。
         * @details 返回 true 不保证投递成功或任务已退休。
         * @note 无取消域时返回 false，但可能已经记录取消请求。
         */
        [[nodiscard]] auto RequestCancel() const
            -> bool
        {
            return State_->RequestCancel();
        }

        /**
         * @brief 查询任务是否已发布逻辑终态。
         * @return 已发布时为 true，否则为 false；不代表异步清理或资源关闭已完成。
         */
        [[nodiscard]] auto IsCompleted() const noexcept
            -> bool
        {
            return State_->IsCompleted();
        }

        /**
         * @brief 查询任务终态的发布次数。
         * @return 已记录的次数，最多为一；计数可能先于终态可见。
         */
        [[nodiscard]] auto CompletionCount() const noexcept
            -> std::size_t
        {
            return State_->CompletionCount();
        }

        /**
         * @brief 读取任务逻辑结果。
         * @return 按值返回结果；Pending 表示任务尚未发布终态。
         */
        [[nodiscard]] auto Result() const noexcept
            -> TaskResult
        {
            return State_->Result();
        }

        /**
         * @brief 读取状态、取消和排空失败。
         * @return 按值返回观察结果，不拥有活动 slot。
         */
        [[nodiscard]] auto Observation() const noexcept
            -> TaskObservation
        {
            return State_->Observation();
        }

        /**
         * @brief 等待任务提交方发布退休回执。
         * @return 收到退休回执时成功；回执缺失或等待失败时返回错误。
         * @details 等待期间禁用取消。
         * @note 调用时复制回执 owner；等待操作不借用此句柄，也不保证外部资源已关闭。
         */
        [[nodiscard]] auto WaitForRetirementAsync() const
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

    private:
        friend class TaskRegistry;
        friend class TaskAccess;

        /**
         * @brief 按值持有任务观察状态。
         * @param Value 任务状态 owner。
         */
        explicit TaskHandle(std::shared_ptr<TaskState> Value) : State_(std::move(Value))
        {
        }

        /**
         * @brief 构造立即返回失败的退休等待操作。
         * @param Failure 要返回的失败值。
         * @return 等待后返回指定失败。
         */
        [[nodiscard]] static auto FailedRetirementWait(Prism::Fault::Failure Failure)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>;

        /** @brief 持有的任务观察状态，不延长活动槽寿命。 */
        std::shared_ptr<TaskState> State_;
    };
} // namespace Prism::Lifecycle
