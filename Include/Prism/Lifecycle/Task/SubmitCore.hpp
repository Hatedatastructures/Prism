/** @file SubmitCore.hpp @brief 任务槽预约与任务提交 owner 的类型和契约。 */
#pragma once
#include <Prism/Foundation/Executor/CloseStore.hpp>
#include <Prism/Foundation/Executor/ExecReaper.hpp>
#include <Prism/Foundation/Executor/IoCtxOwner.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Lifecycle/CancelTree.hpp>
#include <Prism/Lifecycle/Task/Registry/State.hpp>
#include <Prism/Lifecycle/Task/State.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/system/system_error.hpp>
#include <Prism/Foundation/Utility/FlowSink.hpp>
#include <boost/asio/awaitable.hpp>
#include <atomic>
#include <cstddef>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <system_error>
#include <type_traits>
#include <utility>
namespace Prism::Lifecycle
{
    /**
     * @brief 持有任务槽和排空屏障预约。
     * @details 不能仅凭逻辑完成提前归还。
     * @note 预约由提交 owner 保活；解绑只作标记，父域后续整理时移除节点。
     */
    class TaskReservation final
    {
    public:
        /** @brief 保存槽池、执行器和排空屏障的注册表状态类型。 */
        using State = Detail::TaskRegistryState;
        /**
         * @brief 禁止复制任务预约。
         * @param 1 不能复制的预约。
         */
        TaskReservation(const TaskReservation&) = delete;

        /**
         * @brief 禁止复制赋值任务预约。
         * @param 1 不能复制的预约。
         * @return 此操作已禁用。
         */
        auto operator=(const TaskReservation&)
            -> TaskReservation& = delete;

        /**
         * @brief 转移任务槽与屏障预约。
         * @param Other 移出后不再持有预约的对象。
         */
        TaskReservation(TaskReservation&& Other) noexcept;

        /** @brief 标记取消域待解绑、清理已发布槽并归还仍持有的预约。 */
        ~TaskReservation();

        /**
         * @brief 同步预约一个任务槽。
         * @param Owner 非空的注册表状态，按值持有。
         * @return 成功返回预约，屏障封止或槽位不可用时返回原因。
         */
        [[nodiscard]] static auto Acquire(std::shared_ptr<State> Owner)
            -> std::expected<TaskReservation, Prism::Fault::Failure>;

        /**
         * @brief 为预约保存任务取消域。
         * @param Domain 按值移交的取消域。
         */
        auto Attach(std::shared_ptr<CancelTree> Domain) noexcept
            -> void;

        /**
         * @brief 在原命令执行域发布活动任务。
         * @param Task 按值持有的任务状态。
         */
        auto Publish(std::shared_ptr<TaskState> Task)
            -> void;

        /**
         * @brief 在活动槽登记隔离回调。
         * @param Callback 按值保存到槽的回调，替换或清理槽时释放。
         */
        auto SetQuarantine(std::function<void()> Callback)
            -> void;

        /**
         * @brief 借用预约持有的注册表状态句柄。
         * @return 共享指针的只读引用；须在预约对象存活期间使用，移出后可能为空。
         */
        [[nodiscard]] auto Owner() const noexcept
            -> const std::shared_ptr<State>&
        {
            return Owner_;
        }

    private:
        /**
         * @brief 接管已取得的任务槽与屏障预约。
         * @param Owner 保存槽池与屏障的注册表状态。
         * @param Segment 指向 Owner 所持槽池段的借用指针。
         * @param SlotIndex 段内已预约槽的下标。
         */
        TaskReservation(std::shared_ptr<State> Owner, Detail::TaskSlotPool::Segment* Segment,
            std::size_t SlotIndex) noexcept;
        /** @brief 持有槽池和排空屏障，空值表示预约已移出。 */
        std::shared_ptr<State> Owner_;
        /** @brief 借用 Owner_ 的槽池段，预约持有期间有效。 */
        Detail::TaskSlotPool::Segment* Segment_{};
        /** @brief 预约在槽池段中的下标。 */
        std::size_t SlotIndex_{0};
        /** @brief 退休时需标记解绑的任务取消域。 */
        std::shared_ptr<CancelTree> Domain_;
        /** @brief 活动任务是否已写入预约槽。 */
        bool Published_{false};
    };
} // namespace Prism::Lifecycle
namespace Prism::Lifecycle::Detail
{
    namespace Net = boost::asio;
    /**
     * @brief 阻断注册表及其排空屏障，并向父作用域传播阻断统计。
     * @param State 非空的注册表状态。
     */
    auto MarkTaskRegistryBlocked(const std::shared_ptr<TaskRegistryState>& State) noexcept
        -> void;
    /**
     * @brief 停止新任务准入并封止排空屏障。
     * @param State 非空的注册表状态。
     */
    auto SealTaskRegistryState(const std::shared_ptr<TaskRegistryState>& State) noexcept
        -> void;
    /**
     * @brief 向注册表的原执行域投递命令。
     * @tparam Action 按值接收的命令类型。
     * @param State 持有投递器的注册表状态。
     * @param Command 移交给投递器的命令。
     * @return 接管命令时返回 true；投递失败时阻断注册表并返回 false。
     */
    template <class Action>
    inline auto PostTaskRegistryCommand(const std::shared_ptr<TaskRegistryState>& State, Action Command)
        -> bool
    {
        if (State->Reclaimer->Post(std::move(Command)))
        {
            return true;
        }
        MarkTaskRegistryBlocked(State);
        return false;
    }
    /**
     * @brief 请求任务取消；取消交付失败时阻断注册表。
     * @param State 非空的注册表状态。
     * @param Task 待取消的任务状态；为空时不做操作。
     */
    auto RequestTaskCancel(const std::shared_ptr<TaskRegistryState>& State,
        const std::shared_ptr<TaskState>& Task)
        -> void;
    /**
     * @brief 在任务提交、运行和清理期间持有任务输入与预约。
     * @tparam Coro 由 runner 等待的用户操作类型。
     * @details 启动失败时保留输入，不提前发布退休。
     * @note 重试在原执行域执行真实取消与清理。
     */
    template<class Coro>
    class TaskSubmission final : public Prism::Executor::ClosingResource,
        public std::enable_shared_from_this<TaskSubmission<Coro>>
    {
        /** @brief 启动未被接受时放弃本次任务提交。 */
        struct StartAttempt final
        {
            /** @brief 本次启动事务所属的提交 owner。 */
            TaskSubmission& Owner;
            /** @brief 启动流程是否已接管后续处理。 */
            bool Accepted{false};
            /** @brief 未接管时以 IoError 标记放弃并保留输入。 */
            ~StartAttempt() { if (!Accepted) Owner.Abandon({Prism::Fault::Code::IoError}); }
        };
        /** @brief 跟踪清理是否释放或延迟，并在退出时发布相应状态。 */
        struct CleanupAttempt final
        {
            /** @brief 本次清理所属的提交 owner。 */
            TaskSubmission& Owner;
            /** @brief 本次清理是否已释放用户操作对象。 */
            bool Released{false};
            /** @brief 是否仍有回调或任务体在途，需要延后清理。 */
            bool Deferred{false};
            /** @brief 延后时不操作；已释放则收尾，否则标记排空阻断。 */
            ~CleanupAttempt()
            {
                if (Deferred) return;
                if (Released) Owner.FinishCleanup();
                else Owner.BlockWithoutCompletion();
            }
        };
        /** @brief 保活清理 owner 并在投递未执行时标记阻断。 */
        struct CleanupDelivery final
        {
            /** @brief 清理命令持有的提交 owner。 */
            std::shared_ptr<TaskSubmission> Owner;
            /** @brief 清理命令是否已开始执行。 */
            bool Invoked{false};
            /**
             * @brief 接管提交 owner 以保活清理命令。
             * @param Value 清理期间持有的提交 owner。
             */
            explicit CleanupDelivery(std::shared_ptr<TaskSubmission> Value) : Owner(std::move(Value)) {}

            /**
             * @brief 转移命令保活 owner 和调用标记。
             * @param Other 移出后不再持有 owner 的命令。
             */
            CleanupDelivery(CleanupDelivery&& Other) noexcept : Owner(std::move(Other.Owner)), Invoked(Other.Invoked) {}

            /** @brief 清除排队标记；未执行便丢弃时标记阻断。 */
            ~CleanupDelivery()
            {
                if (!Owner) return;
                Owner->CleanupQueued_.store(false);
                if (!Invoked) Owner->BlockWithoutCompletion();
            }

            /** @brief 标记已交付并在原执行域尝试清理。 */
            auto operator()()
                -> void { Invoked = true; Owner->Cleanup(); }
        };
        /** @brief 以完成回调与持有者析构控制正常退休；未调用即丢弃时保留 owner。 */
        struct Completion final
        {
            /** @brief completion 持有的提交 owner。 */
            std::shared_ptr<TaskSubmission> Owner;
            /** @brief completion 是否已被调用。 */
            bool Invoked{false};
            /**
             * @brief 接管提交 owner 以保活完成回调。
             * @param Value 回调持有的提交 owner。
             */
            explicit Completion(std::shared_ptr<TaskSubmission> Value) : Owner(std::move(Value))
            {
            }

            /**
             * @brief 转移回调 owner 并复制调用标记。
             * @param Other 移出后不再持有 owner 的回调。
             */
            Completion(Completion&& Other) noexcept : Owner(std::move(Other.Owner)), Invoked(Other.Invoked)
            {
            }

            /** @brief 在析构中发布释放标记；满足条件则收尾，否则保留并阻断。 */
            ~Completion()
            {
                if (!Owner)
                {
                    return;
                }
                Owner->CompletionReleased_.store(true);
                if (Invoked && Owner->ReadyToRetire_.load())
                {
                    Owner->FinishCleanup();
                }
                else
                {
                    Owner->BlockWithoutCompletion();
                }
            }

            /**
             * @brief 处理 runner 的真实完成通知。
             * @param Fatal runner 抛出的异常；为空表示没有异常。
             */
            auto operator()(std::exception_ptr Fatal)
                -> void
            {
                Invoked = true;
                Owner->Complete(std::move(Fatal));
            }
        };
        /** @brief 在任务体退出时标记其已经退栈。 */
        struct RunExit final
        {
            /** @brief runner 持有的提交 owner 引用，由协程参数保活。 */
            TaskSubmission& Owner;
            /** @brief 标记 runner 协程体已退出，completion 仍可能在途。 */
            ~RunExit() { Owner.BodyExited_.store(true); }
        };
    public:
        /**
         * @brief 接管任务预约与用户协程，并绑定原执行域的上下文与回收器。
         * @param Reservation 已取得的任务槽和屏障预约。
         * @param Operation 按值接管的用户协程输入。
         * @note 创建后先 Retain，再建立并接入 TaskState。
         */
        TaskSubmission(TaskReservation Reservation, Coro Operation)
            : Scope_(Reservation.Owner()), Reservation_(std::move(Reservation)), Operation_(std::move(Operation)),
              Context_(Prism::Executor::IoCtxOwner::Find(Scope_->CommandExecutor)),
              Reclaimer_(Prism::Executor::ExecReaper::Create(Scope_->CommandExecutor)) {}

        /** @brief 由关闭存储保留提交 owner，直到清理条件满足。 */
        auto Retain() noexcept
            -> void
        {
            Scope_->ClosingStorage->Retain(this->shared_from_this());
        }

        /**
         * @brief 接管任务状态及其退休回执。
         * @param Task 非空的任务状态；调用后由提交 owner 保活。
         * @note 随后的 Install 不分配，且不能先发布执行。
         */
        auto Attach(std::shared_ptr<TaskState> Task) noexcept
            -> void
        {
            Retirement_ = Task->Retirement();
            Task_ = std::move(Task);
        }

        /** @brief 让 registry teardown 在原 executor 处理 queued owner，不保存反向强引用。 */
        auto InstallQuarantine()
            -> void
        {
            const auto Weak = this->weak_from_this();
            Reservation_->SetQuarantine([Weak]
                {
                    if (const auto Self = Weak.lock()) Self->OnQuarantine();
                });
        }

        /** @brief 原 executor 上的启动事务；第一项即建立失败 owner，之后才触碰 observer/hook。 */
        auto Start()
            -> void;

        /** @brief 任意线程只发布交付失败；不清空 coroutine、Cancel、Domain 或 reservation。 */
        auto Dropped() noexcept
            -> void { BlockWithoutCompletion(); }

        /** @brief 显式恢复原 executor 清理；未完成取消或仍执行的用户帧不能被提前退休。 */
        auto RequestRetirement()
            -> void override
        {
            if (Retired_.load() || CleanupQueued_.exchange(true)) return;
            if (!Reclaimer_->Post(CleanupDelivery(this->shared_from_this())))
            {
                CleanupQueued_.store(false, std::memory_order_release);
                BlockWithoutCompletion();
            }
        }

        /**
         * @brief 查询任务状态与预约是否已释放。
         * @return 已退休时为 true，否则为 false；退休回执可能尚未发布。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override { return Retired_.load(); }

        /**
         * @brief 查询清理交付是否不可用。
         * @return 已标记不可用或回收器无法投递时为 true，否则为 false。
         */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override
        { return Unavailable_.load() || !Reclaimer_->CanDispatch(); }

        /** @brief 回收器已隔离 queued action 时，在原 executor 进行唯一 cleanup。 */
        auto OnQuarantine() noexcept
            -> void { Quarantine(); }
    private:
        /**
         * @brief 将异常转换为稳定的任务故障。
         * @param Error 待转换异常；为空或未知异常映射为 IoError。
         * @return 系统异常对应的原生故障，其他情况返回 IoError。
         */
        [[nodiscard]] static auto FailureFromException(
            const std::exception_ptr Error) noexcept
            -> Prism::Fault::Failure
        {
            try
            {
                if (Error) std::rethrow_exception(Error);
            }
            catch (const boost::system::system_error &Native)
            {
                return Prism::Fault::FromNative(
                    static_cast<std::error_code>(Native.code()));
            }
            catch (const std::system_error &Native)
            {
                return Prism::Fault::FromNative(Native.code());
            }
            catch (...)
            {
                return {Prism::Fault::Code::IoError};
            }
            return {Prism::Fault::Code::IoError};
        }

        /**
         * @brief 标记排空阻断并保留提交 owner 和尚未退休的资源。
         * @param Failure 供任务状态记录的阻断原因。
         */
        auto BlockWithoutCompletion(
            Prism::Fault::Failure Failure =
                Prism::Fault::Failure{Prism::Fault::Code::Blocked}) noexcept
            -> void
        {
            Unavailable_.store(true, std::memory_order_release);
            if (Task_) Task_->MarkDrainBlocked(Failure);
            MarkTaskRegistryBlocked(Scope_);
            Retain();
        }

        /**
         * @brief 放弃启动并记录逻辑故障，保留输入等待后续清理。
         * @param Error 记录到任务状态的故障原因。
         */
        auto Abandon(Prism::Fault::Failure Error) noexcept
            -> void
        {
            if (Retired_.load()) return;
            Abandoned_.store(true);
            Unavailable_.store(true);
            if (Task_)
            {
                Task_->MarkDrainBlocked(Error);
                (void)Task_->Complete(Error);
            }
            MarkTaskRegistryBlocked(Scope_);
            Retain();
        }

        /** @brief 用户操作尚未启动时，按任务体和 completion 标记尝试隔离。 */
        auto Quarantine() noexcept
            -> void;

        /**
         * @brief 在原执行域运行用户协程并记录其逻辑结果。
         * @param Self 跨挂起点保活的提交 owner。
         * @return 等待 runner 协程体退出；逻辑结果保存在任务状态中。
         * @note 进入 runner 后才移动用户协程，回调退出和资源退休仍需另行等待。
         */
        static auto Run(std::shared_ptr<TaskSubmission> Self)
            -> Net::awaitable<void>;

        /**
         * @brief 至多一次记录逻辑完成统计，并按需通知失败观察者。
         * @param NotifyFailure 为 true 时向已配置的失败观察者报告 Failed 结果。
         */
        auto PublishCompletion(const bool NotifyFailure = true) noexcept
            -> void
        {
            if (!Task_ || Recorded_.exchange(true)) return;
            const auto Result = Task_->Result();
            RecordCompleted(Scope_, Result.Outcome);
            if (NotifyFailure && Result.Outcome == TaskOutcome::Failed && Scope_->OnFailure)
            {
                try { Scope_->OnFailure(Task_->Identity(), Result.Failure); }
                catch (...) { MarkTaskRegistryBlocked(Scope_); }
            }
        }

        /**
         * @brief 处理 runner 完成并释放可安全清理的操作对象。
         * @param Fatal runner 抛出的异常；为空表示没有异常。
         * @note 取消交付失败会保留资源；回调析构时可触发最终清理。
         */
        auto Complete(std::exception_ptr Fatal)
            -> void;

        /** @brief 执行取消和隔离；按任务体与 completion 的释放标记决定是否延后。 */
        auto Cleanup()
            -> void;

        /**
         * @brief 按需等待流量统计退休，再释放任务状态与预约。
         * @param Owner 跨挂起点保活的提交 owner。
         * @return 等待清理协程结束；失败时保留 owner 并标记阻断。
         * @note 观察失败不改写 TaskOutcome；退休回执由完成回调发布。
         */
        static auto FinishCleanupAsync(std::shared_ptr<TaskSubmission> Owner)
            -> Net::awaitable<void>;

        /**
         * @brief 处理清理协程的完成结果。
         * @param Failure 清理协程抛出的异常；为空表示正常结束。
         * @note 成功分支要求 Retirement_ 非空。
         */
        auto FinishCleanupCompleted(const std::exception_ptr Failure) noexcept
            -> void
        {
            if (Failure || !Retired_.load(std::memory_order_acquire))
            {
                FinalizationQueued_.store(false, std::memory_order_release);
                BlockWithoutCompletion();
                return;
            }
            Retirement_->Publish();
        }

        /** @brief 单次发起最终清理，在原执行域按需等待统计退休后归还预约。 */
        auto FinishCleanup() noexcept
            -> void;
        /** @brief 持有注册表作用域及其执行器、屏障和关闭存储。 */
        std::shared_ptr<TaskRegistryState> Scope_;
        /** @brief 直到安全清理时才归还的任务槽与屏障预约。 */
        std::optional<TaskReservation> Reservation_;
        /** @brief 接入后持有的任务状态，清理完成时释放。 */
        std::shared_ptr<TaskState> Task_;
        /** @brief 从任务状态取得的退休回执，用于最终发布通知。 */
        std::shared_ptr<TaskRetAck> Retirement_;
        /** @brief 待执行或等待安全清理的用户协程对象。 */
        std::optional<Coro> Operation_;
        /** @brief 查到的执行上下文 owner；外部执行器可能没有对应 owner。 */
        std::shared_ptr<Prism::Executor::IoCtxOwner> Context_;
        /** @brief 向原执行器投递清理命令的回收器。 */
        std::shared_ptr<Prism::Executor::ExecReaper> Reclaimer_;
        /** @brief 启动事务是否已放弃。 */
        std::atomic<bool> Abandoned_{false};
        /** @brief 任务状态和预约是否已释放，回执可能尚未发布。 */
        std::atomic<bool> Retired_{false};
        /** @brief 退休清理命令是否已排队且尚未释放。 */
        std::atomic<bool> CleanupQueued_{false};
        /** @brief 最终清理协程是否已排队或正在运行。 */
        std::atomic<bool> FinalizationQueued_{false};
        /** @brief 提交 owner 是否已标记清理交付不可用。 */
        std::atomic<bool> Unavailable_{false};
        /** @brief runner 是否已进入协程体。 */
        std::atomic<bool> BodyEntered_{false};
        /** @brief runner 的协程体是否已退出。 */
        std::atomic<bool> BodyExited_{false};
        /** @brief runner 是否已开始等待用户操作。 */
        std::atomic<bool> OperationStarted_{false};
        /** @brief 用户操作已清理，允许 completion 退出后继续退休。 */
        std::atomic<bool> ReadyToRetire_{false};
        /** @brief 逻辑完成统计是否已经记账。 */
        std::atomic<bool> Recorded_{false};
        /** @brief 是否已设置 completion 退休屏障；不保证 co_spawn 成功。 */
        std::atomic<bool> CompletionArmed_{false};
        /** @brief completion 析构时发布；不表示回调曾被调用或析构已返回。 */
        std::atomic<bool> CompletionReleased_{false};
    };
    /**
     * @brief 建立任务状态时保留提交 owner；准备失败时标记交付失败。
     * @tparam Coro 提交 owner 持有的用户操作类型。
     */
    template<class Coro>
    struct TaskSetup final
    {
        /** @brief 准备阶段持有的提交 owner。 */
        std::shared_ptr<TaskSubmission<Coro>> Owner;
        /** @brief 任务状态和隔离回调是否已安装。 */
        bool Ready{false};
        /** @brief 准备未完成时标记交付失败并保留输入。 */
        ~TaskSetup() { if (!Ready) Owner->Dropped(); }
    };
    /**
     * @brief 保活任务提交并在原执行域交付启动或隔离通知。
     * @tparam Coro 提交 owner 持有的用户操作类型。
     */
    template<class Coro>
    struct TaskDelivery final
    {
        /** @brief 队列中的命令持有的提交 owner。 */
        std::shared_ptr<TaskSubmission<Coro>> Owner;
        /** @brief 是否已执行启动或隔离通知。 */
        bool Invoked{false};
        /**
         * @brief 接管提交 owner 以保活排队命令。
         * @param Value 命令持有的提交 owner。
         */
        explicit TaskDelivery(std::shared_ptr<TaskSubmission<Coro>> Value) : Owner(std::move(Value)) {}

        /**
         * @brief 转移命令 owner 并复制交付标记。
         * @param Other 移出后不再持有 owner 的命令。
         */
        TaskDelivery(TaskDelivery&& Other) noexcept : Owner(std::move(Other.Owner)), Invoked(Other.Invoked) {}

        /** @brief 未执行就被丢弃时标记交付失败，保留提交 owner。 */
        ~TaskDelivery() { if (Owner && !Invoked) Owner->Dropped(); }

        /** @brief 标记命令已交付并启动任务提交。 */
        auto operator()()
            -> void { Invoked = true; Owner->Start(); }

        /** @brief 标记已交付并向仍存在的提交 owner 通知隔离。 */
        auto OnQuarantine() noexcept
            -> void { Invoked = true; if (Owner) Owner->OnQuarantine(); }
    };
}
