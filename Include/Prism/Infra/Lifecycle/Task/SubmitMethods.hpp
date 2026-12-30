/**
 * @file SubmitMethods.hpp
 * @brief 任务提交的启动、运行和退休模板实现。
 */
#pragma once

#include <Prism/Infra/Lifecycle/Task/SubmitTypes.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/this_coro.hpp>

#include <expected>
#include <memory>
#include <type_traits>
#include <utility>

namespace Prism::Lifecycle::Detail
{
    template <class Coro>
    inline auto TaskSubmission<Coro>::Start()
        -> void
    {
        try
        {
            StartAttempt Attempt{*this};
            if (Retired_.load())
            {
                Attempt.Accepted = true;
                return;
            }
            if (Abandoned_.load())
            {
                Cleanup();
                Attempt.Accepted = true;
                return;
            }
            if (Scope_->Blocked.load(std::memory_order_acquire) || !Reclaimer_->CanDispatch())
            {
                BlockWithoutCompletion();
                Attempt.Accepted = true;
                return;
            }
            if (Scope_->TearingDown.load(std::memory_order_acquire))
            {
                Cleanup();
                Attempt.Accepted = true;
                return;
            }
            Reservation_->Publish(Task_);
            Task_->PublishAcceptedIdentity();
            if (Scope_->CancelRequested.load() || Scope_->Blocked.load())
                RequestTaskCancel(Scope_, Task_);
            if (!Task_->TryStart())
            {
                if (Task_->IsCancelDispatchFailed())
                {
                    BlockWithoutCompletion();
                    Attempt.Accepted = true;
                    return;
                }
                if (Scope_->TearingDown.load(std::memory_order_acquire))
                    Cleanup();
                else
                {
                    if (Task_->IsCancelRequested() ||
                        (Task_->Domain() && Task_->Domain()->IsCancellationRequested()))
                    {
                        if (!Task_->CancelBeforeRetirement())
                        {
                            BlockWithoutCompletion();
                            Attempt.Accepted = true;
                            return;
                        }
                    }
                    (void)Task_->Complete();
                    Cleanup();
                }
                Attempt.Accepted = true;
                return;
            }
            RecordStarted(Scope_);
            CompletionArmed_.store(true);
            Completion CompletionOwner(this->shared_from_this());
            auto Runner = Run(this->shared_from_this());
            Net::co_spawn(Scope_->CommandExecutor, std::move(Runner),
                Net::bind_cancellation_slot(Task_->CancellationSlot(), std::move(CompletionOwner)));
            Attempt.Accepted = true;
        }
        catch (...)
        {
            Abandon({Prism::Fault::Code::IoError});
        }
    }

    template <class Coro>
    inline auto TaskSubmission<Coro>::Quarantine() noexcept
        -> void
    {
        if (Retired_.load())
            return;
        if ((BodyEntered_.load() && !BodyExited_.load()) ||
            (CompletionArmed_.load() && !CompletionReleased_.load()) || OperationStarted_.load())
        {
            if (Task_)
                (void)Task_->RequestCancel();
            BlockWithoutCompletion();
            return;
        }
        try
        {
            if (Task_)
            {
                if (Task_->IsCancelDispatchFailed())
                {
                    BlockWithoutCompletion();
                    return;
                }
                const auto Cancelled = Task_->CancelBeforeRetirement();
                if (!Cancelled)
                {
                    BlockWithoutCompletion();
                    return;
                }
                (void)Task_->Quarantine();
            }
            Operation_.reset();
            ReadyToRetire_.store(true, std::memory_order_release);
            PublishCompletion(false);
            FinishCleanup();
        }
        catch (...)
        {
            BlockWithoutCompletion(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        }
    }

    template <class Coro>
    inline auto TaskSubmission<Coro>::Run(std::shared_ptr<TaskSubmission> Self)
        -> Net::awaitable<void>
    {
        RunExit Exit{*Self};
        Self->BodyEntered_.store(true);
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::enable_total_cancellation());
        if (Self->Retired_.load() || Self->Abandoned_.load())
            co_return;
        if (Self->Task_->Domain()->IsCancellationRequested())
        {
            (void)Self->Task_->RequestCancel();
            if (Self->Task_->IsCancelDispatchFailed())
            {
                Self->BlockWithoutCompletion();
                co_return;
            }
            (void)Self->Task_->Complete({Prism::Fault::Code::Canceled});
            co_return;
        }
        Self->OperationStarted_.store(true);
        using ResultType = typename Coro::value_type;
        if constexpr (std::is_void_v<ResultType>)
        {
            co_await std::move(*Self->Operation_);
            (void)Self->Task_->Complete();
        }
        else if constexpr (std::is_same_v<ResultType, Prism::Fault::Failure>)
        {
            (void)Self->Task_->Complete(co_await std::move(*Self->Operation_));
        }
        else
        {
            static_assert(std::is_same_v<ResultType, std::expected<void, Prism::Fault::Failure>>);
            auto Result = co_await std::move(*Self->Operation_);
            if (!Result)
                (void)Self->Task_->Complete(Result.error());
            else
                (void)Self->Task_->Complete();
        }
    }

    template <class Coro>
    inline auto TaskSubmission<Coro>::Complete(std::exception_ptr Fatal)
        -> void
    {
        if (Retired_.load())
            return;
        if (Task_->IsCancelDispatchFailed())
        {
            BlockWithoutCompletion();
            return;
        }
        Prism::Fault::Failure Result;
        if (Fatal)
            Result = FailureFromException(Fatal);
        (void)Task_->Complete(Result);
        if (Fatal || !OperationStarted_.load())
        {
            auto Cancelled = Task_->CancelBeforeRetirement();
            if (!Cancelled)
            {
                BlockWithoutCompletion();
                return;
            }
        }
        Operation_.reset();
        ReadyToRetire_.store(true);
        PublishCompletion();
    }

    template <class Coro>
    inline auto TaskSubmission<Coro>::Cleanup()
        -> void
    {
        if (Retired_.load())
            return;
        CleanupAttempt Attempt{*this};
        if (Task_ && !Task_->IsCompleted())
        {
            if (Task_->IsCancelDispatchFailed())
            {
                BlockWithoutCompletion();
                return;
            }
            auto Cancelled = Task_->CancelBeforeRetirement();
            if (!Cancelled)
            {
                BlockWithoutCompletion();
                return;
            }
        }
        if (Task_ && !Task_->IsCompleted() && !Task_->IsStarted())
        {
            (void)Task_->Quarantine();
            Operation_.reset();
            ReadyToRetire_.store(true, std::memory_order_release);
            PublishCompletion(false);
            Attempt.Released = true;
            return;
        }
        if (CompletionArmed_.load() && !CompletionReleased_.load())
        {
            Attempt.Deferred = true;
            return;
        }
        if (BodyEntered_.load() && !BodyExited_.load())
        {
            Attempt.Deferred = true;
            return;
        }
        Operation_.reset();
        Attempt.Released = true;
        PublishCompletion();
    }

    template <class Coro>
    inline auto TaskSubmission<Coro>::FinishCleanupAsync(std::shared_ptr<TaskSubmission> Owner)
        -> Net::awaitable<void>
    {
        try
        {
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            if (Owner->Task_ && Owner->Scope_->Traffic)
            {
                const auto Identity = Owner->Task_->Identity();
                const auto Retired = co_await Prism::Foundation::RetireTraffic(Owner->Scope_->Traffic,
                    Prism::Foundation::TrafficRetirement{
                        Prism::Foundation::TaskTrafficOwner{Identity.WorkerId, Identity.TaskId}});
                if (!Retired)
                {
                    Owner->BlockWithoutCompletion(Retired.error());
                    co_return;
                }
            }
            if (Owner->Task_)
                Owner->Task_->Retire();
            Owner->Reservation_.reset();
            Owner->Task_.reset();
            Owner->Retired_.store(true, std::memory_order_release);
            Owner->FinalizationQueued_.store(false, std::memory_order_release);
            Owner->Scope_->ClosingStorage->Unretain(Owner.get());
        }
        catch (...)
        {
            Owner->FinalizationQueued_.store(false, std::memory_order_release);
            Owner->BlockWithoutCompletion(FailureFromException(std::current_exception()));
        }
    }

    template <class Coro>
    inline auto TaskSubmission<Coro>::FinishCleanup() noexcept
        -> void
    {
        if (Retired_.load(std::memory_order_acquire) || FinalizationQueued_.exchange(true))
            return;
        try
        {
            auto Owner = this->shared_from_this();
            Net::co_spawn(Scope_->CommandExecutor, FinishCleanupAsync(Owner),
                [Owner](std::exception_ptr Failure) noexcept
                { Owner->FinishCleanupCompleted(std::move(Failure)); });
        }
        catch (...)
        {
            FinalizationQueued_.store(false, std::memory_order_release);
            BlockWithoutCompletion(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        }
    }

    template <class Coro>
    inline auto TaskSubmission<Coro>::PublishCompletion(const bool NotifyFailure) noexcept
        -> void
    {
        if (!Task_ || Recorded_.exchange(true))
            return;
        const auto Result = Task_->Result();
        RecordCompleted(Scope_, Result.Outcome);
        if (NotifyFailure && Result.Outcome == TaskOutcome::Failed && Scope_->OnFailure)
        {
            try
            {
                Scope_->OnFailure(Task_->Identity(), Result.Failure);
            }
            catch (...)
            {
                MarkTaskRegistryBlocked(Scope_);
            }
        }
    }

    template <class Coro>
    inline auto TaskSubmission<Coro>::FinishCleanupCompleted(const std::exception_ptr Failure) noexcept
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

    /**
     * @brief 建立任务状态时保留提交 owner；准备失败时标记交付失败。
     * @tparam Coro 提交 owner 持有的用户操作类型。
     */
    template <class Coro>
    struct TaskSetup final
    {
        /** @brief 准备阶段持有的提交 owner。 */
        std::shared_ptr<TaskSubmission<Coro>> Owner;
        /** @brief 任务状态和隔离回调是否已安装。 */
        bool Ready{false};

        /** @brief 准备未完成时标记交付失败并保留输入。 */
        ~TaskSetup()
        {
            if (!Ready)
                Owner->Dropped();
        }
    };

    /**
     * @brief 保活任务提交并在原执行域交付启动或隔离通知。
     * @tparam Coro 提交 owner 持有的用户操作类型。
     */
    template <class Coro>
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
        explicit TaskDelivery(std::shared_ptr<TaskSubmission<Coro>> Value) : Owner(std::move(Value))
        {
        }

        /**
         * @brief 转移命令 owner 并复制交付标记。
         * @param Other 移出后不再持有 owner 的命令。
         */
        TaskDelivery(TaskDelivery&& Other) noexcept : Owner(std::move(Other.Owner)), Invoked(Other.Invoked)
        {
        }

        /** @brief 未执行就被丢弃时标记交付失败，保留提交 owner。 */
        ~TaskDelivery()
        {
            if (Owner && !Invoked)
                Owner->Dropped();
        }

        /** @brief 标记命令已交付并启动任务提交。 */
        auto operator()()
            -> void
        {
            Invoked = true;
            Owner->Start();
        }

        /** @brief 标记已交付并向仍存在的提交 owner 通知隔离。 */
        auto OnQuarantine() noexcept
            -> void
        {
            Invoked = true;
            if (Owner)
                Owner->OnQuarantine();
        }
    };
} // namespace Prism::Lifecycle::Detail
