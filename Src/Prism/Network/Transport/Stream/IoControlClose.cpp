/**
 * @file IoControlClose.cpp
 * @brief 关闭尝试代次、外部回执交付与退休扫描实现。
 */
#include <Prism/Network/Transport/Detail/IoControl.hpp>

#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Network/Transport/Detail/Delivery.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <limits>

namespace Prism::Transport::Detail
{
    /** @brief 原 strand 上合并所有已请求但尚未结算的退休 epoch。 */
    struct IoControl::RetirementSweep final
    {
        /** @brief 退休扫描交付期间保活的控制 owner。 */
        std::shared_ptr<IoControl> Owner;
        /** @brief 扫描函数或隔离回调是否已经执行。 */
        bool Invoked{false};

        /**
         * @brief 接管控制 owner 以执行退休扫描。
         * @param Value 保活的控制 owner。
         */
        explicit RetirementSweep(std::shared_ptr<IoControl> Value);

        /**
         * @brief 移交扫描的 owner 和调用状态。
         * @param Other 被移交的扫描对象。
         */
        RetirementSweep(RetirementSweep&& Other) noexcept;

        /** @brief 清除扫描安排；未执行时记录未知失败。 */
        ~RetirementSweep();

        /** @brief 在原执行域运行已安排的退休扫描。 */
        auto operator()() noexcept
            -> void;

        /** @brief 取消扫描安排并记录交付失败。 */
        auto OnQuarantine() noexcept
            -> void;
    };

    /** @brief 真实外部关闭回执的原域交付；已接受后丢弃仍是未知失败。 */
    struct IoControl::ExternalCloseDelivery final
    {
        /** @brief 外部回执交付期间保活的控制 owner。 */
        std::shared_ptr<IoControl> Owner;
        /** @brief 外部回执交付函数是否已经执行。 */
        bool Invoked{false};
        /** @brief 本次交付是否持有重试活动。 */
        bool Retry{false};
        /**
         * @brief 接管外部关闭回执的交付。
         * @param Value 保活控制 owner。
         * @param IsRetry 本次交付是否持有重试活动。
         */
        ExternalCloseDelivery(std::shared_ptr<IoControl> Value, bool IsRetry);

        /**
         * @brief 转移外部回执交付状态与 owner。
         * @param Other 被移交的交付对象。
         */
        ExternalCloseDelivery(ExternalCloseDelivery&& Other) noexcept;

        /** @brief 退栈时结算重试活动；未交付时记录未知失败。 */
        ~ExternalCloseDelivery();

        /** @brief 在控制执行域交付外部关闭回执。 */
        auto operator()() noexcept
            -> void;

        /** @brief 记录外部关闭回执交付的未知失败。 */
        auto OnQuarantine() noexcept
            -> void;
    };

    /**
     * @brief 判断关闭故障是否属于可重试类别。
     * @param Value 待检查的关闭失败。
     * @return 故障码为 WouldBlock 或 Canceled 时为 true，否则为 false。

    /** @brief 关闭回执等待通道只由实际等待者共同持有，owner 仅保留弱引用。 */
    struct IoControl::CloseWaitState final
    {
        /**
         * @brief 创建关闭状态变化通知通道。
         * @param Executor 通道使用的执行器。
         */
        explicit CloseWaitState(boost::asio::any_io_executor Executor) : Changes(std::move(Executor), 1)
        {
        }

        /** @brief 唤醒关闭回执等待者的有界并发通道。 */
        boost::asio::experimental::concurrent_channel<void(boost::system::error_code)> Changes;
    };

    IoControl::ExternalCloseDelivery::ExternalCloseDelivery(std::shared_ptr<IoControl> Value, bool IsRetry)
        : Owner(std::move(Value)), Retry(IsRetry)
    {
    }

    IoControl::ExternalCloseDelivery::ExternalCloseDelivery(ExternalCloseDelivery&& Other) noexcept
        : Owner(std::move(Other.Owner)), Invoked(Other.Invoked), Retry(Other.Retry)
    {
    }

    IoControl::ExternalCloseDelivery::~ExternalCloseDelivery()
    {
        if (!Owner)
            return;
        if (!Invoked)
            Owner->FailUnknown();
        Owner->ExternalReceiptRetryInFlight.store(false, std::memory_order_release);
        if (Retry)
            Owner->Activity->EndControlRetry();
    }

    auto IoControl::ExternalCloseDelivery::operator()() noexcept
        -> void
    {
        Invoked = true;
        Owner->ExternalReceiptPending.store(false, std::memory_order_release);
        Owner->DeliverExternalClose();
    }

    auto IoControl::ExternalCloseDelivery::OnQuarantine() noexcept
        -> void
    {
        Owner->FailUnknown();
    }

    IoControl::RetirementSweep::RetirementSweep(std::shared_ptr<IoControl> Value) : Owner(std::move(Value))
    {
    }

    IoControl::RetirementSweep::RetirementSweep(RetirementSweep&& Other) noexcept
        : Owner(std::move(Other.Owner)), Invoked(Other.Invoked)
    {
    }

    IoControl::RetirementSweep::~RetirementSweep()
    {
        if (!Owner)
            return;
        Owner->RetirementScheduled.store(false, std::memory_order_release);
        if (!Invoked)
            Owner->FailUnknown();
    }

    auto IoControl::RetirementSweep::operator()() noexcept
        -> void
    {
        Invoked = true;
        auto Value = std::move(Owner);
        Value->RunRetirementSweep();
    }

    auto IoControl::RetirementSweep::OnQuarantine() noexcept
        -> void
    {
        Invoked = true;
        Owner->RetirementScheduled.store(false, std::memory_order_release);
        Owner->FailUnknown();
    }

    auto IoControl::ConfirmExternalClose() noexcept
        -> void
    {
        if (ExternalCloseConfirmed.load(std::memory_order_acquire) ||
            ExternalReceiptPending.exchange(true, std::memory_order_acq_rel))
            return;
        if (!Reclaimer->CanDispatch() && !Reclaimer->IsQuarantined())
        {
            RecordKnownFailure(CancelCapacity, {Prism::Fault::Code::Blocked});
            return;
        }
        // 快速路径：已在原 worker 线程且执行域可调度时直接同步确认外部关闭，免去 Post 往返并让 ActTrans/ConnectionDrain 同步退休。
        if (Reclaimer->CanDispatch() && Prism::Executor::RunningInThisThread(Reclaimer->Executor()))
        {
            ExternalReceiptPending.store(false, std::memory_order_release);
            DeliverExternalClose();
            return;
        }
        ExternalReceiptRetryInFlight.store(true, std::memory_order_release);
        Activity->BeginControlRetry();
        const auto Posted = Reclaimer->Post(ExternalCloseDelivery(shared_from_this(), true));
        if (!Posted)
            FailUnknown(Posted.error());
    }

    auto IoControl::Drain()
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const auto Retired = co_await Activity->Drain();
        if (!Retired)
            co_return std::unexpected(Retired.error());
        const auto Historical = Failure.Load();
        if (Historical.Failed())
            co_return std::unexpected(Historical);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto IoControl::AwaitCloseDispatch()
        -> boost::asio::awaitable<ControlResult>
    {
        // 等待期间保持 owner 与等待状态存活；调用方只传入回执接口。
        auto Self = shared_from_this();
        for (;;)
        {
            {
                std::lock_guard Guard(CloseDispatchMutex);
                if (CloseAttemptGeneration == NoCloseGeneration)
                    co_return ControlResult{};
                if (CloseAttempt.load(std::memory_order_acquire) == CloseAttemptPhase::Terminal)
                {
                    const auto Sticky = StickyCloseFailure.Load();
                    if (Sticky.Failed())
                        co_return std::unexpected(Sticky);
                    if (CurrentCloseAttemptFailure.Failed())
                        co_return std::unexpected(CurrentCloseAttemptFailure);
                    co_return ControlResult{};
                }
            }
            CloseAttemptWaiters.fetch_add(1, std::memory_order_acq_rel);
            boost::system::error_code Error;
            std::shared_ptr<CloseWaitState> Waiter;
            bool CompletedBeforeRegistration = false;
            {
                std::lock_guard Guard(CloseDispatchMutex);
                CompletedBeforeRegistration =
                    CloseAttempt.load(std::memory_order_acquire) == CloseAttemptPhase::Terminal;
                if (!CompletedBeforeRegistration)
                {
                    Waiter = CloseWaiter.lock();
                    if (!Waiter)
                    {
                        Waiter = std::make_shared<CloseWaitState>(Reclaimer->Executor());
                        CloseWaiter = Waiter;
                    }
                }
            }
            if (CompletedBeforeRegistration)
            {
                CloseAttemptWaiters.fetch_sub(1, std::memory_order_acq_rel);
                continue;
            }
            co_await Waiter->Changes.async_receive(
                boost::asio::redirect_error(boost::asio::use_awaitable, Error));
            CloseAttemptWaiters.fetch_sub(1, std::memory_order_acq_rel);
            if (Error)
            {
                bool Waiting = false;
                bool Terminal = false;
                {
                    std::lock_guard Guard(CloseDispatchMutex);
                    const auto Current = CloseAttempt.load(std::memory_order_acquire);
                    Waiting = Current == CloseAttemptPhase::Posting || Current == CloseAttemptPhase::Accepted;
                    Terminal = Current == CloseAttemptPhase::Terminal;
                }
                if (Terminal)
                    continue;
                if (!Waiting)
                    co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            }
        }
    }

    auto IoControl::BeginCloseAttemptWithGeneration(const CloseAttemptMode Mode) noexcept
        -> std::optional<CloseGeneration>
    {
        std::lock_guard Guard(CloseDispatchMutex);
        if (Mode == CloseAttemptMode::Initial)
        {
            if (CloseAttemptGeneration != NoCloseGeneration)
                return std::nullopt;
        }
        else if (CloseAttemptGeneration == NoCloseGeneration ||
            CloseAttempt.load(std::memory_order_acquire) != CloseAttemptPhase::Terminal)
        {
            return std::nullopt;
        }
        if (CloseAttemptGeneration == (std::numeric_limits<CloseGeneration>::max)())
            return std::nullopt;
        ++CloseAttemptGeneration;
        CurrentCloseAttemptFailure = {};
        CloseHandlerEntered.store(false, std::memory_order_release);
        CollapseQueuedCancelRetryOnClose.store(false, std::memory_order_release);
        CloseAttempt.store(CloseAttemptPhase::Posting, std::memory_order_release);
        return CloseAttemptGeneration;
    }

    auto IoControl::CurrentCloseAttemptGeneration() const noexcept
        -> std::optional<CloseGeneration>
    {
        std::lock_guard Guard(CloseDispatchMutex);
        if (CloseAttemptGeneration == NoCloseGeneration)
            return std::nullopt;
        return CloseAttemptGeneration;
    }

    auto IoControl::MarkCloseAttemptAccepted(const CloseGeneration Generation) noexcept
        -> bool
    {
        std::lock_guard Guard(CloseDispatchMutex);
        if (Generation != CloseAttemptGeneration)
            return false;
        auto Expected = CloseAttemptPhase::Posting;
        return CloseAttempt.compare_exchange_strong(Expected, CloseAttemptPhase::Accepted,
            std::memory_order_acq_rel);
    }

    auto IoControl::MarkCloseAttemptAccepted() noexcept
        -> void
    {
        if (const auto Generation = CurrentCloseAttemptGeneration())
            (void)MarkCloseAttemptAccepted(*Generation);
    }

    auto IoControl::RecordAttemptFailure(const CloseGeneration Generation,
        const Prism::Fault::Failure FailureValue) noexcept
        -> bool
    {
        std::lock_guard Guard(CloseDispatchMutex);
        if (Generation != CloseAttemptGeneration)
            return false;
        const auto Phase = CloseAttempt.load(std::memory_order_acquire);
        if (Phase != CloseAttemptPhase::Posting && Phase != CloseAttemptPhase::Accepted)
            return false;
        CurrentCloseAttemptFailure = FailureValue;
        if (FailureValue.Failed() && !IsReplayableCloseFailure(FailureValue))
            (void)StickyCloseFailure.TrySet(FailureValue);
        return true;
    }

    auto IoControl::ReadCurrentAttemptFailure(const CloseGeneration Generation) const noexcept
        -> Prism::Fault::Failure
    {
        std::lock_guard Guard(CloseDispatchMutex);
        if (Generation != CloseAttemptGeneration)
            return {};
        return CurrentCloseAttemptFailure;
    }

    auto IoControl::CompleteCloseAttempt(const CloseGeneration Generation,
        const Prism::Fault::Failure FailureValue) noexcept
        -> bool
    {
        {
            std::lock_guard Guard(CloseDispatchMutex);
            if (Generation != CloseAttemptGeneration)
                return false;
            const auto Phase = CloseAttempt.load(std::memory_order_acquire);
            if (Phase != CloseAttemptPhase::Posting && Phase != CloseAttemptPhase::Accepted)
                return false;
            CurrentCloseAttemptFailure = FailureValue;
            if (FailureValue.Failed() && !IsReplayableCloseFailure(FailureValue))
                (void)StickyCloseFailure.TrySet(FailureValue);
            CloseAttempt.store(CloseAttemptPhase::Terminal, std::memory_order_release);
        }
        NotifyCloseAttemptWaiter();
        WakeRetirementIfPending();
        return true;
    }

    auto IoControl::CompleteCloseAttempt(const Prism::Fault::Failure FailureValue) noexcept
        -> void
    {
        if (const auto Generation = CurrentCloseAttemptGeneration())
            (void)CompleteCloseAttempt(*Generation, FailureValue);
    }

    auto IoControl::NotifyCloseAttemptWaiter() noexcept
        -> void
    {
        std::lock_guard Guard(CloseDispatchMutex);
        if (const auto Waiter = CloseWaiter.lock())
        {
            Waiter->Changes.close();
            CloseWaiter.reset();
        }
    }

    auto IoControl::DeliverExternalClose() noexcept
        -> void
    {
        auto& CloseCommand = CloseCommandStorage;
        const auto CloseUsed = CloseCommand.Used.load(std::memory_order_acquire);
        if (CloseUsed && !CloseCommand.AwaitingExternalReceipt.exchange(false, std::memory_order_acq_rel))
        {
            FailUnknown();
            return;
        }
        const bool OwnsCloseRetry = CloseUsed && TryClaimCloseRetry(CancelCapacity);
        ExternalCloseConfirmed.store(true, std::memory_order_release);
        if (!CloseUsed || OwnsCloseRetry)
            (void)ResolveKnownFailure(CancelCapacity);
        Activity->Seal();
        LocalClosed.store(true, std::memory_order_release);
        Finished.store(true, std::memory_order_release);
        if (OwnsCloseRetry)
        {
            ReleaseCommand(CancelCapacity);
            CloseCommand.Retry.store(RetryState::Idle, std::memory_order_release);
        }
        ReleaseKnownCancelFailuresAfterClose();
        Activity->RecordCloseDelivered();
        RetirementHandled.store(RetirementRequested.load(std::memory_order_acquire),
            std::memory_order_release);
        Storage->Unretain(this);
    }

    auto IoControl::RequestRetirement()
        -> void
    {
        RetirementRequested.fetch_add(1, std::memory_order_acq_rel);
        if (ExternalCloseConfirmed.load(std::memory_order_acquire) ||
            Unrecoverable.load(std::memory_order_acquire))
        {
            RetirementHandled.store(RetirementRequested.load(std::memory_order_acquire),
                std::memory_order_release);
            return;
        }
        if (CloseCommandStorage.Used.load(std::memory_order_acquire) &&
            !CloseHandlerEntered.load(std::memory_order_acquire))
        {
            CollapseQueuedCancelRetryOnClose.store(true, std::memory_order_release);
        }
        else if (const auto* Slots = CancelCommands.load(std::memory_order_acquire))
        {
            for (const auto& Slot : Slots->Entries)
            {
                const auto* Entry = Slot.load(std::memory_order_acquire);
                if (Entry && Entry->Used.load(std::memory_order_acquire) &&
                    Entry->KnownControlFailure.load(std::memory_order_acquire) == KnownFailurePhase::Recorded)
                {
                    PreserveCancelRetriesAfterClose.store(true, std::memory_order_release);
                    break;
                }
            }
        }
        EnsureRetirementScheduled();
    }

    auto IoControl::EnsureRetirementScheduled()
        -> void
    {
        bool Idle = false;
        if (!RetirementScheduled.compare_exchange_strong(Idle, true, std::memory_order_acq_rel,
                std::memory_order_acquire))
            return;
        if (!Reclaimer->CanDispatch() && !Reclaimer->IsQuarantined())
        {
            RetirementScheduled.store(false, std::memory_order_release);
            return;
        }
        const auto Posted = Reclaimer->Post(RetirementSweep(shared_from_this()));
        if (!Posted)
        {
            RetirementScheduled.store(false, std::memory_order_release);
            FailUnknown(Posted.error());
        }
    }

    auto IoControl::WakeRetirementIfPending()
        -> void
    {
        if (RetirementRequested.load(std::memory_order_acquire) >
            RetirementHandled.load(std::memory_order_acquire))
            EnsureRetirementScheduled();
    }

    auto IoControl::RetirePass() noexcept
        -> RetirementPass
    {
        bool Progressed = false;
        bool Deferred = false;
        bool Outstanding = false;
        if (ExternalReceiptPending.load(std::memory_order_acquire))
        {
            bool Idle = false;
            if (ExternalReceiptRetryInFlight.compare_exchange_strong(Idle, true, std::memory_order_acq_rel,
                    std::memory_order_acquire))
            {
                Activity->BeginControlRetry();
                const auto Posted = Reclaimer->Post(ExternalCloseDelivery(shared_from_this(), true));
                if (!Posted)
                    FailUnknown(Posted.error());
            }
            return RetirementPass::Deferred;
        }
        for (std::size_t Index = 0; Index <= CancelCapacity; ++Index)
        {
            auto* Entry = FindCommand(Index);
            if (!Entry)
                continue;
            auto& CommandValue = *Entry;
            if (!CommandValue.Used.load() || !CommandValue.Carrier.load())
                continue;
            const auto FailurePhase = CommandValue.KnownControlFailure.load(std::memory_order_acquire);
            if (FailurePhase != KnownFailurePhase::Recorded)
            {
                Outstanding = true;
                continue;
            }
            Activity->BeginControlRetry();
            auto Expected = RetryState::Idle;
            if (!CommandValue.Retry.compare_exchange_strong(Expected, RetryState::InFlight,
                    std::memory_order_acq_rel))
            {
                Activity->EndControlRetry();
                Deferred = true;
                continue;
            }
            if (!CommandValue.Retryable.exchange(false, std::memory_order_acq_rel))
            {
                CompleteRetryWithoutOperation(Index);
                Progressed = true;
                continue;
            }
            CloseGeneration Generation = NoCloseGeneration;
            if (Index == CancelCapacity)
            {
                const auto Started = BeginCloseAttemptWithGeneration(CloseAttemptMode::Retry);
                if (!Started)
                {
                    CommandValue.Retry.store(RetryState::Idle, std::memory_order_release);
                    Activity->EndControlRetry();
                    Deferred = true;
                    continue;
                }
                Generation = *Started;
            }
            const auto Posted = Reclaimer->Post(Delivery(shared_from_this(), {Index, Generation, true}));
            if (!Posted && Index == CancelCapacity)
                (void)CompleteCloseAttempt(Generation, Posted.error());
            else if (Index == CancelCapacity)
                (void)MarkCloseAttemptAccepted(Generation);
            Progressed = true;
        }
        if (Deferred)
        {
            return RetirementPass::Deferred;
        }
        if (Progressed)
        {
            return RetirementPass::Progressed;
        }
        if (Outstanding)
        {
            return RetirementPass::Deferred;
        }
        return RetirementPass::Progressed;
    }

    auto IoControl::RunRetirementSweep() noexcept
        -> void
    {
        bool Deferred = false;
        for (;;)
        {
            const auto Target = RetirementRequested.load(std::memory_order_acquire);
            if (RetirementHandled.load(std::memory_order_acquire) >= Target)
                break;
            if (RetirePass() == RetirementPass::Deferred)
            {
                Deferred = true;
                break;
            }
            RetirementHandled.store(Target, std::memory_order_release);
        }
        RetirementScheduled.store(false, std::memory_order_release);
        if (!Deferred)
            WakeRetirementIfPending();
    }

    auto IoControl::RetryExplicitClose()
        -> ControlResult
    {
        constexpr auto Index = CancelCapacity;
        if (!TryClaimCloseRetry(Index))
            return {};
        Activity->BeginControlRetry();
        if (!CommandAt(Index).Retryable.exchange(false, std::memory_order_acq_rel))
        {
            const auto Durable = StickyCloseFailure.Load();
            CompleteRetryWithoutOperation(Index);
            if (Durable.Failed())
                return std::unexpected(Durable);
            return {};
        }
        auto Generation = BeginCloseAttemptWithGeneration(CloseAttemptMode::Retry);
        if (!Generation)
        {
            CommandAt(Index).Retryable.store(true, std::memory_order_release);
            CommandAt(Index).Retry.store(RetryState::Idle, std::memory_order_release);
            Activity->EndControlRetry();
            return std::unexpected(Fault::Failure{Fault::Code::Blocked});
        }
        const auto Posted = Reclaimer->Post(Delivery(shared_from_this(), {Index, *Generation, true}));
        if (!Posted)
            (void)CompleteCloseAttempt(*Generation, Posted.error());
        else
            (void)MarkCloseAttemptAccepted(*Generation);
        return Posted;
    }

} // namespace Prism::Transport::Detail
