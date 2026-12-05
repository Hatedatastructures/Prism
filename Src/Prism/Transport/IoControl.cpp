/** @file IoControl.cpp @brief 取消/关闭命令预约与投递实现。 */
#include <Prism/Transport/Detail/IoControl.hpp>
#include <Prism/Transport/Detail/Delivery.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <cassert>
#include <limits>
#include <new>
#include <system_error>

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
     */
    [[nodiscard]] auto IsReplayableCloseFailure(const Prism::Fault::Failure Value) noexcept
        -> bool
    {
        return Value.Code == Prism::Fault::Code::WouldBlock || Value.Code == Prism::Fault::Code::Canceled;
    }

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

    IoControl::IoControl(boost::asio::any_io_executor Domain, std::shared_ptr<IoActivity> ActivityOwner)
        : Context(Prism::Executor::IoCtxOwner::Find(Domain)),
          Storage(Prism::Executor::IoCtxOwner::Storage(Domain)),
          Reclaimer(Prism::Executor::ExecReaper::Create(boost::asio::make_strand(std::move(Domain)))),
          Activity(std::move(ActivityOwner))
    {
    }

    IoControl::CancelCommandSlots::~CancelCommandSlots() noexcept
    {
        for (const auto& Slot : Entries)
            delete Slot.load(std::memory_order_relaxed);
    }

    IoControl::~IoControl() noexcept
    {
        delete CancelCommands.load(std::memory_order_relaxed);
    }

    auto IoControl::FindCommand(std::size_t Index) noexcept
        -> Command*
    {
        if (Index == CancelCapacity)
            return &CloseCommandStorage;
        assert(Index < CancelCapacity);
        const auto* Slots = CancelCommands.load(std::memory_order_acquire);
        if (Slots)
        {
            return Slots->Entries[Index].load(std::memory_order_acquire);
        }
        return nullptr;
    }

    auto IoControl::FindCommand(std::size_t Index) const noexcept
        -> const Command*
    {
        if (Index == CancelCapacity)
            return &CloseCommandStorage;
        assert(Index < CancelCapacity);
        const auto* Slots = CancelCommands.load(std::memory_order_acquire);
        if (Slots)
        {
            return Slots->Entries[Index].load(std::memory_order_acquire);
        }
        return nullptr;
    }

    auto IoControl::FindOrCreateCancelCommand(std::size_t Index) noexcept
        -> Command*
    {
        assert(Index < CancelCapacity);
        auto* Slots = CancelCommands.load(std::memory_order_acquire);
        if (!Slots)
        {
            auto CreatedSlots = std::unique_ptr<CancelCommandSlots>(new (std::nothrow) CancelCommandSlots);
            if (!CreatedSlots)
                return FindCommand(Index);
            if (CancelCommands.compare_exchange_strong(Slots, CreatedSlots.get(), std::memory_order_acq_rel,
                                                       std::memory_order_acquire))
                Slots = CreatedSlots.release();
        }
        auto& Slot = Slots->Entries[Index];
        auto* Existing = Slot.load(std::memory_order_acquire);
        if (Existing)
            return Existing;
        auto Created = std::unique_ptr<Command>(new (std::nothrow) Command);
        if (!Created)
            return Slot.load(std::memory_order_acquire);
        if (Slot.compare_exchange_strong(Existing, Created.get(), std::memory_order_acq_rel,
                                         std::memory_order_acquire))
            return Created.release();
        return Existing;
    }

    auto IoControl::CommandAt(std::size_t Index) noexcept
        -> Command&
    {
        auto* Entry = FindCommand(Index);
        assert(Entry);
        return *Entry;
    }

    IoControl::Delivery::Delivery(std::shared_ptr<IoControl> Value, DeliveryRequest Request)
        : Owner(std::move(Value)), Index(Request.Index), Generation(Request.Generation),
          Retry(Request.IsRetry)
    {
    }

    IoControl::Delivery::Delivery(Delivery&& Other) noexcept
        : Owner(std::move(Other.Owner)), Index(Other.Index), Generation(Other.Generation),
          Invoked(Other.Invoked), HandlerInvoked(Other.HandlerInvoked), Returned(Other.Returned),
          Succeeded(Other.Succeeded), Retry(Other.Retry)
    {
    }

    auto IoControl::Delivery::FinishRetry() noexcept
        -> void
    {
        if (!Retry || !Owner)
            return;
        Owner->CommandAt(Index).Retry.store(RetryState::Idle, std::memory_order_release);
        Owner->Activity->EndControlRetry();
        Retry = false;
    }

    IoControl::Delivery::~Delivery()
    {
        if (!Owner)
            return;
        const bool WakeClosedDependents = Retry && Owner->IsControlClosed(Index);
        auto& CommandValue = Owner->CommandAt(Index);
        if (!Invoked || !HandlerInvoked)
        {
            OnQuarantine();
            return;
        }
        if (!Returned)
        {
            const auto Recorded = Owner->RecordKnownFailure(Index, {Prism::Fault::Code::Blocked});
            if (!Recorded)
                Owner->ReleaseCommand(Index);
        }
        if (!Succeeded)
        {
            // 关闭已成功交付时，cancel 的失败不能反过来否定最终关闭结果；
            // 仅保留该 cancel 预约供显式 Retry，不把 owner 判为不可恢复。
            if (Owner->IsControlClosed(Index))
            {
                if (Index < CancelCapacity &&
                    CommandValue.KnownControlFailure.load(std::memory_order_acquire) ==
                        KnownFailurePhase::Recorded)
                {
                    CommandValue.Retryable.store(true, std::memory_order_release);
                    Owner->Storage->Retain(Owner);
                }
                else
                {
                    Owner->ReleaseCommand(Index);
                }
            }
            else if (!Owner->Unrecoverable.load(std::memory_order_acquire) &&
                     (Index < CancelCapacity ||
                      IsReplayableCloseFailure(Owner->ReadCurrentAttemptFailure(Generation))))
                CommandValue.Retryable.store(true, std::memory_order_release);
            FinishRetry();
            Owner->WakeRetirementIfPending();
            return;
        }
        if (Index == CancelCapacity && CommandValue.AwaitingExternalReceipt.load(std::memory_order_acquire))
        {
            Owner->Storage->Retain(Owner);
            FinishRetry();
            return;
        }
        Owner->ReleaseCommand(Index);
        if (Index == CancelCapacity)
        {
            Owner->Activity->RecordCloseDelivered();
            (void)Owner->CollapseQueuedCancelRetryOnClose.exchange(false, std::memory_order_acq_rel);
            Owner->MarkInFlightCancelRetriesClosePending();
            if (!Owner->PreserveCancelRetriesAfterClose.exchange(false, std::memory_order_acq_rel))
                Owner->ReleaseKnownCancelFailuresAfterClose();
        }
        Owner->Storage->Collect();
        FinishRetry();
        Owner->WakeRetirementIfPending();
        if (WakeClosedDependents)
        {
            try
            {
                Owner->Storage->RetryDependents();
            }
            catch (...)
            {
                Owner->FailUnknown({Prism::Fault::Code::IoError});
            }
        }
    }

    auto IoControl::Delivery::operator()()
        -> void
    {
        Invoked = true;
        try
        {
            Succeeded = Owner->Execute({Index, Generation, Retry}, HandlerInvoked);
            Returned = true;
        }
        catch (...)
        {
            if (HandlerInvoked)
                Owner->RecordKnownFailure(Index, {Prism::Fault::Code::Blocked});
            else
                Owner->FailUnknown();
            if (Index == CancelCapacity)
            {
                auto Failure = Owner->ReadCurrentAttemptFailure(Generation);
                if (Failure.Succeeded())
                    Failure = {Prism::Fault::Code::Blocked};
                Owner->RecordAttemptFailure(Generation, Failure);
                (void)Owner->CompleteCloseAttempt(Generation, Failure);
            }
            throw;
        }
        if (Index == CancelCapacity)
        {
            auto Failure = Owner->ReadCurrentAttemptFailure(Generation);
            if (!Succeeded && Failure.Succeeded())
                Failure = {Prism::Fault::Code::Blocked};
            (void)Owner->CompleteCloseAttempt(Generation, Failure);
        }
    }

    auto IoControl::Delivery::OnQuarantine() noexcept
        -> void
    {
        if (!Owner)
            return;
        const bool CloseSettled = Retry && Owner->CompleteRetryWithoutOperation(Index);
        Retry = false;
        const bool AlreadyClosed = Owner->IsControlClosed(Index);
        if (!CloseSettled && AlreadyClosed)
            Owner->ReleaseCommand(Index);
        else if (!CloseSettled)
            Owner->FailUnknown();
        if (Index == CancelCapacity && !CloseSettled && !AlreadyClosed)
            (void)Owner->CompleteCloseAttempt(Generation, {Prism::Fault::Code::Blocked});
        else if (Index == CancelCapacity)
            (void)Owner->CompleteCloseAttempt(Generation, {});
        Owner.reset();
    }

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

    auto IoControl::BeginCloseAttempt() noexcept
        -> bool
    {
        return BeginCloseAttemptWithGeneration(CloseAttemptMode::Initial).has_value();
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
        Storage->Collect();
    }

    auto IoControl::TryClaimCloseRetry(std::size_t Index) noexcept
        -> bool
    {
        auto& RetryValue = CommandAt(Index).Retry;
        auto State = RetryValue.load(std::memory_order_acquire);
        while (State != RetryState::ClosePending)
        {
            auto Target = RetryState::ClosePending;
            if (State == RetryState::Idle)
            {
                Target = RetryState::InFlight;
            }
            if (RetryValue.compare_exchange_weak(State, Target, std::memory_order_acq_rel))
                return Target == RetryState::InFlight;
        }
        return false;
    }

    auto IoControl::ReleaseCommand(std::size_t Index) noexcept
        -> void
    {
        auto& CommandValue = CommandAt(Index);
        CommandValue.ReleaseRequested.store(true, std::memory_order_release);
        if (ResolveKnownFailure(Index))
            CompleteCommandRelease(Index);
    }

    auto IoControl::CompleteCommandRelease(std::size_t Index) noexcept
        -> void
    {
        auto& CommandValue = CommandAt(Index);
        if (!CommandValue.ReleaseRequested.exchange(false, std::memory_order_acq_rel))
            return;
        if (CommandValue.Reservation)
        {
            CommandValue.Reservation->Returned();
            CommandValue.Reservation.reset();
        }
        CommandValue.Carrier.store({});
        CommandValue.Retryable.store(false, std::memory_order_release);
        CommandValue.ActivityRecorded.store(false, std::memory_order_release);
        CommandValue.Used.store(false, std::memory_order_release);
    }

    auto IoControl::CompleteRetryWithoutOperation(std::size_t Index) noexcept
        -> bool
    {
        auto& CommandValue = CommandAt(Index);
        auto Expected = RetryState::InFlight;
        if (CommandValue.Retry.compare_exchange_strong(Expected, RetryState::Idle, std::memory_order_acq_rel))
        {
            Activity->EndControlRetry();
            Storage->Collect();
            return false;
        }
        const bool CloseWasPending = Expected == RetryState::ClosePending;
        if (CloseWasPending)
        {
            ReleaseCommand(Index);
            CommandValue.Retry.store(RetryState::Idle, std::memory_order_release);
        }
        Activity->EndControlRetry();
        Storage->Collect();
        return CloseWasPending;
    }

    auto IoControl::ReleaseKnownCancelFailuresAfterClose() noexcept
        -> void
    {
        for (std::size_t Index = 0U; Index < CancelCapacity; ++Index)
        {
            auto* Entry = FindCommand(Index);
            if (!Entry)
                continue;
            auto& CommandValue = *Entry;
            if (!TryClaimCloseRetry(Index))
                continue;
            if (CommandValue.Used.load(std::memory_order_acquire) &&
                CommandValue.KnownControlFailure.load(std::memory_order_acquire) != KnownFailurePhase::None)
                ReleaseCommand(Index);
            CommandValue.Retry.store(RetryState::Idle, std::memory_order_release);
        }
    }

    auto IoControl::MarkInFlightCancelRetriesClosePending() noexcept
        -> void
    {
        for (std::size_t Index = 0U; Index < CancelCapacity; ++Index)
        {
            auto* Entry = FindCommand(Index);
            if (!Entry)
                continue;
            auto& CommandValue = *Entry;
            if (!CommandValue.Used.load(std::memory_order_acquire) ||
                CommandValue.KnownControlFailure.load(std::memory_order_acquire) !=
                    KnownFailurePhase::Recorded)
                continue;
            auto Expected = RetryState::InFlight;
            (void)CommandValue.Retry.compare_exchange_strong(Expected, RetryState::ClosePending,
                                                             std::memory_order_acq_rel);
        }
    }

    auto IoControl::RecordKnownFailure(std::size_t Index, Prism::Fault::Failure Error) noexcept
        -> bool
    {
        auto& CommandValue = CommandAt(Index);
        auto Expected = KnownFailurePhase::None;
        if (!CommandValue.KnownControlFailure.compare_exchange_strong(
                Expected, KnownFailurePhase::Recording, std::memory_order_acq_rel, std::memory_order_acquire))
        {
            const bool PromoteDeferredClose = Expected == KnownFailurePhase::Recorded &&
                Index == CancelCapacity && !IsReplayableCloseFailure(Error) &&
                !CommandValue.ActivityRecorded.load(std::memory_order_acquire);
            if (!PromoteDeferredClose)
            {
                Storage->Retain(shared_from_this());
                return true;
            }
            auto Promotion = Expected;
            if (!CommandValue.KnownControlFailure.compare_exchange_strong(
                    Promotion, KnownFailurePhase::Recording, std::memory_order_acq_rel,
                    std::memory_order_acquire))
            {
                Storage->Retain(shared_from_this());
                return true;
            }
        }
        if (IsControlClosed(Index))
        {
            Expected = KnownFailurePhase::Recording;
            if (!CommandValue.KnownControlFailure.compare_exchange_strong(Expected, KnownFailurePhase::None,
                                                                          std::memory_order_acq_rel,
                                                                          std::memory_order_acquire) &&
                Expected == KnownFailurePhase::ResolveRequested)
                CommandValue.KnownControlFailure.store(KnownFailurePhase::None, std::memory_order_release);
            CommandValue.Retryable.store(false, std::memory_order_release);
            CompleteCommandRelease(Index);
            Storage->Retain(shared_from_this());
            return false;
        }
        const bool TransientCloseFailure = Index == CancelCapacity && IsReplayableCloseFailure(Error);
        if (!TransientCloseFailure)
        {
            (void)Failure.TrySet(Error);
            Blocked.store(true, std::memory_order_release);
            bool RecordedActivity = false;
            if (CommandValue.ActivityRecorded.compare_exchange_strong(
                    RecordedActivity, true, std::memory_order_acq_rel, std::memory_order_acquire))
                Activity->RecordControlFailure(Error, true, Index == CancelCapacity);
        }
        CommandValue.Retryable.store(true, std::memory_order_release);
        Expected = KnownFailurePhase::Recording;
        if (!CommandValue.KnownControlFailure.compare_exchange_strong(Expected, KnownFailurePhase::Recorded,
                                                                      std::memory_order_acq_rel,
                                                                      std::memory_order_acquire) &&
            Expected == KnownFailurePhase::ResolveRequested)
        {
            if (CommandValue.ActivityRecorded.exchange(false, std::memory_order_acq_rel))
                Activity->ResolveControlFailure(Index == CancelCapacity);
            CommandValue.KnownControlFailure.store(KnownFailurePhase::None, std::memory_order_release);
            CommandValue.Retryable.store(false, std::memory_order_release);
            CompleteCommandRelease(Index);
        }
        Storage->Retain(shared_from_this());
        return true;
    }

    auto IoControl::ResolveKnownFailure(std::size_t Index) noexcept
        -> bool
    {
        auto& CommandValue = CommandAt(Index);
        auto Phase = CommandValue.KnownControlFailure.load(std::memory_order_acquire);
        for (;;)
        {
            if (Phase == KnownFailurePhase::None)
            {
                CommandValue.Retryable.store(false, std::memory_order_release);
                return true;
            }
            if (Phase == KnownFailurePhase::ResolveRequested || Phase == KnownFailurePhase::Resolving)
            {
                CommandValue.Retryable.store(false, std::memory_order_release);
                return false;
            }
            if (Phase == KnownFailurePhase::Recording)
            {
                if (CommandValue.KnownControlFailure.compare_exchange_weak(
                        Phase, KnownFailurePhase::ResolveRequested, std::memory_order_acq_rel,
                        std::memory_order_acquire))
                {
                    CommandValue.Retryable.store(false, std::memory_order_release);
                    return false;
                }
                continue;
            }
            if (CommandValue.KnownControlFailure.compare_exchange_weak(Phase, KnownFailurePhase::Resolving,
                                                                       std::memory_order_acq_rel,
                                                                       std::memory_order_acquire))
            {
                if (CommandValue.ActivityRecorded.exchange(false, std::memory_order_acq_rel))
                    Activity->ResolveControlFailure(Index == CancelCapacity);
                CommandValue.KnownControlFailure.store(KnownFailurePhase::None, std::memory_order_release);
                CommandValue.Retryable.store(false, std::memory_order_release);
                CompleteCommandRelease(Index);
                return true;
            }
        }
    }

    auto IoControl::IsControlClosed(std::size_t) const noexcept
        -> bool
    {
        return LocalClosed.load(std::memory_order_acquire) ||
            ExternalCloseConfirmed.load(std::memory_order_acquire) ||
            Finished.load(std::memory_order_acquire);
    }

    auto IoControl::FailUnknown(Prism::Fault::Failure Error) noexcept
        -> void
    {
        (void)Failure.TrySet(Error);
        Blocked.store(true, std::memory_order_release);
        Unrecoverable.store(true, std::memory_order_release);
        Activity->Block(Error);
        RetirementHandled.store(RetirementRequested.load(std::memory_order_acquire),
                                std::memory_order_release);
        Storage->Retain(shared_from_this());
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

    auto IoControl::IsRetired() const noexcept
        -> bool
    {
        if (!Activity || !Activity->IsRetired())
            return false;
        if (CloseCommandStorage.Used.load())
            return false;
        const auto* Slots = CancelCommands.load(std::memory_order_acquire);
        if (!Slots)
            return LocalClosed.load(std::memory_order_acquire);
        for (const auto& Slot : Slots->Entries)
        {
            const auto* Entry = Slot.load(std::memory_order_acquire);
            if (Entry && Entry->Used.load())
                return false;
        }
        return LocalClosed.load(std::memory_order_acquire);
    }

    auto IoControl::IsDispatchUnavailable() const noexcept
        -> bool
    {
        return Unrecoverable.load(std::memory_order_acquire) ||
            (Blocked.load(std::memory_order_acquire) && !Reclaimer->CanDispatch());
    }

    auto IoControl::SupportsDependentRetry() const noexcept
        -> bool
    {
        if (!CloseCommandStorage.Used.load(std::memory_order_acquire) ||
            CloseCommandStorage.KnownControlFailure.load(std::memory_order_acquire) !=
                KnownFailurePhase::Recorded)
        {
            return true;
        }
        return Failure.Load().Code == Prism::Fault::Code::WouldBlock;
    }

    auto IoControl::Execute(DeliveryRequest Request, bool& HandlerInvoked)
        -> bool
    {
        const auto Carrier = CommandAt(Request.Index).Carrier.load();
        if (!Carrier)
        {
            FailUnknown();
            if (Request.Index == CancelCapacity)
                (void)RecordAttemptFailure(Request.Generation, {Prism::Fault::Code::Blocked});
            return false;
        }
        const bool CloseSettledRetry = Request.IsRetry &&
            CommandAt(Request.Index).Retry.load(std::memory_order_acquire) == RetryState::ClosePending;
        if (ExternalCloseConfirmed.load(std::memory_order_acquire) ||
            (Request.Index < CancelCapacity && LocalClosed.load(std::memory_order_acquire) &&
             (!Request.IsRetry || CloseSettledRetry)))
        {
            HandlerInvoked = true;
            return true;
        }
        if (Request.Index == CancelCapacity)
            CloseHandlerEntered.store(true, std::memory_order_release);
        // 外部物理关闭回执可能先于本次 RequestClose 的历史失败结果到达。
        if (Request.Index == CancelCapacity && Carrier->RequiresExternalCloseReceipt())
            CommandAt(Request.Index).AwaitingExternalReceipt.store(true, std::memory_order_release);
        HandlerInvoked = true;
        const auto Result = [&]() -> ControlResult
        {
            if (Request.Index == CancelCapacity)
            {
                return Carrier->OnClose();
            }
            return Carrier->OnCancel();
        }();
        if (!Result)
        {
            if (Request.Index == CancelCapacity)
                (void)RecordAttemptFailure(Request.Generation, Result.error());
            RecordKnownFailure(Request.Index, Result.error());
            return false;
        }
        if (Request.Index == CancelCapacity)
        {
            Activity->Seal();
            if (Carrier->RequiresExternalCloseReceipt())
            {
                CommandAt(Request.Index).AwaitingExternalReceipt.store(true, std::memory_order_release);
                Storage->Retain(shared_from_this());
                return true;
            }
            LocalClosed.store(true, std::memory_order_release);
            if (Carrier->OwnsClose())
                Finished.store(true);
        }
        return true;
    }

    auto IoControl::CompleteSubmission(std::size_t Index, unsigned Flag,
                                       std::optional<CloseGeneration> AttemptGeneration)
        -> ControlResult
    {
        // 原执行域停止是尚未交付的已知拒绝；保留同一命令和真实预约供显式重试。
        if (!Reclaimer->CanDispatch() && !Reclaimer->IsQuarantined())
        {
            const Fault::Failure Deferred{Fault::Code::Blocked};
            if (!RecordKnownFailure(Index, Deferred))
            {
                ReleaseCommand(Index);
                if (AttemptGeneration)
                    (void)CompleteCloseAttempt(*AttemptGeneration, {});
                return {};
            }
            if (AttemptGeneration)
                (void)CompleteCloseAttempt(*AttemptGeneration, Deferred);
            return std::unexpected(Deferred);
        }
        const auto Posted = Reclaimer->Post(
            Delivery(shared_from_this(), {Index, AttemptGeneration.value_or(NoCloseGeneration)}));
        if (!Posted)
        {
            FailUnknown(Posted.error());
            if (AttemptGeneration)
                (void)CompleteCloseAttempt(*AttemptGeneration, Posted.error());
        }
        else if (Flag == CloseFlag)
        {
            AcceptedClose.store(true, std::memory_order_release);
            Activity->RecordCloseAccepted();
            (void)MarkCloseAttemptAccepted(*AttemptGeneration);
        }
        return Posted;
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

    auto IoControl::Submit(std::shared_ptr<IoCarrier> Carrier, unsigned Flag)
        -> ControlResult
    {
        if (!Carrier)
        {
            const Fault::Failure Invalid{Fault::Code::InvalidArgument};
            if (Flag == CloseFlag)
            {
                auto Generation = BeginCloseAttemptWithGeneration(CloseAttemptMode::Initial);
                if (!Generation)
                    Generation = CurrentCloseAttemptGeneration();
                if (Generation)
                    (void)CompleteCloseAttempt(*Generation, Invalid);
            }
            return std::unexpected(Invalid);
        }
        if (Flag == CancelFlag)
        {
            const auto CloseWasAccepted = AcceptedClose.load(std::memory_order_acquire);
            const auto WasClosedLocally = LocalClosed.load(std::memory_order_acquire);
            const auto WasFinished = Finished.load(std::memory_order_acquire);
            if (WasClosedLocally || WasFinished)
                return {};
            if (Blocked.load(std::memory_order_acquire))
                return std::unexpected(Failure.Load());
            const auto ExistingFailure = Failure.Load();
            if (ExistingFailure.Failed())
                return std::unexpected(ExistingFailure);
            if (CloseWasAccepted)
                return {};
        }
        else if (Finished.load(std::memory_order_acquire) ||
                 (Flag == CloseFlag &&
                  (LocalClosed.load(std::memory_order_acquire) ||
                   ExternalCloseConfirmed.load(std::memory_order_acquire))))
        {
            return {};
        }

        std::optional<CloseGeneration> CloseGeneration;
        std::size_t Index = CancelCapacity;
        if (Flag == CloseFlag)
        {
            if (CommandAt(Index).Used.exchange(true))
            {
                if (Unrecoverable.load(std::memory_order_acquire))
                    return std::unexpected(Failure.Load());
                const auto Durable = StickyCloseFailure.Load();
                if (CommandAt(Index).KnownControlFailure.load(std::memory_order_acquire) ==
                        KnownFailurePhase::Recorded &&
                    Durable.Failed() && !IsReplayableCloseFailure(Durable))
                {
                    return std::unexpected(Durable);
                }
                return RetryExplicitClose();
            }
            CloseGeneration = BeginCloseAttemptWithGeneration(CloseAttemptMode::Initial);
            if (!CloseGeneration)
                CloseGeneration = CurrentCloseAttemptGeneration();
            if (!CloseGeneration)
            {
                CommandAt(Index).Used.store(false, std::memory_order_release);
                return std::unexpected(Fault::Failure{Fault::Code::Blocked});
            }
        }
        else
        {
            for (Index = 0; Index < CancelCapacity; ++Index)
            {
                auto* Entry = FindOrCreateCancelCommand(Index);
                if (!Entry)
                    return std::unexpected(Fault::Failure{Fault::Code::ResourceUnavailable});
                if (!Entry->Used.exchange(true))
                    break;
            }
            if (Index == CancelCapacity)
            {
                return std::unexpected(Fault::Failure{Fault::Code::ResourceUnavailable});
            }
        }

        auto Reservation = [&]() -> std::expected<IoActivity::Operation, Fault::Failure>
        {
            if (Flag == CloseFlag)
            {
                return Activity->TryAcquireCloseControl(Carrier);
            }
            return Activity->TryAcquireControl(Carrier);
        }();
        if (!Reservation)
        {
            CommandAt(Index).Used.store(false);
            const auto ReservationFailure = Reservation.error();
            if (ReservationFailure.Code == Fault::Code::Canceled &&
                (ExternalCloseConfirmed.load(std::memory_order_acquire) ||
                 LocalClosed.load(std::memory_order_acquire) || Finished.load(std::memory_order_acquire)))
            {
                if (CloseGeneration)
                    (void)CompleteCloseAttempt(*CloseGeneration, {});
                return {};
            }
            if (CloseGeneration)
                (void)CompleteCloseAttempt(*CloseGeneration, ReservationFailure);
            return std::unexpected(ReservationFailure);
        }
        CommandAt(Index).Reservation.emplace(std::move(*Reservation));
        CommandAt(Index).Carrier.store(std::move(Carrier));
        CommandAt(Index).Retryable.store(false);
        CommandAt(Index).ActivityRecorded.store(false);
        CommandAt(Index).Retry.store(RetryState::Idle, std::memory_order_release);
        CommandAt(Index).AwaitingExternalReceipt.store(false);

        if (Flag == CloseFlag && ExternalCloseConfirmed.load(std::memory_order_acquire))
        {
            ReleaseCommand(Index);
            (void)CompleteCloseAttempt(*CloseGeneration, {});
            return {};
        }

        return CompleteSubmission(Index, Flag, CloseGeneration);
    }
} // namespace Prism::Transport::Detail
