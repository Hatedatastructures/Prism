/**
 * @file IoControl.cpp
 * @brief 取消/关闭命令预约、投递与状态推进实现。
 */
#include <Prism/Network/Transport/Detail/IoControl.hpp>

#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Network/Transport/Detail/Delivery.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <cassert>
#include <new>

namespace Prism::Transport::Detail
{
    IoControl::IoControl(boost::asio::any_io_executor Domain, std::shared_ptr<IoActivity> ActivityOwner)
        : Context(Prism::Executor::IoContextOwner::Find(Domain)),
          Storage(Prism::Executor::IoContextOwner::Storage(Domain)),
          Reclaimer(Prism::Executor::ExecutorReaper::Create(Prism::Executor::MakeStrand(std::move(Domain)))),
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
        return const_cast<Command*>(static_cast<const IoControl*>(this)->FindCommand(Index));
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
        FinishRetry();
        Owner->Storage->Unretain(Owner.get());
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
            Storage->Unretain(this);
            return false;
        }
        const bool CloseWasPending = Expected == RetryState::ClosePending;
        if (CloseWasPending)
        {
            ReleaseCommand(Index);
            CommandValue.Retry.store(RetryState::Idle, std::memory_order_release);
        }
        Activity->EndControlRetry();
        Storage->Unretain(this);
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
        if (!CommandValue.KnownControlFailure.compare_exchange_strong(Expected, KnownFailurePhase::Recording,
                std::memory_order_acq_rel, std::memory_order_acquire))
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
            if (!CommandValue.KnownControlFailure.compare_exchange_strong(Promotion,
                    KnownFailurePhase::Recording, std::memory_order_acq_rel, std::memory_order_acquire))
            {
                Storage->Retain(shared_from_this());
                return true;
            }
        }
        if (IsControlClosed(Index))
        {
            Expected = KnownFailurePhase::Recording;
            if (!CommandValue.KnownControlFailure.compare_exchange_strong(Expected, KnownFailurePhase::None,
                    std::memory_order_acq_rel, std::memory_order_acquire) &&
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
            if (CommandValue.ActivityRecorded.compare_exchange_strong(RecordedActivity, true,
                    std::memory_order_acq_rel, std::memory_order_acquire))
                Activity->RecordControlFailure(Error, true, Index == CancelCapacity);
        }
        CommandValue.Retryable.store(true, std::memory_order_release);
        Expected = KnownFailurePhase::Recording;
        if (!CommandValue.KnownControlFailure.compare_exchange_strong(Expected, KnownFailurePhase::Recorded,
                std::memory_order_acq_rel, std::memory_order_acquire) &&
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
                if (CommandValue.KnownControlFailure.compare_exchange_weak(Phase,
                        KnownFailurePhase::ResolveRequested, std::memory_order_acq_rel,
                        std::memory_order_acquire))
                {
                    CommandValue.Retryable.store(false, std::memory_order_release);
                    return false;
                }
                continue;
            }
            if (CommandValue.KnownControlFailure.compare_exchange_weak(Phase, KnownFailurePhase::Resolving,
                    std::memory_order_acq_rel, std::memory_order_acquire))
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

    auto IoControl::Submit(std::shared_ptr<IoTransport> Carrier, unsigned Flag)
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
