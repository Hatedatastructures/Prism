/**
 * @file BindLifecycle.cpp
 * @brief 协议绑定真实 传输 生命周期实现。
 */

#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>
#include <Prism/Protocols/Common/Provider/BindLifecycle.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>

#include <exception>
#include <memory>
#include <new>
#include <utility>

namespace Prism::Protocols
{

    BindLifecycle::CloseState::CloseState(Net::any_io_executor Executor, Prism::Foundation::GenerationPin Pin)
        : Generation(std::move(Pin)), Context(Prism::Executor::IoContextOwner::Find(Executor)),
          Storage(Prism::Executor::IoContextOwner::Storage(Executor)),
          Barrier(Prism::Executor::ExecutorReaper::Create(Prism::Executor::MakeNewStrand(std::move(Executor))))
    {
    }

    BindLifecycle::Activity::Activity(std::shared_ptr<CloseState> State, Prism::SharedIoTransport Carrier)
        : State_(std::move(State)), Carrier_(std::move(Carrier)), Executor_(Carrier_.load()->Executor()),
          Context_(Prism::Executor::IoContextOwner::Find(Executor_)),
          Reclaimer_(Prism::Executor::ExecutorReaper::Create(Executor_))
    {
    }

    BindLifecycle::Activity::~Activity()
    {
        if (const auto Slot = Slot_.lock(); Slot && !Slot->HasFailed.load(std::memory_order_acquire) &&
            State_ && State_->Slots)
        {
            auto& Shard = State_->Slots->Shards[Slot->ShardIndex];
            std::lock_guard Lock(Shard.Mutex);
            const auto Index = Slot->IndexInShard;
            if (!Slot->HasFailed.load(std::memory_order_acquire) && Index < Shard.Slots.size() &&
                Shard.Slots[Index] == Slot)
            {
                const auto Last = Shard.Slots.size() - 1U;
                if (Index != Last)
                {
                    Shard.Slots[Index] = std::move(Shard.Slots[Last]);
                    Shard.Slots[Index]->IndexInShard = Index;
                }
                Shard.Slots.pop_back();
                Slot->IndexInShard = (std::numeric_limits<std::size_t>::max)();
            }
        }
        State_->Barrier.Leave();
    }

    auto BindLifecycle::Activity::Attach(std::shared_ptr<ClosingSlot> Slot)
        -> void
    {
        Slot_ = Slot;
        Slot->Storage = Prism::Executor::IoContextOwner::Storage(Executor_);
    }

    auto BindLifecycle::Activity::AttachCloseReceipt(
        std::shared_ptr<Prism::Contract::TransportCloseAck> Receipt) noexcept
        -> void
    {
        CloseReceipt_.store(std::move(Receipt), std::memory_order_release);
        if (const auto Slot = Slot_.lock())
            Slot->Activated.store(true, std::memory_order_release);
    }

    [[nodiscard]] auto BindLifecycle::Activity::RequestClose() noexcept
        -> Prism::IoTransport::ControlResult
    {
        if (Retired_.load(std::memory_order_acquire))
            return {};
        if (CloseRequested_.exchange(true, std::memory_order_acq_rel))
        {
            const auto Failure = State_->Failure.Load();
            if (Failure.Failed())
                return std::unexpected(Failure);
            return {};
        }
        return DispatchClose(Slot_.lock());
    }

    auto BindLifecycle::Activity::EndIo() noexcept
        -> void
    {
        if (IoActive_.fetch_sub(1) == 1)
        {
            if (CloseInFlight_.load(std::memory_order_acquire))
                IoDrainedDuringClose_.store(true, std::memory_order_release);
            if (Retired_.load())
                Carrier_.store({});
            ReleaseFailedSlot(Slot_.lock());
        }
    }

    auto BindLifecycle::Activity::RequestRetirement() noexcept
        -> void
    {
        if (Retired_.load(std::memory_order_acquire))
        {
            RequestRetiredRelease(Slot_.lock());
            return;
        }
        const auto Slot = Slot_.lock();
        if (!Slot)
            return;
        const bool DispatchFailed = Slot->DispatchFailed.load(std::memory_order_acquire);
        const bool RetryPending = Slot->RetryPending.exchange(false, std::memory_order_acq_rel);
        if (!DispatchFailed && !RetryPending)
            return;
        (void)DispatchClose(Slot);
    }

    auto BindLifecycle::Activity::ReleaseBinding() noexcept
        -> void
    {
        const auto Slot = Slot_.lock();
        if (!Slot || (Retired_.load() && IoActive_.load() == 0))
            return;
        Slot->HasFailed.store(true, std::memory_order_release);
        Slot->Failed.store(shared_from_this());
        if (auto Storage = Slot->Storage.lock())
            Storage->Retain(Slot);
        (void)RequestClose();
    }

    [[nodiscard]] auto BindLifecycle::Activity::DispatchClose(
        const std::shared_ptr<ClosingSlot>& Slot) noexcept
        -> Prism::IoTransport::ControlResult
    {
        if (Retired_.load(std::memory_order_acquire))
            return {};
        if (CloseInFlight_.exchange(true, std::memory_order_acq_rel))
        {
            const auto Failure = State_->Failure.Load();
            if (Failure.Failed())
                return std::unexpected(Failure);
            return {};
        }
        IoDrainedDuringClose_.store(false, std::memory_order_release);
        if (!CanDispatch())
        {
            const Prism::Fault::Failure Failure{Prism::Fault::Code::Blocked};
            CloseInFlight_.store(false, std::memory_order_release);
            if (Slot)
            {
                Slot->DispatchFailed.store(true, std::memory_order_release);
                Slot->DispatchOnlyFailure.store(true, std::memory_order_release);
            }
            HoldFailure(Failure, Slot);
            return std::unexpected(Failure);
        }
        try
        {
            if (Slot)
                Slot->DispatchFailed.store(false, std::memory_order_release);
            if (Prism::Executor::RunningInThisThreadOrIo(Executor_))
            {
                if (!Carrier_.load())
                {
                    FinishClose(Slot);
                    return {};
                }
                StartCloseOnExecutor(Slot);
                return {};
            }
            const auto Self = shared_from_this();
            const auto Posted = Reclaimer_->Post([Self, Slot] { Self->StartCloseOnExecutor(Slot); });
            if (!Posted)
            {
                CloseInFlight_.store(false, std::memory_order_release);
                if (Slot)
                {
                    Slot->DispatchFailed.store(true, std::memory_order_release);
                    Slot->DispatchOnlyFailure.store(true, std::memory_order_release);
                }
                HoldFailure(Posted.error(), Slot);
                return std::unexpected(Posted.error());
            }
            return {};
        }
        catch (...)
        {
            CloseInFlight_.store(false, std::memory_order_release);
            if (Slot)
            {
                Slot->DispatchFailed.store(true, std::memory_order_release);
                Slot->DispatchOnlyFailure.store(true, std::memory_order_release);
            }
            PublishFatal(std::current_exception(), Slot);
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
    }

    auto BindLifecycle::Activity::HoldFailure(Prism::Fault::Failure Reason,
        const std::shared_ptr<ClosingSlot>& Slot) noexcept
        -> void
    {
        if (Reason.Succeeded())
            Reason = {Prism::Fault::Code::Blocked};
        State_->Failure.Record(Reason);
        if (!Slot)
        {
            State_->Barrier.Block();
            return;
        }
        Slot->RetryPending.store(true, std::memory_order_release);
        Slot->HasFailed.store(true, std::memory_order_release);
        Slot->Failed.store(shared_from_this());
        if (auto Storage = Slot->Storage.lock())
            Storage->Retain(Slot);
        State_->Barrier.Block();
    }

    auto BindLifecycle::Activity::StartCloseOnExecutor(const std::shared_ptr<ClosingSlot>& Slot) noexcept
        -> void
    {
        try
        {
            const auto Self = shared_from_this();
            Net::co_spawn(Executor_, Self->CloseAndDrain(),
                [Self, Slot](std::exception_ptr Error, Prism::IoTransport::ControlResult Result)
                { Self->CompleteClose(std::move(Error), std::move(Result), Slot); });
        }
        catch (...)
        {
            CloseInFlight_.store(false, std::memory_order_release);
            if (Slot)
                Slot->DispatchFailed.store(true, std::memory_order_release);
            PublishFatal(std::current_exception(), Slot);
        }
    }

    auto BindLifecycle::Activity::CompleteClose(std::exception_ptr Error,
        Prism::IoTransport::ControlResult Result, const std::shared_ptr<ClosingSlot>& Slot) noexcept
        -> void
    {
        if (Error)
        {
            CloseInFlight_.store(false, std::memory_order_release);
            if (Slot)
                Slot->DispatchOnlyFailure.store(false, std::memory_order_release);
            PublishFatal(std::move(Error), Slot);
            return;
        }
        if (!Result)
        {
            CloseInFlight_.store(false, std::memory_order_release);
            if (Slot)
                Slot->DispatchOnlyFailure.store(false, std::memory_order_release);
            HoldFailure(Result.error(), Slot);
            return;
        }
        FinishClose(Slot);
    }

    [[nodiscard]] auto BindLifecycle::Activity::CloseAndDrain()
        -> Net::awaitable<Prism::IoTransport::ControlResult>
    {
        const auto Value = Carrier_.load();
        if (!Value)
            co_return Prism::IoTransport::ControlResult{};
        auto FirstFailure = Prism::IoTransport::ControlResult{};
        const auto Cancelled = Value->Cancel();
        if (!Cancelled)
            FirstFailure = std::unexpected(Cancelled.error());
        const auto Closed = Value->Close();
        if (!Closed && FirstFailure)
            FirstFailure = std::unexpected(Closed.error());
        const auto Activity = Value->Activity();
        if (!Activity)
        {
            if (!FirstFailure)
                co_return std::unexpected(FirstFailure.error());
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        Activity->Seal();
        const auto Drained = co_await Activity->Drain();
        if (!Drained && FirstFailure)
            FirstFailure = std::unexpected(Drained.error());
        const auto ActivityRetired = Activity->IsRetired();
        if (!ActivityRetired)
        {
            if (FirstFailure)
            {
                FirstFailure = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            (void)State_->Failure.TrySet(FirstFailure.error());
            co_return std::unexpected(FirstFailure.error());
        }

        if (auto Receipt = CloseReceipt_.load(std::memory_order_acquire))
        {
            Receipt->ConfirmExternalClose();
            const auto WrapperDrained = co_await Receipt->Drain();
            const auto WrapperActivity = Value->Activity();
            const bool WrapperRetired = WrapperActivity && WrapperActivity->IsRetired();
            if (!WrapperDrained && FirstFailure)
            {
                FirstFailure = std::unexpected(WrapperDrained.error());
            }
            if (!WrapperRetired)
            {
                if (FirstFailure)
                {
                    FirstFailure = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                }
                (void)State_->Failure.TrySet(FirstFailure.error());
                co_return std::unexpected(FirstFailure.error());
            }
        }

        if (!FirstFailure)
        {
            (void)State_->Failure.TrySet(FirstFailure.error());
        }
        // 成功只表示实物与包装层真实退休；历史故障由 BindLifecycle::Drain 保留返回。
        co_return Prism::IoTransport::ControlResult{};
    }

    auto BindLifecycle::Activity::PublishFatal(std::exception_ptr Error,
        const std::shared_ptr<ClosingSlot>& Slot) noexcept
        -> void
    {
        if (Context_ && Context_->Fatal)
            Context_->Fatal->Publish(std::move(Error));
        HoldFailure({Prism::Fault::Code::Blocked}, Slot);
    }

    auto BindLifecycle::Activity::FinishClose(const std::shared_ptr<ClosingSlot>& Slot) noexcept
        -> void
    {
        const bool HasPriorFailure = Slot && Slot->Failed.load(std::memory_order_acquire);
        const bool RecoveredDispatchFailure =
            Slot && Slot->DispatchOnlyFailure.exchange(false, std::memory_order_acq_rel);
        const bool IoDrainedDuringClose = IoDrainedDuringClose_.exchange(false, std::memory_order_acq_rel);
        Retired_.store(true, std::memory_order_release);
        CloseInFlight_.store(false, std::memory_order_release);
        if (Slot)
            Slot->RetryPending.store(false, std::memory_order_release);
        CloseReceipt_.store({});
        if (HasPriorFailure && IoActive_.load(std::memory_order_acquire) != 0)
            return;
        if (HasPriorFailure && !RecoveredDispatchFailure && !IoDrainedDuringClose)
            return;
        Carrier_.store({});
        ReleaseFailedSlot(Slot);
    }

    auto BindLifecycle::Activity::RequestRetiredRelease(const std::shared_ptr<ClosingSlot>& Slot) noexcept
        -> void
    {
        if (!Slot || !Retired_.load(std::memory_order_acquire) ||
            CloseInFlight_.exchange(true, std::memory_order_acq_rel))
        {
            return;
        }
        if (!CanDispatch())
        {
            CloseInFlight_.store(false, std::memory_order_release);
            return;
        }
        try
        {
            const auto Self = shared_from_this();
            const auto Posted = Reclaimer_->Post([Self, Slot] { Self->CompleteRetiredRelease(Slot); });
            if (!Posted)
                CloseInFlight_.store(false, std::memory_order_release);
        }
        catch (...)
        {
            CloseInFlight_.store(false, std::memory_order_release);
        }
    }

    auto BindLifecycle::Activity::CompleteRetiredRelease(const std::shared_ptr<ClosingSlot>& Slot) noexcept
        -> void
    {
        Carrier_.store({});
        CloseReceipt_.store({});
        ReleaseFailedSlot(Slot);
        CloseInFlight_.store(false, std::memory_order_release);
    }

    auto BindLifecycle::Activity::ReleaseFailedSlot(const std::shared_ptr<ClosingSlot>& Slot) noexcept
        -> void
    {
        if (!Slot || !Retired_.load() || IoActive_.load() != 0)
            return;
        Slot->PhysicallyRetired.store(true, std::memory_order_release);
        if (!Slot->Failed.exchange({}))
            return;
        Slot->HasFailed.store(false, std::memory_order_release);
        if (auto Storage = Slot->Storage.lock())
            Storage->Collect();
    }

    BindLifecycle::BindLifecycle(Net::any_io_executor Executor, Prism::Foundation::GenerationPin Generation)
        : State_(std::make_shared<CloseState>(std::move(Executor), std::move(Generation)))
    {
    }

    BindLifecycle::~BindLifecycle() noexcept
    {
        Close();
        std::vector<std::shared_ptr<ClosingSlot>> Snapshot;
        for (auto& Shard : State_->Slots->Shards)
        {
            std::lock_guard Lock(Shard.Mutex);
            for (const auto& Slot : Shard.Slots)
            {
                Slot->BindingOwned.store(false, std::memory_order_release);
                Snapshot.push_back(Slot);
            }
        }
        for (const auto& Slot : Snapshot)
        {
            if (auto Entry = Slot->Active.lock())
                Entry->ReleaseBinding();
        }
    }

    [[nodiscard]] auto BindLifecycle::Enter(Prism::SharedIoTransport Carrier)
        -> SharedActivity
    {
        if (!Carrier)
            return {};
        auto Slot = std::make_shared<ClosingSlot>();
        if (auto Storage = State_->Storage.lock(); Storage && Storage->IsSealed())
            return {};
        if (!State_->Barrier.Enter())
            return {};
        Prism::Lifecycle::DrainReservation Reservation(State_->Barrier);
        auto Entry = std::make_shared<Activity>(State_, std::move(Carrier));
        Reservation.Transfer();
        Slot->Active = Entry;
        Entry->Attach(Slot);
        const auto ShardIndex =
            State_->Slots->NextShard.fetch_add(1U, std::memory_order_relaxed) & (SlotTable::ShardCount - 1U);
        Slot->ShardIndex = ShardIndex;
        {
            auto& Shard = State_->Slots->Shards[ShardIndex];
            std::lock_guard Lock(Shard.Mutex);
            Slot->IndexInShard = Shard.Slots.size();
            Shard.Slots.push_back(Slot);
        }
        if (Closed_.load(std::memory_order_acquire))
            (void)Entry->RequestClose();
        return Entry;
    }

    auto BindLifecycle::Close() noexcept
        -> void
    {
        if (Closed_.exchange(true, std::memory_order_acq_rel))
            return;
        State_->Barrier.Seal();
        std::vector<std::shared_ptr<Activity>> ActiveEntries;
        for (auto& Shard : State_->Slots->Shards)
        {
            std::lock_guard Lock(Shard.Mutex);
            for (const auto& Slot : Shard.Slots)
            {
                if (auto Entry = Slot->Active.lock())
                    ActiveEntries.push_back(std::move(Entry));
            }
        }
        for (const auto& Entry : ActiveEntries)
            (void)Entry->RequestClose();
    }

    [[nodiscard]] auto BindLifecycle::IsRetired() const noexcept
        -> bool
    {
        if (!Closed_.load(std::memory_order_acquire) || State_->Barrier.Active() != 0)
            return false;
        for (const auto& Shard : State_->Slots->Shards)
        {
            std::lock_guard Lock(Shard.Mutex);
            for (const auto& Slot : Shard.Slots)
            {
                if (Slot->HasFailed.load(std::memory_order_acquire))
                    return false;
                if (Slot->Activated.load(std::memory_order_acquire) &&
                    !Slot->PhysicallyRetired.load(std::memory_order_acquire))
                    return false;
            }
        }
        return true;
    }

    auto BindLifecycle::Drain()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        Close();
        if (State_->Context && !State_->Context->CanDispatch())
        {
            State_->Failure.Record({Prism::Fault::Code::Blocked});
            State_->Barrier.Block();
        }
        const auto Drained = co_await State_->Barrier.Drain();
        if (!Drained)
        {
            const auto Failure = State_->Failure.Load();
            if (IsRetired())
                State_->Generation.reset();
            if (Failure.Failed())
                co_return std::unexpected(Failure);
            co_return std::unexpected(Drained.error());
        }
        const auto Failure = State_->Failure.Load();
        State_->Generation.reset();
        if (Failure.Failed())
            co_return std::unexpected(Failure);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto BindLifecycle::ClosingSlot::RequestRetirement() noexcept
        -> void
    {
        if (auto Value = Failed.load())
            Value->RequestRetirement();
    }

} // namespace Prism::Protocols
