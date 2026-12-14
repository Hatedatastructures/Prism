/** @file IoActivity.cpp @brief typed I/O预约、completion回收与Drain状态实现。 */
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Network/Transport/Activity/IoActivity.hpp>
#include <Prism/Network/Transport/Activity/TrackedIo.hpp>

#include <boost/asio/dispatch.hpp>
#include <boost/asio/execution/outstanding_work.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/prefer.hpp>
#include <boost/asio/strand.hpp>

#include <atomic>
#include <bit>
#include <cassert>
#include <new>
#include <optional>
#include <system_error>
#include <utility>

namespace Prism::Transport::Detail
{
    namespace
    {
        [[nodiscard]] auto ExtractIoExecutor(const boost::asio::any_io_executor& Executor) noexcept
            -> std::optional<boost::asio::io_context::executor_type>
        {
            return Prism::Executor::ExtractIoExecutor(Executor);
        }

        [[nodiscard]] auto IsRunningOnExecutor(const boost::asio::any_io_executor& Executor) noexcept
            -> bool
        {
            return Prism::Executor::RunningInThisThreadOrIo(Executor);
        }
    } // namespace

    /** @brief 保存活动槽位持有的载体、子资源和完成通知；由槽位独占位图保证线程安全。 */
    struct IoActivity::SlotData final
    {
        /** @brief 默认构造数据槽位。 */
        SlotData() = default;

        /**
         * @brief 创建活动槽位，并按需创建控制操作的返回通知。
         * @param Executor 控制操作返回通知使用的执行器。
         * @param Control 是否为控制操作创建通知通道。
         */
        SlotData(const boost::asio::any_io_executor& Executor, bool Control)
        {
            if (Control)
                Returned.emplace(Executor, 1);
        }

        /** @brief 活动操作期间保活的载体（槽位独占，免全局 atomic<shared_ptr> 自旋锁）。 */
        std::shared_ptr<void> Carrier;
        /** @brief 活动操作期间保活的子资源。 */
        std::shared_ptr<void> Child;
        /** @brief 控制操作归还时使用的通知通道。 */
        std::optional<Signal> Returned;
        /** @brief 保持 io_context 工作的零分配快速工作守卫。 */
        std::optional<boost::asio::executor_work_guard<boost::asio::io_context::executor_type>> FastWork;
        /** @brief 保持通用执行域工作的关联执行器。 */
        std::optional<boost::asio::any_io_executor> Work;
        /** @brief 完成回调被丢弃时留在槽位内的处理器。 */
        IoCallback Abandoned;
    };

    /** @brief 连续分配的 5 个常用热槽（0, 1, Capacity, Capacity+1, CloseIndex）。 */
    struct IoActivity::HotBlock final
    {
        explicit HotBlock(const boost::asio::any_io_executor& Executor)
            : Data0(), Data1(), Ctrl0(Executor, true), Ctrl1(Executor, true), Close(Executor, true)
        {
        }

        SlotData Data0;
        SlotData Data1;
        SlotData Ctrl0;
        SlotData Ctrl1;
        SlotData Close;
    };

    TrackedIo::TrackedIo(IoActivity::Operation Operation, IoCallback Handler)
        : Operation_(std::move(Operation)), Handler_(std::move(Handler))
    {
    }

    TrackedIo::TrackedIo(TrackedIo&& Other) noexcept
        : Operation_(std::move(Other.Operation_)), Handler_(std::move(Other.Handler_)),
          Returned_(Other.Returned_.load(std::memory_order_acquire))
    {
    }

    TrackedIo::~TrackedIo()
    {
        if (!Returned_.load(std::memory_order_acquire) && Handler_)
        {
            Operation_.RetainHandler(std::move(Handler_));
        }
    }

    auto TrackedIo::get_executor() const noexcept
        -> executor_type
    {
        return boost::asio::get_associated_executor(Handler_);
    }

    auto TrackedIo::get_allocator() const noexcept
        -> allocator_type
    {
        return boost::asio::get_associated_allocator(Handler_);
    }

    auto TrackedIo::get_cancellation_slot() const noexcept
        -> cancellation_slot_type
    {
        return boost::asio::get_associated_cancellation_slot(Handler_);
    }

    auto TrackedIo::operator()(Prism::IoResult Result)
        -> void
    {
        if (Returned_.exchange(true, std::memory_order_acq_rel))
        {
            return;
        }

        /** @brief 在处理器退栈时记录活动操作已返回。 */
        struct ReturnGuard final
        {
            /** @brief 完成处理器返回后需要标记的活动预约。 */
            IoActivity::Operation& Operation;

            /** @brief 在处理器退栈时标记活动操作已返回。 */
            ~ReturnGuard()
            {
                Operation.Returned();
            }
        } Guard{Operation_};

        auto Handler = std::move(Handler_);
        if (Handler)
        {
            Handler(Result);
        }
    }

    IoActivity::State::State(boost::asio::any_io_executor Executor, RetirementPolicy Policy)
        : RequiresCloseReceipt(Policy != RetirementPolicy::OperationsDrained),
          Context(Prism::Executor::IoContextOwner::Find(Executor)),
          Storage(Prism::Executor::IoContextOwner::Storage(Executor)),
          Reclaimer(Prism::Executor::ExecutorReaper::Create(std::move(Executor))),
          IoExecutor(ExtractIoExecutor(Reclaimer->Executor())),
          Barrier(Reclaimer), DrainChanges(Reclaimer->Executor(), 1),
          DrainNotificationAvailable(Prism::Lifecycle::BindDrainNotification(Reclaimer->Executor())),
          Hot(std::make_unique<HotBlock>(Reclaimer->Executor()))
    {
    }

    IoActivity::State::~State()
    {
        delete AdditionalSlots.load(std::memory_order_acquire);
    }

    auto IoActivity::State::HotSlot(const std::size_t Index) noexcept
        -> SlotData*
    {
        if (Index == 0U)
            return &Hot->Data0;
        if (Index == 1U)
            return &Hot->Data1;
        if (Index == Capacity)
            return &Hot->Ctrl0;
        if (Index == Capacity + 1U)
            return &Hot->Ctrl1;
        if (Index == CloseIndex)
            return &Hot->Close;
        return nullptr;
    }

    auto IoActivity::State::EnsureSlot(const std::size_t Index)
        -> SlotData&
    {
        if (auto* Fast = HotSlot(Index))
            return *Fast;
        auto* Additional = AdditionalSlots.load(std::memory_order_acquire);
        if (!Additional)
        {
            auto Candidate = std::make_unique<ColdSlots>();
            auto* Expected = static_cast<ColdSlots*>(nullptr);
            if (AdditionalSlots.compare_exchange_strong(Expected, Candidate.get(),
                    std::memory_order_acq_rel, std::memory_order_acquire))
                Additional = Candidate.release();
            else
                Additional = Expected;
        }
        auto& Entry = Additional->Values[Index];
        if (!Entry)
            Entry = std::make_unique<SlotData>(Reclaimer->Executor(), Index >= Capacity);
        return *Entry;
    }

    auto IoActivity::State::Slot(const std::size_t Index) noexcept
        -> SlotData&
    {
        if (auto* Fast = HotSlot(Index))
            return *Fast;
        auto* Additional = AdditionalSlots.load(std::memory_order_acquire);
        assert(Additional);
        auto& Entry = Additional->Values[Index];
        assert(Entry);
        return *Entry;
    }

    auto IoActivity::State::ReleaseSlotBit(const std::size_t Index) noexcept
        -> void
    {
        if (Index < Capacity)
        {
            DataMask.fetch_and(~(std::uint64_t{1} << Index), std::memory_order_release);
        }
        else
        {
            ControlUsed[Index - Capacity].store(false, std::memory_order_release);
        }
    }

    auto IoActivity::State::RetireSlotNow(const std::size_t Index) noexcept
        -> void
    {
        auto& Data = Slot(Index);
        auto ChildPin = std::move(Data.Child);
        auto CarrierPin = std::move(Data.Carrier);
        ReleaseSlotBit(Index);
        ReturnedOperations.fetch_sub(1, std::memory_order_release);
        Barrier.Leave();
        NotifyDrainState();
        if (CloseDelivered.load(std::memory_order_acquire))
            Storage->Unretain(this);
        ChildPin.reset();
        CarrierPin.reset();
    }

    auto IoActivity::State::ClosePending() const noexcept
        -> bool
    {
        return CloseAccepted.load(std::memory_order_acquire) &&
            !CloseDelivered.load(std::memory_order_acquire);
    }

    auto IoActivity::State::HasReportableControlFailure() const noexcept
        -> bool
    {
        return KnownControlFailures.load(std::memory_order_acquire) != 0 &&
            (!ClosePending() || KnownCloseControlFailures.load(std::memory_order_acquire) != 0);
    }

    auto IoActivity::State::NotifyDrainState() noexcept
        -> void
    {
        if (DrainWaiters.load(std::memory_order_acquire) == 0 ||
            !DrainNotificationAvailable->load(std::memory_order_acquire))
            return;
        (void)DrainChanges.try_send(boost::system::error_code{});
    }

    auto IoActivity::State::Fail(Prism::Fault::Failure Error) noexcept
        -> void
    {
        (void)Failure.TrySet(Error);
        Unrecoverable.store(true, std::memory_order_release);
        Blocked.store(true, std::memory_order_release);
        Barrier.Block();
        Storage->Retain(shared_from_this());
        NotifyDrainState();
    }

    auto IoActivity::State::RecordControlFailure(Prism::Fault::Failure Error, bool NewForCommand,
        bool IsClose) noexcept
        -> void
    {
        if (NewForCommand)
        {
            KnownControlFailures.fetch_add(1, std::memory_order_acq_rel);
            if (IsClose)
                KnownCloseControlFailures.fetch_add(1, std::memory_order_acq_rel);
        }
        if (Unrecoverable.load(std::memory_order_acquire))
        {
            Fail(Error);
            return;
        }
        (void)Failure.TrySet(Error);
        Blocked.store(true, std::memory_order_release);
        Storage->Retain(shared_from_this());
        NotifyDrainState();
    }

    auto IoActivity::State::ResolveControlFailure(bool IsClose) noexcept
        -> void
    {
        auto Count = KnownControlFailures.load(std::memory_order_acquire);
        while (Count != 0 &&
            !KnownControlFailures.compare_exchange_weak(Count, Count - 1, std::memory_order_acq_rel,
                std::memory_order_acquire))
        {
        }
        if (IsClose)
        {
            auto CloseCount = KnownCloseControlFailures.load(std::memory_order_acquire);
            while (CloseCount != 0 &&
                !KnownCloseControlFailures.compare_exchange_weak(CloseCount, CloseCount - 1,
                    std::memory_order_acq_rel, std::memory_order_acquire))
            {
            }
        }
        NotifyDrainState();
        if (CloseDelivered.load(std::memory_order_acquire) &&
            KnownControlFailures.load(std::memory_order_acquire) == 0)
            Storage->Unretain(this);
    }

    auto IoActivity::State::RecordCloseDelivered() noexcept
        -> void
    {
        CloseDelivered.store(true, std::memory_order_release);
        NotifyDrainState();
        if (Storage)
            Storage->Unretain(this);
    }

    auto IoActivity::State::RecordCloseAccepted() noexcept
        -> void
    {
        CloseAccepted.store(true, std::memory_order_release);
        NotifyDrainState();
    }

    auto IoActivity::State::BeginControlRetry() noexcept
        -> void
    {
        ControlRetriesInFlight.fetch_add(1, std::memory_order_acq_rel);
    }

    auto IoActivity::State::EndControlRetry() noexcept
        -> void
    {
        auto Count = ControlRetriesInFlight.load(std::memory_order_acquire);
        while (Count != 0 &&
            !ControlRetriesInFlight.compare_exchange_weak(Count, Count - 1, std::memory_order_acq_rel,
                std::memory_order_acquire))
        {
        }
        if (Count == 1 && CloseDelivered.load(std::memory_order_acquire) &&
            KnownControlFailures.load(std::memory_order_acquire) == 0)
            Storage->Unretain(this);
        NotifyDrainState();
    }

    auto IoActivity::State::RequestRetirement()
        -> void
    {
    }

    auto IoActivity::State::IsRetired() const noexcept
        -> bool
    {
        return (!RequiresCloseReceipt || CloseDelivered.load(std::memory_order_acquire)) && !ClosePending() &&
            !Unrecoverable.load(std::memory_order_acquire) &&
            ControlRetriesInFlight.load(std::memory_order_acquire) == 0 && !HasReportableControlFailure() &&
            Barrier.Active() == 0 && HasNoUsedSlots();
    }

    auto IoActivity::State::IsDispatchUnavailable() const noexcept
        -> bool
    {
        if (!Unrecoverable.load(std::memory_order_acquire) &&
            KnownControlFailures.load(std::memory_order_acquire) != 0 && Reclaimer->CanDispatch())
            return false;
        return Unrecoverable.load(std::memory_order_acquire) ||
            (Blocked.load(std::memory_order_acquire) && !Reclaimer->CanDispatch());
    }

    auto IoActivity::State::HasNoUsedSlots() const noexcept
        -> bool
    {
        if (DataMask.load(std::memory_order_acquire) != 0U)
            return false;
        for (const auto& Entry : ControlUsed)
            if (Entry.load(std::memory_order_acquire))
                return false;
        return true;
    }

    IoActivity::Retirement::Retirement(std::shared_ptr<State> Value, std::size_t SlotIndex)
        : Owner(std::move(Value)), Index(SlotIndex)
    {
    }

    IoActivity::Retirement::Retirement(Retirement&& Other) noexcept
        : Owner(std::move(Other.Owner)), Index(Other.Index)
    {
    }

    IoActivity::Retirement::~Retirement()
    {
        if (Owner && !Executed)
            Owner->Fail();
    }

    auto IoActivity::Retirement::operator()(boost::system::error_code Error)
        -> void
    {
        if (Error)
        {
            Owner->Fail(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            Executed = true;
            return;
        }
        Owner->RetireSlotNow(Index);
        Executed = true;
    }

    IoActivity::Operation::Operation(std::shared_ptr<State> Owner, std::size_t Index)
        : Owner_(std::move(Owner)), Index_(Index)
    {
    }

    IoActivity::Operation::Operation(Operation&& Other) noexcept
        : Owner_(std::move(Other.Owner_)), Index_(Other.Index_), Returned_(Other.Returned_),
          Deferred_(Other.Deferred_)
    {
    }

    IoActivity::Operation::~Operation()
    {
        if (!Owner_)
            return;
        auto& Data = Owner_->Slot(Index_);
        if (!Returned_)
        {
            Owner_->Fail();
            return;
        }
        auto FastWork = std::move(Data.FastWork);
        Data.FastWork.reset();
        auto Work = std::move(Data.Work);
        Data.Work.reset();
        if (Index_ >= Capacity)
        {
            if (!Data.Returned->try_send(boost::system::error_code{}))
                Owner_->Fail();
            return;
        }
        if (!Deferred_ && IsRunningOnExecutor(Owner_->Reclaimer->Executor()))
        {
            Owner_->RetireSlotNow(Index_);
            return;
        }
        try
        {
            auto Task = boost::asio::bind_allocator(Owner_->CleanupMemory,
                [Item = Retirement(Owner_, Index_)]() mutable { Item(boost::system::error_code{}); });
            if (Deferred_)
                boost::asio::post(Owner_->Reclaimer->Executor(), std::move(Task));
            else
                boost::asio::dispatch(Owner_->Reclaimer->Executor(), std::move(Task));
        }
        catch (...)
        {
            if (FastWork)
                Data.FastWork.emplace(std::move(*FastWork));
            if (Work)
                Data.Work.emplace(std::move(*Work));
            Owner_->Fail();
        }
    }

    auto IoActivity::Operation::Returned() noexcept
        -> void
    {
        if (Owner_ && !Returned_)
            Owner_->ReturnedOperations.fetch_add(1, std::memory_order_release);
        Returned_ = true;
    }

    auto IoActivity::Operation::DeferRetirement() noexcept
        -> void
    {
        Deferred_ = true;
    }

    auto IoActivity::Operation::RetainHandler(IoCallback Handler) noexcept
        -> void
    {
        if (Owner_)
            Owner_->Slot(Index_).Abandoned = std::move(Handler);
    }

    auto IoActivity::Operation::AttachChildPin(std::shared_ptr<void> Child) noexcept
        -> void
    {
        if (!Owner_ || !Child)
            return;
        Owner_->Slot(Index_).Child = std::move(Child);
    }

    IoActivity::IoActivity(boost::asio::any_io_executor Executor, RetirementPolicy Policy)
        : State_(std::make_shared<State>(std::move(Executor), Policy))
    {
    }

    auto IoActivity::TryAcquire(std::shared_ptr<void> Carrier)
        -> std::expected<Operation, Prism::Fault::Failure>
    {
        return Acquire(std::move(Carrier), Range{0, Capacity});
    }

    auto IoActivity::TryAcquireControl(std::shared_ptr<void> Carrier)
        -> std::expected<Operation, Prism::Fault::Failure>
    {
        return Acquire(std::move(Carrier), Range{Capacity, Capacity + ControlCapacity});
    }

    auto IoActivity::TryAcquireCloseControl(std::shared_ptr<void> Carrier)
        -> std::expected<Operation, Prism::Fault::Failure>
    {
        State_->CloseRequested.store(true, std::memory_order_seq_cst);
        auto Transfer = State_->TransferState.load(std::memory_order_seq_cst);
        while ((Transfer == 1 || Transfer == 2) &&
            !State_->TransferState.compare_exchange_weak(Transfer, 3, std::memory_order_seq_cst))
        {
        }
        return Acquire(std::move(Carrier), Range{CloseIndex, CloseIndex + 1}, true);
    }

    auto IoActivity::Block(Prism::Fault::Failure Failure) noexcept
        -> void
    {
        State_->Fail(Failure);
    }

    auto IoActivity::RecordControlFailure(Prism::Fault::Failure Failure, bool NewForCommand,
        bool IsClose) noexcept
        -> void
    {
        State_->RecordControlFailure(Failure, NewForCommand, IsClose);
    }

    auto IoActivity::ResolveControlFailure(bool IsClose) noexcept
        -> void
    {
        State_->ResolveControlFailure(IsClose);
    }

    auto IoActivity::BeginControlRetry() noexcept
        -> void
    {
        State_->BeginControlRetry();
    }

    auto IoActivity::EndControlRetry() noexcept
        -> void
    {
        State_->EndControlRetry();
    }

    auto IoActivity::RecordCloseDelivered() noexcept
        -> void
    {
        State_->RecordCloseDelivered();
    }

    auto IoActivity::RecordCloseAccepted() noexcept
        -> void
    {
        State_->RecordCloseAccepted();
    }

    auto IoActivity::IsIdle() const noexcept
        -> bool
    {
        return State_->Barrier.Active() == 0 && !State_->Barrier.IsBlocked() &&
            !State_->Blocked.load(std::memory_order_acquire);
    }

    auto IoActivity::IsRetired() const noexcept
        -> bool
    {
        return State_->Barrier.IsSealed() && State_->IsRetired();
    }

    auto IoActivity::Seal() noexcept
        -> void
    {
        State_->Barrier.Seal();
    }

    auto IoActivity::Executor() const
        -> boost::asio::any_io_executor
    {
        return State_->Reclaimer->Executor();
    }

    auto IoActivity::WaitReturned()
        -> boost::asio::awaitable<bool>
    {
        return WaitReturnedState(State_);
    }

    auto IoActivity::CanReclaimReturned() const noexcept
        -> bool
    {
        return State_->ReturnedOperations.load(std::memory_order_acquire) != 0 &&
            !State_->Unrecoverable.load(std::memory_order_acquire) && State_->Reclaimer->CanDispatch();
    }

    auto IoActivity::WaitReturnedState(std::shared_ptr<State> Owner)
        -> boost::asio::awaitable<bool>
    {
        co_await boost::asio::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await boost::asio::this_coro::cancellation_state;

        /** @brief 在等待期间维护返回通知等待者的计数。 */
        struct Waiter final
        {
            /**
             * @brief 保活活动状态并登记一个返回通知等待者。
             * @param Value 按值持有的活动状态。
             */
            explicit Waiter(std::shared_ptr<State> Value) : Owner(std::move(Value))
            {
                Owner->DrainWaiters.fetch_add(1, std::memory_order_acq_rel);
            }

            /** @brief 退出等待时减少等待者计数。 */
            ~Waiter()
            {
                Owner->DrainWaiters.fetch_sub(1, std::memory_order_acq_rel);
            }

            /** @brief 登记等待者的活动状态。 */
            std::shared_ptr<State> Owner;
        };

        Waiter Registration(Owner);
        bool Ready = false;
        for (;;)
        {
            if (!!Cancellation.cancelled())
                break;
            const auto Active = Owner->Barrier.Active();
            if (Owner->Blocked.load(std::memory_order_acquire) || Owner->Barrier.IsBlocked())
                break;
            if (Active == 0)
            {
                Ready = true;
                break;
            }
            if (Owner->ReturnedOperations.load(std::memory_order_acquire) != Active ||
                !Owner->Reclaimer->CanDispatch() ||
                !Owner->DrainNotificationAvailable->load(std::memory_order_acquire))
                break;
            boost::system::error_code Error;
            co_await Owner->DrainChanges.async_receive(
                boost::asio::redirect_error(boost::asio::use_awaitable, Error));
            if (Error)
                break;
        }
        Owner->NotifyDrainState();
        co_return Ready;
    }

    auto IoActivity::Drain()
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        Seal();
        return DrainState(State_);
    }

    auto IoActivity::SealForTransfer() noexcept
        -> bool
    {
        if (State_->CloseRequested.load(std::memory_order_seq_cst))
            return false;
        std::uint8_t Expected = 0;
        if (!State_->TransferState.compare_exchange_strong(Expected, 1, std::memory_order_seq_cst))
            return false;
        if (!State_->CloseRequested.load(std::memory_order_seq_cst))
            return true;
        Expected = 1;
        (void)State_->TransferState.compare_exchange_strong(Expected, 3, std::memory_order_seq_cst);
        return false;
    }

    auto IoActivity::CommitTransfer() noexcept
        -> bool
    {
        std::uint8_t Expected = 1;
        return State_->TransferState.compare_exchange_strong(Expected, 2, std::memory_order_seq_cst);
    }

    auto IoActivity::IsTransferSealed() const noexcept
        -> bool
    {
        return State_->TransferState.load(std::memory_order_seq_cst) != 0;
    }

    auto IoActivity::DrainForTransfer()
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return DrainState(State_);
    }

    auto IoActivity::DrainState(std::shared_ptr<State> Owner)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await boost::asio::this_coro::throw_if_cancelled(false);
        auto Result = std::expected<void, Prism::Fault::Failure>{};
        for (;;)
        {
            const auto Failure = Owner->Failure.Load();
            const auto RetryInFlight = Owner->ControlRetriesInFlight.load(std::memory_order_acquire) != 0;
            if (Owner->Unrecoverable.load(std::memory_order_acquire) ||
                (!RetryInFlight && Owner->HasReportableControlFailure()))
            {
                if (Failure.Failed())
                    Result = std::unexpected(Failure);
                else
                    Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                break;
            }
            if (!RetryInFlight && Owner->Barrier.Active() == 0 && !Owner->ClosePending())
            {
                if (!Owner->CloseDelivered.load(std::memory_order_acquire) && Failure.Failed())
                    Result = std::unexpected(Failure);
                break;
            }
            if (!Owner->Reclaimer->CanDispatch())
            {
                if (Failure.Failed())
                    Result = std::unexpected(Failure);
                else
                    Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                break;
            }

            /** @brief 在排空等待期间维护等待者计数。 */
            struct DrainWaiter final
            {
                /**
                 * @brief 保活活动状态并登记一个排空等待者。
                 * @param Value 按值持有的活动状态。
                 */
                explicit DrainWaiter(std::shared_ptr<State> Value) : Owner(std::move(Value))
                {
                    Owner->DrainWaiters.fetch_add(1, std::memory_order_acq_rel);
                }

                /** @brief 退出等待时减少等待者计数。 */
                ~DrainWaiter()
                {
                    Owner->DrainWaiters.fetch_sub(1, std::memory_order_acq_rel);
                }

                /** @brief 登记等待者的活动状态。 */
                std::shared_ptr<State> Owner;
            } Waiter(Owner);

            const bool RetryPending = Owner->ControlRetriesInFlight.load(std::memory_order_acquire) != 0;
            if (Owner->Unrecoverable.load(std::memory_order_acquire) ||
                (!RetryPending && Owner->HasReportableControlFailure()) ||
                (!RetryPending && Owner->Barrier.Active() == 0 && !Owner->ClosePending()))
                continue;
            if (!Owner->Reclaimer->CanDispatch())
                continue;
            boost::system::error_code Error;
            co_await Owner->DrainChanges.async_receive(
                boost::asio::redirect_error(boost::asio::use_awaitable, Error));
            if (Error)
            {
                const auto RecordedFailure = Owner->Failure.Load();
                if (RecordedFailure.Failed())
                    Result = std::unexpected(RecordedFailure);
                else
                    Result = std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                break;
            }
        }
        Owner->NotifyDrainState();
        co_return Result;
    }

    auto IoActivity::Acquire(std::shared_ptr<void> Carrier, Range Slots, bool AllowKnownControlFailure)
        -> std::expected<Operation, Prism::Fault::Failure>
    {
        if (!Carrier)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        if (!AllowKnownControlFailure && State_->TransferState.load(std::memory_order_seq_cst) != 0)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        const auto CanPassKnownFailure =
            AllowKnownControlFailure && !State_->Unrecoverable.load(std::memory_order_acquire);
        if (State_->Blocked.load(std::memory_order_acquire) && !CanPassKnownFailure)
            return std::unexpected(State_->Failure.Load());
        if (!State_->Barrier.Enter())
        {
            State_->NotifyDrainState();
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        if (!AllowKnownControlFailure && State_->TransferState.load(std::memory_order_seq_cst) != 0)
        {
            State_->Barrier.Leave();
            State_->NotifyDrainState();
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        if (State_->Blocked.load(std::memory_order_acquire) &&
            (State_->Unrecoverable.load(std::memory_order_acquire) || !AllowKnownControlFailure))
        {
            State_->Barrier.Leave();
            State_->NotifyDrainState();
            return std::unexpected(State_->Failure.Load());
        }
        std::optional<std::size_t> AcquiredIndex;
        if (Slots.End <= Capacity)
        {
            auto Mask = State_->DataMask.load(std::memory_order_acquire);
            while (Mask != ~std::uint64_t{0})
            {
                const auto Index = static_cast<std::size_t>(std::countr_one(Mask));
                if (Index < Slots.Begin || Index >= Slots.End)
                {
                    break;
                }
                const auto Bit = std::uint64_t{1} << Index;
                if (State_->DataMask.compare_exchange_weak(Mask, Mask | Bit, std::memory_order_acq_rel,
                        std::memory_order_acquire))
                {
                    AcquiredIndex = Index;
                    break;
                }
            }
        }
        else
        {
            for (std::size_t Index = Slots.Begin; Index < Slots.End; ++Index)
            {
                if (!State_->ControlUsed[Index - Capacity].exchange(true, std::memory_order_acq_rel))
                {
                    AcquiredIndex = Index;
                    break;
                }
            }
        }
        if (AcquiredIndex)
        {
            const auto Index = *AcquiredIndex;
            Prism::Fault::Failure AllocationFailure;
            SlotData* Data = nullptr;
            try
            {
                Data = &State_->EnsureSlot(Index);
                if (Index < Capacity)
                {
                    if (State_->IoExecutor)
                    {
                        Data->FastWork.emplace(*State_->IoExecutor);
                    }
                    else
                    {
                        Data->Work.emplace(boost::asio::prefer(State_->Reclaimer->Executor(),
                            boost::asio::execution::outstanding_work.tracked));
                    }
                }
            }
            catch (const std::bad_alloc&)
            {
                AllocationFailure = {Prism::Fault::Code::ResourceUnavailable};
            }
            catch (...)
            {
                AllocationFailure = {Prism::Fault::Code::IoError};
            }
            if (AllocationFailure.Failed())
            {
                State_->ReleaseSlotBit(Index);
                State_->Barrier.Leave();
                State_->NotifyDrainState();
                return std::unexpected(AllocationFailure);
            }
            Data->Carrier = std::move(Carrier);
            Operation Result(State_, Index);
            if (Index >= Capacity)
                Data->Returned->async_receive(boost::asio::bind_allocator(State_->CleanupMemory,
                    boost::asio::bind_executor(State_->Reclaimer->Executor(), Retirement(State_, Index))));
            return Result;
        }
        State_->Barrier.Leave();
        State_->NotifyDrainState();
        return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
    }
} // namespace Prism::Transport::Detail
