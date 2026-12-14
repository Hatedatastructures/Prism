/** @file Worker.cpp @brief worker mailbox dispatch、统计与串行消费。 */
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Memory/Container.hpp>
#include <Prism/Infra/Memory/ThreadCache.hpp>
#include <Prism/Network/Dialer/Worker.hpp>
#include <Prism/Runtime/Detail/Mailbox.hpp>
#include <Prism/Runtime/Worker.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <exception>
#include <memory>
#include <utility>

namespace
{
    auto TrimWorkerResources(const std::weak_ptr<Prism::Executor::IoContextOwner>& Weak,
        const std::shared_ptr<Prism::Transport::BufferPool>& RelayBuffers) noexcept
        -> void
    {
        const auto Current = Weak.lock();
        if (!Current)
        {
            return;
        }
        if (RelayBuffers)
        {
            RelayBuffers->Trim();
        }
        if (const auto Closing = Prism::Executor::IoContextOwner::Storage(Current->Io.get_executor()))
        {
            Closing->Collect();
        }
        (void)Current->Pool.ReclaimIdle();
        Prism::Memory::ReclaimThreadCache();
    }

    /** @brief 独占工作线程退休尝试并在作用域退出时释放标记。 */
    class WorkerRetirementLease final
    {
    public:
        /**
         * @brief 尝试独占工作线程退休标志。
         * @param Running 借用的原子标志，须保持有效至守卫析构。
         */
        explicit WorkerRetirementLease(std::atomic<bool>& Running) noexcept : Running_(Running)
        {
            bool Expected = false;
            Owned_ = Running_.compare_exchange_strong(Expected, true, std::memory_order_acq_rel,
                std::memory_order_acquire);
        }

        /** @brief 持有标志时在作用域退出时释放。 */
        ~WorkerRetirementLease()
        {
            if (Owned_)
                Running_.store(false, std::memory_order_release);
        }

        /**
         * @brief 禁止复制退休守卫。
         * @param 1 被禁止复制的守卫。
         */
        WorkerRetirementLease(const WorkerRetirementLease&) = delete;

        /**
         * @brief 禁止复制赋值退休守卫。
         * @param 1 被禁止复制的守卫。
         * @return 此操作已禁用。
         */
        auto operator=(const WorkerRetirementLease&) -> WorkerRetirementLease& = delete;

        /**
         * @brief 查询是否成功取得退休标志。
         * @return 取得时为 true，否则为 false。
         */
        [[nodiscard]] explicit operator bool() const noexcept
        {
            return Owned_;
        }

    private:
        /** @brief 借用的退休尝试运行标志。 */
        std::atomic<bool>& Running_;
        /** @brief 本守卫是否取得运行标志。 */
        bool Owned_{false};
    };
} // namespace

namespace Prism::Runtime
{
    auto Detail::WorkerStatistics::Snapshot() const noexcept
        -> Detail::WorkerStatisticsSnapshot
    {
        return {DispatchAccepted_.load(std::memory_order_relaxed),
            DispatchFull_.load(std::memory_order_relaxed), DispatchClosed_.load(std::memory_order_relaxed),
            DispatchWorkerUnavailable_.load(std::memory_order_relaxed),
            DispatchGenerationRejected_.load(std::memory_order_relaxed),
            CommandsExecuted_.load(std::memory_order_relaxed),
            CommandsFailed_.load(std::memory_order_relaxed)};
    }

    AdmissionReceipt::AdmissionReceipt(std::shared_ptr<Prism::Lifecycle::DrainFence> Fence,
        const Prism::WorkerId Id, const Prism::GenerationId Generation) noexcept
        : Fence_(std::move(Fence)), Id_(Id), Generation_(Generation)
    {
    }

    AdmissionReceipt::~AdmissionReceipt() noexcept
    {
        Release();
    }

    auto AdmissionReceipt::Release() noexcept
        -> void
    {
        if (!Released_.exchange(true, std::memory_order_acq_rel))
        {
            Fence_->Leave();
        }
    }

    auto AdmissionReceipt::Block() noexcept
        -> void
    {
        Fence_->Block();
    }

    auto AdmissionReceipt::Disarm() noexcept
        -> void
    {
        Released_.store(true, std::memory_order_release);
    }

    /** @brief 保存可原子失效的工作线程投递目标。 */
    struct Worker::DispatchTarget final
    {
        /**
         * @brief 保存待投递的工作线程指针。
         * @param Value 借用的工作线程指针。
         */
        explicit DispatchTarget(Worker* Value) : Owner(Value)
        {
        }

        /** @brief 投递目标指针；worker 析构时置空。 */
        std::atomic<Worker*> Owner;
    };

    /** @brief 保存等待投递容量的信号弱引用及后继等待者。 */
    struct Worker::DispatchWaiter final
    {
        /**
         * @brief 保存容量通知通道的弱引用。
         * @param Value 按值接收并转为弱引用的通知通道。
         */
        explicit DispatchWaiter(std::shared_ptr<DispatchSignal> Value) : Signal(std::move(Value))
        {
        }

        /** @brief 容量可用时尝试通知的通道弱引用。 */
        std::weak_ptr<DispatchSignal> Signal;
        /** @brief 等待链中的下一个节点。 */
        std::shared_ptr<DispatchWaiter> Next;
    };

    Detail::SnapGate::SnapGate(boost::asio::any_io_executor Executor) : Released_(std::move(Executor), 1U)
    {
    }

    auto Detail::SnapGate::StoreRetiredStats(Prism::Lifecycle::TaskStats Stats)
        -> void
    {
        RetiredStats_.store(std::make_shared<const Prism::Lifecycle::TaskStats>(std::move(Stats)),
            std::memory_order_release);
    }

    auto Detail::SnapGate::Close() noexcept
        -> bool
    {
        const auto State = Gate_.fetch_or(ClosedBit, std::memory_order_acq_rel);
        return (State & ReaderMask) != 0;
    }

    auto Detail::SnapGate::Snapshot(
        const std::unique_ptr<Prism::Lifecycle::TaskRegistry>& Tasks) const noexcept
        -> Prism::Lifecycle::TaskStats
    {
        auto State = Gate_.load(std::memory_order_acquire);
        while ((State & ClosedBit) == 0)
        {
            if ((State & ReaderMask) == ReaderMask)
            {
                Prism::Lifecycle::TaskStats Failed;
                Failed.DrainBlocked = true;
                return Failed;
            }
            if (Gate_.compare_exchange_weak(State, State + 1, std::memory_order_acq_rel,
                    std::memory_order_acquire))
            {
                if (Tasks)
                {
                    const auto Result = Tasks->Stats();
                    ReleaseReader();
                    return Result;
                }
                ReleaseReader();
                break;
            }
        }
        const auto Retired = RetiredStats_.load(std::memory_order_acquire);
        if (Retired)
            return *Retired;
        Prism::Lifecycle::TaskStats Failed;
        Failed.DrainBlocked = true;
        return Failed;
    }

    auto Detail::SnapGate::WaitForReaders()
        -> boost::asio::awaitable<bool>
    {
        co_await boost::asio::this_coro::reset_cancellation_state(boost::asio::disable_cancellation());
        boost::system::error_code Error;
        co_await Released_.async_receive(boost::asio::redirect_error(boost::asio::use_awaitable, Error));
        co_return !Error;
    }

    auto Detail::SnapGate::ReleaseReader() const noexcept
        -> void
    {
        const auto Previous = Gate_.fetch_sub(1, std::memory_order_acq_rel);
        if ((Previous & ClosedBit) != 0 && (Previous & ReaderMask) == 1)
        {
            (void)Released_.try_send(boost::system::error_code{});
        }
    }

    Worker::Worker() : Worker(Options{})
    {
    }

    Worker::Worker(Options Value)
        : WorkerSessionTraceOwner(Value.Process, Value.Id),
          Resources_(Prism::Resource::WorkerResource::Options{Value.Process, Value.Id, Value.Generation,
              Value.Bytes, std::move(Value.SharedBytes), std::move(Value.Storage)}),
          Scheduler_(Resources_.Execution->Io.get_executor()),
          Work_(Net::any_io_executor(Scheduler_)), Publication_(std::move(Value.Publication)),
          Mailbox_(std::make_unique<Detail::Mailbox>(
              Detail::Mailbox::Options{Value.MailboxCapacity, Value.Generation, Publication_})),
          TaskSnapshots_(Net::any_io_executor(Scheduler_)),
          DispatchTarget_(std::make_shared<DispatchTarget>(this))
    {
        ContextOwner_ = Resources_.Execution;
        RelayBuffers_ = std::make_shared<Prism::Transport::BufferPool>(Resources_.Bytes,
            Net::any_io_executor(Scheduler_));
        DialService_ = std::make_shared<Prism::Network::Services::WorkerDial>(
            Prism::Network::Services::WorkerDialOptions{Net::any_io_executor(Scheduler_), Value.Dns,
                std::chrono::seconds(5), Value.EnableIpv6, {}, Value.Outbound});
        Resources_.Tasks = std::make_unique<Prism::Lifecycle::TaskRegistry>(Net::any_io_executor(Scheduler_));
        AdmissionFence_ = std::make_shared<Prism::Lifecycle::DrainFence>(Resources_.Tasks->Reclaimer());
    }

    auto Worker::Id() const noexcept
        -> Prism::WorkerId
    {
        return Resources_.Id;
    }

    auto Worker::Process() const noexcept
        -> Prism::ProcessId
    {
        return Resources_.Process;
    }

    auto Worker::Generation() const noexcept
        -> Prism::GenerationId
    {
        if (Publication_)
        {
            const auto Current = Publication_->Current();
            if (Current)
                return Current->Id();
        }
        return Resources_.Generation;
    }

    auto Worker::TaskRegistry() noexcept
        -> Prism::Lifecycle::TaskRegistry&
    {
        return *Resources_.Tasks;
    }

    auto Worker::Executor() const
        -> Net::any_io_executor
    {
        return Net::any_io_executor(Scheduler_);
    }

    auto Worker::IsOnExecutor() const noexcept
        -> bool
    {
        return Scheduler_.running_in_this_thread();
    }

    auto Worker::IsRunning() const noexcept
        -> bool
    {
        return Running_.load(std::memory_order_acquire);
    }

    auto Worker::IsAccepting() const noexcept
        -> bool
    {
        return Accepting_.load(std::memory_order_acquire);
    }

    auto Worker::ActiveLoad() const noexcept
        -> std::size_t
    {
        std::size_t Load = Mailbox_ ? Mailbox_->Size() : 0U;
        if (AdmissionFence_)
            Load += AdmissionFence_->Active();
        return Load;
    }

    auto Worker::RequestReclaimIdle() const
        -> void
    {
        const auto Owner = Resources_.Execution;
        if (!Owner || !IsRunning())
            return;
        const auto Weak = std::weak_ptr<Prism::Executor::IoContextOwner>(Owner);
        const auto RelayBuffers = RelayBuffers_;
        Net::post(Scheduler_, [Weak, RelayBuffers] { TrimWorkerResources(Weak, RelayBuffers); });
    }

    auto Worker::Resources() noexcept
        -> Prism::Resource::WorkerResource&
    {
        return Resources_;
    }

    auto Worker::Resources() const noexcept
        -> const Prism::Resource::WorkerResource&
    {
        return Resources_;
    }

    auto Worker::DialService() const noexcept
        -> std::shared_ptr<Prism::Network::Services::WorkerDial>
    {
        return DialService_;
    }

    auto Worker::RelayBuffers() const noexcept
        -> std::shared_ptr<Prism::Transport::BufferPool>
    {
        return RelayBuffers_;
    }

    Worker::~Worker() noexcept
    {
        DispatchTarget_->Owner.store(nullptr, std::memory_order_release);
        Stop();
    }

    auto Worker::Dispatch(const Prism::GenerationId Generation, WorkerDispatchCommand CommandValue)
        -> WorkerDispatchResult
    {
        if (!IsAccepting())
        {
            Stats_.RecordWorkerUnavailable();
            return WorkerDispatchResult::WorkerUnavailable;
        }
        const auto Outcome = Mailbox_->TryPost(Generation, std::move(CommandValue));
        return CompleteDispatch(Outcome.Result, Outcome.Published);
    }

    auto Worker::NotifyWhenDispatchAvailable(std::shared_ptr<DispatchSignal> Signal) noexcept
        -> bool
    {
        if (!Signal)
            return false;
        try
        {
            auto Waiter = std::make_shared<DispatchWaiter>(std::move(Signal));
            auto Previous = DispatchWaiters_.load(std::memory_order_acquire);
            do
            {
                Waiter->Next = Previous;
            }
            while (!DispatchWaiters_.compare_exchange_weak(Previous, Waiter, std::memory_order_seq_cst,
                std::memory_order_acquire));
            HasDispatchWaiters_.store(true, std::memory_order_seq_cst);
        }
        catch (...)
        {
            return false;
        }
        // 注册后重新检查，覆盖注册与 drain/close 并发导致的通知丢失。
        if (!IsAccepting() || Mailbox_->Size() < Mailbox_->Capacity())
            WakeDispatchWaiters();
        return true;
    }

    auto Worker::TryReserveAdmission(const Prism::GenerationId Generation)
        -> std::shared_ptr<AdmissionReceipt>
    {
        auto Retained = false;
        if (Publication_)
        {
            Retained = Publication_->Contains(Generation);
        }
        else
        {
            Retained = Generation == this->Generation();
        }
        if (!Retained || !IsAccepting() || !AdmissionFence_->Enter())
            return {};
        AdmissionReceipt Guard(AdmissionFence_, Id(), Generation);
        auto* RawReceipt = new AdmissionReceipt(AdmissionFence_, Id(), Generation);
        Guard.Disarm();
        auto Receipt = std::shared_ptr<AdmissionReceipt>(RawReceipt);
        auto StillRetained = false;
        if (Publication_)
        {
            StillRetained = Publication_->Contains(Generation);
        }
        else
        {
            StillRetained = Generation == this->Generation();
        }
        if (!IsAccepting() || !StillRetained)
        {
            Receipt->Release();
            return {};
        }
        return Receipt;
    }

    auto Worker::PrepareGeneration(const Prism::GenerationId Base, Prism::Foundation::GenerationPin Candidate)
        -> Net::awaitable<GenerationPrepareAck>
    {
        co_await Net::post(Scheduler_, Net::use_awaitable);
        Prism::Foundation::GenerationPin Current;
        if (Publication_)
        {
            Current = Publication_->Current();
        }
        if (!IsRunning() || !IsAccepting())
            co_return GenerationPrepareAck{Id(), Base, {}, GenerationPrepareStatus::WorkerUnavailable};
        if (!Candidate || !Candidate->Id() || Candidate->Id() <= Base)
        {
            Prism::GenerationId CandidateId{};
            if (Candidate)
            {
                CandidateId = Candidate->Id();
            }
            co_return GenerationPrepareAck{Id(), Base, CandidateId,
                GenerationPrepareStatus::CandidateMismatch};
        }
        if (!Current || Current->Id() != Base)
            co_return GenerationPrepareAck{Id(), Base, Candidate->Id(),
                GenerationPrepareStatus::BaseMismatch};
        co_return GenerationPrepareAck{Id(), Base, Candidate->Id(), GenerationPrepareStatus::Prepared};
    }

    auto Worker::Run()
        -> void
    {
        /** @brief 在作用域内统计正在驱动工作线程的调用。 */
        struct DriverScope final
        {
            /**
             * @brief 增加正在驱动 worker 的调用计数。
             * @param Count 借用的计数器，须保持有效至守卫析构。
             */
            explicit DriverScope(std::atomic<std::size_t>& Count) noexcept : Value(Count)
            {
                Value.fetch_add(1, std::memory_order_release);
            }

            /** @brief 作用域退出时减少驱动调用计数。 */
            ~DriverScope()
            {
                Value.fetch_sub(1, std::memory_order_release);
            }

            /** @brief 借用的驱动调用计数器。 */
            std::atomic<std::size_t>& Value;
        } Driver(DriverCount_);

        if (!IsRunning())
            return;
        Prism::Memory::ResourceScope Scope(Resources_.MemoryResource);
        ContextOwner_->Io.run();
    }

    auto Worker::Pump()
        -> std::size_t
    {
        /** @brief 在作用域内统计正在驱动工作线程的调用。 */
        struct DriverScope final
        {
            /**
             * @brief 增加正在驱动 worker 的调用计数。
             * @param Count 借用的计数器，须保持有效至守卫析构。
             */
            explicit DriverScope(std::atomic<std::size_t>& Count) noexcept : Value(Count)
            {
                Value.fetch_add(1, std::memory_order_release);
            }

            /** @brief 作用域退出时减少驱动调用计数。 */
            ~DriverScope()
            {
                Value.fetch_sub(1, std::memory_order_release);
            }

            /** @brief 借用的驱动调用计数器。 */
            std::atomic<std::size_t>& Value;
        } Driver(DriverCount_);

        if (!IsRunning())
            return 0;
        Prism::Memory::ResourceScope Scope(Resources_.MemoryResource);
        return ContextOwner_->Io.poll();
    }

    auto Worker::Stop() noexcept
        -> void
    {
        WorkerRetirementLease Retirement(RetirementRunning_);
        if (!Retirement)
        {
            if (!Stopping_.exchange(true, std::memory_order_acq_rel))
            {
                CloseAdmission();
                Running_.store(false, std::memory_order_release);
            }
            ContextOwner_->Io.stop();
            return;
        }
        if (!Stopping_.exchange(true, std::memory_order_acq_rel))
        {
            CloseAdmission();
            Running_.store(false, std::memory_order_release);
        }
        auto AllowTaskRetirement = true;
        if (Resources_.Tasks)
        {
            Resources_.Tasks->Seal();
            (void)Resources_.Tasks->Cancel();
            try
            {
                TaskSnapshots_.StoreRetiredStats(Resources_.Tasks->Stats());
            }
            catch (...)
            {
                AllowTaskRetirement = false;
            }
        }
        if (TaskSnapshots_.Close())
            AllowTaskRetirement = false;
        if (DriverCount_.load(std::memory_order_acquire) != 0)
        {
            Work_.reset();
            ContextOwner_->Io.stop();
            return;
        }

        try
        {
            if (ContextOwner_->Io.stopped())
                ContextOwner_->Io.restart();
            (void)(AllowTaskRetirement && Resources_.Tasks && CanRetireEmptyTasks() &&
                DrainAndRetireEmptyTasks());
            const auto Storage = Prism::Executor::IoContextOwner::Storage(Executor());
            Storage->Collect();
            if (!Resources_.Tasks && Storage->Pending() != 0U && !ContextOwner_->Fatal->HasFailure())
            {
                if (ContextOwner_->Io.stopped())
                    ContextOwner_->Io.restart();
                Storage->Retry();
                Work_.reset();
                ContextOwner_->Io.run();
                Storage->Collect();
            }
        }
        catch (...)
        {
            ContextOwner_->Fatal->Publish(std::current_exception());
        }
        Work_.reset();
        if (!ContextOwner_->Io.stopped())
            ContextOwner_->Io.stop();
    }

    auto Worker::CloseAdmission() noexcept
        -> void
    {
        Accepting_.store(false, std::memory_order_release);
        AdmissionFence_->Seal();
        Mailbox_->Close();
        WakeDispatchWaiters();
    }

    auto Worker::Shutdown()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (ShutdownDrained_.load(std::memory_order_acquire))
            co_return std::expected<void, Prism::Fault::Failure>{};
        WorkerRetirementLease Retirement(RetirementRunning_);
        if (!Retirement)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
        CloseAdmission();
        if (!Resources_.Tasks || ContextOwner_->Fatal->HasFailure() || ContextOwner_->Io.stopped())
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});

        const auto Reclaimer = Resources_.Tasks->Reclaimer();
        const auto TaskExecutor = Resources_.Tasks->Executor();
        const auto Storage = Prism::Executor::IoContextOwner::Storage(Executor());
        (void)Resources_.Tasks->Cancel();
        co_await Net::post(Scheduler_, Net::use_awaitable);
        // CloseAdmission 后不会再有新预约，等待并发在途槽位发布并由邮箱排空。
        for (std::size_t Turn = 0; Turn < 64U; ++Turn)
        {
            if (Mailbox_->Size() == 0 && !DrainPosted_.load(std::memory_order_acquire))
            {
                break;
            }
            if (Mailbox_->HasPublished() && !DrainPosted_.load(std::memory_order_acquire))
            {
                DrainMailbox();
                if (Mailbox_->Size() == 0 && !DrainPosted_.load(std::memory_order_acquire))
                {
                    break;
                }
            }
            co_await Net::post(Scheduler_, Net::use_awaitable);
        }
        if (Mailbox_->Size() != 0 || DrainPosted_.load(std::memory_order_acquire))
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        const auto Drained = co_await Resources_.Tasks->Drain();
        if (!Drained)
            co_return std::unexpected(Drained.error());
        const auto AdmissionsDrained = co_await AdmissionFence_->Drain();
        if (!AdmissionsDrained)
            co_return std::unexpected(AdmissionsDrained.error());
        if (!DialService_)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        const auto DialServiceStopped = co_await DialService_->Shutdown();
        if (!DialServiceStopped)
            co_return std::unexpected(DialServiceStopped.error());
        co_await Net::post(TaskExecutor, Net::use_awaitable);
        if (!IsShutdownFenceClear(Reclaimer, Storage))
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});

        const auto FinalTaskStats = Resources_.Tasks->Stats();
        TaskSnapshots_.StoreRetiredStats(FinalTaskStats);
        if (TaskSnapshots_.Close() && !(co_await TaskSnapshots_.WaitForReaders()))
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        co_await Net::post(TaskExecutor, Net::use_awaitable);
        if (!IsRetirementFenceClear(Reclaimer, Storage))
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        Resources_.Tasks.reset();
        ShutdownDrained_.store(true, std::memory_order_release);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto Worker::Snapshot() const noexcept
        -> WorkerSnapshot
    {
        const auto Tasks = TaskSnapshots_.Snapshot(Resources_.Tasks);
        const auto Stats = Stats_.Snapshot();
        return WorkerSnapshot{Resources_.Process, Resources_.Id, Generation(), IsRunning(), IsAccepting(),
            Mailbox_->Size(), Mailbox_->Capacity(), Tasks.Active, Tasks.Started, Tasks.Completed,
            Tasks.Cancelled, Stats.DispatchAccepted, Stats.DispatchFull, Stats.DispatchClosed,
            Stats.DispatchWorkerUnavailable, Stats.DispatchGenerationRejected, Stats.CommandsExecuted,
            Stats.CommandsFailed};
    }

    auto Worker::IsShutdownFenceClear(const std::shared_ptr<Prism::Executor::ExecutorReaper>& Reclaimer,
        const std::shared_ptr<Prism::Executor::CloseStore>& Storage) const noexcept
        -> bool
    {
        const auto Tasks = Resources_.Tasks->Stats();
        return !ContextOwner_->Fatal->HasFailure() && !ContextOwner_->Io.stopped() && Tasks.Active == 0 &&
            !Tasks.DrainBlocked && Mailbox_->Size() == 0 && !DrainPosted_.load(std::memory_order_acquire) &&
            Reclaimer->Pending() == 0 && Reclaimer->QuarantinedCount() == 0 &&
            Reclaimer->ActionFailures() == 0 && !Storage->IsSealed();
    }

    auto Worker::IsRetirementFenceClear(const std::shared_ptr<Prism::Executor::ExecutorReaper>& Reclaimer,
        const std::shared_ptr<Prism::Executor::CloseStore>& Storage) const noexcept
        -> bool
    {
        return !ContextOwner_->Fatal->HasFailure() && !ContextOwner_->Io.stopped() && Mailbox_->Size() == 0 &&
            !DrainPosted_.load(std::memory_order_acquire) && Reclaimer->Pending() == 0 &&
            Reclaimer->QuarantinedCount() == 0 && Reclaimer->ActionFailures() == 0 && !Storage->IsSealed();
    }

    auto Worker::CanRetireEmptyTasks() const noexcept
        -> bool
    {
        if (!Resources_.Tasks || !ContextOwner_ || ContextOwner_->Fatal->HasFailure() ||
            ContextOwner_->Io.stopped() || Scheduler_.running_in_this_thread())
            return false;
        const auto Snapshot = Resources_.Tasks->Stats();
        const auto Reclaimer = Resources_.Tasks->Reclaimer();
        if (Snapshot.Active != 0 || Snapshot.DrainBlocked || Snapshot.Quarantined != 0 ||
            !Reclaimer->CanDispatch() || Reclaimer->IsQuarantined() || Reclaimer->QuarantinedCount() != 0 ||
            Reclaimer->ActionFailures() != 0)
            return false;
        try
        {
            return !Prism::Executor::IoContextOwner::Storage(Executor())->IsSealed();
        }
        catch (...)
        {
            return false;
        }
    }

    auto Worker::RetireEmptyTasks(std::unique_ptr<Prism::Lifecycle::TaskRegistry> Registry,
        std::shared_ptr<Prism::Network::Services::WorkerDial> DialService)
        -> Net::awaitable<bool>
    {
        if (!Registry || !DialService)
            co_return false;
        const auto Drained = co_await Registry->Drain();
        if (!Drained)
            co_return false;
        const auto DialServiceStopped = co_await DialService->Shutdown();
        if (!DialServiceStopped)
            co_return false;
        const auto Snapshot = Registry->Stats();
        if (Snapshot.Active != 0 || Snapshot.DrainBlocked || Snapshot.Quarantined != 0)
            co_return false;
        Registry.reset();
        co_return true;
    }

    auto Worker::DrainAndRetireEmptyTasks() noexcept
        -> bool
    {
        const auto Reclaimer = Resources_.Tasks->Reclaimer();
        const auto Fatal = ContextOwner_->Fatal;
        std::shared_ptr<Prism::Executor::CloseStore> Storage;
        std::shared_ptr<EmptyTaskRetirement> Outcome;
        std::size_t StoragePendingBefore = 0;
        try
        {
            Storage = Prism::Executor::IoContextOwner::Storage(Executor());
            StoragePendingBefore = Storage->Pending();
            Outcome = std::make_shared<EmptyTaskRetirement>();
            auto Registry = std::move(Resources_.Tasks);
            (void)Registry->Cancel();
            Net::co_spawn(Scheduler_, RetireEmptyTasks(std::move(Registry), DialService_),
                [Outcome, Fatal](std::exception_ptr Error, const bool Completed)
                {
                    if (Error)
                    {
                        Fatal->Publish(std::move(Error));
                        Outcome->Failed.store(true, std::memory_order_release);
                        return;
                    }
                    Outcome->Retired.store(Completed, std::memory_order_release);
                });
            Work_.reset();
            ContextOwner_->Io.run();
        }
        catch (...)
        {
            Fatal->Publish(std::current_exception());
            Work_.reset();
            ContextOwner_->Io.stop();
            return false;
        }
        Storage->Collect();
        return Outcome->Retired.load(std::memory_order_acquire) &&
            !Outcome->Failed.load(std::memory_order_acquire) && !Fatal->HasFailure() &&
            !Storage->IsSealed() && Storage->Pending() <= StoragePendingBefore && Reclaimer->Pending() == 0 &&
            Reclaimer->QuarantinedCount() == 0 && Reclaimer->ActionFailures() == 0;
    }

    auto Worker::Record(const WorkerDispatchResult Result) noexcept
        -> void
    {
        switch (Result)
        {
        case WorkerDispatchResult::Accepted:
            Stats_.RecordAccepted();
            break;
        case WorkerDispatchResult::Full:
            Stats_.RecordFull();
            break;
        case WorkerDispatchResult::Closed:
            Stats_.RecordClosed();
            break;
        case WorkerDispatchResult::WorkerUnavailable:
            Stats_.RecordWorkerUnavailable();
            break;
        case WorkerDispatchResult::GenerationRejected:
            Stats_.RecordGenerationRejected();
            break;
        }
    }

    auto Worker::CompleteDispatch(const WorkerDispatchResult Result, const bool Published) noexcept
        -> WorkerDispatchResult
    {
        Record(Result);
        if (Published)
            Notify();
        return Result;
    }

    auto Worker::Notify() noexcept
        -> void
    {
        bool Expected = false;
        if (!DrainPosted_.compare_exchange_strong(Expected, true, std::memory_order_seq_cst,
                std::memory_order_seq_cst))
            return;
        try
        {
            const auto Weak = std::weak_ptr<DispatchTarget>(DispatchTarget_);
            Net::post(Scheduler_,
                [Weak]
                {
                    if (const auto Target = Weak.lock())
                        if (auto* Owner = Target->Owner.load(std::memory_order_acquire))
                            Owner->DrainMailbox();
                });
        }
        catch (...)
        {
            DrainPosted_.store(false, std::memory_order_release);
            Stop();
        }
    }

    auto Worker::DrainMailbox() noexcept
        -> void
    {
        constexpr std::size_t MaxDrainBatch{64U};
        std::size_t Executed = 0U;
        Detail::Mailbox::Command CommandValue;
        while (Mailbox_->TryReceive(CommandValue))
        {
            if (!IsAccepting())
            {
                CommandValue = {};
                continue;
            }
            try
            {
                if (CommandValue)
                    CommandValue();
                Stats_.RecordExecuted();
            }
            catch (...)
            {
                Stats_.RecordFailed();
            }
            CommandValue = {};
            if (++Executed >= MaxDrainBatch)
            {
                break;
            }
        }
        DrainPosted_.store(false, std::memory_order_seq_cst);
        WakeDispatchWaiters();
        if (Mailbox_->HasPublished())
            Notify();
    }

    auto Worker::WakeDispatchWaiters() noexcept
        -> void
    {
        if (!HasDispatchWaiters_.load(std::memory_order_seq_cst))
            return;
        HasDispatchWaiters_.store(false, std::memory_order_seq_cst);
        auto Waiter = DispatchWaiters_.exchange({}, std::memory_order_seq_cst);
        while (Waiter)
        {
            auto Next = std::move(Waiter->Next);
            try
            {
                if (const auto Signal = Waiter->Signal.lock())
                    (void)Signal->try_send(boost::system::error_code{});
            }
            catch (...)
            {
                // 保留 worker 关闭路径的 noexcept 契约。
            }
            Waiter = std::move(Next);
        }
    }
} // namespace Prism::Runtime
