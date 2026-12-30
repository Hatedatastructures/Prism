/**
 * @file WorkGroup.cpp
 * @brief worker 集合调度与统一排空实现。
 */
#include <Prism/Runtime/WorkGroup.hpp>

#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <exception>
#include <iterator>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <system_error>
#include <utility>

namespace Prism::Runtime
{
    namespace Detail
    {
        using ShutdownSignal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

        /** @brief 通知只借用等待者的 channel；解绑与并发通知同步后才能销毁执行域。 */
        class ShutdownSignalRelay final
        {
        public:
            explicit ShutdownSignalRelay(ShutdownSignal& Value) noexcept : Signal_(&Value)
            {
            }

            auto Notify() noexcept
                -> void
            {
                std::lock_guard Lock(Mutex_);
                if (!Signal_)
                    return;
                try
                {
                    (void)Signal_->try_send(boost::system::error_code{});
                }
                catch (...)
                {
                }
            }

            auto Detach() noexcept
                -> void
            {
                std::lock_guard Lock(Mutex_);
                Signal_ = nullptr;
            }

        private:
            std::mutex Mutex_;
            ShutdownSignal* Signal_;
        };

        /** @brief 跨超时保留 worker 结果；不持有调用者 executor 或 channel。 */
        struct WorkerShutdownJoin final
        {
            explicit WorkerShutdownJoin(const std::size_t Count) : Expected(Count)
            {
            }

            auto Notify() noexcept
                -> void
            {
                if (const auto Relay = Notification.load(std::memory_order_acquire))
                    Relay->Notify();
            }

            const std::size_t Expected;
            Prism::Fault::FailState FirstFailure;
            std::atomic<std::size_t> Completed{0};
            std::atomic<std::shared_ptr<ShutdownSignalRelay>> Notification;
        };
    } // namespace Detail

    namespace
    {
        using ProgressSignal = Detail::ShutdownSignal;

        /** @brief 将关闭资源存储的进度变化转发给停机等待者。 */
        class StorageProgressObserver final : public Prism::Executor::ClosingProgressObserver
        {
        public:
            explicit StorageProgressObserver(std::shared_ptr<Detail::ShutdownSignalRelay> Value)
                : Relay_(std::move(Value))
            {
            }

            auto OnProgress(std::uint64_t) noexcept
                -> void override
            {
                Relay_->Notify();
            }

        private:
            std::shared_ptr<Detail::ShutdownSignalRelay> Relay_;
        };

        /** @brief 在作用域内绑定工作线程停机通知。 */
        struct ShutdownNotification final
        {
            ShutdownNotification(std::shared_ptr<Detail::WorkerShutdownJoin> Value,
                std::shared_ptr<Detail::ShutdownSignalRelay> RelayValue) noexcept
                : Join(std::move(Value)), Relay(std::move(RelayValue))
            {
                Join->Notification.store(Relay, std::memory_order_release);
            }

            ~ShutdownNotification() noexcept
            {
                Join->Notification.store({}, std::memory_order_release);
                Relay->Detach();
            }

            std::shared_ptr<Detail::WorkerShutdownJoin> Join;
            std::shared_ptr<Detail::ShutdownSignalRelay> Relay;
        };

        /** @brief 在作用域退出时解除关闭资源存储的进度通知。 */
        struct StorageNotification final
        {
            ~StorageNotification() noexcept
            {
                Storage->ObserveProgress({});
                Relay->Detach();
            }

            std::shared_ptr<Prism::Executor::CloseStore> Storage;
            std::shared_ptr<Detail::ShutdownSignalRelay> Relay;
        };

        [[nodiscard]] auto ClosingFailureFromException(std::exception_ptr Error) noexcept
            -> Prism::Fault::Failure
        {
            return Prism::Fault::FromException(std::move(Error), Prism::Fault::Code::Blocked,
                Prism::Fault::Code::Blocked);
        }

        auto RecordFirst(std::optional<Prism::Fault::Failure>& First,
            const Prism::Fault::Failure Failure) noexcept
            -> void
        {
            if (Failure.Failed() && !First)
                First = Failure;
        }

        /** @brief 汇集工作线程停机结果并通知等待者。 */
        struct WorkerShutdownCompletion final
        {
            std::shared_ptr<Detail::WorkerShutdownJoin> Join;

            auto operator()(std::exception_ptr Exception,
                std::expected<void, Prism::Fault::Failure> Result) noexcept
                -> void
            {
                if (Exception)
                    Join->FirstFailure.Record(ClosingFailureFromException(std::move(Exception)));
                else if (!Result)
                    Join->FirstFailure.Record(Result.error());
                Join->Completed.fetch_add(1U, std::memory_order_release);
                Join->Notify();
            }
        };

        [[nodiscard]] auto FirstWorkerFailureOr(const Detail::WorkerShutdownJoin& Join,
            const Prism::Fault::Failure Fallback) noexcept
            -> Prism::Fault::Failure
        {
            const auto First = Join.FirstFailure.Load();
            if (First.Failed())
            {
                return First;
            }
            return Fallback;
        }

        [[nodiscard]] auto RunWorkerShutdown(std::shared_ptr<Worker> Owner)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            const auto WaitLimit = std::chrono::steady_clock::now() + std::chrono::seconds{5};
            Net::steady_timer RetryTimer(Owner->Executor());
            while (true)
            {
                const auto Result = co_await Owner->Shutdown();
                if (Result || Result.error().Code != Prism::Fault::Code::WouldBlock ||
                    Owner->IsShutdownDrained())
                {
                    if (Owner->IsShutdownDrained())
                    {
                        co_return std::expected<void, Prism::Fault::Failure>{};
                    }
                    co_return Result;
                }
                if (std::chrono::steady_clock::now() >= WaitLimit)
                {
                    co_return Result;
                }
                RetryTimer.expires_after(std::chrono::milliseconds{2});
                boost::system::error_code TimerError;
                co_await RetryTimer.async_wait(Net::redirect_error(Net::use_awaitable, TimerError));
            }
        }
    } // namespace

    WorkGroup::WorkGroup() : WorkGroup(Options{})
    {
    }

    WorkGroup::WorkGroup(Options Value)
        : Process_(Value.Process), Generation_(Value.Generation), Publication_(std::move(Value.Publication)),
          Stopping_(false)
    {
        const auto Count = Prism::Foundation::ResolveWorkerCount(Value.WorkerCount);
        auto SharedBytes = std::move(Value.SharedBytes);
        if (!SharedBytes)
        {
            SharedBytes = std::make_shared<Prism::Memory::BytePool>(Value.Bytes);
        }
        Workers_.reserve(Count);
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            Workers_.push_back(std::make_shared<Worker>(Worker::Options{Value.Process,
                Prism::WorkerId{static_cast<std::uint64_t>(Index + 1)}, Value.Generation,
                Value.MailboxCapacity, Value.Dns, Publication_, Value.Bytes, SharedBytes, Value.Storage,
                Value.Outbound, Value.EnableIpv6}));
        }
    }

    WorkGroup::~WorkGroup() noexcept
    {
        Stop();
    }

    auto WorkGroup::Process() const noexcept
        -> Prism::ProcessId
    {
        return Process_;
    }

    auto WorkGroup::Generation() const noexcept
        -> Prism::GenerationId
    {
        if (Publication_)
        {
            const auto Current = Publication_->Current();
            if (Current)
                return Current->Id();
        }
        return Generation_;
    }

    auto WorkGroup::PrepareGeneration(const Prism::GenerationId Base,
        Prism::Foundation::GenerationPin Candidate)
        -> Net::awaitable<std::expected<std::vector<GenerationPrepareAck>, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (Workers_.empty() || !Candidate || Candidate->Id() <= Base || Generation() != Base)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});

        std::vector<GenerationPrepareAck> Acknowledgements;
        Acknowledgements.reserve(Workers_.size());
        for (const auto& WorkerValue : Workers_)
        {
            if (!WorkerValue)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            auto Ack = co_await WorkerValue->PrepareGeneration(Base, Candidate);
            if (Ack.Status != GenerationPrepareStatus::Prepared)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
            Acknowledgements.push_back(std::move(Ack));
        }
        co_return Acknowledgements;
    }

    auto WorkGroup::Size() const noexcept
        -> std::size_t
    {
        return Workers_.size();
    }

    WorkGroup::ListenerCursor::ListenerCursor(WorkGroup* Group) noexcept : Group_(Group)
    {
        if (Group_ && Group_->Size() > 1U)
        {
            const auto Index = Group_->NextListener_.fetch_add(1U, std::memory_order_relaxed);
            Next_.store(Index, std::memory_order_relaxed);
        }
    }

    auto WorkGroup::ListenerCursor::Select() noexcept
        -> Worker*
    {
        if (!Group_)
        {
            return nullptr;
        }
        const auto& Workers = Group_->Workers_;
        const auto Count = Workers.size();
        if (Count == 0U || Group_->Stopping_.load(std::memory_order_acquire))
        {
            return nullptr;
        }
        if (Count == 1U)
        {
            if (!Workers.front()->IsAccepting())
            {
                return nullptr;
            }
            return Workers.front().get();
        }
        const auto Start = Next_.fetch_add(1U, std::memory_order_relaxed) % Count;
        auto* First = Workers[Start].get();
        if (First->IsAccepting())
        {
            auto BestLoad = First->ActiveLoad();
            if (BestLoad == 0U)
            {
                return First;
            }
            auto* Best = First;
            if (Count <= 8U)
            {
                for (std::size_t Offset = 1U; Offset < Count; ++Offset)
                {
                    auto* Candidate = Workers[(Start + Offset) % Count].get();
                    if (!Candidate->IsAccepting())
                    {
                        continue;
                    }
                    const auto CandidateLoad = Candidate->ActiveLoad();
                    if (CandidateLoad < BestLoad)
                    {
                        Best = Candidate;
                        BestLoad = CandidateLoad;
                        if (BestLoad == 0U)
                        {
                            break;
                        }
                    }
                }
                return Best;
            }
            const std::array<std::size_t, 2U> Probes{(Start + 1U) % Count, (Start + Count / 2U) % Count};
            for (const auto ProbeIndex : Probes)
            {
                auto* Candidate = Workers[ProbeIndex].get();
                if (!Candidate->IsAccepting())
                {
                    continue;
                }
                const auto CandidateLoad = Candidate->ActiveLoad();
                if (CandidateLoad < BestLoad)
                {
                    Best = Candidate;
                    BestLoad = CandidateLoad;
                }
            }
            return Best;
        }
        // 轮到已排空的线程时查找仍开放且负载最轻的入口。
        Worker* Fallback = nullptr;
        std::size_t FallbackLoad = (std::numeric_limits<std::size_t>::max)();
        for (std::size_t Offset = 1U; Offset < Count; ++Offset)
        {
            auto* Candidate = Workers[(Start + Offset) % Count].get();
            if (!Candidate->IsAccepting())
            {
                continue;
            }
            const auto CandidateLoad = Candidate->ActiveLoad();
            if (Fallback == nullptr || CandidateLoad < FallbackLoad)
            {
                Fallback = Candidate;
                FallbackLoad = CandidateLoad;
                if (FallbackLoad == 0U)
                {
                    break;
                }
            }
        }
        return Fallback;
    }

    auto WorkGroup::RequestReclaimIdle() const
        -> void
    {
        if (Stopping_.load(std::memory_order_acquire))
            return;
        for (const auto& WorkerValue : Workers_)
            WorkerValue->RequestReclaimIdle();
    }

    auto WorkGroup::Find(const Prism::WorkerId Id) noexcept
        -> Worker*
    {
        if (!Id || Id.Value() == 0 || Id.Value() > Workers_.size())
            return nullptr;
        return Workers_[static_cast<std::size_t>(Id.Value() - 1)].get();
    }

    auto WorkGroup::Find(const Prism::WorkerId Id) const noexcept
        -> const Worker*
    {
        if (!Id || Id.Value() == 0 || Id.Value() > Workers_.size())
            return nullptr;
        return Workers_[static_cast<std::size_t>(Id.Value() - 1)].get();
    }

    auto WorkGroup::Dispatch(const Prism::WorkerId Id, const Prism::GenerationId Generation,
        WorkerDispatchCommand CommandValue)
        -> WorkerDispatchResult
    {
        auto* WorkerValue = Find(Id);
        if (!WorkerValue || Stopping_.load(std::memory_order_acquire))
            return WorkerDispatchResult::WorkerUnavailable;
        return WorkerValue->Dispatch(Generation, std::move(CommandValue));
    }

    auto WorkGroup::Dispatch(const Prism::GenerationId Generation, WorkerDispatchCommand CommandValue)
        -> WorkerDispatchResult
    {
        if (Stopping_.load(std::memory_order_acquire) || Workers_.empty())
            return WorkerDispatchResult::WorkerUnavailable;
        const auto Index = NextWorker_.fetch_add(1, std::memory_order_relaxed) % Workers_.size();
        return Workers_[Index]->Dispatch(Generation, std::move(CommandValue));
    }

    auto WorkGroup::DrainWorker(const Prism::WorkerId Id, const Prism::GenerationId Generation)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (Stopping_.load(std::memory_order_acquire))
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        auto Retained = Generation == Generation_;
        if (Publication_)
        {
            Retained = Publication_->Contains(Generation);
        }
        const bool HasTarget = Retained && Find(Id);
        if (!HasTarget)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }

        const auto& Owner = Workers_[static_cast<std::size_t>(Id.Value() - 1U)];
        Owner->CloseAdmission();
        if (Owner->IsShutdownDrained())
        {
            co_return std::expected<void, Prism::Fault::Failure>{};
        }
        try
        {
            const auto Executor = Owner->Executor();
            if (!Prism::Executor::ExecutorReaper::CanDispatch(Executor))
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            co_return co_await Net::co_spawn(Executor, RunWorkerShutdown(Owner), Net::use_awaitable);
        }
        catch (...)
        {
            co_return std::unexpected(ClosingFailureFromException(std::current_exception()));
        }
    }

    auto WorkGroup::Shutdown(const std::chrono::steady_clock::time_point Deadline)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (ShutdownDrained_.load(std::memory_order_acquire))
            co_return std::expected<void, Prism::Fault::Failure>{};
        if (ShutdownRunning_.exchange(true, std::memory_order_acq_rel))
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});

        /** @brief 在工作线程组停机尝试结束时释放运行标记。 */
        struct ShutdownAttempt final
        {
            std::atomic<bool>& Running;

            ~ShutdownAttempt()
            {
                Running.store(false, std::memory_order_release);
            }
        } Attempt{ShutdownRunning_};

        Stopping_.store(true, std::memory_order_release);
        std::optional<Prism::Fault::Failure> FirstFailure;
        const auto CallerExecutor = co_await Net::this_coro::executor;
        for (const auto& WorkerValue : Workers_)
            if (WorkerValue)
                WorkerValue->CloseAdmission();
        if (!Workers_.empty())
        {
            if (!ShutdownJoin_)
            {
                ShutdownJoin_ = std::make_shared<Detail::WorkerShutdownJoin>(Workers_.size());
                const auto Join = ShutdownJoin_;
                for (const auto& WorkerValue : Workers_)
                {
                    if (!WorkerValue ||
                        !Prism::Executor::ExecutorReaper::CanDispatch(WorkerValue->Executor()))
                    {
                        Join->FirstFailure.Record({Prism::Fault::Code::Blocked});
                        Join->Completed.fetch_add(1U, std::memory_order_release);
                        continue;
                    }
                    try
                    {
                        Net::co_spawn(WorkerValue->Executor(), RunWorkerShutdown(WorkerValue),
                            WorkerShutdownCompletion{Join});
                    }
                    catch (...)
                    {
                        Join->FirstFailure.Record(ClosingFailureFromException(std::current_exception()));
                        Join->Completed.fetch_add(1U, std::memory_order_release);
                    }
                }
            }
            const auto Join = ShutdownJoin_;
            ProgressSignal Arrived(CallerExecutor, 1U);
            auto Relay = std::make_shared<Detail::ShutdownSignalRelay>(Arrived);
            const ShutdownNotification Registration(Join, std::move(Relay));
            while (Join->Completed.load(std::memory_order_acquire) < Join->Expected)
            {
                Net::steady_timer Timer(CallerExecutor);
                Timer.expires_at(Deadline);
                boost::system::error_code ArrivalError;
                boost::system::error_code TimerError;
                using Net::experimental::awaitable_operators::operator||;
                const auto Waited =
                    co_await (Arrived.async_receive(Net::redirect_error(Net::use_awaitable, ArrivalError)) ||
                        Timer.async_wait(Net::redirect_error(Net::use_awaitable, TimerError)));
                if (Waited.index() == 1U && Join->Completed.load(std::memory_order_acquire) < Join->Expected)
                {
                    if (TimerError)
                        co_return std::unexpected(FirstWorkerFailureOr(*Join,
                            Prism::Fault::FromNative(static_cast<std::error_code>(TimerError))));
                    co_return std::unexpected(
                        FirstWorkerFailureOr(*Join, Prism::Fault::Failure{Prism::Fault::Code::Timeout}));
                }
                if (ArrivalError && ArrivalError != Net::error::operation_aborted)
                    co_return std::unexpected(FirstWorkerFailureOr(*Join,
                        Prism::Fault::FromNative(static_cast<std::error_code>(ArrivalError))));
            }
            RecordFirst(FirstFailure, Join->FirstFailure.Load());
            ShutdownJoin_.reset();
        }
        if (!Workers_.empty())
        {
            try
            {
                const auto Executor = Workers_.front()->Executor();
                co_await RetireClosingStorage(
                    ClosingSettlement{Prism::Executor::IoContextOwner::Storage(Executor), CallerExecutor,
                        Deadline},
                    FirstFailure);
            }
            catch (...)
            {
                RecordFirst(FirstFailure, ClosingFailureFromException(std::current_exception()));
            }
        }
        if (FirstFailure)
            co_return std::unexpected(*FirstFailure);
        ShutdownDrained_.store(true, std::memory_order_release);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto WorkGroup::RetireClosingStorage(ClosingSettlement Settlement,
        std::optional<Prism::Fault::Failure>& FirstFailure)
        -> Net::awaitable<void>
    {
        if (!Settlement.Storage)
        {
            RecordFirst(FirstFailure, {Prism::Fault::Code::Blocked});
            co_return;
        }
        ProgressSignal Signal(Settlement.Executor, 1U);
        auto Relay = std::make_shared<Detail::ShutdownSignalRelay>(Signal);
        auto Observer = std::make_shared<StorageProgressObserver>(Relay);
        Settlement.Storage->ObserveProgress(Observer);
        const StorageNotification Registration{Settlement.Storage, std::move(Relay)};
        while (true)
        {
            Settlement.Storage->Collect();
            if (!Settlement.Storage->HasPendingExcept(nullptr))
            {
                co_return;
            }
            if (Settlement.Storage->IsSealed())
            {
                RecordFirst(FirstFailure, {Prism::Fault::Code::Blocked});
                break;
            }
            const auto Now = std::chrono::steady_clock::now();
            if (Now >= Settlement.Deadline)
            {
                RecordFirst(FirstFailure, {Prism::Fault::Code::Timeout});
                break;
            }
            try
            {
                Settlement.Storage->Retry();
            }
            catch (...)
            {
                RecordFirst(FirstFailure, ClosingFailureFromException(std::current_exception()));
            }
            Settlement.Storage->Collect();
            if (!Settlement.Storage->HasPendingExcept(nullptr))
            {
                co_return;
            }

            Net::steady_timer Slice(Settlement.Executor);
            Slice.expires_at((std::min)(Settlement.Deadline, Now + std::chrono::milliseconds(10)));
            boost::system::error_code SignalError;
            boost::system::error_code TimerError;
            using Net::experimental::awaitable_operators::operator||;
            const auto Waited =
                co_await (Signal.async_receive(Net::redirect_error(Net::use_awaitable, SignalError)) ||
                    Slice.async_wait(Net::redirect_error(Net::use_awaitable, TimerError)));
            if (Waited.index() == 0U)
                Slice.cancel();
            if (TimerError && TimerError != Net::error::operation_aborted)
            {
                RecordFirst(FirstFailure, Prism::Fault::FromNative(static_cast<std::error_code>(TimerError)));
                break;
            }
            if (SignalError && SignalError != Net::error::operation_aborted)
            {
                RecordFirst(FirstFailure,
                    Prism::Fault::FromNative(static_cast<std::error_code>(SignalError)));
                break;
            }
        }
    }

    auto WorkGroup::Stop() noexcept
        -> void
    {
        Stopping_.store(true, std::memory_order_release);
        for (const auto& WorkerValue : Workers_)
            if (WorkerValue)
                WorkerValue->Stop();
    }

    auto WorkGroup::IsStopping() const noexcept
        -> bool
    {
        return Stopping_.load(std::memory_order_acquire);
    }

    auto WorkGroup::HasActiveTasks() const noexcept
        -> bool
    {
        for (const auto& WorkerValue : Workers_)
        {
            if (WorkerValue && WorkerValue->Snapshot().ActiveTasks != 0U)
            {
                return true;
            }
        }
        return false;
    }

    auto WorkGroup::Snapshot() const
        -> std::vector<WorkerSnapshot>
    {
        std::vector<WorkerSnapshot> Result;
        Result.reserve(Workers_.size());
        for (const auto& WorkerValue : Workers_)
            if (WorkerValue)
                Result.push_back(WorkerValue->Snapshot());
        return Result;
    }

    auto WorkGroup::QuerySessionTrace(const SessionTraceQuery& QueryValue) const
        -> SessionTraceSnapshot
    {
        SessionTraceSnapshot Result;
        Result.Process = Process_;
        if (QueryValue.Process && QueryValue.Process != Process_)
            return Result;
        for (const auto& WorkerValue : Workers_)
        {
            if (!WorkerValue)
                continue;
            auto Local = WorkerValue->TraceRing()->Query(QueryValue);
            Result.HasMore = Result.HasMore || Local.HasMore;
            Result.Records.insert(Result.Records.end(), std::make_move_iterator(Local.Records.begin()),
                std::make_move_iterator(Local.Records.end()));
            Result.Cursors.insert(Result.Cursors.end(), Local.Cursors.begin(), Local.Cursors.end());
            Result.Loss.insert(Result.Loss.end(), Local.Loss.begin(), Local.Loss.end());
        }
        std::sort(Result.Records.begin(), Result.Records.end(), SessionTraceRecordLess);
        return Result;
    }

    auto WorkGroup::SessionTraceRecordLess(const SessionTraceRecord& Left, const SessionTraceRecord& Right)
        -> bool
    {
        if (Left.UtcUnixNanoseconds != Right.UtcUnixNanoseconds)
            return Left.UtcUnixNanoseconds < Right.UtcUnixNanoseconds;
        if (Left.Identity.Worker != Right.Identity.Worker)
            return Left.Identity.Worker < Right.Identity.Worker;
        return Left.Sequence < Right.Sequence;
    }
} // namespace Prism::Runtime
