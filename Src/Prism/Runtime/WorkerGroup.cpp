/** @file WorkerGroup.cpp @brief worker 集合调度与统一排空实现。 */
#include <Prism/Foundation/Executor/ContextOwner.hpp>
#include <Prism/Runtime/WorkerGroup.hpp>

#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <chrono>
#include <exception>
#include <iterator>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>

namespace Prism::Runtime
{
    namespace
    {
        using ProgressSignal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

        class StorageProgressObserver final : public Prism::Executor::ClosingProgressObserver
        {
        public:
            explicit StorageProgressObserver(std::shared_ptr<ProgressSignal> Value)
                : Signal_(std::move(Value))
            {
            }

            auto OnProgress(std::uint64_t) noexcept -> void override
            {
                try
                {
                    if (Signal_)
                        (void)Signal_->try_send(boost::system::error_code{});
                }
                catch (...)
                {
                }
            }

        private:
            std::shared_ptr<ProgressSignal> Signal_;
        };

        struct WorkerShutdownJoin final
        {
            using Arrival = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

            WorkerShutdownJoin(Net::any_io_executor Executor, const std::size_t Count)
                : Arrived(std::move(Executor), 1U), Outcomes(Count)
            {
            }

            Arrival Arrived;
            std::vector<std::optional<Prism::Fault::Failure>> Outcomes;
            std::atomic<std::size_t> Completed{0};
        };

        [[nodiscard]] auto ClosingFailureFromException(std::exception_ptr Error) noexcept
            -> Prism::Fault::Failure
        {
            try
            {
                if (Error)
                    std::rethrow_exception(Error);
            }
            catch (const std::system_error& System)
            {
                return Prism::Fault::FromNative(System.code());
            }
            catch (...)
            {
            }
            return {Prism::Fault::Code::Blocked};
        }

        auto RecordFirst(std::optional<Prism::Fault::Failure>& First,
            const Prism::Fault::Failure Failure) noexcept -> void
        {
            if (Failure.Failed() && !First)
                First = Failure;
        }

        struct WorkerShutdownCompletion final
        {
            std::shared_ptr<WorkerShutdownJoin> Join;
            std::size_t Index{0};

            auto operator()(std::exception_ptr Exception,
                std::expected<void, Prism::Fault::Failure> Result) noexcept -> void
            {
                if (Exception)
                    Join->Outcomes[Index] = ClosingFailureFromException(std::move(Exception));
                else if (!Result)
                    Join->Outcomes[Index] = Result.error();
                Join->Completed.fetch_add(1U, std::memory_order_release);
                try
                {
                    (void)Join->Arrived.try_send(boost::system::error_code{});
                }
                catch (...)
                {
                }
            }
        };

        [[nodiscard]] auto RunWorkerShutdown(std::shared_ptr<Worker> Owner)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_return co_await Owner->Shutdown();
        }
    } // namespace

    WorkerGroup::WorkerGroup() : WorkerGroup(Options{})
    {
    }

    WorkerGroup::WorkerGroup(Options Value)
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
                Value.MailboxCapacity, Value.Dns, Publication_, Value.Bytes, SharedBytes, Value.Storage}));
        }
    }

    WorkerGroup::~WorkerGroup() noexcept
    {
        Stop();
    }

    auto WorkerGroup::Process() const noexcept -> Prism::ProcessId
    {
        return Process_;
    }

    auto WorkerGroup::Generation() const noexcept -> Prism::GenerationId
    {
        if (Publication_)
        {
            const auto Current = Publication_->Current();
            if (Current)
                return Current->Id();
        }
        return Generation_;
    }

    auto WorkerGroup::PrepareGeneration(const Prism::GenerationId Base,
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

    auto WorkerGroup::Size() const noexcept -> std::size_t
    {
        return Workers_.size();
    }

    auto WorkerGroup::RequestReclaimIdle() const -> void
    {
        if (Stopping_.load(std::memory_order_acquire))
            return;
        for (const auto& WorkerValue : Workers_)
            WorkerValue->RequestReclaimIdle();
    }

    auto WorkerGroup::Find(const Prism::WorkerId Id) noexcept -> Worker*
    {
        if (!Id || Id.Value() == 0 || Id.Value() > Workers_.size())
            return nullptr;
        return Workers_[static_cast<std::size_t>(Id.Value() - 1)].get();
    }

    auto WorkerGroup::Find(const Prism::WorkerId Id) const noexcept -> const Worker*
    {
        if (!Id || Id.Value() == 0 || Id.Value() > Workers_.size())
            return nullptr;
        return Workers_[static_cast<std::size_t>(Id.Value() - 1)].get();
    }

    auto WorkerGroup::Dispatch(const Prism::WorkerId Id, const Prism::GenerationId Generation,
        WorkerDispatchCommand CommandValue) -> WorkerDispatchResult
    {
        auto* WorkerValue = Find(Id);
        if (!WorkerValue || Stopping_.load(std::memory_order_acquire))
            return WorkerDispatchResult::WorkerUnavailable;
        return WorkerValue->Dispatch(Generation, std::move(CommandValue));
    }

    auto WorkerGroup::Dispatch(const Prism::GenerationId Generation, WorkerDispatchCommand CommandValue)
        -> WorkerDispatchResult
    {
        if (Stopping_.load(std::memory_order_acquire) || Workers_.empty())
            return WorkerDispatchResult::WorkerUnavailable;
        const auto Index = NextWorker_.fetch_add(1, std::memory_order_relaxed) % Workers_.size();
        return Workers_[Index]->Dispatch(Generation, std::move(CommandValue));
    }

    auto WorkerGroup::DrainWorker(const Prism::WorkerId Id, const Prism::GenerationId Generation)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (Stopping_.load(std::memory_order_acquire))
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        auto* WorkerValue = Find(Id);
        auto Retained = Generation == Generation_;
        if (Publication_)
            Retained = Publication_->Contains(Generation);
        if (!WorkerValue || !Retained)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        WorkerValue->CloseAdmission();
        co_return co_await WorkerValue->Shutdown();
    }

    auto WorkerGroup::Shutdown(const std::chrono::steady_clock::time_point Deadline)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (ShutdownDrained_.load(std::memory_order_acquire))
            co_return std::expected<void, Prism::Fault::Failure>{};
        if (ShutdownRunning_.exchange(true, std::memory_order_acq_rel))
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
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
        for (const auto& WorkerValue : Workers_)
            if (WorkerValue)
                WorkerValue->CloseAdmission();
        if (!Workers_.empty())
        {
            const auto CallerExecutor = co_await Net::this_coro::executor;
            auto Join = std::make_shared<WorkerShutdownJoin>(CallerExecutor, Workers_.size());
            for (std::size_t Index = 0; Index < Workers_.size(); ++Index)
            {
                const auto& WorkerValue = Workers_[Index];
                if (!WorkerValue)
                {
                    Join->Outcomes[Index] = Prism::Fault::Failure{Prism::Fault::Code::Blocked};
                    Join->Completed.fetch_add(1U, std::memory_order_release);
                    continue;
                }
                try
                {
                    Net::co_spawn(WorkerValue->Executor(), RunWorkerShutdown(WorkerValue),
                        WorkerShutdownCompletion{Join, Index});
                }
                catch (...)
                {
                    Join->Outcomes[Index] = ClosingFailureFromException(std::current_exception());
                    Join->Completed.fetch_add(1U, std::memory_order_release);
                }
            }
            while (Join->Completed.load(std::memory_order_acquire) < Join->Outcomes.size())
            {
                boost::system::error_code Error;
                co_await Join->Arrived.async_receive(Net::redirect_error(Net::use_awaitable, Error));
                if (Error)
                {
                    co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                }
            }
            for (const auto& Failure : Join->Outcomes)
            {
                if (!Failure)
                    continue;
                RecordFirst(FirstFailure, *Failure);
            }
        }
        if (!Workers_.empty())
        {
            try
            {
                const auto Executor = Workers_.front()->Executor();
                co_await RetireClosingStorage(
                    ClosingSettlement{Prism::Executor::ContextOwner::Storage(Executor), Executor, Deadline},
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

    auto WorkerGroup::RetireClosingStorage(ClosingSettlement Settlement,
        std::optional<Prism::Fault::Failure>& FirstFailure) -> Net::awaitable<void>
    {
        if (!Settlement.Storage)
        {
            RecordFirst(FirstFailure, {Prism::Fault::Code::Blocked});
            co_return;
        }
        auto Signal = std::make_shared<ProgressSignal>(Settlement.Executor, 1U);
        auto Observer = std::make_shared<StorageProgressObserver>(Signal);
        Settlement.Storage->ObserveProgress(Observer);
        while (true)
        {
            Settlement.Storage->Collect();
            if (Settlement.Storage->Pending() == 0U)
            {
                Settlement.Storage->ObserveProgress({});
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
            if (Settlement.Storage->Pending() == 0U)
            {
                Settlement.Storage->ObserveProgress({});
                co_return;
            }

            Net::steady_timer Slice(Settlement.Executor);
            Slice.expires_at((std::min)(Settlement.Deadline, Now + std::chrono::milliseconds(10)));
            boost::system::error_code SignalError;
            boost::system::error_code TimerError;
            using Net::experimental::awaitable_operators::operator||;
            const auto Waited =
                co_await (Signal->async_receive(Net::redirect_error(Net::use_awaitable, SignalError)) ||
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
        Settlement.Storage->ObserveProgress({});
    }

    auto WorkerGroup::Stop() noexcept -> void
    {
        Stopping_.store(true, std::memory_order_release);
        for (const auto& WorkerValue : Workers_)
            if (WorkerValue)
                WorkerValue->Stop();
    }

    auto WorkerGroup::IsStopping() const noexcept -> bool
    {
        return Stopping_.load(std::memory_order_acquire);
    }

    auto WorkerGroup::Snapshot() const -> std::vector<WorkerSnapshot>
    {
        std::vector<WorkerSnapshot> Result;
        Result.reserve(Workers_.size());
        for (const auto& WorkerValue : Workers_)
            if (WorkerValue)
                Result.push_back(WorkerValue->Snapshot());
        return Result;
    }

    auto WorkerGroup::QuerySessionTrace(const SessionTraceQuery& QueryValue) const -> SessionTraceSnapshot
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

    auto WorkerGroup::SessionTraceRecordLess(const SessionTraceRecord& Left, const SessionTraceRecord& Right)
        -> bool
    {
        if (Left.UtcUnixNanoseconds != Right.UtcUnixNanoseconds)
            return Left.UtcUnixNanoseconds < Right.UtcUnixNanoseconds;
        if (Left.Identity.Worker != Right.Identity.Worker)
            return Left.Identity.Worker < Right.Identity.Worker;
        return Left.Sequence < Right.Sequence;
    }
} // namespace Prism::Runtime
