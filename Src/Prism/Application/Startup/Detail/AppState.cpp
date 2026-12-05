/**
 * @file AppState.cpp
 * @brief 应用运行时的 worker 驱动与失败关闭资源保留实现。
 */
#include <Prism/Application/Startup/Detail/AppState.hpp>

namespace Prism::Application
{

    auto App::AppState::FailedShutdownOwner::Detach(std::shared_ptr<AppState> Value,
        const bool CanRetire) noexcept
        -> void
    {
        std::shared_ptr<AppState> ReleasedState;
        std::unique_ptr<Prism::Runtime::Process> ReleasedProcess;
        {
            std::lock_guard Lock(Mutex);
            if (State != Value)
                return;
            if (Value->Process)
            {
                auto& Workers = Value->Process->Workers();
                for (std::size_t Index = 0; Index < Workers.Size(); ++Index)
                {
                    auto* Worker = Workers.Find(Prism::WorkerId{static_cast<std::uint64_t>(Index + 1U)});
                    if (Worker && Worker->Resources().Execution)
                        WorkerContexts.push_back(Worker->Resources().Execution);
                }
            }
            ReleasedProcess = std::move(Value->Process);
            Control = Value->ControlContext;
            Storage = Value->ClosingResources;
            RetireWhenClear = CanRetire;
            Detached = true;
            ReleasedState = std::move(State);
        }
        ReleasedProcess.reset();
    }

    auto App::AppState::FailedShutdownOwner::ReleaseIfClear() noexcept
        -> void
    {
        std::shared_ptr<Prism::Executor::IoCtxOwner> ReleasedControl;
        std::shared_ptr<Prism::Executor::CloseStore> ReleasedStorage;
        std::vector<std::shared_ptr<Prism::Executor::IoCtxOwner>> ReleasedWorkers;
        {
            std::lock_guard Lock(Mutex);
            if (!Detached || !RetireWhenClear || Retired || !Storage || Storage->HasPendingExcept(this))
                return;
            Retired = true;
            ReleasedControl = std::move(Control);
            ReleasedStorage = std::move(Storage);
            ReleasedWorkers = std::move(WorkerContexts);
        }
    }

    auto App::AppState::StartWorkers(const std::size_t WorkerCount)
        -> void
    {
        const auto ResolvedWorkerCount = Prism::Foundation::ResolveWorkerCount(WorkerCount);
        const std::size_t DriversPerWorker = 1U;
        const auto ExpectedDriverCount = ResolvedWorkerCount * DriversPerWorker;
        if (!Process || ResolvedWorkerCount != Process->Workers().Size() ||
            WorkerThreads.size() > ExpectedDriverCount)
        {
            throw std::runtime_error("Prism worker thread count is inconsistent");
        }
        WorkerThreads.reserve(ExpectedDriverCount);
        for (std::size_t Index = WorkerThreads.size(); Index < ExpectedDriverCount; ++Index)
        {
            const auto WorkerIndex = Index / DriversPerWorker;
            auto* WorkerValue =
                Process->Workers().Find(Prism::WorkerId{static_cast<std::uint64_t>(WorkerIndex + 1)});
            if (!WorkerValue)
            {
                throw std::runtime_error("Prism worker is missing");
            }
            WorkerThreads.emplace_back(
                [this, WorkerValue, WorkerIndex, ResolvedWorkerCount]
                {
                    if (std::getenv("PRISM_DISABLE_WORKER_PINNING") == nullptr)
                        (void)Detail::PinCurrentThread(WorkerIndex, ResolvedWorkerCount);
                    RunWorkerEntry(*WorkerValue);
                });
        }
        WorkersStarted = Process && WorkerThreads.size() == ExpectedDriverCount;
    }

    auto App::AppState::RetainFailedShutdown() noexcept
        -> std::shared_ptr<FailedShutdownOwner>
    {
        bool Expected = false;
        if (!FailedOwnerRetained.compare_exchange_strong(Expected, true, std::memory_order_acq_rel))
            return FailedOwner;
        auto Owner = FailedOwner;
        if (!Owner)
        {
            FailedOwnerRetained.store(false, std::memory_order_release);
            return {};
        }
        Owner->Bind(shared_from_this());
        ClosingResources->Retain(std::move(Owner));
        return FailedOwner;
    }

    auto App::AppState::FinalizeFailedShutdown() noexcept
        -> void
    {
        const auto Owner = RetainFailedShutdown();
        StopWorkers();
        if (!Owner || !CanDetachFailedShutdown())
            return;
        Owner->Detach(shared_from_this(), true);
    }

    [[nodiscard]] auto App::AppState::CanDetachFailedShutdown() const noexcept
        -> bool
    {
        if (ManagementController || StorageOwner || Generation || DnsResolver || Traffic || Services ||
            DatagramClassifier || QuicPacketGateway || QuicConnectionRegistry || BoundaryDispatcher ||
            Diagnose || TcpResources || !Listeners.empty() || DatagramListener || ProviderBindings ||
            !RetiredGenerationSnapshots.empty() || !WorkerContexts.empty())
            return false;
        if (Tasks)
        {
            const auto TaskState = Tasks->Stats();
            if (TaskState.Active != 0U || TaskState.DrainBlocked)
                return false;
        }
        if (Process)
        {
            for (const auto& Worker : Process->Workers().Snapshot())
            {
                if (Worker.ActiveTasks != 0U)
                    return false;
            }
        }
        return true;
    }

    auto App::AppState::RecordShutdownFailure(const Prism::Fault::Failure Cause) noexcept
        -> Prism::Fault::Failure
    {
        if (!ShutdownFailure)
        {
            ShutdownFailure = Cause;
        }
        ShutdownDrainFailed.store(true, std::memory_order_release);
        ExitCode = 1;
        Phase.store(RuntimePhase::Failed, std::memory_order_release);
        RetainFailedShutdown();
        return *ShutdownFailure;
    }

} // namespace Prism::Application
