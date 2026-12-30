/**
 * @file State.cpp
 * @brief 应用运行时的 worker 驱动与失败关闭资源保留实现。
 */
#include <Prism/Application/Startup/State.hpp>

#include <algorithm>
#if defined(_WIN32)
#include <windows.h>
#if defined(_M_X64) || defined(__x86_64__)
#if defined(_MSC_VER)
#include <intrin.h>
#else
#include <x86intrin.h>
#endif
#endif
#if defined(__MINGW32__)
#include <pthread.h>
#endif
#elif defined(__linux__)
#include <pthread.h>
#include <time.h>
#endif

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
        ReleaseIfClear();
    }

    auto App::AppState::FailedShutdownOwner::ReleaseIfClear() noexcept
        -> void
    {
        std::shared_ptr<Prism::Executor::IoContextOwner> ReleasedControl;
        std::shared_ptr<Prism::Executor::CloseStore> ReleasedStorage;
        std::vector<std::shared_ptr<Prism::Executor::IoContextOwner>> ReleasedWorkers;
        {
            std::lock_guard Lock(Mutex);
            const bool CanRelease = Detached && RetireWhenClear && Storage &&
                !Retired.load(std::memory_order_relaxed) && !Storage->HasPendingExcept(this);
            if (!CanRelease)
            {
                return;
            }
            ReleasedControl = std::move(Control);
            ReleasedStorage = std::move(Storage);
            ReleasedWorkers = std::move(WorkerContexts);
            Retired.store(true, std::memory_order_release);
        }
    }

    namespace
    {
        [[nodiscard]] auto CurrentWallTsc() noexcept
            -> std::optional<std::uint64_t>
        {
#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
            return static_cast<std::uint64_t>(__rdtsc());
#else
            return std::nullopt;
#endif
        }

        [[nodiscard]] auto ThreadCpuCycles(std::thread& Driver) noexcept
            -> std::optional<std::uint64_t>
        {
            if (!Driver.joinable())
            {
                return std::nullopt;
            }
#if defined(_WIN32)
#if defined(__MINGW32__)
            const HANDLE Handle = pthread_gethandle(Driver.native_handle());
#else
            const HANDLE Handle = Driver.native_handle();
#endif
            ULONG64 Cycles = 0;
            if (!Handle || ::QueryThreadCycleTime(Handle, &Cycles) == 0)
            {
                return std::nullopt;
            }
            return static_cast<std::uint64_t>(Cycles);
#else
            return std::nullopt;
#endif
        }

        [[nodiscard]] auto ThreadCpuNanoseconds(std::thread& Driver) noexcept
            -> std::optional<std::uint64_t>
        {
            if (!Driver.joinable())
            {
                return std::nullopt;
            }
#if defined(_WIN32)
#if defined(__MINGW32__)
            const HANDLE Handle = pthread_gethandle(Driver.native_handle());
#else
            const HANDLE Handle = Driver.native_handle();
#endif
            FILETIME Created{};
            FILETIME Exited{};
            FILETIME Kernel{};
            FILETIME User{};
            if (!Handle || !GetThreadTimes(Handle, &Created, &Exited, &Kernel, &User))
            {
                return std::nullopt;
            }
            const auto Ticks = [](const FILETIME& Value)
            {
                return (static_cast<std::uint64_t>(Value.dwHighDateTime) << 32U) | Value.dwLowDateTime;
            };
            return (Ticks(Kernel) + Ticks(User)) * 100U;
#elif defined(__linux__)
            clockid_t Clock{};
            timespec Value{};
            if (pthread_getcpuclockid(Driver.native_handle(), &Clock) != 0 || clock_gettime(Clock, &Value) != 0)
            {
                return std::nullopt;
            }
            return static_cast<std::uint64_t>(Value.tv_sec) * 1'000'000'000U +
                static_cast<std::uint64_t>(Value.tv_nsec);
#else
            return std::nullopt;
#endif
        }
    } // namespace

    auto App::AppState::SampleWorkerCpu() noexcept
        -> void
    {
        const bool Running = WorkersStarted && WorkerCpu.size() == WorkerThreads.size() &&
            !StopRequested.load(std::memory_order_acquire);
        if (!Running)
        {
            return;
        }
        const auto Now = std::chrono::steady_clock::now();
        const auto Elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(Now - LastCpuSample);
        if (Elapsed < std::chrono::milliseconds{500})
        {
            return;
        }
        const auto NowTsc = CurrentWallTsc();
        const bool HasWallTscDelta = NowTsc && LastCpuTsc && *NowTsc > *LastCpuTsc;
        for (std::size_t Index = 0; Index < WorkerThreads.size(); ++Index)
        {
            const auto Total = ThreadCpuNanoseconds(WorkerThreads[Index]);
            const auto Cycles = ThreadCpuCycles(WorkerThreads[Index]);
            auto& Entry = WorkerCpu[Index];
            Entry.BasisPoints.reset();
            const bool HasCycleDelta = HasWallTscDelta && Cycles && Entry.Cycles && *Cycles >= *Entry.Cycles;
            const bool Continuous = Total && Entry.Nanoseconds && *Total >= *Entry.Nanoseconds;
            if (HasCycleDelta)
            {
                const auto BusyCycles = *Cycles - *Entry.Cycles;
                const auto WallCycles = *NowTsc - *LastCpuTsc;
                const auto Ratio = static_cast<double>(BusyCycles) / static_cast<double>(WallCycles);
                Entry.BasisPoints = static_cast<std::uint64_t>((std::min)(1.0, Ratio) * 10'000.0 + 0.5);
            }
            else if (Continuous)
            {
                const auto Busy = *Total - *Entry.Nanoseconds;
                const auto Ratio = static_cast<double>(Busy) / static_cast<double>(Elapsed.count());
                Entry.BasisPoints = static_cast<std::uint64_t>((std::min)(1.0, Ratio) * 10'000.0 + 0.5);
            }
            Entry.Nanoseconds = Total;
            Entry.Cycles = Cycles;
        }
        LastCpuSample = Now;
        LastCpuTsc = NowTsc;
    }

    auto App::AppState::StopWorkers() noexcept
        -> void
    {
        if (Process)
        {
            Process->Stop();
        }
        for (auto& WorkerThread : WorkerThreads)
        {
            if (WorkerThread.joinable())
            {
                try
                {
                    WorkerThread.join();
                }
                catch (...)
                {
                }
            }
        }
    }

    auto App::AppState::IsTcpReady() const noexcept
        -> bool
    {
        return !Listeners.empty() &&
            std::all_of(Listeners.begin(), Listeners.end(),
                [](const auto& Listener) { return Listener && Listener->IsReady(); });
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
        const bool Collect = Generation && Generation->Configuration().Operations.Enabled &&
            Generation->Configuration().Statistics.Enabled;
        if (Collect)
        {
            WorkerCpu.resize(ExpectedDriverCount);
            SampleWorkerCpu();
        }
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

    auto App::AppState::StopAuxiliaryThreadsForFatal() noexcept
        -> void
    {
        if (ManagementController)
        {
            ManagementController->ForceStopAndJoin();
        }
        if (StorageOwner)
        {
            StorageOwner->ForceStopAndJoin();
        }
        if (Diagnose)
        {
            try
            {
                Diagnose->BeginShutdown();
                (void)Diagnose->FinalizeShutdown();
            }
            catch (...)
            {
            }
        }
    }

    auto App::AppState::LoadShutdownFailure() const noexcept
        -> std::optional<Prism::Fault::Failure>
    {
        std::lock_guard Lock(ShutdownFailureMutex);
        return ShutdownFailure;
    }

    auto App::AppState::TryEnterScopedCommand(std::shared_ptr<Net::cancellation_signal> CancelSignal)
        -> bool
    {
        std::lock_guard Lock(ScopedCommandsMutex);
        if (ScopedCommandsSealed)
        {
            return false;
        }
        ScopedCommandCancels.push_back(std::move(CancelSignal));
        ++ActiveScopedCommands;
        return true;
    }

    auto App::AppState::LeaveScopedCommand(
        const std::shared_ptr<Net::cancellation_signal>& CancelSignal) noexcept
        -> void
    {
        std::shared_ptr<Net::experimental::concurrent_channel<void(boost::system::error_code)>> Signal;
        {
            std::lock_guard Lock(ScopedCommandsMutex);
            const auto It = std::find(ScopedCommandCancels.begin(), ScopedCommandCancels.end(), CancelSignal);
            if (It != ScopedCommandCancels.end())
            {
                ScopedCommandCancels.erase(It);
            }
            if (ActiveScopedCommands > 0U)
            {
                --ActiveScopedCommands;
            }
            if (ActiveScopedCommands == 0U)
            {
                Signal = ScopedCommandDrainSignal;
            }
        }
        if (Signal)
        {
            try
            {
                (void)Signal->try_send(boost::system::error_code{});
            }
            catch (...)
            {
            }
        }
    }

    auto App::AppState::FinalizeFailedShutdown() noexcept
        -> void
    {
        const auto Owner = RetainFailedShutdown();
        StopWorkers();
        StopAuxiliaryThreadsForFatal();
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
        if (Process && Process->Workers().HasActiveTasks())
        {
            return false;
        }
        return true;
    }

    auto App::AppState::RecordShutdownFailure(const Prism::Fault::Failure Cause) noexcept
        -> Prism::Fault::Failure
    {
        Prism::Fault::Failure First;
        {
            std::lock_guard Lock(ShutdownFailureMutex);
            if (!ShutdownFailure)
            {
                ShutdownFailure = Cause;
            }
            First = *ShutdownFailure;
        }
        ShutdownDrainFailed.store(true, std::memory_order_release);
        ExitCode.store(1, std::memory_order_release);
        Phase.store(RuntimePhase::Failed, std::memory_order_release);
        RetainFailedShutdown();
        return First;
    }

    App::AppState::AppState(Options Value)
        : FailedOwner(std::make_shared<FailedShutdownOwner>(
              Prism::Foundation::ResolveWorkerCount(Value.WorkerCount))),
          Signals(Io), DiagnoseFlushTimer(Io), StatisticsFlushTimer(Io), StatisticsDrainTimer(Io),
          MemoryMaintenanceTimer(Io), GenerationReaperSignal(Io),
          ShutdownCoordinator(Net::make_strand(Io.get_executor())),
          Tasks(std::make_shared<Prism::Lifecycle::TaskRegistry>(Io.get_executor()))
    {
        GenerationReaperSignal.expires_at(Net::steady_timer::time_point::max());
        Process = std::make_unique<Prism::Runtime::Process>(
            Prism::Runtime::Process::Options{Prism::ProcessId{1}, Value.Generation,
                Prism::Foundation::ResolveWorkerCount(Value.WorkerCount), 1024, std::move(Value.Dns),
                GenerationPublisher, Value.BytePool, ClosingResources, Value.Outbound, Value.EnableIpv6});
        Events = std::make_shared<Prism::Statistics::EventRing>();
    }

    App::AppState::~AppState() noexcept
    {
        StopWorkers();
    }

    auto App::AppState::StopForFatal()
        -> void
    {
        ExitCode.store(1, std::memory_order_release);
        Phase.store(RuntimePhase::Failed, std::memory_order_release);
        ShutdownDrainFailed.store(true, std::memory_order_release);
        StopRequested.store(true, std::memory_order_release);
        Io.stop();
        FinalizeFailedShutdown();
    }

    auto App::AppState::TcpEndpoints() const
        -> std::vector<Net::ip::tcp::endpoint>
    {
        std::vector<Net::ip::tcp::endpoint> Endpoints;
        Endpoints.reserve(Listeners.size());
        for (const auto& Listener : Listeners)
        {
            if (Listener)
                Endpoints.push_back(Listener->LocalEndpoint());
        }
        return Endpoints;
    }

    auto App::AppState::ReleaseInitialContextPins() noexcept
        -> void
    {
        bool Expected = false;
        if (!InitialContextPinsReleased.compare_exchange_strong(Expected, true, std::memory_order_acq_rel))
        {
            return;
        }
        RootContext = Prism::Diagnose::LogContext::Empty();
        WorkerContexts.clear();
    }

    auto App::AppState::CurrentProcessContext() const noexcept
        -> Prism::Diagnose::LogContext
    {
        const auto Snapshot = ActiveGenerationSnapshot();
        if (Snapshot)
        {
            if (Snapshot->Services.Session)
            {
                return Snapshot->Services.Session->ProcessContext;
            }
        }
        return RootContext;
    }

} // namespace Prism::Application
