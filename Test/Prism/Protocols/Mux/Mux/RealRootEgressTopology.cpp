/**
 * @file RealRootEgressTopology.cpp
 * @brief 共享 control 与 lane-affine outbound egress 的真实 Mux 拓扑实验。
 */

#include <Prism/Foundation/Executor/ContextOwner.hpp>

#include <boost/asio/post.hpp>
#include <boost/asio/strand.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <memory>
#include <mutex>
#include <optional>
#include <ostream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "RealRootEgressTopologySupport.hpp"
#include "RealRootTopologySelection.hpp"

namespace Prism::Testing::MuxRealRoot
{
    struct TopologyLaneHost final
    {
        std::shared_ptr<Prism::Executor::ClosingStorage> Storage;
        std::shared_ptr<Prism::Executor::ContextOwner> Owner;
        std::shared_ptr<Net::io_context> Context;
        Net::any_io_executor Executor;
        std::shared_ptr<RealRootState> State;
        std::shared_ptr<EgressPathObservation> Observation;
        std::string SetupFailure;
        std::optional<PinnedThread> Thread;
    };

    struct TopologyLaneMetric final
    {
        EgressPathSnapshot Path;
        ThreadCpuTime Cpu;
        RealScenarioResult Scenario;
        std::string ThreadFailure;
        std::size_t StoragePending{0};
        bool StorageSealed{false};
    };

    struct TopologyCaseResult final
    {
        RealRootMode Mode{RealRootMode::Smux};
        EgressTopologyArm Arm{EgressTopologyArm::SharedControl};
        std::size_t Lanes{0};
        std::size_t Round{0};
        std::string Phase;
        bool Prepared{false};
        bool SetupFailed{false};
        bool DeadlineExceeded{false};
        bool SamplerFailed{false};
        bool ThreadFailed{false};
        std::size_t ReadyLanes{0};
        std::string SetupFailure;
        std::size_t Bytes{0};
        double Seconds{0.0};
        ThreadCpuTime ControlCpu;
        ThreadCpuTime SamplerCpu;
        std::optional<RealProcessMetrics> Before;
        std::optional<RealProcessMetrics> After;
        std::size_t OrdinaryCalls{0};
        std::size_t OrdinaryBytes{0};
        std::size_t AlignedCalls{0};
        std::size_t AlignedBytes{0};
        std::size_t ClosingPendingBefore{0};
        std::size_t ClosingPendingAfter{0};
        std::size_t ControlStoragePending{0};
        bool ControlStorageSealed{false};
        std::vector<TopologyCore> Cores;
        std::vector<TopologyLaneMetric> LaneMetrics;
    };

    struct TopologyLaneJoinRequest final
    {
        TopologyCaseResult* Result;
        std::vector<std::shared_ptr<TopologyLaneHost>>* Lanes;
        std::shared_ptr<RealMeasureWindow> Window;
        std::shared_ptr<RealMatrixBudget> Budget;
        std::optional<PinnedThread>* Sampler{nullptr};
        std::vector<ThreadCpuTime> LaneCpu;
    };

    struct TopologyCaseRequest final
    {
        EgressTopologyArm Arm{EgressTopologyArm::SharedControl};
        std::size_t Lanes{0};
        const TopologyResourcePlan* Resources;
        std::size_t Round{0};
        std::string Phase;
    };

    [[nodiscard]] inline auto ExceptionText(const std::exception_ptr& Failure) -> std::string
    {
        if (!Failure)
        {
            return {};
        }
        try
        {
            std::rethrow_exception(Failure);
        }
        catch (const std::exception& Error)
        {
            return Error.what();
        }
        catch (...)
        {
            return "non-standard exception";
        }
    }

    [[nodiscard]] inline auto PrepareTopologyLanes(const EgressTopologyArm Arm, const std::size_t Count,
        const Net::any_io_executor ControlExecutor) -> std::vector<std::shared_ptr<TopologyLaneHost>>
    {
        std::vector<std::shared_ptr<TopologyLaneHost>> Lanes;
        Lanes.reserve(Count);
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            auto Host = std::make_shared<TopologyLaneHost>();
            Host->Storage = std::make_shared<Prism::Executor::ClosingStorage>();
            Host->Owner = Prism::Executor::ContextOwner::Create(Host->Storage);
            Host->Context = std::shared_ptr<Net::io_context>(Host->Owner, &Host->Owner->Io);
            Host->Executor = Net::make_strand(Net::any_io_executor(Host->Context->get_executor()));
            auto Prepared = MakeEgressTopologyState(Arm, Host->Executor, ControlExecutor);
            Host->State = std::move(Prepared.first);
            Host->Observation = std::move(Prepared.second);
            if (!Host->State || !Host->Observation)
            {
                Host->SetupFailure = "MakeEgressTopologyState returned an empty owner";
            }
            Lanes.push_back(std::move(Host));
        }
        return Lanes;
    }

    inline auto RunTopologyLane(const std::shared_ptr<Net::io_context>& Context,
        const std::shared_ptr<RealRootState>& State) -> void
    {
        std::exception_ptr Failure;
        Net::co_spawn(State->Harness->Executor, RunRealScenario(State),
            RealMatrixCompletion{State, &Failure});
        Context->run();
        if (Failure)
        {
            State->Failure = Failure;
            if (State->FailureMessage.empty())
            {
                State->FailureMessage = ExceptionText(Failure);
            }
        }
        if (!State->ScenarioCompleted.load(std::memory_order_acquire) && State->FailureMessage.empty())
        {
            State->FailureMessage = "topology lane io_context returned before completion";
            State->Failure = std::make_exception_ptr(std::runtime_error(State->FailureMessage));
        }
        State->Exited.store(true, std::memory_order_release);
        State->Window->ExitedLanes.fetch_add(1U, std::memory_order_acq_rel);
        NotifyRealMeasureWindow(State->Window);
    }

    inline auto WaitForTopologyLanes(const std::shared_ptr<RealMeasureWindow>& Window,
        const std::size_t Expected, const RealMatrixBudget::Clock::time_point Deadline) -> bool
    {
        if (Expected == 0U)
        {
            return true;
        }
        std::unique_lock Lock(Window->GateMutex);
        return Window->GateChanged.wait_until(Lock, Deadline,
            [&Window, Expected] { return Window->ExitedLanes.load(std::memory_order_acquire) >= Expected; });
    }

    inline auto PrintTopologyThreadFailure(const std::string_view Phase, const std::string_view Message)
        -> void
    {
        std::printf("mux-egress-topology phase=%.*s timeout=1 thread_failure=%.*s action=abort\n",
            static_cast<int>(Phase.size()), Phase.data(), static_cast<int>(Message.size()), Message.data());
        std::fflush(stdout);
    }

    inline auto JoinTopologyLanes(TopologyLaneJoinRequest Request) -> void
    {
        auto& Lanes = *Request.Lanes;
        auto& Result = *Request.Result;
        const auto Started = static_cast<std::size_t>(std::count_if(Lanes.begin(), Lanes.end(),
            [](const auto& Lane) { return Lane->Thread && Lane->Thread->IsPinned(); }));
        if (!WaitForTopologyLanes(Request.Window, Started, Request.Budget->CloseDeadline))
        {
            PrintTopologyThreadFailure(Result.Phase, "lane close deadline");
            std::abort();
        }
        for (auto& Lane : Lanes)
        {
            if (!Lane->Thread)
            {
                continue;
            }
            const auto ThreadResult = Lane->Thread->Join();
            TopologyLaneMetric Metric;
            Metric.ThreadFailure = ExceptionText(ThreadResult.Failure);
            if (!ThreadResult.Pinned || !Metric.ThreadFailure.empty())
            {
                Result.ThreadFailed = true;
            }
            Metric.Path = SnapshotEgressPath(Lane->Observation);
            Metric.Scenario = CollectRealScenarioResult(Lane->State);
            Metric.StoragePending = Lane->Storage ? Lane->Storage->Pending() : 0U;
            Metric.StorageSealed = Lane->Storage && Lane->Storage->IsSealed();
            if (Metric.Scenario.Failure && Metric.Scenario.FailureMessage.empty() && Lane->State->Failure)
            {
                Metric.Scenario.FailureMessage = ExceptionText(Lane->State->Failure);
            }
            Result.LaneMetrics.push_back(std::move(Metric));
        }
    }

    [[nodiscard]] inline auto ReadTopologyLaneCpu(const std::vector<std::shared_ptr<TopologyLaneHost>>& Lanes)
        -> std::vector<ThreadCpuTime>
    {
        std::vector<ThreadCpuTime> Samples;
        Samples.reserve(Lanes.size());
        for (const auto& Lane : Lanes)
        {
            Samples.push_back(Lane->Thread ? Lane->Thread->ReadCpu() : ThreadCpuTime{});
        }
        return Samples;
    }

    [[nodiscard]] inline auto SubtractTopologyCpu(const std::vector<ThreadCpuTime>& After,
        const std::vector<ThreadCpuTime>& Before) -> std::vector<ThreadCpuTime>
    {
        std::vector<ThreadCpuTime> Delta;
        Delta.reserve(After.size());
        for (std::size_t Index = 0; Index < After.size(); ++Index)
        {
            Delta.push_back(SubtractThreadCpu(After[Index], Before[Index]));
        }
        return Delta;
    }

    [[nodiscard]] inline auto OpenTopologyControl(const TopologyCore Core,
        const std::shared_ptr<Net::io_context>& Context) -> std::optional<PinnedThread>
    {
        try
        {
            return PinnedThread(Core, [Context] { Context->run(); });
        }
        catch (...)
        {
            return std::nullopt;
        }
    }

    inline auto StopTopologyControl(auto& WorkGuard, std::optional<PinnedThread>& Thread,
        TopologyCaseResult& Result) -> void
    {
        WorkGuard.reset();
        if (Thread)
        {
            const auto ThreadResult = Thread->Join();
            if (!ThreadResult.Pinned || ThreadResult.Failure)
            {
                Result.ThreadFailed = true;
            }
        }
    }

    [[nodiscard]] inline auto MakeTopologyWindow(const std::size_t Lanes)
        -> std::shared_ptr<RealMeasureWindow>
    {
        return std::make_shared<RealMeasureWindow>(Lanes);
    }

    inline auto AttachTopologyWindow(const std::vector<std::shared_ptr<TopologyLaneHost>>& Lanes,
        const std::shared_ptr<RealMeasureWindow>& Window) -> void
    {
        for (std::size_t Index = 0; Index < Lanes.size(); ++Index)
        {
            auto& State = Lanes[Index]->State;
            if (!State)
            {
                continue;
            }
            State->Window = Window;
            State->ExpectedHash = ExpectedRealHash();
            State->Diagnostic = true;
            State->DiagnosticRound = 0U;
            State->DiagnosticLane = Index + 1U;
        }
    }

    [[nodiscard]] inline auto StartTopologyLanes(std::vector<std::shared_ptr<TopologyLaneHost>>& Lanes,
        const TopologyResourcePlan& Resources, TopologyCaseResult& Result) -> bool
    {
        for (std::size_t Index = 0; Index < Lanes.size(); ++Index)
        {
            try
            {
                auto& Lane = Lanes[Index];
                if (!Lane || !Lane->State || !Lane->Observation)
                {
                    Result.ThreadFailed = true;
                    Result.SetupFailure = Lane && !Lane->SetupFailure.empty()
                        ? Lane->SetupFailure
                        : "topology lane owner is empty";
                    return false;
                }
                Lane->Thread.emplace(Resources.Cores[Index + 1U],
                    [Context = Lane->Context, State = Lane->State] { RunTopologyLane(Context, State); });
                if (!Lane->Thread->IsPinned())
                {
                    Result.ThreadFailed = true;
                    return false;
                }
            }
            catch (...)
            {
                Result.ThreadFailed = true;
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] inline auto StartTopologySampler(const TopologyCore Core,
        const std::shared_ptr<RealMeasureWindow>& Window) -> std::optional<PinnedThread>
    {
        try
        {
            return PinnedThread(Core, [Window] { RunRealMetricSampler(Window); });
        }
        catch (...)
        {
            return std::nullopt;
        }
    }

    [[nodiscard]] inline auto ReadRuntimeAllocations() -> std::array<std::size_t, 4>
    {
        return {PrismMuxPerfAllocation::OrdinaryCalls.load(std::memory_order_relaxed),
            PrismMuxPerfAllocation::OrdinaryBytes.load(std::memory_order_relaxed),
            PrismMuxPerfAllocation::AlignedCalls.load(std::memory_order_relaxed),
            PrismMuxPerfAllocation::AlignedBytes.load(std::memory_order_relaxed)};
    }

    inline auto ApplyRuntimeAllocations(const std::array<std::size_t, 4>& Values, TopologyCaseResult& Result)
        -> void
    {
        Result.OrdinaryCalls = Values[0];
        Result.OrdinaryBytes = Values[1];
        Result.AlignedCalls = Values[2];
        Result.AlignedBytes = Values[3];
    }

    inline auto PublishTopologyEndGates(const std::vector<std::shared_ptr<TopologyLaneHost>>& Lanes) -> void
    {
        for (const auto& Lane : Lanes)
        {
            PostRealGate(Lane->State, RealGate::End);
        }
    }

    inline auto PublishTopologyStartGates(const std::vector<std::shared_ptr<TopologyLaneHost>>& Lanes) -> void
    {
        for (const auto& Lane : Lanes)
        {
            PostRealGate(Lane->State, RealGate::Start);
        }
    }

    template <typename LaneCollection>
    inline auto HandleTopologyDeadline(const LaneCollection& Lanes, TopologyCaseResult& Result,
        const bool Completed) -> void
    {
        if (Completed || Result.SetupFailed)
        {
            return;
        }
        Result.DeadlineExceeded = true;
        PrintTopologyTransferProgress(Lanes);
        CancelTopologyLanes(Lanes);
    }

    [[nodiscard]] inline auto StopTopologySampler(std::optional<PinnedThread>& Sampler,
        const std::shared_ptr<RealMeasureWindow>& Window, const std::shared_ptr<RealMatrixBudget>& Budget)
        -> bool
    {
        Window->StopSampler.store(true, std::memory_order_release);
        if (!WaitRealSamplerExit(Window, Budget->CloseDeadline))
        {
            PrintTopologyThreadFailure("sampler", "sampler close deadline");
            std::abort();
        }
        bool ThreadFailed = false;
        if (Sampler)
        {
            const auto ThreadResult = Sampler->Join();
            ThreadFailed = !ThreadResult.Pinned || ThreadResult.Failure;
        }
        return !ThreadFailed;
    }

    inline auto FinishTopologyLanes(TopologyLaneJoinRequest Request) -> void
    {
        if (!StopTopologySampler(*Request.Sampler, Request.Window, Request.Budget))
        {
            Request.Result->ThreadFailed = true;
        }
        JoinTopologyLanes({Request.Result, Request.Lanes, Request.Window, Request.Budget});
        for (std::size_t Index = 0; Index < Request.Result->LaneMetrics.size(); ++Index)
        {
            Request.Result->LaneMetrics[Index].Cpu = Request.LaneCpu[Index];
            Request.Result->Bytes += Request.Result->LaneMetrics[Index].Scenario.Report.Bytes;
        }
    }

    [[nodiscard]] inline auto RunTopologyCase(TopologyCaseRequest Request) -> TopologyCaseResult
    {
        const auto& Resources = *Request.Resources;
        TopologyCaseResult Result{.Arm = Request.Arm,
            .Lanes = Request.Lanes,
            .Round = Request.Round,
            .Phase = std::move(Request.Phase),
            .Cores = Resources.Cores};
        Result.ClosingPendingBefore = Prism::Executor::ClosingStorage::ProcessStorage()->Pending();
        auto ControlStorage = std::make_shared<Prism::Executor::ClosingStorage>();
        auto ControlOwner = Prism::Executor::ContextOwner::Create(ControlStorage);
        auto Control = std::shared_ptr<Net::io_context>(ControlOwner, &ControlOwner->Io);
        auto ControlGuard = Net::make_work_guard(Control->get_executor());
        auto ControlThread = OpenTopologyControl(Resources.Cores.front(), Control);
        if (!ControlThread || !ControlThread->IsPinned())
        {
            Result.ThreadFailed = true;
            return Result;
        }

        auto Window = MakeTopologyWindow(Request.Lanes);
        auto Lanes = PrepareTopologyLanes(Request.Arm, Request.Lanes, Control->get_executor());
        if (!Lanes.empty() && Lanes.front() && Lanes.front()->State)
        {
            Result.Mode = Lanes.front()->State->Mode;
        }
        AttachTopologyWindow(Lanes, Window);
        auto Sampler = StartTopologySampler(Resources.Cores.front(), Window);
        if (!Sampler || !Sampler->IsPinned())
        {
            Result.ThreadFailed = true;
            Control->stop();
            StopTopologyControl(ControlGuard, ControlThread, Result);
            return Result;
        }
        const auto Budget = MakeRealMatrixBudget();
        if (!WaitRealSamplerReady(Window, Budget->WorkDeadline))
        {
            Result.SamplerFailed = true;
            if (!StopTopologySampler(Sampler, Window, Budget))
            {
                Result.ThreadFailed = true;
            }
            Control->stop();
            StopTopologyControl(ControlGuard, ControlThread, Result);
            return Result;
        }
        if (!StartTopologyLanes(Lanes, Resources, Result))
        {
            Result.SetupFailed = true;
            if (Result.SetupFailure.empty())
            {
                Result.SetupFailure = "topology lane thread creation failed";
            }
            CancelTopologyLanes(Lanes);
            JoinTopologyLanes({&Result, &Lanes, Window, Budget});
            if (!StopTopologySampler(Sampler, Window, Budget))
            {
                Result.ThreadFailed = true;
            }
            Control->stop();
            StopTopologyControl(ControlGuard, ControlThread, Result);
            return Result;
        }

        const bool ReadyWait = WaitRealMatrixReady(Window, Budget->WorkDeadline);
        Result.ReadyLanes = Window->Ready.load(std::memory_order_acquire);
        Result.DeadlineExceeded = !ReadyWait;
        Result.SamplerFailed = Window->SamplerFailed.load(std::memory_order_acquire);
        Result.SetupFailed = !ReadyWait || Result.ReadyLanes != Request.Lanes || Result.SamplerFailed;
        Result.Prepared = !Result.SetupFailed;
        if (Result.SetupFailed)
        {
            CancelTopologyLanes(Lanes);
        }

        const auto ControlBefore = ControlThread->ReadCpu();
        const auto SamplerBefore = Sampler->ReadCpu();
        const auto LanesBefore = ReadTopologyLaneCpu(Lanes);
        Window->Before = CurrentRealProcessMetrics();
        std::optional<PrismMuxPerfAllocation::Scope> AllocationScope;
        if (!Result.SetupFailed)
            AllocationScope.emplace();
        const auto Started = std::chrono::steady_clock::now();
        auto Completed = false;
        if (!Result.SetupFailed)
        {
            Window->BeginNanoseconds.store(Started.time_since_epoch().count(), std::memory_order_release);
            Window->Active.store(true, std::memory_order_release);
            PublishTopologyStartGates(Lanes);
            Completed = WaitRealMatrixOutcome(Window, Budget->WorkDeadline);
        }
        HandleTopologyDeadline(Lanes, Result, Completed);
        const auto Finished = std::chrono::steady_clock::now();
        Window->EndNanoseconds.store(Finished.time_since_epoch().count(), std::memory_order_release);
        Window->Active.store(false, std::memory_order_release);
        PrismMuxPerfAllocation::Active.store(false, std::memory_order_release);
        Window->After = CurrentRealProcessMetrics();
        Result.Seconds = std::chrono::duration<double>(Finished - Started).count();
        Result.Before = Window->Before;
        Result.After = Window->After;
        Result.ControlCpu = SubtractThreadCpu(ControlThread->ReadCpu(), ControlBefore);
        Result.SamplerCpu = SubtractThreadCpu(Sampler->ReadCpu(), SamplerBefore);
        const auto LaneCpu = SubtractTopologyCpu(ReadTopologyLaneCpu(Lanes), LanesBefore);
        AllocationScope.reset();
        ApplyRuntimeAllocations(ReadRuntimeAllocations(), Result);
        if (!Result.SetupFailed)
            PublishTopologyEndGates(Lanes);

        FinishTopologyLanes({.Result = &Result,
            .Lanes = &Lanes,
            .Window = Window,
            .Budget = Budget,
            .Sampler = &Sampler,
            .LaneCpu = LaneCpu});
        StopTopologyControl(ControlGuard, ControlThread, Result);
        Result.ControlStoragePending = ControlStorage->Pending();
        Result.ControlStorageSealed = ControlStorage->IsSealed();
        Result.ClosingPendingAfter = Prism::Executor::ClosingStorage::ProcessStorage()->Pending();
        return Result;
    }

    [[nodiscard]] inline auto PathMatchesExpected(const TopologyCaseResult& Result,
        const TopologyLaneMetric& Lane) -> bool
    {
        const auto& Path = Lane.Path;
        const bool GenericPath = Path.GenericReads > 0U && Path.GenericWrites > 0U;
        const bool DirectPath = Path.GenericReads == 0U && Path.GenericWrites == 0U;
        const bool DirectTransferred =
            Path.DirectProbeCalls >= 1U && Path.TransferNextCalls == 1U && Path.FastAttempts == 0U;
        const bool PathBarrier = Result.Arm == EgressTopologyArm::SharedControl ? GenericPath &&
                Path.DirectProbeCalls == 0U && Path.TransferNextCalls == 0U && Path.FastAttempts == 0U
            : Result.Arm == EgressTopologyArm::LaneAffine ? GenericPath && Path.DirectProbeCalls == 1U &&
                Path.TransferNextCalls == 0U && Path.FastAttempts == 1U
                                                          : DirectPath && DirectTransferred;
        return Path.ConnectCalls == 1U && Path.SocketExecutorMatches == 1U && Path.TransferCommits == 0U &&
            Path.FastAcquired == 0U && PathBarrier;
    }

    inline auto ValidateTopologyLane(const TopologyCaseResult& Case, const TopologyLaneMetric& Lane,
        const std::size_t Index) -> void
    {
        const auto& Scenario = Lane.Scenario;
        EXPECT_TRUE(Scenario.Authenticated);
        EXPECT_TRUE(Scenario.LiteralValid);
        EXPECT_EQ(Scenario.Report.Bytes, RealTotalBytes);
        EXPECT_EQ(Scenario.Report.Samples, RealTotalBytes / RealBlockBytes);
        EXPECT_EQ(Scenario.BackendBytes, RealTotalBytes + RealLiteral.size());
        EXPECT_EQ(Scenario.BackendHash, Scenario.ExpectedHash);
        EXPECT_TRUE(Scenario.BackendPeerClosed);
        EXPECT_TRUE(Scenario.ClientPeerClosed);
        EXPECT_TRUE(Scenario.RootFinished);
        EXPECT_TRUE(Scenario.Drained);
        EXPECT_TRUE(Scenario.ScenarioCompleted);
        EXPECT_TRUE(Scenario.Exited);
        EXPECT_TRUE(Scenario.QuotaZero);
        EXPECT_TRUE(Scenario.WeakExpired);
        EXPECT_EQ(Scenario.Dials, 1U);
        EXPECT_EQ(Scenario.FirstConnections, 1U);
        EXPECT_EQ(Scenario.FirstStreams, 1U);
        EXPECT_EQ(Scenario.MeasureFailed, 0U);
        EXPECT_TRUE(Lane.ThreadFailure.empty()) << Lane.ThreadFailure;
        EXPECT_TRUE(Lane.Cpu.Available);
        EXPECT_EQ(Lane.StoragePending, 0U);
        EXPECT_FALSE(Lane.StorageSealed);
        EXPECT_TRUE(PathMatchesExpected(Case, Lane))
            << "arm=" << EgressTopologyArmName(Case.Arm) << " lane=" << Index + 1U;
    }

    inline auto PrintTopologyCase(const TopologyCaseResult& Result) -> void
    {
        const auto Mode = RealRootModeName(Result.Mode);
        const auto Arm = EgressTopologyArmName(Result.Arm);
        const auto Throughput = Result.Seconds > 0.0
            ? static_cast<double>(Result.Bytes) / (1024.0 * 1024.0) / Result.Seconds
            : 0.0;
        std::uint64_t ProcessUser = 0;
        std::uint64_t ProcessKernel = 0;
        if (Result.Before && Result.After)
        {
            ProcessUser = Result.After->UserTime100ns - Result.Before->UserTime100ns;
            ProcessKernel = Result.After->KernelTime100ns - Result.Before->KernelTime100ns;
        }
        const auto ProcessSecondsPerGiB = Result.Bytes == 0U
            ? 0.0
            : static_cast<double>(ProcessUser + ProcessKernel) * 1e-7 /
                (static_cast<double>(Result.Bytes) / (1024.0 * 1024.0 * 1024.0));
        std::printf("mux-egress-topology phase=%s mode=%.*s arm=%.*s lanes=%zu ready=%zu round=%zu "
                    "prepared=%d setup_failed=%d deadline=%d sampler_failed=%d thread_failed=%d "
                    "closing_pending_before=%zu closing_pending_after=%zu control_storage_pending=%zu "
                    "control_storage_sealed=%u setup_failure=%.*s\n",
            Result.Phase.c_str(), static_cast<int>(Mode.size()), Mode.data(), static_cast<int>(Arm.size()),
            Arm.data(), Result.Lanes, Result.ReadyLanes, Result.Round, Result.Prepared ? 1 : 0,
            Result.SetupFailed ? 1 : 0, Result.DeadlineExceeded ? 1 : 0, Result.SamplerFailed ? 1 : 0,
            Result.ThreadFailed ? 1 : 0, Result.ClosingPendingBefore, Result.ClosingPendingAfter,
            Result.ControlStoragePending, Result.ControlStorageSealed ? 1U : 0U,
            static_cast<int>(Result.SetupFailure.size()), Result.SetupFailure.data());
        std::printf("mux-egress-topology phase=%s mode=%.*s arm=%.*s lanes=%zu round=%zu bytes=%zu "
                    "wall_seconds=%.6f mib_per_second=%.3f process_user_100ns=%llu "
                    "process_kernel_100ns=%llu process_cpu_seconds_per_gib=%.6f "
                    "ordinary_new=%zu/%zu aligned_new=%zu/%zu\n",
            Result.Phase.c_str(), static_cast<int>(Mode.size()), Mode.data(), static_cast<int>(Arm.size()),
            Arm.data(), Result.Lanes, Result.Round, Result.Bytes, Result.Seconds, Throughput,
            static_cast<unsigned long long>(ProcessUser), static_cast<unsigned long long>(ProcessKernel),
            ProcessSecondsPerGiB, Result.OrdinaryCalls, Result.OrdinaryBytes, Result.AlignedCalls,
            Result.AlignedBytes);
        std::printf("mux-egress-topology phase=%s mode=%.*s arm=%.*s lanes=%zu round=%zu "
                    "control_cpu_100ns=%llu "
                    "control_user_100ns=%llu control_kernel_100ns=%llu control_group=%u "
                    "control_mask=%llx sampler_cpu_100ns=%llu sampler_group=%u sampler_mask=%llx\n",
            Result.Phase.c_str(), static_cast<int>(Mode.size()), Mode.data(), static_cast<int>(Arm.size()),
            Arm.data(), Result.Lanes, Result.Round,
            static_cast<unsigned long long>(Result.ControlCpu.User100ns + Result.ControlCpu.Kernel100ns),
            static_cast<unsigned long long>(Result.ControlCpu.User100ns),
            static_cast<unsigned long long>(Result.ControlCpu.Kernel100ns),
            static_cast<unsigned int>(Result.Cores.front().Group),
            static_cast<unsigned long long>(Result.Cores.front().Mask),
            static_cast<unsigned long long>(Result.SamplerCpu.User100ns + Result.SamplerCpu.Kernel100ns),
            static_cast<unsigned int>(Result.Cores.front().Group),
            static_cast<unsigned long long>(Result.Cores.front().Mask));
        for (std::size_t Index = 0; Index < Result.LaneMetrics.size(); ++Index)
        {
            const auto& Lane = Result.LaneMetrics[Index];
            const auto& Path = Lane.Path;
            const auto LaneCpuSecondsPerGiB = Lane.Scenario.Report.Bytes == 0U
                ? 0.0
                : static_cast<double>(Lane.Cpu.User100ns + Lane.Cpu.Kernel100ns) * 1e-7 /
                    (static_cast<double>(Lane.Scenario.Report.Bytes) / (1024.0 * 1024.0 * 1024.0));
            std::printf("mux-egress-topology phase=%s mode=%.*s arm=%.*s lanes=%zu round=%zu lane=%zu "
                        "bytes=%zu mib_per_second=%.3f p50_ms=%.6f p95_ms=%.6f p99_ms=%.6f "
                        "auth=%d completed=%d stage_mask=0x%08x failure=%.*s thread_failure=%.*s "
                        "backend_hash=%llu expected_hash=%llu literal=%d halfclose=%d "
                        "drained=%d quota0=%d weak=%d storage_pending=%zu storage_sealed=%u "
                        "thread_cpu_100ns=%llu user_100ns=%llu kernel_100ns=%llu "
                        "thread_cpu_seconds_per_gib=%.6f "
                        "core_group=%u core_mask=%llx "
                        "connect=%zu executor_match=%zu direct_probe=%zu transfer_next=%zu "
                        "transfer_commit=%zu fast_attempt=%zu fast_acquired=%zu generic_read=%zu "
                        "generic_write=%zu generic_shutdown=%zu close=%zu\n",
                Result.Phase.c_str(), static_cast<int>(Mode.size()), Mode.data(),
                static_cast<int>(Arm.size()), Arm.data(), Result.Lanes, Result.Round, Index + 1U,
                Lane.Scenario.Report.Bytes, Lane.Scenario.Report.Mbps, Lane.Scenario.Report.LatencyP50,
                Lane.Scenario.Report.LatencyP95, Lane.Scenario.Report.LatencyP99,
                Lane.Scenario.Authenticated ? 1 : 0, Lane.Scenario.ScenarioCompleted ? 1 : 0,
                Lane.Scenario.DiagnosticStages, static_cast<int>(Lane.Scenario.FailureMessage.size()),
                Lane.Scenario.FailureMessage.data(), static_cast<int>(Lane.ThreadFailure.size()),
                Lane.ThreadFailure.data(), static_cast<unsigned long long>(Lane.Scenario.BackendHash),
                static_cast<unsigned long long>(Lane.Scenario.ExpectedHash),
                Lane.Scenario.LiteralValid ? 1 : 0, Lane.Scenario.BackendPeerClosed ? 1 : 0,
                Lane.Scenario.Drained ? 1 : 0, Lane.Scenario.QuotaZero ? 1 : 0,
                Lane.Scenario.WeakExpired ? 1 : 0, Lane.StoragePending, Lane.StorageSealed ? 1U : 0U,
                static_cast<unsigned long long>(Lane.Cpu.User100ns + Lane.Cpu.Kernel100ns),
                static_cast<unsigned long long>(Lane.Cpu.User100ns),
                static_cast<unsigned long long>(Lane.Cpu.Kernel100ns), LaneCpuSecondsPerGiB,
                static_cast<unsigned int>(Result.Cores[Index + 1U].Group),
                static_cast<unsigned long long>(Result.Cores[Index + 1U].Mask), Path.ConnectCalls,
                Path.SocketExecutorMatches, Path.DirectProbeCalls, Path.TransferNextCalls,
                Path.TransferCommits, Path.FastAttempts, Path.FastAcquired, Path.GenericReads,
                Path.GenericWrites, Path.GenericShutdowns, Path.CloseAttempts);
        }
        std::fflush(stdout);
    }

    inline auto ValidateTopologyCase(const TopologyCaseResult& Result) -> void
    {
        ASSERT_FALSE(Result.SetupFailed) << "lane setup failed before the start gate";
        ASSERT_TRUE(Result.Prepared);
        ASSERT_EQ(Result.ReadyLanes, Result.Lanes);
        ASSERT_FALSE(Result.DeadlineExceeded);
        ASSERT_FALSE(Result.SamplerFailed);
        ASSERT_FALSE(Result.ThreadFailed);
        ASSERT_EQ(Result.LaneMetrics.size(), Result.Lanes);
        ASSERT_TRUE(Result.ControlCpu.Available);
        ASSERT_TRUE(Result.SamplerCpu.Available);
        ASSERT_EQ(Result.ControlStoragePending, 0U);
        ASSERT_FALSE(Result.ControlStorageSealed);
        ASSERT_EQ(Result.ClosingPendingAfter, 0U);
        for (std::size_t Index = 0; Index < Result.LaneMetrics.size(); ++Index)
        {
            ASSERT_FALSE(Result.LaneMetrics[Index].Scenario.Failure)
                << Result.LaneMetrics[Index].Scenario.FailureMessage;
            ValidateTopologyLane(Result, Result.LaneMetrics[Index], Index);
        }
    }

    TEST(MuxEgressTopologyPerf, ResourcePreflight)
    {
        const auto Resources = DiscoverTopologyResources();
        if (!Resources.Available)
        {
            GTEST_SKIP() << Resources.Message;
        }
        ASSERT_EQ(Resources.Cores.size(), 5U);
        std::printf("mux-egress-topology preflight=READY independent_physical_cores=5 group=%u "
                    "classification=windows-max-efficiency-class\n",
            static_cast<unsigned int>(Resources.Cores.front().Group));
        for (std::size_t Index = 0; Index < Resources.Cores.size(); ++Index)
        {
            std::printf("mux-egress-topology selected[index=%zu group=%u mask=%llx efficiency=%u]\n", Index,
                static_cast<unsigned int>(Resources.Cores[Index].Group),
                static_cast<unsigned long long>(Resources.Cores[Index].Mask),
                static_cast<unsigned int>(Resources.Cores[Index].EfficiencyClass));
        }
        std::fflush(stdout);
    }

    struct TopologyMatrixCase final
    {
        EgressTopologyArm Arm;
        std::size_t Lanes;
        const char* Name;
    };

    inline auto PrintTo(const TopologyMatrixCase& Value, std::ostream* Output) -> void
    {
        *Output << Value.Name;
    }

    class MuxEgressTopologyPerf : public ::testing::TestWithParam<TopologyMatrixCase>
    {
    };

    TEST_P(MuxEgressTopologyPerf, SharedControlVsLaneAffineCase)
    {
        const auto Resources = DiscoverTopologyResources();
        if (!Resources.Available)
        {
            GTEST_SKIP() << Resources.Message;
        }
        const auto Rounds = TopologyRoundCount();
        ASSERT_GT(Rounds, 0U) << "PRISM_MUX_EGRESS_TOPOLOGY_ROUNDS must be an integer in [1, 8]";
        const auto& Case = GetParam();
        // CTest 为每个用例启动新进程；同一进程内重建整套 Mux runtime 会污染拓扑装置。
        for (std::size_t Round = 1U; Round <= Rounds; ++Round)
        {
            auto Result = RunTopologyCase(TopologyCaseRequest{.Arm = Case.Arm,
                .Lanes = Case.Lanes,
                .Resources = &Resources,
                .Round = Round,
                .Phase = "measured"});
            PrintTopologyCase(Result);
            ValidateTopologyCase(Result);
        }
    }

    INSTANTIATE_TEST_SUITE_P(AllTopologies, MuxEgressTopologyPerf,
        ::testing::Values(TopologyMatrixCase{EgressTopologyArm::SharedControl, 1U, "SharedControlLanes1"},
            TopologyMatrixCase{EgressTopologyArm::SharedControl, 2U, "SharedControlLanes2"},
            TopologyMatrixCase{EgressTopologyArm::SharedControl, 4U, "SharedControlLanes4"},
            TopologyMatrixCase{EgressTopologyArm::LaneAffine, 1U, "LaneAffineLanes1"},
            TopologyMatrixCase{EgressTopologyArm::LaneAffine, 2U, "LaneAffineLanes2"},
            TopologyMatrixCase{EgressTopologyArm::LaneAffine, 4U, "LaneAffineLanes4"},
            TopologyMatrixCase{EgressTopologyArm::LaneAffineDirect, 1U, "LaneAffineDirectLanes1"},
            TopologyMatrixCase{EgressTopologyArm::LaneAffineDirect, 2U, "LaneAffineDirectLanes2"},
            TopologyMatrixCase{EgressTopologyArm::LaneAffineDirect, 4U, "LaneAffineDirectLanes4"},
            TopologyMatrixCase{EgressTopologyArm::ProductionControl, 1U, "ProductionControlLanes1"},
            TopologyMatrixCase{EgressTopologyArm::ProductionControl, 2U, "ProductionControlLanes2"},
            TopologyMatrixCase{EgressTopologyArm::ProductionControl, 4U, "ProductionControlLanes4"}),
        [](const ::testing::TestParamInfo<TopologyMatrixCase>& Info) { return Info.param.Name; });
} // namespace Prism::Testing::MuxRealRoot
