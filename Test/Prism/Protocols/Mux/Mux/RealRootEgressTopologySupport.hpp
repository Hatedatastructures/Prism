#pragma once

/**
 * @file RealRootEgressTopologySupport.hpp
 * @brief 真实 Mux root 共享 control 与 lane-affine egress 拓扑实验设施。
 * @details 只在测试层提供不透明传输包装、执行域见证、物理核预检和线程 CPU 采样；
 *          不修改生产 seam、wire、配置或性能门槛。
 */

#include <Prism/Net/Services/StreamEgress.hpp>
#include <Prism/Transport/ActivityGroupFactory.hpp>
#include <Prism/Transport/Reliable.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include "RealRootFixture.hpp"
#include "RealRootMatrixControl.hpp"
#include "RealRootMeasurement.hpp"

namespace Prism::Testing::MuxRealRoot
{
    /** @brief 当前实验要比较的 outbound socket 执行域。 */
    enum class EgressTopologyArm : std::uint8_t
    {
        SharedControl,
        LaneAffine,
        LaneAffineDirect,
        ProductionControl,
    };

    /** @brief 解析拓扑实验使用的 Mux wire；默认保持 Smux。 */
    [[nodiscard]] inline auto TopologyMuxMode() noexcept -> std::optional<RealRootMode>
    {
        const auto* Value = std::getenv("PRISM_MUX_EGRESS_TOPOLOGY_MODE");
        if (Value == nullptr || *Value == '\0')
        {
            return RealRootMode::Smux;
        }
        const std::string_view Name(Value);
        if (Name == "smux")
        {
            return RealRootMode::Smux;
        }
        if (Name == "yamux")
        {
            return RealRootMode::Yamux;
        }
        if (Name == "h2mux")
        {
            return RealRootMode::H2Mux;
        }
        return std::nullopt;
    }

    [[nodiscard]] inline auto TopologyMuxWire(const RealRootMode Mode) noexcept -> Prism::Mux::Mode
    {
        switch (Mode)
        {
        case RealRootMode::Smux:
            return Prism::Mux::Mode::Smux;
        case RealRootMode::Yamux:
            return Prism::Mux::Mode::Yamux;
        case RealRootMode::H2Mux:
            return Prism::Mux::Mode::H2Mux;
        }
        return Prism::Mux::Mode::Auto;
    }

    template <typename LaneCollection>
    inline auto CancelTopologyLanes(const LaneCollection& Lanes) -> void
    {
        for (const auto& Lane : Lanes)
        {
            if (!Lane || !Lane->State)
            {
                continue;
            }
            Net::post(Lane->State->Harness->Executor,
                [State = Lane->State] { CancelRealState(State, "topology experiment deadline exceeded"); });
        }
    }

    template <typename LaneCollection>
    inline auto PrintTopologyTransferProgress(const LaneCollection& Lanes) -> void
    {
        const auto Now = std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
                             .count();
        for (std::size_t Index = 0; Index < Lanes.size(); ++Index)
        {
            const auto& Trace = Lanes[Index]->State->Trace;
            const auto Stage = Trace.Stage.load(std::memory_order_acquire);
            const auto StageName = RealTransferStageName(Stage);
            const auto StageStarted = Trace.StageStartedNanoseconds.load(std::memory_order_acquire);
            const auto StageAgeMilliseconds =
                StageStarted == 0 ? 0.0 : static_cast<double>(Now - StageStarted) / 1'000'000.0;
            std::printf("mux-egress-topology progress=1 phase=transfer lane=%zu transfer_stage=%.*s "
                        "stage_age_ms=%.3f start_posted=%d start_delivered=%d start_received=%d "
                        "end_posted=%d end_delivered=%d end_received=%d write_bytes=%llu read_bytes=%llu\n",
                Index + 1U, static_cast<int>(StageName.size()), StageName.data(), StageAgeMilliseconds,
                Trace.StartPosted.load(std::memory_order_acquire) ? 1 : 0,
                Trace.StartDelivered.load(std::memory_order_acquire) ? 1 : 0,
                Trace.StartReceived.load(std::memory_order_acquire) ? 1 : 0,
                Trace.EndPosted.load(std::memory_order_acquire) ? 1 : 0,
                Trace.EndDelivered.load(std::memory_order_acquire) ? 1 : 0,
                Trace.EndReceived.load(std::memory_order_acquire) ? 1 : 0,
                static_cast<unsigned long long>(Trace.WriteBytes.load(std::memory_order_relaxed)),
                static_cast<unsigned long long>(Trace.ReadBytes.load(std::memory_order_relaxed)));
        }
        std::fflush(stdout);
    }

    /** @brief 不透明包装层观察到的 direct、fast 与 generic 路径事实。 */
    struct EgressPathObservation final
    {
        std::atomic<std::size_t> ConnectCalls{0};
        std::atomic<std::size_t> SocketExecutorMatches{0};
        std::atomic<std::size_t> DirectProbeCalls{0};
        std::atomic<std::size_t> TransferNextCalls{0};
        std::atomic<std::size_t> TransferCommits{0};
        std::atomic<std::size_t> FastAttempts{0};
        std::atomic<std::size_t> FastAcquired{0};
        std::atomic<std::size_t> GenericReads{0};
        std::atomic<std::size_t> GenericWrites{0};
        std::atomic<std::size_t> GenericShutdowns{0};
        std::atomic<std::size_t> CloseAttempts{0};
    };

    /** @brief 汇总路径观察值，供线程结束后无竞争读取。 */
    struct EgressPathSnapshot final
    {
        std::size_t ConnectCalls{0};
        std::size_t SocketExecutorMatches{0};
        std::size_t DirectProbeCalls{0};
        std::size_t TransferNextCalls{0};
        std::size_t TransferCommits{0};
        std::size_t FastAttempts{0};
        std::size_t FastAcquired{0};
        std::size_t GenericReads{0};
        std::size_t GenericWrites{0};
        std::size_t GenericShutdowns{0};
        std::size_t CloseAttempts{0};
    };

    [[nodiscard]] inline auto SnapshotEgressPath(const std::shared_ptr<EgressPathObservation>& Observation)
        -> EgressPathSnapshot
    {
        return EgressPathSnapshot{Observation->ConnectCalls.load(std::memory_order_acquire),
            Observation->SocketExecutorMatches.load(std::memory_order_acquire),
            Observation->DirectProbeCalls.load(std::memory_order_acquire),
            Observation->TransferNextCalls.load(std::memory_order_acquire),
            Observation->TransferCommits.load(std::memory_order_acquire),
            Observation->FastAttempts.load(std::memory_order_acquire),
            Observation->FastAcquired.load(std::memory_order_acquire),
            Observation->GenericReads.load(std::memory_order_acquire),
            Observation->GenericWrites.load(std::memory_order_acquire),
            Observation->GenericShutdowns.load(std::memory_order_acquire),
            Observation->CloseAttempts.load(std::memory_order_acquire)};
    }

    /**
     * @brief 阻止 RelaySession 和 fast stream 取得叶子 socket 的不透明包装层。
     * @details 读写、取消、半关闭和关闭仍透传给真实 Reliable；本层只新增路径观察。
     *          SnapshotTransferRead 固定拒绝使 RelaySession 进入 generic pump；
     *          AcquireRelayStream 固定返回空并在 lane-arm 中见证 fast 资格已到达。
     */
    class OpaquePumpTransport final : public Prism::Transmission
    {
    public:
        explicit OpaquePumpTransport(Prism::SharedTransmission Inner,
            std::shared_ptr<EgressPathObservation> Observation, const bool AllowDirect)
            : Prism::Transmission(Inner->Executor()), Inner_(std::move(Inner)),
              Observation_(std::move(Observation)), AllowDirect_(AllowDirect),
              Activity_(Prism::Transmission::Activity(), Inner_->Activity())
        {
        }

        [[nodiscard]] auto NextLayer() noexcept -> Prism::Transmission* override
        {
            return Inner_.get();
        }

        [[nodiscard]] auto NextLayer() const noexcept -> const Prism::Transmission* override
        {
            return Inner_.get();
        }

        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrierActivity> override
        {
            return Activity_.Activity();
        }

        [[nodiscard]] auto IsOpen() const -> bool override
        {
            return Inner_ && Inner_->IsOpen();
        }

        auto SetTimeout(const std::chrono::milliseconds Timeout) -> void override
        {
            Inner_->SetTimeout(Timeout);
        }

        [[nodiscard]] auto AcquireRelayStream() -> std::unique_ptr<Prism::Transport::IByteStream> override
        {
            Observation_->FastAttempts.fetch_add(1U, std::memory_order_acq_rel);
            return {};
        }

    protected:
        [[nodiscard]] auto ReadForwardingPrefix(std::span<std::byte>) noexcept -> std::size_t override
        {
            return 0;
        }

        [[nodiscard]] auto AcquireTransferNext() noexcept -> Prism::SharedTransmission override
        {
            Observation_->TransferNextCalls.fetch_add(1U, std::memory_order_acq_rel);
            return Inner_;
        }

        [[nodiscard]] auto SnapshotTransferRead() const noexcept
            -> std::optional<Prism::Transmission::TransferReadState> override
        {
            Observation_->DirectProbeCalls.fetch_add(1U, std::memory_order_acq_rel);
            if (!AllowDirect_)
            {
                return std::nullopt;
            }
            return Prism::Transmission::TransferReadState{};
        }

        auto CommitTransferRead() noexcept -> void override
        {
            Observation_->TransferCommits.fetch_add(1U, std::memory_order_acq_rel);
        }

        auto StartRead(std::span<std::byte> Buffer, Completion Handler) -> void override
        {
            Observation_->GenericReads.fetch_add(1U, std::memory_order_acq_rel);
            Inner_->ReadSome(Buffer, std::move(Handler));
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override
        {
            Observation_->GenericWrites.fetch_add(1U, std::memory_order_acq_rel);
            Inner_->WriteSome(Buffer, std::move(Handler));
        }

        auto StartWriteShutdown(Completion Handler) -> void override
        {
            Observation_->GenericShutdowns.fetch_add(1U, std::memory_order_acq_rel);
            Inner_->WriteShutdown(std::move(Handler));
        }

        [[nodiscard]] auto OnClose() -> ControlResult override
        {
            Observation_->CloseAttempts.fetch_add(1U, std::memory_order_acq_rel);
            const auto Result = Inner_->Close();
            if (Result)
            {
                Activity_.RequireChildDrain();
            }
            return Result;
        }

        [[nodiscard]] auto OnCancel() -> ControlResult override
        {
            return Inner_->Cancel();
        }

    private:
        Prism::SharedTransmission Inner_;
        std::shared_ptr<EgressPathObservation> Observation_;
        bool AllowDirect_{false};
        Prism::Transport::ForwardActivityOwner Activity_;
    };

    struct TopologyEgressOptions final
    {
        std::weak_ptr<RealRootState> State;
        EgressTopologyArm Arm{EgressTopologyArm::SharedControl};
        Net::any_io_executor ControlExecutor;
        std::shared_ptr<EgressPathObservation> Observation;
        bool AllowDirect{false};
    };

    struct TopologyConnectInput final
    {
        Net::any_io_executor Executor;
        Prism::Network::Target Target;
        std::shared_ptr<EgressPathObservation> Observation;
        bool AllowDirect{false};
    };

    class RealRootTopologyEgress final : public Prism::Contract::StreamEgress
    {
    public:
        explicit RealRootTopologyEgress(TopologyEgressOptions Options)
            : State_(std::move(Options.State)), Arm_(Options.Arm),
              ControlExecutor_(std::move(Options.ControlExecutor)),
              Observation_(std::move(Options.Observation)), AllowDirect_(Options.AllowDirect)
        {
        }

        inline auto Connect(Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Prism::SharedTransmission, Prism::Fault::Failure>> override
        {
            const auto State = State_.lock();
            if (!State)
            {
                co_return std::unexpected(Prism::Fault::Failure{Code::Canceled});
            }
            ++State->Dials;
            Observation_->ConnectCalls.fetch_add(1U, std::memory_order_acq_rel);
            const auto Caller = co_await Net::this_coro::executor;
            if (Arm_ == EgressTopologyArm::ProductionControl)
            {
                Prism::Network::StreamEgress Production({ControlExecutor_, {}, std::chrono::seconds(10)});
                auto Connected = co_await Production.Connect(std::move(Target));
                if (!Connected)
                {
                    co_return Connected;
                }
                if ((*Connected)->Executor() == Caller)
                {
                    Observation_->SocketExecutorMatches.fetch_add(1U, std::memory_order_acq_rel);
                }
                co_return Prism::SharedTransmission{
                    std::make_shared<OpaquePumpTransport>(std::move(*Connected), Observation_, true)};
            }
            const auto SocketExecutor = Arm_ == EgressTopologyArm::SharedControl ? ControlExecutor_ : Caller;
            const auto Input = TopologyConnectInput{SocketExecutor, Target, Observation_, AllowDirect_};
            auto Connected = Arm_ == EgressTopologyArm::SharedControl
                ? co_await Net::co_spawn(SocketExecutor, ConnectTransport(Input), Net::use_awaitable)
                : co_await ConnectTransport(Input);
            if (Connected && (*Connected)->Executor() == SocketExecutor)
            {
                Observation_->SocketExecutorMatches.fetch_add(1U, std::memory_order_acq_rel);
            }
            co_return Connected;
        }

    private:
        [[nodiscard]] static auto ConnectTransport(TopologyConnectInput Input)
            -> Net::awaitable<std::expected<Prism::SharedTransmission, Prism::Fault::Failure>>
        {
            Tcp::socket Socket(Input.Executor);
            boost::system::error_code Error;
            co_await Socket.async_connect(
                Tcp::endpoint(*Prism::Network::IpAddress(Input.Target.Host), Input.Target.Port),
                Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                co_return std::unexpected(
                    Prism::Fault::Failure{Code::Unreachable, static_cast<std::error_code>(Error)});
            }
            auto Leaf =
                Prism::SharedTransmission{std::make_shared<Prism::Transport::Reliable>(std::move(Socket))};
            co_return Prism::SharedTransmission{std::make_shared<OpaquePumpTransport>(std::move(Leaf),
                std::move(Input.Observation), Input.AllowDirect)};
        }

        std::weak_ptr<RealRootState> State_;
        EgressTopologyArm Arm_;
        Net::any_io_executor ControlExecutor_;
        std::shared_ptr<EgressPathObservation> Observation_;
        bool AllowDirect_{false};
    };

    [[nodiscard]] inline auto MakeEgressTopologyState(const EgressTopologyArm Arm,
        const Net::any_io_executor LaneExecutor, const Net::any_io_executor ControlExecutor)
        -> std::pair<std::shared_ptr<RealRootState>, std::shared_ptr<EgressPathObservation>>
    {
        const auto Mode = TopologyMuxMode();
        if (!Mode)
        {
            std::fprintf(stderr, "mux-egress-topology setup-diagnostic=invalid-mode\n");
            return {};
        }
        auto State = MakeRealRootState(*Mode, LaneExecutor);
        if (!State)
        {
            std::fprintf(stderr, "mux-egress-topology setup-diagnostic=real-root-state-empty\n");
            return {};
        }
        auto Observation = std::make_shared<EgressPathObservation>();
        const auto Wire = TopologyMuxWire(*Mode);
        if (Wire == Prism::Mux::Mode::Auto)
        {
            std::fprintf(stderr, "mux-egress-topology setup-diagnostic=wire-auto\n");
            return {};
        }
        State->Harness->Binding =
            std::make_shared<Prism::Mux::RootBinding>(Prism::Mux::RootOptions{.Wire = Wire,
                .Services = {.Egress = std::make_shared<RealRootTopologyEgress>(
                                 TopologyEgressOptions{.State = State,
                                     .Arm = Arm,
                                     .ControlExecutor = ControlExecutor,
                                     .Observation = Observation,
                                     .AllowDirect = Arm == EgressTopologyArm::LaneAffineDirect}),
                    .Bytes = State->Harness->Bytes},
                .GenerationUseState = State->Harness->UseState,
                .Observe = [WeakState = std::weak_ptr<RealRootState>(State)](Prism::Mux::ChildReport Report)
                {
                    if (const auto Owner = WeakState.lock())
                    {
                        Owner->Harness->Reports.push_back(std::move(Report));
                    }
                }});
        State->Harness->Factory = State->Harness->Provider->WithIngress({.Mux = State->Harness->Binding});
        if (!State->Harness->Factory)
        {
            std::fprintf(stderr, "mux-egress-topology setup-diagnostic=with-ingress-empty\n");
            return {};
        }
        return {std::move(State), std::move(Observation)};
    }

    /** @brief 一个实际逻辑 CPU 及其所属物理核关系中的性能等级。 */
    struct TopologyCore final
    {
        WORD Group{0};
        KAFFINITY Mask{0};
        BYTE EfficiencyClass{0};
    };

    [[nodiscard]] constexpr auto EgressTopologyArmName(const EgressTopologyArm Arm) noexcept
        -> std::string_view
    {
        switch (Arm)
        {
        case EgressTopologyArm::SharedControl:
            return "shared-control";
        case EgressTopologyArm::LaneAffine:
            return "lane-affine";
        case EgressTopologyArm::LaneAffineDirect:
            return "lane-affine-direct";
        case EgressTopologyArm::ProductionControl:
            return "production-control";
        }
        return "unknown";
    }

    /** @brief 五个独立 physical P-core 的资源预检结果。 */
    struct TopologyResourcePlan final
    {
        bool Available{false};
        std::string Message;
        std::vector<TopologyCore> Cores;
    };

    [[nodiscard]] inline auto FindLogicalMask(const KAFFINITY Mask) noexcept -> KAFFINITY
    {
        if (Mask == 0)
        {
            return 0;
        }
        return Mask & (~Mask + 1U);
    }

    [[nodiscard]] inline auto DiscoverTopologyResources() -> TopologyResourcePlan
    {
#if defined(_WIN32)
        DWORD Bytes = 0;
        if (GetLogicalProcessorInformationEx(RelationProcessorCore, nullptr, &Bytes) != FALSE ||
            GetLastError() != ERROR_INSUFFICIENT_BUFFER || Bytes == 0)
        {
            return {.Message = "NOT_RUN: Windows physical-core enumeration failed"};
        }

        std::vector<std::byte> Storage(Bytes);
        if (GetLogicalProcessorInformationEx(RelationProcessorCore,
                reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(Storage.data()), &Bytes) == FALSE)
        {
            return {.Message = "NOT_RUN: Windows physical-core enumeration returned an error"};
        }

        std::map<WORD, std::vector<TopologyCore>> ByGroup;
        BYTE MaximumEfficiency = 0;
        std::size_t Offset = 0;
        while (Offset < Bytes)
        {
            auto* Entry = reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(Storage.data() + Offset);
            if (Entry->Relationship == RelationProcessorCore)
            {
                const auto& Processor = Entry->Processor;
                const auto Mask = FindLogicalMask(Processor.GroupMask[0].Mask);
                if (Mask != 0)
                {
                    const TopologyCore Core{Processor.GroupMask[0].Group, Mask, Processor.EfficiencyClass};
                    ByGroup[Core.Group].push_back(Core);
                    MaximumEfficiency = (std::max)(MaximumEfficiency, Core.EfficiencyClass);
                }
            }
            if (Entry->Size == 0)
            {
                return {.Message = "NOT_RUN: Windows returned a zero-sized topology entry"};
            }
            Offset += Entry->Size;
        }

        std::vector<TopologyCore> Selected;
        WORD SelectedGroup = 0;
        for (const auto& Entry : ByGroup)
        {
            std::vector<TopologyCore> Candidate;
            for (const auto& Core : Entry.second)
            {
                if (Core.EfficiencyClass == MaximumEfficiency)
                {
                    Candidate.push_back(Core);
                }
            }
            if (Candidate.size() > Selected.size())
            {
                Selected = std::move(Candidate);
                SelectedGroup = Entry.first;
            }
        }
        if (SelectedGroup == 0)
        {
            DWORD_PTR ProcessMask = 0;
            DWORD_PTR SystemMask = 0;
            if (GetProcessAffinityMask(GetCurrentProcess(), &ProcessMask, &SystemMask) == FALSE)
            {
                return {.Message = "NOT_RUN: current process affinity could not be read"};
            }
            std::erase_if(Selected,
                [ProcessMask](const TopologyCore& Core) { return (Core.Mask & ProcessMask) == 0; });
        }
        if (Selected.size() < 5U)
        {
            return {.Message = "NOT_RUN: fewer than five independent physical P-cores are "
                               "available in one processor group and the process affinity mask"};
        }
        Selected.resize(5U);
        return {.Available = true,
            .Message = "READY: five independent physical P-cores",
            .Cores = std::move(Selected)};
#else
        return {.Message = "NOT_RUN: physical P-core affinity preflight is Windows-specific"};
#endif
    }

    /** @brief 线程从 pin 成功到回执时的 CPU 时间。 */
    struct ThreadCpuTime final
    {
        std::uint64_t User100ns{0};
        std::uint64_t Kernel100ns{0};
        bool Available{false};
    };

#if defined(_WIN32)
    [[nodiscard]] inline auto ToFiletimeValue(const FILETIME& Value) noexcept -> std::uint64_t
    {
        return (static_cast<std::uint64_t>(Value.dwHighDateTime) << 32U) |
            static_cast<std::uint64_t>(Value.dwLowDateTime);
    }
#endif

    /** @brief 读取仍在运行或已经结束的具体线程句柄的累计 CPU。 */
    [[nodiscard]] inline auto ReadThreadCpu(HANDLE Thread) noexcept -> ThreadCpuTime
    {
#if defined(_WIN32)
        FILETIME Creation{};
        FILETIME Exit{};
        FILETIME Kernel{};
        FILETIME User{};
        if (!Thread || GetThreadTimes(Thread, &Creation, &Exit, &Kernel, &User) == 0)
        {
            return {};
        }
        return {ToFiletimeValue(User), ToFiletimeValue(Kernel), true};
#else
        (void)Thread;
        return {};
#endif
    }

    [[nodiscard]] inline auto SubtractThreadCpu(const ThreadCpuTime& After,
        const ThreadCpuTime& Before) noexcept -> ThreadCpuTime
    {
        if (!After.Available || !Before.Available)
        {
            return {};
        }
        return {After.User100ns - Before.User100ns, After.Kernel100ns - Before.Kernel100ns, true};
    }

    struct PinnedThreadResult final
    {
        bool Pinned{false};
        std::exception_ptr Failure;
    };

    struct PinnedThreadNative final
    {
        ~PinnedThreadNative()
        {
#if defined(_WIN32)
            if (Handle)
            {
                (void)CloseHandle(Handle);
            }
#endif
        }

#if defined(_WIN32)
        HANDLE Handle{nullptr};
#endif
    };

    struct PinnedThreadLaunch final
    {
        TopologyCore Core;
        std::function<void()> Body;
        std::shared_ptr<std::promise<bool>> Ready;
        std::shared_ptr<std::promise<PinnedThreadResult>> Result;
        std::shared_ptr<PinnedThreadNative> Native;
    };

    inline auto ExecutePinnedThread(PinnedThreadLaunch Launch) -> void
    {
#if defined(_WIN32)
        if (Launch.Native &&
            DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                &Launch.Native->Handle, 0, FALSE, DUPLICATE_SAME_ACCESS) == FALSE)
        {
            Launch.Native->Handle = nullptr;
        }
        GROUP_AFFINITY Affinity{};
        Affinity.Group = Launch.Core.Group;
        Affinity.Mask = Launch.Core.Mask;
        const bool Pinned = SetThreadGroupAffinity(GetCurrentThread(), &Affinity, nullptr) != FALSE;
#else
        constexpr bool Pinned = false;
#endif
        Launch.Ready->set_value(Pinned);
        PinnedThreadResult Result{.Pinned = Pinned};
        if (Pinned)
        {
            try
            {
                Launch.Body();
            }
            catch (...)
            {
                Result.Failure = std::current_exception();
            }
        }
        Launch.Result->set_value(std::move(Result));
    }

    /**
     * @brief 在函数体开始前完成物理核绑定，并让调用者确认绑定结果。
     * @details 线程函数异常被保留而不跨线程传播。
     */
    class PinnedThread final
    {
    public:
        PinnedThread(const TopologyCore Core, std::function<void()> Body)
        {
            auto ReadyPromise = std::make_shared<std::promise<bool>>();
            auto ResultPromise = std::make_shared<std::promise<PinnedThreadResult>>();
            Native_ = std::make_shared<PinnedThreadNative>();
            Ready_ = ReadyPromise->get_future();
            Result_ = ResultPromise->get_future();
            Thread_ =
                std::thread([Launch = PinnedThreadLaunch{.Core = Core,
                                 .Body = std::move(Body),
                                 .Ready = std::move(ReadyPromise),
                                 .Result = std::move(ResultPromise),
                                 .Native = Native_}]() mutable { ExecutePinnedThread(std::move(Launch)); });
            Pinned_ = Ready_.get();
        }

        PinnedThread(const PinnedThread&) = delete;
        auto operator=(const PinnedThread&) -> PinnedThread& = delete;
        PinnedThread(PinnedThread&&) noexcept = default;
        auto operator=(PinnedThread&&) noexcept -> PinnedThread& = default;
        ~PinnedThread()
        {
            if (Thread_.joinable())
            {
                Thread_.join();
            }
        }

        [[nodiscard]] auto IsPinned() const noexcept -> bool
        {
            return Pinned_;
        }

        [[nodiscard]] auto ReadCpu() noexcept -> ThreadCpuTime
        {
#if defined(_WIN32)
            return ReadThreadCpu(Native_ ? Native_->Handle : nullptr);
#else
            (void)Thread_;
            return {};
#endif
        }

        [[nodiscard]] auto Join() -> PinnedThreadResult
        {
            if (Thread_.joinable())
            {
                Thread_.join();
            }
            return Result_.get();
        }

    private:
        std::thread Thread_;
        std::future<bool> Ready_;
        std::future<PinnedThreadResult> Result_;
        std::shared_ptr<PinnedThreadNative> Native_;
        bool Pinned_{false};
    };
} // namespace Prism::Testing::MuxRealRoot
