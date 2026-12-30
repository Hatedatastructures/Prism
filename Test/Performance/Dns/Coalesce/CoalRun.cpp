/**
 * @file CoalRun.cpp
 * @brief coalescer preflight、round 编排与 1/2/4 owner 矩阵。
 */

#include "Coalesce.hpp"

namespace DnsPerf
{
    [[nodiscard]] auto RunAllocationPreflight()
        -> bool;
    [[nodiscard]] auto RunSingleFlightPreflight(std::size_t WaiterCount, bool RequireAligned)
        -> bool;
    [[nodiscard]] auto RunResolverCancellationPreflight()
        -> bool;
    [[nodiscard]] auto RunResolverLastWaiterCancellationPreflight()
        -> bool;
    [[nodiscard]] auto RunResolverCachePreflight()
        -> bool;
    /**
     * @brief 按最近等级计算纳秒样本分位数。
     * @param Values 按值接收并排序的样本。
     * @param Percent 分位百分数；大于 100 时按 100 处理。
     * @return 空样本返回零，零百分位返回最小值，其他返回对应排序位置的值。
     */
    [[nodiscard]] auto PercentileNs(std::vector<std::uint64_t> Values, std::size_t Percent)
        -> std::uint64_t;
    /**
     * @brief 将错误文本中的空白替换为下划线。
     * @param Value 按值接收的错误文本。
     * @return 替换后的文本；输入为空时返回 none。
     */
    [[nodiscard]] auto ErrorToken(std::string Value)
        -> std::string;
    [[nodiscard]] auto MakeCoalescerOwner()
        -> std::unique_ptr<CoalescerOwner>;
    /**
     * @brief 创建采样事件循环并等待协程准备。
     * @return 准备成功时返回采样器；未及时准备或准备失败时停止采样并返回空句柄。
     * @note 初始化或启动线程时的异常向调用方传播。
     */
    [[nodiscard]] auto StartDnsProcessSampler()
        -> DnsSamplerHandle;
    /**
     * @brief 向采样器事件循环投递开始信号。
     * @param Sampler 同步借用的采样器句柄；为空时不操作。
     */
    auto BeginDnsProcessSampler(const DnsSamplerHandle& Sampler)
        -> void;
    /**
     * @brief 请求结束并收取进程采样结果。
     * @param Sampler 同步借用的采样器句柄；为空时返回默认指标。
     * @param EndNs 单调时钟截止时刻，单位纳秒；零不设置采样截止。
     * @return 采样线程退出后的指标；完成信号超时后仍需等待线程 join。
     * @note 采样只按每次开始时观察到的截止值判断，不能保证严格窗口截断。
     */
    [[nodiscard]] auto FinishDnsProcessSampler(const DnsSamplerHandle& Sampler, std::uint64_t EndNs)
        -> DnsSamplerMetrics;
#ifdef _WIN32
    /**
     * @brief 在 Windows 读取本进程的 CPU 时间和内存。
     * @return 用户态与内核态时间及内存采样；两项系统查询均成功时标记可用。
     */
    [[nodiscard]] auto SampleDnsProcess()
        -> DnsProcessSample;
#endif
    /**
     * @brief 输出一轮 DNS 对照的计时、分配、采样和有效性。
     * @param OwnerCount 本轮的 owner 数量。
     * @param Round 从零开始的轮次编号。
     * @param Result 同步借用的轮次指标。
     */
    auto PrintCoalescerRound(std::size_t OwnerCount, std::size_t Round, const CoalescerRoundMetrics& Result)
        -> void;

    /**
     * @brief 对单个 owner 运行一个预热查询。
     * @param Owner 同步借用的已启动 owner。
     * @return 准备、完成信号及一次操作符合条件时返回 true，否则返回 false。
     * @note 准备或完成超时后请求取消，由组停止路径确认线程退出。
     */
    [[nodiscard]] auto RunOwnerWarmup(CoalescerOwner& Owner)
        -> bool
    {
        Owner.PrepareRound();
        const auto Signals = Owner.MakeRoundSignals();
        auto ReadyFuture = Signals->Ready->Promise.get_future();
        auto DoneFuture = Signals->Done->Promise.get_future();
        Owner.LaunchRound(1, Signals);
        if (ReadyFuture.wait_for(std::chrono::seconds(5)) != std::future_status::ready || !ReadyFuture.get())
        {
            Owner.AbortRound();
            return false;
        }
        Owner.OpenRound(Signals);
        if (DoneFuture.wait_for(std::chrono::seconds(10)) != std::future_status::ready)
        {
            Owner.AbortRound();
            return false;
        }
        return DoneFuture.get() && Signals->CompletedOperations == 1U;
    }

    /**
     * @brief 检查一轮请求取消、信号和 owner 停止。
     * @return 准备、取消结果、退休信号就绪及停止均满足检查时返回 true，否则返回 false。
     * @note 退休回执与执行结果分别检查，停止后再合并结论。
     */
    [[nodiscard]] auto RunRoundCancellationPreflight()
        -> bool
    {
        auto Owner = MakeCoalescerOwner();
        if (!Owner->Start())
        {
            return false;
        }
        Owner->PrepareRound();
        const auto Signals = Owner->MakeRoundSignals();
        auto ReadyFuture = Signals->Ready->Promise.get_future();
        auto DoneFuture = Signals->Done->Promise.get_future();
        Owner->LaunchRound(1, Signals);
        const auto Ready =
            ReadyFuture.wait_for(std::chrono::seconds(5)) == std::future_status::ready && ReadyFuture.get();
        Owner->OpenRound(Signals);
        Owner->AbortRound();
        const auto Done = DoneFuture.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
        const auto Canceled = Done && !DoneFuture.get();
        const auto Retired = Signals->Retirement.wait_for(std::chrono::seconds(5)) == std::future_status::ready &&
            Signals->Retirement.get();
        const auto Stopped = Owner->Stop();
        const auto Passed = Ready && Canceled && Retired && Stopped;
        std::printf(
            "dns-preflight round-cancel ready=%s done=%s canceled=%s retired=%s stopped=%s result=%s\n",
            YesNo(Ready), YesNo(Done), YesNo(Canceled), YesNo(Retired), YesNo(Stopped), PassFail(Passed));
        return Passed;
    }

    auto PrintCoalescerRound(const std::size_t OwnerCount, const std::size_t Round,
        const CoalescerRoundMetrics& Result)
        -> void
    {
        double Throughput = 0.0;
        if (Result.WallNs != 0U)
        {
            Throughput = static_cast<double>(Result.Operations) * 1e9 / Result.WallNs;
        }
        std::printf(
            "dns-coalescer owners=%zu round=%zu trace_version=%.*s trace_hash=%016llx "
            "flights=%zu waiters=%zu operations=%llu wall_ns=%llu throughput_ops_sec=%.3f "
            "latency_p50_ns=%llu latency_p95_ns=%llu latency_p99_ns=%llu queries=%zu responses=%zu "
            "expected_queries=%zu ordinary_count=%zu ordinary_bytes=%zu aligned_count=%zu aligned_bytes=%zu "
            "sampler_samples=%zu sampler_valid=%s error_category=%s "
            "error_value=%d error_message=%s valid=%s\n",
            OwnerCount, Round + 1U, static_cast<int>(CoalescerTraceVersion.size()),
            CoalescerTraceVersion.data(), static_cast<unsigned long long>(TraceHash()), CoalescerFlights,
            CoalescerWaiters, static_cast<unsigned long long>(Result.Operations),
            static_cast<unsigned long long>(Result.WallNs), Throughput,
            static_cast<unsigned long long>(Result.LatencyP50),
            static_cast<unsigned long long>(Result.LatencyP95),
            static_cast<unsigned long long>(Result.LatencyP99), Result.Queries, Result.Responses,
            Result.ExpectedQueries, Result.Allocations.OrdinaryAllocations, Result.Allocations.OrdinaryBytes,
            Result.Allocations.AlignedAllocations, Result.Allocations.AlignedBytes, Result.SampleCount,
            YesNo(Result.SamplerValid), ErrorToken(Result.Error.Category).c_str(), Result.Error.Value,
            ErrorToken(Result.Error.Message).c_str(), YesNo(Result.Valid));
#ifdef _WIN32
        std::printf(
            "dns-coalescer-process owners=%zu round=%zu boundary=ready-before-after observer=included "
            "teardown=excluded cpu_user_100ns=%llu cpu_kernel_100ns=%llu "
            "working_set_before=%zu working_set_peak=%zu working_set_after=%zu "
            "private_before=%zu private_peak=%zu private_after=%zu\n",
            OwnerCount, Round + 1U,
            static_cast<unsigned long long>(Result.After.User100ns - Result.Before.User100ns),
            static_cast<unsigned long long>(Result.After.Kernel100ns - Result.Before.Kernel100ns),
            Result.Before.WorkingSet, Result.PeakWorkingSet, Result.After.WorkingSet,
            Result.Before.PrivateUsage, Result.PeakPrivateUsage, Result.After.PrivateUsage);
#else
        std::printf(
            "dns-coalescer-process owners=%zu round=%zu boundary=ready-before-after observer=included "
            "teardown=excluded cpu_user_100ns=null cpu_kernel_100ns=null "
            "working_set_before=null working_set_peak=null working_set_after=null "
            "private_before=null private_peak=null private_after=null metrics=unavailable\n",
            OwnerCount, Round + 1U);
#endif
    }

    /** @brief 持有单个 DNS 对照组的执行状态和轮次耗时。 */
    struct CoalescerGroupState final
    {
        /** @brief 本组计划使用的 owner 数量。 */
        std::size_t OwnerCount{0};
        /** @brief 本组已启动的 owner。 */
        std::vector<std::unique_ptr<CoalescerOwner>> Owners;
        /** @brief 各轮测量窗口耗时，单位为纳秒；未填入的轮次为零。 */
        std::array<std::uint64_t, CoalescerRounds> Walls{};
        /** @brief 仅汇总本组的启动、预热、测量和停止结果。 */
        bool AllValid{true};
    };

    /** @brief 保存一轮合并查询的采样与同步状态，借用的组须在该轮有效。 */
    struct CoalescerRoundState final
    {
        /** @brief 本轮借用的对照组。 */
        CoalescerGroupState& Group;
        /** @brief 从零开始的轮次编号。 */
        std::size_t Round{0};
        /** @brief 本轮正在汇总的测量结果。 */
        CoalescerRoundMetrics Result;
        /** @brief 本轮进程采样器的共享句柄。 */
        DnsSamplerHandle Sampler;
        /** @brief 每个 owner 的轮次信号。 */
        std::vector<std::shared_ptr<CoalescerRoundSignals>> Signals;
        /** @brief 每个 owner 的准备结果。 */
        std::vector<std::future<bool>> ReadyFutures;
        /** @brief 每个 owner 的操作完成结果。 */
        std::vector<std::future<bool>> DoneFutures;
        /** @brief 各 owner 的完成 future 是否已就绪；调用方最多使用四个 owner。 */
        std::array<bool, 4> DoneReady{true, true, true, true};
        /** @brief 本轮操作是否按条件完成。 */
        bool Completed{true};
        /** @brief 超时后各完成信号是否在补充等待中就绪。 */
        bool CleanupComplete{true};
        /** @brief 测量窗口开始时的单调时钟纳秒值。 */
        std::uint64_t BeginNs{0};
        /** @brief 测量窗口结束时的单调时钟纳秒值。 */
        std::uint64_t EndNs{0};
    };

    /**
     * @brief 按顺序执行合并查询对照的预检。
     * @return 所有预检均成功时返回 true；首个失败时打印提示并返回 false。
     */
    [[nodiscard]] auto RunCoalescerPreflights()
        -> bool
    {
        /** @brief 关联 DNS 预检函数及失败提示；提示文本须在检查期间有效。 */
        struct PreflightCheck final
        {
            /** @brief 预检失败时打印的静态提示。 */
            const char* Message;
            /** @brief 执行一项预检并返回检查结果的函数指针。 */
            bool (*Check)();
        };

        const auto Checks = std::array<PreflightCheck, 5>{
            PreflightCheck{"coalescer-compare allocation preflight failed", &RunAllocationPreflight},
            PreflightCheck{"coalescer-compare follower-cancellation preflight failed",
                &RunResolverCancellationPreflight},
            PreflightCheck{"coalescer-compare all-pending cancellation preflight failed",
                &RunResolverLastWaiterCancellationPreflight},
            PreflightCheck{"coalescer-compare cache preflight failed", &RunResolverCachePreflight},
            PreflightCheck{"coalescer-compare round-cancellation preflight failed",
                &RunRoundCancellationPreflight}};
        if (!RunSingleFlightPreflight(CoalescerWaiters, true))
        {
            std::printf("coalescer-compare single-flight preflight failed\n");
            return false;
        }
        for (const auto& Check : Checks)
        {
            if (!Check.Check())
            {
                std::printf("%s\n", Check.Message);
                return false;
            }
        }
        return true;
    }

    /**
     * @brief 依次创建并启动对照组的 owner。
     * @param[in,out] Group 接收已启动 owner；启动失败时设置整体无效并保留先前已启动项。
     */
    auto StartCoalescerGroup(CoalescerGroupState& Group)
        -> void
    {
        Group.Owners.reserve(Group.OwnerCount);
        for (std::size_t Index = 0; Index < Group.OwnerCount; ++Index)
        {
            auto Owner = MakeCoalescerOwner();
            if (!Owner->Start())
            {
                std::printf("dns-coalescer-start owners=%zu index=%zu valid=no\n", Group.OwnerCount, Index);
                Group.AllValid = false;
                return;
            }
            Group.Owners.push_back(std::move(Owner));
        }
    }

    /**
     * @brief 对已完整启动的对照组逐一预热。
     * @param[in,out] Group 接收预热失败状态；启动数量不足时不执行预热。
     */
    auto WarmupCoalescerGroup(CoalescerGroupState& Group)
        -> void
    {
        if (Group.Owners.size() != Group.OwnerCount)
        {
            return;
        }
        for (auto& Owner : Group.Owners)
        {
            if (!RunOwnerWarmup(*Owner))
            {
                std::printf("dns-coalescer-warmup owners=%zu valid=no\n", Group.OwnerCount);
                Group.AllValid = false;
                return;
            }
        }
    }

    /**
     * @brief 创建采样器并启动每个 owner 的轮次，等待准备信号。
     * @param[in,out] State 接收采样器、轮次信号及准备结果。
     * @return 全部准备信号成功时返回 true；失败时请求中止、等待完成信号并返回 false。
     * @note 完成信号等待超时不证明对应任务已经退休。
     */
    auto PrepareCoalescerRound(CoalescerRoundState& State)
        -> bool
    {
        State.Sampler = StartDnsProcessSampler();
        if (!State.Sampler)
        {
            std::printf("dns-coalescer-sampler owners=%zu round=%zu valid=no\n", State.Group.OwnerCount,
                State.Round + 1U);
            State.Group.AllValid = false;
            return false;
        }
        State.Signals.reserve(State.Group.OwnerCount);
        State.ReadyFutures.reserve(State.Group.OwnerCount);
        State.DoneFutures.reserve(State.Group.OwnerCount);
        for (auto& Owner : State.Group.Owners)
        {
            Owner->PrepareRound();
            auto Signals = Owner->MakeRoundSignals();
            State.ReadyFutures.push_back(Signals->Ready->Promise.get_future());
            State.DoneFutures.push_back(Signals->Done->Promise.get_future());
            Owner->LaunchRound(CoalescerFlights, Signals);
            State.Signals.push_back(std::move(Signals));
        }
        bool Ready = true;
        for (auto& Future : State.ReadyFutures)
        {
            if (Future.wait_for(std::chrono::seconds(5)) != std::future_status::ready || !Future.get())
            {
                Ready = false;
            }
        }
        if (Ready)
        {
            return true;
        }
        State.Result.Error = {"startup", 2, "owner_ready"};
        State.Group.AllValid = false;
        for (auto& Owner : State.Group.Owners)
        {
            Owner->AbortRound();
        }
        for (auto& Future : State.DoneFutures)
        {
            if (Future.wait_for(std::chrono::seconds(5)) != std::future_status::ready)
            {
                State.Group.AllValid = false;
            }
        }
        (void)FinishDnsProcessSampler(State.Sampler, NowNs());
        PrintCoalescerRound(State.Group.OwnerCount, State.Round, State.Result);
        return false;
    }

    /**
     * @brief 打开轮次并测量完成、分配与进程采样窗口。
     * @param[in,out] State 接收时间、完成状态及采样指标；owner 数量须不超过四。
     * @note 等待完成超时会请求中止并再次等待，仍超时时标记清理未完成。
     */
    auto RunCoalescerWindow(CoalescerRoundState& State)
        -> void
    {
#ifdef _WIN32
        State.Result.Before = SampleDnsProcess();
#endif
        DnsPerfAllocation::Start();
        State.BeginNs = NowNs();
        BeginDnsProcessSampler(State.Sampler);
        for (std::size_t Index = 0; Index < State.Group.OwnerCount; ++Index)
        {
            State.Group.Owners[Index]->OpenRound(State.Signals[Index]);
        }
        for (std::size_t Index = 0; Index < State.Group.OwnerCount; ++Index)
        {
            if (State.DoneFutures[Index].wait_for(std::chrono::seconds(120)) != std::future_status::ready)
            {
                State.Completed = false;
                State.DoneReady[Index] = false;
                for (auto& Owner : State.Group.Owners)
                {
                    Owner->AbortRound();
                }
                if (State.DoneFutures[Index].wait_for(std::chrono::seconds(5)) != std::future_status::ready)
                {
                    State.CleanupComplete = false;
                }
                else
                {
                    State.DoneReady[Index] = true;
                }
            }
        }
        State.EndNs = NowNs();
        DnsPerfAllocation::Stop();
#ifdef _WIN32
        State.Result.After = SampleDnsProcess();
#endif
        const auto SamplerMetrics = FinishDnsProcessSampler(State.Sampler, State.EndNs);
        State.Result.WallNs = State.EndNs - State.BeginNs;
        State.Result.Allocations = DnsPerfAllocation::Read();
        State.Result.SampleCount = SamplerMetrics.SampleCount;
        State.Result.PeakWorkingSet = SamplerMetrics.PeakWorkingSet;
        State.Result.PeakPrivateUsage = SamplerMetrics.PeakPrivateUsage;
        State.Result.SamplerValid = SamplerMetrics.Valid;
    }

    /**
     * @brief 汇总 owner 查询、操作、延迟与采样指标并检查有效性。
     * @param[in,out] State 接收本轮汇总；调用前须有各 owner 的轮次信号和对应结果。
     */
    auto FinalizeCoalescerRound(CoalescerRoundState& State)
        -> void
    {
        std::vector<std::uint64_t> Latencies;
        Latencies.reserve(State.Group.OwnerCount * CoalescerFlights);
        for (std::size_t Index = 0; Index < State.Group.OwnerCount; ++Index)
        {
            State.Result.Queries += State.Group.Owners[Index]->QueryDelta();
            State.Result.Responses += State.Group.Owners[Index]->ResponseDelta();
            State.Result.Operations += State.Signals[Index]->CompletedOperations * (CoalescerWaiters + 1U);
            const auto& OwnerLatencies = State.Group.Owners[Index]->Latencies();
            Latencies.insert(Latencies.end(), OwnerLatencies.begin(), OwnerLatencies.end());
            if (State.Signals[Index]->Error.Category != "none" && State.Result.Error.Category == "none")
            {
                State.Result.Error = State.Signals[Index]->Error;
            }
            if (State.DoneReady[Index] && State.DoneFutures[Index].valid() && !State.DoneFutures[Index].get())
            {
                State.Completed = false;
            }
            State.Completed =
                State.Completed && State.Signals[Index]->CompletedOperations == CoalescerFlights;
        }
        State.Result.ExpectedQueries = State.Group.OwnerCount * CoalescerFlights * 2U;
        State.Result.LatencyP50 = PercentileNs(Latencies, 50);
        State.Result.LatencyP95 = PercentileNs(Latencies, 95);
        State.Result.LatencyP99 = PercentileNs(Latencies, 99);
        State.Result.Valid = State.Completed && State.Result.Queries == State.Result.ExpectedQueries &&
            State.Result.Responses == State.Result.ExpectedQueries &&
            State.Result.Operations == State.Group.OwnerCount * CoalescerFlights * (CoalescerWaiters + 1U) &&
            State.Result.Allocations.OrdinaryAllocations > 0U &&
            State.Result.Allocations.OrdinaryBytes > 0U &&
            (State.Result.Allocations.AlignedAllocations != 0U ||
                State.Result.Allocations.AlignedBytes == 0U) &&
            Latencies.size() == State.Group.OwnerCount * CoalescerFlights &&
            State.Result.Error.Category == "none";
#ifdef _WIN32
        State.Result.Valid = State.Result.Valid && State.Result.Before.Available &&
            State.Result.After.Available && State.Result.SampleCount > 0U && State.Result.SamplerValid;
#endif
    }

    /**
     * @brief 执行一轮对照并输出结果。
     * @param[in,out] Group 提供 owner 并接收耗时和有效状态。
     * @param Round 从零开始的轮次编号，须小于 CoalescerRounds。
     * @note 未启动完整或清理未完成时输出失败结果，不填入该轮耗时。
     */
    auto RunCoalescerRound(CoalescerGroupState& Group, const std::size_t Round)
        -> void
    {
        if (Group.Owners.size() != Group.OwnerCount)
        {
            CoalescerRoundState State{Group, Round};
            State.Result.Error = {"startup", 2, "owner_start"};
            State.Result.Valid = false;
            Group.AllValid = false;
            PrintCoalescerRound(Group.OwnerCount, Round, State.Result);
            return;
        }
        CoalescerRoundState State{Group, Round};
        if (!PrepareCoalescerRound(State))
        {
            return;
        }
        RunCoalescerWindow(State);
        if (!State.CleanupComplete)
        {
            State.Result.Error = {"timeout", 1, "round_done"};
            State.Result.Valid = false;
            Group.AllValid = false;
            PrintCoalescerRound(Group.OwnerCount, Round, State.Result);
            return;
        }
        FinalizeCoalescerRound(State);
        PrintCoalescerRound(Group.OwnerCount, Round, State.Result);
        Group.Walls[Round] = State.Result.WallNs;
        Group.AllValid = Group.AllValid && State.Result.Valid;
    }

    /**
     * @brief 输出对照组的轮次耗时分位数和本组有效性。
     * @param Group 同步借用的对照组，无效组不使用缺失的轮次计算分位数。
     */
    auto PrintCoalescerSummary(const CoalescerGroupState& Group)
        -> void
    {
        if (!Group.AllValid)
        {
            std::printf("dns-coalescer-summary owners=%zu trace_version=%.*s trace_hash=%016llx valid=no\n",
                Group.OwnerCount, static_cast<int>(CoalescerTraceVersion.size()), CoalescerTraceVersion.data(),
                static_cast<unsigned long long>(TraceHash()));
            return;
        }
        const std::vector<std::uint64_t> WallValues(Group.Walls.begin(), Group.Walls.end());
        std::printf("dns-coalescer-summary owners=%zu trace_version=%.*s trace_hash=%016llx "
                    "wall_p50_ns=%llu wall_p95_ns=%llu wall_p99_ns=%llu valid=%s\n",
            Group.OwnerCount, static_cast<int>(CoalescerTraceVersion.size()), CoalescerTraceVersion.data(),
            static_cast<unsigned long long>(TraceHash()),
            static_cast<unsigned long long>(PercentileNs(WallValues, 50)),
            static_cast<unsigned long long>(PercentileNs(WallValues, 95)),
            static_cast<unsigned long long>(PercentileNs(WallValues, 99)), YesNo(Group.AllValid));
    }

    /**
     * @brief 依次停止对照组已启动的 owner。
     * @param[in,out] Group 在任一停止失败时标记整体无效。
     */
    auto StopCoalescerGroup(CoalescerGroupState& Group)
        -> void
    {
        for (auto& Owner : Group.Owners)
        {
            if (!Owner->Stop())
            {
                std::printf("dns-coalescer-stop owners=%zu valid=no\n", Group.OwnerCount);
                Group.AllValid = false;
            }
        }
    }

    // 计时窗口结束后再输出报告，避免报告分配进入测量结果。
    /**
     * @brief 执行预检并依次测量一、二和四个 owner 的对照组。
     * @return 所有检查与轮次有效时返回零，否则返回一。
     */
    [[nodiscard]] auto RunCoalescerCompare()
        -> int
    {
        if (!RunAllocationPreflight() || !RunSingleFlightPreflight(CoalescerWaiters, true) ||
            !RunResolverCancellationPreflight() || !RunResolverLastWaiterCancellationPreflight() ||
            !RunResolverCachePreflight() || !RunRoundCancellationPreflight())
        {
            std::printf("coalescer-compare preflight failed\n");
            return 1;
        }
        bool AllValid = true;
#ifdef _WIN32
        (void)SampleDnsProcess();
#endif
        for (const auto OwnerCount : {std::size_t{1}, std::size_t{2}, std::size_t{4}})
        {
            CoalescerGroupState Group{OwnerCount, {}, {}};
            StartCoalescerGroup(Group);
            WarmupCoalescerGroup(Group);
            for (std::size_t Round = 0; Group.AllValid && Round < CoalescerRounds; ++Round)
            {
                RunCoalescerRound(Group, Round);
            }
            StopCoalescerGroup(Group);
            PrintCoalescerSummary(Group);
            AllValid = AllValid && Group.AllValid;
        }
        if (AllValid)
        {
            return 0;
        }
        return 1;
    }

} // namespace DnsPerf
