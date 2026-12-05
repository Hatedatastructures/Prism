#pragma once

/**
 * @file MatrixCtrl.hpp
 * @brief 真实 Mux Root 矩阵的 deadline、lane owner 和有界收口控制。
 * @details 取消投递到对应 lane 的执行器。
 */

#include "RootFix.hpp"

namespace Prism::Testing::MuxRealRoot
{

    /** @brief 保存真实根会话矩阵的工作和关闭截止时间。 */
    struct RealMatrixBudget final
    {
        /** @brief 预算截止时间使用的稳定时钟类型。 */
        using Clock = std::chrono::steady_clock;

        /** @brief 等待各 lane 准备和完成工作的时间点。 */
        Clock::time_point WorkDeadline;
        /** @brief 等待 lane 与 sampler 关闭退出的时间点。 */
        Clock::time_point CloseDeadline;
    };

    /**
     * @brief 创建工作期限为当前时间加五十秒的矩阵预算。
     * @return 拥有工作和关闭两个绝对截止时间的共享预算。
     */
    [[nodiscard]] inline auto MakeRealMatrixBudget()
        -> std::shared_ptr<RealMatrixBudget>
    {
        const auto WorkDeadline = RealMatrixBudget::Clock::now() + std::chrono::seconds(50);
        return std::make_shared<RealMatrixBudget>(
            RealMatrixBudget{WorkDeadline, WorkDeadline + std::chrono::seconds(5)});
    }

    /**
     * @brief 选择调用方提供的预算或创建新的矩阵预算。
     * @param Requested 调用方借用的可选预算。
     * @return 请求预算存在时返回其副本，否则返回新建预算。
     */
    [[nodiscard]] inline auto SelectRealMatrixBudget(
        const std::shared_ptr<RealMatrixBudget> &Requested)
        -> std::shared_ptr<RealMatrixBudget>
    {
        if (Requested)
        {
            return Requested;
        }
        return MakeRealMatrixBudget();
    }

    /** @brief 持有矩阵测试的一条事件循环和线程。 */
    struct RealMatrixLane final
    {
        /** @brief lane 线程运行的独立 I/O 上下文。 */
        std::shared_ptr<Net::io_context> Context;
        /** @brief lane 对应的真实根测试状态。 */
        std::shared_ptr<RootState> State;
        /** @brief 运行该 lane 的线程对象。 */
        std::thread Thread;
        /** @brief 线程是否已成功启动。 */
        bool Started{false};
    };

    /** @brief 配置真实根会话矩阵的模式、并发和诊断。 */
    struct RealMatrixRequest final
    {
        /** @brief 矩阵使用的多路复用模式。 */
        RealRootMode Mode{RealRootMode::Smux};
        /** @brief 并行 lane 数量。 */
        std::size_t Lanes{1};
        /** @brief 诊断输出使用的轮次编号。 */
        std::size_t Round{1};
        /** @brief 是否启用分阶段诊断。 */
        bool Diagnostic{false};
        /** @brief 是否记录传输阶段和字节进度。 */
        bool TraceStages{false};
        /** @brief 要注入的失败位置。 */
        RealMatrixFailurePoint FailurePoint{RealMatrixFailurePoint::None};
        /** @brief 注入线程创建失败时使用的一基 lane 编号。 */
        std::size_t FailureLane{1};
        /** @brief 可选的共享矩阵预算。 */
        std::shared_ptr<RealMatrixBudget> Budget;
    };

    /** @brief 记录真实根会话场景的认证、失败和传输结果。 */
    struct RealScenarioResult final
    {
        /** @brief 场景使用的多路复用模式。 */
        RealRootMode Mode{RealRootMode::Smux};
        /** @brief 场景是否记录了异常失败。 */
        bool Failure{false};
        /** @brief 场景记录失败时附带的诊断文本。 */
        std::string FailureMessage;
        /** @brief 根场景是否完成认证。 */
        bool Authenticated{false};
        /** @brief 后端字面请求是否通过现有校验。 */
        bool LiteralValid{false};
        /** @brief 后端是否以 EOF 完成尾部读取。 */
        bool BackendPeerClosed{false};
        /** @brief 客户端是否以 EOF 完成尾部读取。 */
        bool ClientPeerClosed{false};
        /** @brief 根任务主体是否正常返回。 */
        bool RootFinished{false};
        /** @brief 根绑定是否在排空后退休。 */
        bool Drained{false};
        /** @brief 活动连接和流配额是否同时归零。 */
        bool QuotaZero{false};
        /** @brief 根弱引用是否已失效。 */
        bool WeakExpired{false};
        /** @brief lane 是否成功登记测量就绪。 */
        bool Ready{false};
        /** @brief 场景完成回调是否已执行。 */
        bool ScenarioCompleted{false};
        /** @brief lane 或场景是否已记录退出。 */
        bool Exited{false};
        /** @brief 是否启用了分阶段诊断。 */
        bool Diagnostic{false};
        /** @brief 诊断轮次编号。 */
        std::size_t DiagnosticRound{0};
        /** @brief 诊断 lane 的一基编号。 */
        std::size_t DiagnosticLane{0};
        /** @brief 已记录的诊断阶段位集合。 */
        std::uint32_t DiagnosticStages{0};
        /** @brief 共享窗口中已就绪或失败的 lane 数。 */
        std::size_t ReadyOrFailed{0};
        /** @brief 共享窗口中已登记测量完成的 lane 数。 */
        std::size_t MeasureCompleted{0};
        /** @brief 共享窗口中已登记测量失败的 lane 数。 */
        std::size_t MeasureFailed{0};
        /** @brief 后端累计读取字节数。 */
        std::size_t BackendBytes{0};
        /** @brief 测试出口初始化拨号次数。 */
        std::size_t Dials{0};
        /** @brief 首轮结果检查时捕获的活动连接数。 */
        std::size_t FirstConnections{0};
        /** @brief 首轮结果检查时捕获的活动流数。 */
        std::size_t FirstStreams{0};
        /** @brief 采样窗口内普通分配调用计数。 */
        std::size_t OrdinaryCalls{0};
        /** @brief 采样窗口内普通分配请求字节数。 */
        std::size_t OrdinaryBytes{0};
        /** @brief 采样窗口内对齐分配调用计数。 */
        std::size_t AlignedCalls{0};
        /** @brief 采样窗口内对齐分配请求字节数。 */
        std::size_t AlignedBytes{0};
        /** @brief 后端已读字节的 FNV-1a 哈希值。 */
        std::uint64_t BackendHash{0};
        /** @brief 测试预期的 FNV-1a 哈希值。 */
        std::uint64_t ExpectedHash{0};
        /** @brief 场景测得的传输报告。 */
        Prism::BenchReport Report{};
    };

    /** @brief 记录矩阵运行的准备、超时和线程状态。 */
    struct RealMatrixResult final
    {
        /** @brief lane 线程是否已全部准备完成。 */
        bool Prepared{false};
        /** @brief 工作截止时间是否在 ready 或 transfer 阶段到期。 */
        bool DeadlineExceeded{false};
        /** @brief sampler 或 lane 线程创建是否失败。 */
        bool ThreadCreationFailed{false};
        /** @brief sampler 是否报告失败。 */
        bool SamplerFailed{false};
        /** @brief 关闭阶段退出期限结果。 */
        bool CloseTimedOut{false};
        /** @brief 成功启动的 lane 数量。 */
        std::size_t StartedLanes{0};
        /** @brief 收集结果时确认已退出的 lane 数量。 */
        std::size_t ExitedLanes{0};
        /** @brief 每个 lane 的场景结果。 */
        std::vector<RealScenarioResult> Lanes;
    };

    /**
     * @brief 在独立上下文中运行一个真实根矩阵 lane。
     * @param State 该 lane 要运行的共享测试状态。
     * @param IoContext lane 线程要运行的独立 I/O 上下文。
     */
    inline auto RunRealMatrixLane(const std::shared_ptr<RootState>& State,
        const std::shared_ptr<Net::io_context>& IoContext)
        -> void;
    /**
     * @brief 从根状态收集一份场景结果快照。
     * @param State 要读取的共享根测试状态。
     * @return 包含状态标志、计数、哈希和传输报告的结果。
     */
    inline auto CollectRealScenarioResult(const std::shared_ptr<RootState>& State)
        -> RealScenarioResult;
    /**
     * @brief 打印单个真实场景的诊断摘要。
     * @param Name 输出摘要使用的场景名称。
     * @param Result 要打印的场景结果。
     */
    inline auto PrintRealDiagnosticSummary(const std::string_view Name, const RealScenarioResult& Result)
        -> void;

    /** @brief 汇总矩阵测试的模式、并发和传输结果。 */
    struct RealMatrixSummary final
    {
        /** @brief 汇总使用的多路复用模式。 */
        RealRootMode Mode;
        /** @brief 本次矩阵的 lane 数量。 */
        std::size_t Lanes{0};
        /** @brief 本次矩阵的轮次编号。 */
        std::size_t Round{0};
        /** @brief 汇总读取的共享测量窗口。 */
        std::shared_ptr<RealMeasureWindow> Window;
        /** @brief 所有场景报告的总字节数。 */
        std::size_t Bytes{0};
        /** @brief 测量窗口的墙钟持续时间，单位为秒。 */
        double Seconds{0};
    };

    /**
     * @brief 打印矩阵吞吐、系统指标和分配边界。
     * @param Summary 要输出的矩阵汇总。
     */
    inline auto PrintRealMatrixReport(const RealMatrixSummary& Summary)
        -> void
    {
        double Throughput = 0.0;
        if (Summary.Seconds > 0.0)
        {
            Throughput = static_cast<double>(Summary.Bytes) / (1024.0 * 1024.0) / Summary.Seconds;
        }
        std::printf("real-root-matrix mode=%.*s lanes=%zu round=%zu bytes=%zu wall_seconds=%.6f "
                    "wall_throughput=%.1f ordinary_new=%zu/%zu aligned_new=%zu/%zu\n",
            static_cast<int>(RealRootModeName(Summary.Mode).size()), RealRootModeName(Summary.Mode).data(),
            Summary.Lanes, Summary.Round, Summary.Bytes, Summary.Seconds, Throughput,
            PrismMuxPerfAllocation::OrdinaryCalls.load(std::memory_order_relaxed),
            PrismMuxPerfAllocation::OrdinaryBytes.load(std::memory_order_relaxed),
            PrismMuxPerfAllocation::AlignedCalls.load(std::memory_order_relaxed),
            PrismMuxPerfAllocation::AlignedBytes.load(std::memory_order_relaxed));
        if (Summary.Window->Before && Summary.Window->After)
        {
            std::printf(
                "real-root-matrix cpu_user_delta_100ns=%lld cpu_kernel_delta_100ns=%lld "
                "commit_delta_bytes=%lld rss_before_bytes=%llu rss_after_bytes=%llu "
                "peak_working_set_bytes=%llu peak_commit_bytes=%llu samples=%llu sample_interval_ms=1\n",
                static_cast<long long>(Summary.Window->After->UserTime100ns) -
                    static_cast<long long>(Summary.Window->Before->UserTime100ns),
                static_cast<long long>(Summary.Window->After->KernelTime100ns) -
                    static_cast<long long>(Summary.Window->Before->KernelTime100ns),
                static_cast<long long>(Summary.Window->After->CommitBytes) -
                    static_cast<long long>(Summary.Window->Before->CommitBytes),
                static_cast<unsigned long long>(Summary.Window->Before->WorkingSetBytes),
                static_cast<unsigned long long>(Summary.Window->After->WorkingSetBytes),
                static_cast<unsigned long long>(Summary.Window->PeakWorkingSet.load()),
                static_cast<unsigned long long>(Summary.Window->PeakCommit.load()),
                static_cast<unsigned long long>(Summary.Window->Samples.load()));
        }
        else
        {
            std::puts("real-root-matrix process_metrics=unavailable");
        }
        std::puts("real-root-matrix process_metric_boundary=1ms sampler is warmed before Start, samples are "
                  "filtered to the shared window, and sampler CPU/RSS effects remain included in the window "
                  "deltas");
        std::puts("real-root-matrix allocation_boundary=ordinary and aligned process-wide new/new[] "
                  "requested bytes during the shared transfer window; setup, cleanup, allocator retention "
                  "and native DLL allocations are excluded");
    }

    /**
     * @brief 检查矩阵 ready 等待是否已经可结束。
     * @param Window 要读取的共享测量窗口。
     * @return sampler 已失败或 ready/failed lane 数达到总数时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto RealMatrixWindowReady(const std::shared_ptr<RealMeasureWindow>& Window)
        -> bool
    {
        return Window->SamplerFailed.load(std::memory_order_acquire) ||
            Window->ReadyOrFailed.load(std::memory_order_acquire) >= Window->Lanes;
    }

    /**
     * @brief 检查矩阵测量结果是否已经可结束等待。
     * @param Window 要读取的共享测量窗口。
     * @return sampler 已失败或完成与失败 lane 数之和达到总数时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto RealMatrixWindowComplete(const std::shared_ptr<RealMeasureWindow>& Window)
        -> bool
    {
        return Window->SamplerFailed.load(std::memory_order_acquire) ||
            Window->MeasureCompleted.load(std::memory_order_acquire) +
                Window->MeasureFailed.load(std::memory_order_acquire) >=
            Window->Lanes;
    }

    /**
     * @brief 在截止时间前等待全部 lane 就绪或失败。
     * @param Window 要等待的共享测量窗口。
     * @param Deadline ready 等待的绝对截止时间。
     * @return 截止时间前满足 ready 条件时返回 true，等待到期时返回 false。
     */
    inline auto WaitRealMatrixReady(const std::shared_ptr<RealMeasureWindow>& Window,
        const RealMatrixBudget::Clock::time_point Deadline)
        -> bool
    {
        std::unique_lock Lock(Window->GateMutex);
        return Window->GateChanged.wait_until(Lock, Deadline,
            [&Window] { return RealMatrixWindowReady(Window); });
    }

    /**
     * @brief 在截止时间前等待全部 lane 完成或失败。
     * @param Window 要等待的共享测量窗口。
     * @param Deadline outcome 等待的绝对截止时间。
     * @return 截止时间前满足完成条件时返回 true，等待到期时返回 false。
     */
    inline auto WaitRealMatrixOutcome(const std::shared_ptr<RealMeasureWindow>& Window,
        const RealMatrixBudget::Clock::time_point Deadline)
        -> bool
    {
        std::unique_lock Lock(Window->GateMutex);
        return Window->GateChanged.wait_until(Lock, Deadline,
            [&Window] { return RealMatrixWindowComplete(Window); });
    }

    /**
     * @brief 在截止时间前等待 sampler 报告就绪。
     * @param Window 要等待的共享测量窗口。
     * @param Deadline sampler ready 等待的绝对截止时间。
     * @return 截止时间前观察到 sampler ready 时返回 true，否则返回 false。
     */
    inline auto WaitRealSamplerReady(const std::shared_ptr<RealMeasureWindow>& Window,
        const RealMatrixBudget::Clock::time_point Deadline)
        -> bool
    {
        std::unique_lock Lock(Window->GateMutex);
        return Window->GateChanged.wait_until(Lock, Deadline,
            [&Window] { return Window->SamplerReady.load(std::memory_order_acquire); });
    }

    /**
     * @brief 在截止时间前等待 sampler 退出。
     * @param Window 要等待的共享测量窗口。
     * @param Deadline sampler exit 等待的绝对截止时间。
     * @return 截止时间前观察到 sampler 退出时返回 true，否则返回 false。
     */
    inline auto WaitRealSamplerExit(const std::shared_ptr<RealMeasureWindow>& Window,
        const RealMatrixBudget::Clock::time_point Deadline)
        -> bool
    {
        std::unique_lock Lock(Window->GateMutex);
        return Window->GateChanged.wait_until(Lock, Deadline,
            [&Window] { return Window->SamplerExited.load(std::memory_order_acquire); });
    }

    /**
     * @brief 向已启动且未退出的 lane 投递取消。
     * @param Lane 要投递取消的 lane；未启动或已退出时不投递。
     * @param Message 取消状态保存的诊断文本。
     */
    inline auto CancelRealMatrixLane(RealMatrixLane& Lane, const std::string_view Message)
        -> void
    {
        if (!Lane.Started || !Lane.State || Lane.State->Exited.load(std::memory_order_acquire))
        {
            return;
        }
        auto OwnedMessage = std::string(Message);
        Net::post(Lane.Context->get_executor(),
            [State = Lane.State, Message = std::move(OwnedMessage)] { CancelRealState(State, Message); });
    }

    /**
     * @brief 依次向所有 lane 投递取消。
     * @param Lanes 要遍历的 lane 集合。
     * @param Message 每次取消保存的诊断文本。
     */
    inline auto CancelRealMatrixLanes(std::vector<RealMatrixLane>& Lanes, const std::string_view Message)
        -> void
    {
        for (auto& Lane : Lanes)
        {
            CancelRealMatrixLane(Lane, Message);
        }
    }

    /**
     * @brief 启动矩阵 lane 线程并记录首次创建失败。
     * @param Lanes 要启动的 lane 集合。
     * @param Request 提供注入失败位置的矩阵请求。
     * @param Result 接收启动数量或线程创建失败结果。
     */
    inline auto StartRealMatrixLanes(std::vector<RealMatrixLane>& Lanes, const RealMatrixRequest& Request,
        RealMatrixResult& Result)
        -> void
    {
        for (std::size_t Lane = 0; Lane < Lanes.size(); ++Lane)
        {
            try
            {
                if (Request.FailurePoint == RealMatrixFailurePoint::ThreadCreation &&
                    Lane == Request.FailureLane)
                {
                    throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again),
                        "injected matrix lane thread creation failure");
                }
                auto& LaneOwner = Lanes[Lane];
                LaneOwner.Thread = std::thread(RunRealMatrixLane, LaneOwner.State, LaneOwner.Context);
                LaneOwner.Started = true;
                ++Result.StartedLanes;
            }
            catch (...)
            {
                Result.ThreadCreationFailed = true;
                const auto Failure = std::current_exception();
                for (std::size_t Index = Lane; Index < Lanes.size(); ++Index)
                {
                    Lanes[Index].State->Failure = Failure;
                    Lanes[Index].State->FailureMessage = "matrix lane thread creation failed before start";
                    MarkRealMeasureFailure(Lanes[Index].State);
                }
                CancelRealMatrixLanes(Lanes, "matrix lane thread creation cancellation");
                return;
            }
        }
    }

    /** @brief 保存矩阵采样所需的请求、窗口和结果位置。 */
    struct RealMatrixSamplerRequest final
    {
        /** @brief 本次采样读取的矩阵请求。 */
        const RealMatrixRequest* Request;
        /** @brief lane 共享的测量窗口。 */
        std::shared_ptr<RealMeasureWindow> Window;
        /** @brief sampler 失败时要标记的 lane 集合。 */
        std::vector<RealMatrixLane>* Lanes;
        /** @brief 接收线程创建失败标志的矩阵结果。 */
        RealMatrixResult* Result;
        /** @brief 要启动的 sampler 线程位置。 */
        std::thread* Sampler;
        /** @brief 控制 sampler 就绪期限的矩阵预算。 */
        std::shared_ptr<RealMatrixBudget> Budget;
    };

    /**
     * @brief 创建并预热矩阵 sampler，处理 sampler 线程失败和 ready deadline。
     * @param Request sampler、lane failure 状态及工作预算。
     * @note 采样线程就绪超时或报告失败时终止进程。
     */
    inline auto PrepareRealMatrixSampler(RealMatrixSamplerRequest Request)
        -> void
    {
        if (Request.Request->Diagnostic)
        {
            return;
        }
        try
        {
            *Request.Sampler = std::thread(RunRealMetricSampler, Request.Window);
            if (!WaitRealSamplerReady(Request.Window, Request.Budget->WorkDeadline))
            {
                std::printf("real-root-matrix timeout=1 phase=sampler-ready action=abort\n");
                std::fflush(stdout);
                std::abort();
            }
            if (Request.Window->SamplerFailed.load(std::memory_order_acquire))
            {
                std::printf("real-root-matrix failure=1 phase=sampler-ready action=abort\n");
                std::fflush(stdout);
                std::abort();
            }
        }
        catch (...)
        {
            Request.Result->ThreadCreationFailed = true;
            const auto Failure = std::current_exception();
            for (const auto& Lane : *Request.Lanes)
            {
                Lane.State->Failure = Failure;
                Lane.State->FailureMessage = "matrix sampler thread creation failed";
                MarkRealMeasureFailure(Lane.State);
            }
        }
    }

    /**
     * @brief 打印尚未退出的 lane 当前阶段和传输进度。
     * @param Lanes 要检查的 lane 集合。
     * @param Phase 超时发生阶段的诊断名称。
     */
    inline auto PrintRealMatrixLaneTimeout(const std::vector<RealMatrixLane>& Lanes,
        const std::string_view Phase)
        -> void
    {
        for (std::size_t Index = 0; Index < Lanes.size(); ++Index)
        {
            const auto& Lane = Lanes[Index];
            if (!Lane.State || Lane.State->Exited.load(std::memory_order_acquire))
            {
                continue;
            }
            int LaneStarted = 0;
            if (Lane.Started)
            {
                LaneStarted = 1;
            }
            int MeasureReady = 0;
            if (Lane.State->MeasureReady.load(std::memory_order_acquire))
            {
                MeasureReady = 1;
            }
            std::printf("real-root-matrix timeout=1 phase=%.*s lane=%zu started=%d ready=%d terminal=%u "
                        "stages=0x%08x\n",
                static_cast<int>(Phase.size()), Phase.data(), Index + 1U, LaneStarted, MeasureReady,
                static_cast<unsigned int>(Lane.State->MeasureTerminal.load(std::memory_order_acquire)),
                Lane.State->DiagnosticStages.load(std::memory_order_acquire));
            if (Lane.State->Diagnostic || Lane.State->Trace.Enabled)
            {
                const auto TransferStage = Lane.State->Trace.Stage.load(std::memory_order_acquire);
                const auto TransferStageName = RealTransferStageName(TransferStage);
                int StartPosted = 0;
                if (Lane.State->Trace.StartPosted.load(std::memory_order_acquire))
                {
                    StartPosted = 1;
                }
                int StartDelivered = 0;
                if (Lane.State->Trace.StartDelivered.load(std::memory_order_acquire))
                {
                    StartDelivered = 1;
                }
                int StartReceived = 0;
                if (Lane.State->Trace.StartReceived.load(std::memory_order_acquire))
                {
                    StartReceived = 1;
                }
                int EndPosted = 0;
                if (Lane.State->Trace.EndPosted.load(std::memory_order_acquire))
                {
                    EndPosted = 1;
                }
                int EndDelivered = 0;
                if (Lane.State->Trace.EndDelivered.load(std::memory_order_acquire))
                {
                    EndDelivered = 1;
                }
                int EndReceived = 0;
                if (Lane.State->Trace.EndReceived.load(std::memory_order_acquire))
                {
                    EndReceived = 1;
                }
                std::printf("real-root-matrix progress=1 phase=%.*s lane=%zu transfer_stage=%.*s "
                            "start_posted=%d start_delivered=%d start_received=%d "
                            "end_posted=%d end_delivered=%d end_received=%d "
                            "write_bytes=%llu read_bytes=%llu\n",
                    static_cast<int>(Phase.size()), Phase.data(), Index + 1U,
                    static_cast<int>(TransferStageName.size()), TransferStageName.data(),
                    StartPosted, StartDelivered, StartReceived, EndPosted, EndDelivered, EndReceived,
                    static_cast<unsigned long long>(
                        Lane.State->Trace.WriteBytes.load(std::memory_order_relaxed)),
                    static_cast<unsigned long long>(
                        Lane.State->Trace.ReadBytes.load(std::memory_order_relaxed)));
            }
        }
        std::fflush(stdout);
    }

    /**
     * @brief 等待已启动 lane 全部退出并 join 线程。
     * @param Lanes 要等待和 join 的 lane 集合。
     * @param Deadline 等待 lane 退出的绝对截止时间。
     * @return 成功等待并 join 后返回 true；期限到期时先终止进程，不返回 false。
     */
    inline auto JoinRealMatrixLanes(std::vector<RealMatrixLane>& Lanes,
        const RealMatrixBudget::Clock::time_point Deadline)
        -> bool
    {
        std::size_t Started = 0;
        std::shared_ptr<RealMeasureWindow> Window;
        for (const auto& Lane : Lanes)
        {
            if (Lane.Started)
            {
                ++Started;
                Window = Lane.State->Window;
            }
        }
        if (Started != 0U)
        {
            std::unique_lock Lock(Window->GateMutex);
            const auto Exited = Window->GateChanged.wait_until(Lock, Deadline, [&Window, Started]
                { return Window->ExitedLanes.load(std::memory_order_acquire) >= Started; });
            if (!Exited)
            {
                PrintRealMatrixLaneTimeout(Lanes, "close");
                std::printf("real-root-matrix timeout=1 phase=close action=abort\n");
                std::fflush(stdout);
                std::abort();
            }
        }
        for (auto& Lane : Lanes)
        {
            if (Lane.Thread.joinable())
            {
                Lane.Thread.join();
            }
        }
        return true;
    }

    /**
     * @brief 收集每个 lane 的结果并累计报告字节数。
     * @param Lanes 要收集的 lane 集合。
     * @param Request 提供模式与轮次诊断信息的矩阵请求。
     * @param[in,out] Result 追加 lane 结果并累计退出数量。
     * @return 所有 lane 报告字节数之和。
     */
    inline auto CollectRealMatrixLanes(const std::vector<RealMatrixLane>& Lanes,
        const RealMatrixRequest& Request, RealMatrixResult& Result)
        -> std::size_t
    {
        std::size_t Bytes = 0;
        for (std::size_t Lane = 0; Lane < Lanes.size(); ++Lane)
        {
            if (Lanes[Lane].Started && Lanes[Lane].State->Exited.load(std::memory_order_acquire))
            {
                MarkRealDiagnosticStage(Lanes[Lane].State, RealDiagnosticStage::ThreadJoined);
            }
            const auto Name = std::string(RealRootModeName(Request.Mode)) + "-matrix-r" +
                std::to_string(Request.Round) + "-lane" + std::to_string(Lane + 1U);
            const auto LaneResult = CollectRealScenarioResult(Lanes[Lane].State);
            PrintRealDiagnosticSummary(Name, LaneResult);
            Bytes += LaneResult.Report.Bytes;
            unsigned int ExitedIncrement = 0U;
            if (LaneResult.Exited)
            {
                ExitedIncrement = 1U;
            }
            Result.ExitedLanes += ExitedIncrement;
            Result.Lanes.push_back(LaneResult);
        }
        return Bytes;
    }

    /** @brief 保存矩阵收尾所需的任务、请求和结果位置。 */
    struct RealMatrixFinalizeRequest final
    {
        /** @brief 要等待退出并收集结果的 lane 集合。 */
        std::vector<RealMatrixLane>* Lanes;
        /** @brief 收集结果时读取的原始矩阵请求。 */
        const RealMatrixRequest* Request;
        /** @brief 接收关闭与 sampler 失败状态的矩阵结果。 */
        RealMatrixResult* Result;
        /** @brief 停止并等待 sampler 的共享测量窗口。 */
        std::shared_ptr<RealMeasureWindow> Window;
        /** @brief 要停止并 join 的 sampler 线程。 */
        std::thread* Sampler;
        /** @brief 控制关闭等待期限的矩阵预算。 */
        std::shared_ptr<RealMatrixBudget> Budget;
    };

    /**
     * @brief 收口矩阵 sampler、已启动 lane 线程和结果 collector。
     * @param Request 矩阵 lane、窗口、sampler 和预算 owner。
     * @return 所有 lane 报告的字节数之和。
     * @details 只等待已启动的 lane 退出。
     * @note 采样线程或 lane 超过关闭期限时终止进程。
     */
    inline auto FinalizeRealMatrix(RealMatrixFinalizeRequest Request)
        -> std::size_t
    {
        if (Request.Window->SamplerFailed.load(std::memory_order_acquire))
        {
            Request.Result->SamplerFailed = true;
        }
        if (Request.Sampler->joinable())
        {
            Request.Window->StopSampler.store(true, std::memory_order_release);
            if (!WaitRealSamplerExit(Request.Window, Request.Budget->CloseDeadline))
            {
                std::printf("real-root-matrix timeout=1 phase=sampler-close action=abort\n");
                std::fflush(stdout);
                std::abort();
            }
            Request.Sampler->join();
        }
        Request.Result->CloseTimedOut = !JoinRealMatrixLanes(*Request.Lanes, Request.Budget->CloseDeadline);
        return CollectRealMatrixLanes(*Request.Lanes, *Request.Request, *Request.Result);
    }

} // namespace Prism::Testing::MuxRealRoot
