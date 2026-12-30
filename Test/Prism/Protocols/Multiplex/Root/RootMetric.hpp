#pragma once

/**
 * @file RootMetric.hpp
 * @brief 真实 Mux Root 的测量、H2、矩阵和诊断共享逻辑。
 * @details 依赖真实根会话夹具。
 */

#include "../Cause/H2Metric.hpp"
#include "../Cause/MatrixCtrl.hpp"
#include "../Cause/MuxClient.hpp"
#include "../State/RootStats.hpp"
#include "../State/RootWork.hpp"
#include "../State/RootXfer.hpp"

namespace Prism::Testing::MuxRealRoot
{

    /**
     * @brief 等待服务器结束 HTTP/2 流并检查结束状态。
     * @param Context 借用的测试上下文 owner，须保持有效至协程结束。
     * @return 正常 END_STREAM 且无额外数据时返回 true，其他终态或收发失败时返回 false。
     */
    inline auto WaitRealH2Eof(const std::shared_ptr<RealH2Context>& Context)
        -> Net::awaitable<bool>
    {
        std::array<std::byte, 4096> Buffer{};
        while (!Context->StreamClosed)
        {
            const auto Read = co_await Context->State->Peer->Client->ReadSome(Buffer);
            if (Read.Failure.Failed() || Read.Bytes == 0U)
                co_return false;
            std::error_code FeedError;
            if (!Context->Session->Feed(std::span(Buffer).first(Read.Bytes), FeedError) || FeedError)
                co_return false;
            if (!co_await FlushRealH2(Context->State, Context->Session))
                co_return false;
        }
        co_return Context->StreamClosureKind == Prism::Http2::StreamReceiveClosureKind::EndStream &&
            Context->StreamError == Prism::Http2::ErrorNoError && Context->Received.empty();
    }

    /**
     * @brief 根据发送量和延迟样本生成真实矩阵报告。
     * @param Sent 已发送的字节数。
     * @param Started 测量开始时间。
     * @param Latencies 借用的延迟样本集合。
     * @return 含字节数、样本数及可计算指标的报告；无样本时仅填前两项。
     */
    inline auto FinishRealReport(const std::size_t Sent, const std::chrono::steady_clock::time_point Started,
        const std::vector<double>& Latencies)
        -> Prism::BenchReport
    {
        Prism::BenchReport Report;
        Report.Bytes = Sent;
        Report.Samples = Latencies.size();
        if (Latencies.empty())
        {
            return Report;
        }
        const auto Ended = std::chrono::steady_clock::now();
        const auto Seconds = std::chrono::duration<double>(Ended - Started).count();
        double Divisor = 1e-9;
        if (Seconds > 0.0)
        {
            Divisor = Seconds;
        }
        Report.MiBPerSecond = static_cast<double>(Sent) / (1024.0 * 1024.0) / Divisor;
        auto Ordered = Latencies;
        std::sort(Ordered.begin(), Ordered.end());
        const auto Quantile = [&Ordered](const double Percentile) -> double
        {
            const auto Index =
                static_cast<std::size_t>(Percentile * static_cast<double>(Ordered.size() - 1U));
            return Ordered[Index];
        };
        Report.LatencyAvg =
            std::accumulate(Ordered.begin(), Ordered.end(), 0.0) / static_cast<double>(Ordered.size());
        Report.LatencyP50 = Quantile(0.50);
        Report.LatencyP95 = Quantile(0.95);
        Report.LatencyP99 = Quantile(0.99);
        Report.LatencyMin = Ordered.front();
        Report.LatencyMax = Ordered.back();
        return Report;
    }

    /**
     * @brief 分段发送测量载荷并驱动 HTTP/2 收发。
     * @param Context 借用的测试上下文 owner，须保持有效至协程结束。
     * @param Payload 借用的载荷，须保持有效至协程结束。
     * @return 所有片段提交、写入并收到足量数据时返回 true，否则返回 false。
     */
    inline auto ExchangeRealH2Block(const std::shared_ptr<RealH2Context>& Context,
        std::span<const std::byte> Payload)
        -> Net::awaitable<bool>
    {
        std::size_t Offset = 0;
        while (Offset < Payload.size())
        {
            const auto Count = (std::min)(Payload.size() - Offset, std::size_t{16U * 1024U});
            if (Context->Session->SubmitData(Context->StreamId, Payload.subspan(Offset, Count), false) !=
                Prism::Http2::SubmitDataStatus::Accepted)
                co_return false;
            if (!co_await FlushRealH2(Context->State, Context->Session))
                co_return false;
            if (!co_await PumpRealH2(Context, Offset + Count))
                co_return false;
            Offset += Count;
        }
        co_return true;
    }

    /**
     * @brief 提交 HTTP/2 流结束并处理对端关闭。
     * @param State 借用的根状态 owner，须保持有效至协程结束。
     * @param Context 借用的 HTTP/2 上下文 owner，须保持有效至协程结束。
     * @return 等待收尾流程退出；提交或写出失败记录在状态中。
     */
    inline auto FinishRealH2Client(const std::shared_ptr<RootState>& State,
        const std::shared_ptr<RealH2Context>& Context)
        -> Net::awaitable<void>
    {
        if (Context->Session->SubmitData(Context->StreamId, std::span<const std::byte>{}, true) !=
            Prism::Http2::SubmitDataStatus::Accepted)
        {
            State->FailureMessage = "real H2 end stream submission failed";
            co_return;
        }
        if (!co_await FlushRealH2(State, Context->Session))
        {
            State->FailureMessage = "real H2 end stream flush failed";
            co_return;
        }
        State->ClientPeerClosed = co_await WaitRealH2Eof(Context);
        Context->Session->OnData = {};
        Context->Session->OnStreamClose = {};
        (void)State->Peer->Client->Close();
    }

    /**
     * @brief 认证、建立 HTTP/2 流并校验字面请求回显。
     * @param State 借用的根状态 owner，须保持有效至协程结束。
     * @return 等待准备结束；成功返回上下文，认证、发送或校验失败返回空指针。
     */
    inline auto PrepareRealH2Client(const std::shared_ptr<RootState>& State)
        -> Net::awaitable<std::shared_ptr<RealH2Context>>
    {
        if (!co_await AuthenticateRealRoot(State))
        {
            co_return nullptr;
        }
        const std::array<std::byte, 2> Envelope{std::byte{0}, std::byte{2}};
        const auto Written = co_await State->Peer->Client->WriteExact(Envelope);
        if (Written.Failure.Failed() || Written.Bytes != Envelope.size())
        {
            State->FailureMessage = "real H2 envelope write failed";
            co_return nullptr;
        }
        auto Context = std::make_shared<RealH2Context>();
        Context->State = State;
        Context->Session = std::make_shared<Prism::Http2::Session>(State->Peer->Client->Executor(), false);
        const auto OpenedStream = Context->Session->OpenStream(
            Prism::Http2::HeaderList{{":method", "CONNECT"}, {":authority", "root.test:443"}}, false);
        if (!OpenedStream)
        {
            State->FailureMessage = "real H2 stream open failed";
            co_return nullptr;
        }
        Context->StreamId = *OpenedStream;
        Context->Session->OnData = [&Received = Context->Received, StreamId = Context->StreamId](
                                       const std::int32_t Id, std::span<const std::byte> Value)
        {
            if (Id == StreamId)
            {
                Received.insert(Received.end(), Value.begin(), Value.end());
            }
        };
        Context->Session->OnStreamClose = [Weak = std::weak_ptr<RealH2Context>(Context)](
                                              const Prism::Http2::StreamReceiveClosure& Closure)
        {
            if (const auto Owner = Weak.lock(); Owner && Closure.StreamId == Owner->StreamId)
            {
                Owner->StreamClosed = true;
                Owner->StreamClosureKind = Closure.Kind;
                Owner->StreamError = Closure.ErrorCode;
            }
        };
        Context->Session->SendSettings();
        if (!co_await FlushRealH2(State, Context->Session))
        {
            State->FailureMessage = "real H2 settings flush failed";
            co_return nullptr;
        }
        auto Request = RealTargetRequest(State->Harness->Acceptor.local_endpoint().port());
        const auto Literal = std::as_bytes(std::span(RealLiteral));
        Request.insert(Request.end(), Literal.begin(), Literal.end());
        if (Context->Session->SubmitData(Context->StreamId, Request, false) !=
                Prism::Http2::SubmitDataStatus::Accepted ||
            !co_await FlushRealH2(State, Context->Session) ||
            !co_await PumpRealH2(Context, Literal.size() + 1U))
        {
            State->FailureMessage = "real H2 literal exchange failed";
            co_return nullptr;
        }
        State->LiteralValid = Context->Received.front() == std::byte{0} &&
            std::equal(Context->Received.begin() + 1, Context->Received.end(), Literal.begin(),
                Literal.end());
        State->FirstConnections = State->Harness->Record->Runtime()->ActiveConnections();
        State->FirstStreams = State->Harness->Record->Runtime()->ActiveStreams();
        if (!State->LiteralValid)
        {
            State->FailureMessage = "real H2 literal response was invalid";
            co_return nullptr;
        }
        co_return Context;
    }

    /**
     * @brief 执行 HTTP/2 分块传输测量及正常收尾。
     * @param State 借用的根状态 owner，须保持有效至协程结束。
     * @param Context 借用的 HTTP/2 上下文 owner，须保持有效至协程结束。
     * @return 等待传输流程退出；失败和报告写入根状态。
     */
    inline auto RunRealH2Transfer(const std::shared_ptr<RootState>& State,
        const std::shared_ptr<RealH2Context>& Context)
        -> Net::awaitable<void>
    {
        Prism::BenchOptions Options;
        Options.Total = RealTotalBytes;
        Options.Block = RealBlockBytes;
        std::vector<std::byte> Payload(Options.Block, std::byte{0x5a});
        std::vector<double> Latencies;
        Latencies.reserve(Options.Total / Options.Block);
        Context->Received.clear();
        if (State->Window)
        {
            if (!co_await AwaitRealMeasureStart(State))
            {
                co_return;
            }
            if (State->FailurePoint == RealMatrixFailurePoint::Transfer)
            {
                InjectRealFailure(State, "real H2 transfer failure injection", true);
                co_return;
            }
        }
        const auto Started = std::chrono::steady_clock::now();
        std::optional<PrismMuxPerfAllocation::Scope> AllocationScope;
        if (!State->Window)
        {
            AllocationScope.emplace();
        }
        std::size_t Sent = 0;
        while (Sent < Options.Total)
        {
            const auto Chunk = std::min(Options.Block, Options.Total - Sent);
            const auto StartedBlock = std::chrono::steady_clock::now();
            if (!co_await ExchangeRealH2Block(Context, std::span<const std::byte>(Payload.data(), Chunk)))
            {
                State->FailureMessage = "real H2 throughput exchange failed";
                co_return;
            }
            if (Context->Received.size() != Chunk ||
                !std::equal(Context->Received.begin(), Context->Received.end(), Payload.begin(),
                    Payload.end()))
            {
                State->FailureMessage = "real H2 throughput response mismatch";
                co_return;
            }
            Context->Received.clear();
            Latencies.push_back(
                std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - StartedBlock)
                    .count());
            Sent += Chunk;
        }
        AllocationScope.reset();
        if (State->Window)
        {
            MarkRealMeasureComplete(State);
            if (State->FailurePoint == RealMatrixFailurePoint::End)
            {
                InjectRealFailure(State, "real H2 end-gate failure injection", true);
                (void)co_await AwaitRealMeasureEnd(State);
            }
            else
            {
                (void)co_await AwaitRealMeasureEnd(State);
            }
        }
        else
        {
            RecordRealReportAllocations(State);
            PrismMuxPerfAllocation::DumpStackSamples();
        }
        State->Report = FinishRealReport(Sent, Started, Latencies);
        if (State->FailurePoint == RealMatrixFailurePoint::Close)
        {
            InjectRealFailure(State, "real H2 close failure injection", false);
        }
        co_await FinishRealH2Client(State, Context);
    }

    /**
     * @brief 准备 HTTP/2 客户端并在成功时执行传输。
     * @param State 借用的根状态 owner，须保持有效至协程结束。
     * @return 等待准备和已启动的传输流程结束，结果记录在状态中。
     */
    inline auto RunRealH2Client(const std::shared_ptr<RootState>& State)
        -> Net::awaitable<void>
    {
        const auto Context = co_await PrepareRealH2Client(State);
        if (Context)
        {
            co_await RunRealH2Transfer(State, Context);
        }
    }

    /**
     * @brief 计算固定字面请求和批量载荷的预期哈希。
     * @return 完整预期字节序列的哈希值。
     */
    [[nodiscard]] inline auto ExpectedRealHash()
        -> std::uint64_t
    {
        std::uint64_t Hash = 14695981039346656037ULL;
        UpdateRealHash(Hash, std::as_bytes(std::span(RealLiteral)));
        std::array<std::byte, RealBlockBytes> Block{};
        Block.fill(std::byte{0x5a});
        for (std::size_t Offset = 0; Offset < RealTotalBytes; Offset += RealBlockBytes)
        {
            UpdateRealHash(Hash, Block);
        }
        return Hash;
    }

    /**
     * @brief 启动根会话和后端，运行客户端并等待收尾。
     * @param State 借用的根状态 owner，须保持有效至协程结束。
     * @return 等待场景与排空流程结束；失败记录在状态中或由协程传播。
     */
    inline auto RunRealScenario(const std::shared_ptr<RootState>& State)
        -> Net::awaitable<void>
    {
        Net::co_spawn(State->Harness->Executor, RunRealRoot(State),
            [State](std::exception_ptr Error)
            {
                if (Error)
                {
                    State->Failure = Error;
                    State->Harness->Stop();
                }
            });
        Net::co_spawn(State->Harness->Executor, RunRealBackend(State),
            [State](std::exception_ptr Error)
            {
                if (Error)
                {
                    State->Failure = Error;
                    State->Harness->Stop();
                }
            });
        switch (State->Mode)
        {
        case RealRootMode::H2Mux:
            co_await RunRealH2Client(State);
            break;
        case RealRootMode::Smux:
            if (co_await AuthenticateRealRoot(State))
            {
                MarkRealDiagnosticStage(State, RealDiagnosticStage::Authenticate);
                co_await RunRealMuxClient<Smux::Client<>>(State, Prism::Mux::Mode::Smux);
            }
            break;
        case RealRootMode::Yamux:
            if (co_await AuthenticateRealRoot(State))
            {
                MarkRealDiagnosticStage(State, RealDiagnosticStage::Authenticate);
                co_await RunRealMuxClient<Yamux::Client<>>(State, Prism::Mux::Mode::Yamux);
            }
            break;
        default:
            State->FailureMessage = "real root mode is invalid";
            break;
        }
        if (State->Window &&
            State->MeasureTerminal.load(std::memory_order_acquire) == RealMeasureTerminal::Pending)
        {
            MarkRealMeasureFailure(State);
        }
        (void)State->DrainStarted.try_send(boost::system::error_code{});
        State->Harness->Binding->Close();
        const auto DrainResult = co_await State->Harness->Binding->Drain();
        State->Drained = State->Harness->Binding->IsRetired();
        (void)DrainResult;
        if (State->Drained)
            MarkRealDiagnosticStage(State, RealDiagnosticStage::Drained);
        co_await State->RootDone.async_receive(Net::use_awaitable);
        co_await State->BackendDone.async_receive(Net::use_awaitable);
        State->QuotaZero = State->Harness->Record->Runtime()->ActiveConnections() == 0U &&
            State->Harness->Record->Runtime()->ActiveStreams() == 0U;
        State->WeakExpired = State->Peer->WeakRoot.expired();
        if (State->QuotaZero)
        {
            MarkRealDiagnosticStage(State, RealDiagnosticStage::QuotaZero);
        }
        if (State->WeakExpired)
        {
            MarkRealDiagnosticStage(State, RealDiagnosticStage::WeakExpired);
        }
        State->Harness->Stop();
        const auto TasksDrained = co_await State->Harness->Tasks->Drain();
        if (!TasksDrained)
        {
            State->FailureMessage = "real root task registry drain failed code=" +
                std::to_string(static_cast<unsigned int>(TasksDrained.error().Code));
            State->Failure = std::make_exception_ptr(std::runtime_error(State->FailureMessage));
        }
    }

    /**
     * @brief 等待排空开始，并观察测量窗口是否已全部就绪或失败。
     * @param State 借用的根状态 owner，须保持有效至协程结束。
     * @param[out] Observed 接收观察结果，须保持有效至协程结束；超时或接收失败为 false。
     * @return 等待观察完成。
     */
    inline auto ObserveRealFailureBeforeDrain(const std::shared_ptr<RootState>& State, bool& Observed)
        -> Net::awaitable<void>
    {
        using Net::experimental::awaitable_operators::operator||;
        auto Timer = Net::steady_timer(co_await Net::this_coro::executor);
        Timer.expires_after(std::chrono::seconds(4));
        boost::system::error_code ReceiveError;
        const auto Outcome = co_await (
            State->DrainStarted.async_receive(Net::redirect_error(Net::use_awaitable, ReceiveError)) ||
            Timer.async_wait(Net::use_awaitable));
        if (Outcome.index() != 0U || ReceiveError)
        {
            Observed = false;
            co_return;
        }
        const auto Window = State->Window;
        Observed = Window && Window->ReadyOrFailed.load(std::memory_order_acquire) >= Window->Lanes;
    }

    /**
     * @brief 从根状态及共享测量窗口收集场景结果。
     * @param State 提供场景状态和观测值的根状态。
     * @return 包含当前观测值的结果副本。
     */
    inline auto CollectRealScenarioResult(const std::shared_ptr<RootState>& State)
        -> RealScenarioResult
    {
        RealScenarioResult Result;
        Result.Mode = State->Mode;
        Result.Failure = static_cast<bool>(State->Failure);
        Result.FailureMessage = State->FailureMessage;
        Result.Authenticated = State->Authenticated;
        Result.LiteralValid = State->LiteralValid;
        Result.BackendPeerClosed = State->BackendPeerClosed;
        Result.ClientPeerClosed = State->ClientPeerClosed;
        Result.RootFinished = State->RootFinished;
        Result.Drained = State->Drained;
        Result.QuotaZero = State->QuotaZero;
        Result.WeakExpired = State->WeakExpired;
        Result.Ready = State->MeasureReady.load(std::memory_order_acquire);
        Result.ScenarioCompleted = State->ScenarioCompleted.load(std::memory_order_acquire);
        Result.Exited = State->Exited.load(std::memory_order_acquire);
        Result.Diagnostic = State->Diagnostic;
        Result.DiagnosticRound = State->DiagnosticRound;
        Result.DiagnosticLane = State->DiagnosticLane;
        Result.DiagnosticStages = State->DiagnosticStages.load(std::memory_order_acquire);
        Result.ReadyOrFailed = ReadRealWindowCounter(State->Window, RealWindowCounter::ReadyOrFailed);
        Result.MeasureCompleted = ReadRealWindowCounter(State->Window, RealWindowCounter::MeasureCompleted);
        Result.MeasureFailed = ReadRealWindowCounter(State->Window, RealWindowCounter::MeasureFailed);
        Result.BackendBytes = State->BackendBytes;
        Result.Dials = State->Dials;
        Result.FirstConnections = State->FirstConnections;
        Result.FirstStreams = State->FirstStreams;
        Result.OrdinaryCalls = State->OrdinaryCalls;
        Result.OrdinaryBytes = State->OrdinaryBytes;
        Result.AlignedCalls = State->AlignedCalls;
        Result.AlignedBytes = State->AlignedBytes;
        Result.BackendHash = State->BackendHash;
        Result.ExpectedHash = State->ExpectedHash;
        Result.Report = State->Report;
        return Result;
    }

    /**
     * @brief 在独立事件循环中运行一个真实根会话场景。
     * @param Mode 选用的多路复用模式。
     * @param Name 场景名称；当前实现不读取该参数。
     * @param InvalidPassword 是否使用无效密码。
     * @return 事件循环退出后收集的场景结果。
     */
    inline auto RealScenario(const RealRootMode Mode, const std::string_view Name,
        const bool InvalidPassword = false)
        -> RealScenarioResult
    {
        Net::io_context IoContext;
        auto State = MakeRealRootState(Mode, IoContext.get_executor());
        State->InvalidPassword = InvalidPassword;
        State->ExpectedHash = ExpectedRealHash();
        std::exception_ptr Failure;
        Net::co_spawn(IoContext, RunRealScenario(State),
            [&Failure, State](std::exception_ptr Error)
            {
                Failure = Error;
                State->ScenarioCompleted.store(true, std::memory_order_release);
            });
        IoContext.run();
        State->Exited.store(true, std::memory_order_release);
        if (Failure)
        {
            State->Failure = Failure;
        }
        // 状态中的 socket、executor 与 channel 全部先于 IoContext 析构；只在此作用域审验。
        return CollectRealScenarioResult(State);
    }

    /**
     * @brief 输出真实根会话场景的测量报告。
     * @param Name 输出时使用的场景名称。
     * @param Result 要输出的场景结果。
     */
    inline auto PrintRealReport(const std::string_view Name, const RealScenarioResult& Result)
        -> void
    {
        std::printf("%.*s real-root bytes=%zu hash=%llu literal=%d halfclose=%d drain=%d quota0=%d weak=%d "
                    "client_eof=%d dials=%zu throughput_mbps=%.1f throughput_mib_s=%.1f p50_ms=%.3f "
                    "p95_ms=%.3f p99_ms=%.3f samples=%zu "
                    "ordinary_new=%zu/%zu aligned_new=%zu/%zu\n",
            static_cast<int>(Name.size()), Name.data(), Result.Report.Bytes,
            static_cast<unsigned long long>(Result.BackendHash), static_cast<int>(Result.LiteralValid),
            static_cast<int>(Result.BackendPeerClosed), static_cast<int>(Result.Drained),
            static_cast<int>(Result.QuotaZero), static_cast<int>(Result.WeakExpired),
            static_cast<int>(Result.ClientPeerClosed), Result.Dials, Result.Report.MegabitsPerSecond(),
            Result.Report.MiBPerSecond, Result.Report.LatencyP50, Result.Report.LatencyP95,
            Result.Report.LatencyP99, Result.Report.Samples, Result.OrdinaryCalls, Result.OrdinaryBytes,
            Result.AlignedCalls, Result.AlignedBytes);
    }

    /**
     * @brief 在启用诊断时输出场景阶段与失败摘要。
     * @param Name 输出时使用的场景名称。
     * @param Result 包含诊断开关和观测结果的场景结果。
     */
    inline auto PrintRealDiagnosticSummary(const std::string_view Name, const RealScenarioResult& Result)
        -> void
    {
        if (!Result.Diagnostic)
        {
            return;
        }
        const auto Mode = RealRootModeName(Result.Mode);
        const char* FailureMessage = "";
        if (!Result.FailureMessage.empty())
        {
            FailureMessage = Result.FailureMessage.c_str();
        }
        std::printf("real-root-matrix diagnostic-only=1 mode=%.*s round=%zu lane=%zu stage-mask=0x%08x "
                    "exception=%d failure=%s\n",
            static_cast<int>(Mode.size()), Mode.data(), Result.DiagnosticRound, Result.DiagnosticLane,
            Result.DiagnosticStages, static_cast<int>(Result.Failure), FailureMessage);
        std::printf("real-root-matrix diagnostic-only=1 identity=%.*s\n", static_cast<int>(Name.size()),
            Name.data());
        std::fflush(stdout);
    }

    /**
     * @brief 取得真实根矩阵模式的稳定名称。
     * @param Mode 要转换为名称的模式。
     * @return 对应模式名称；未知枚举值返回 unknown。
     */
    inline auto RealRootModeName(const RealRootMode Mode)
        -> std::string_view
    {
        switch (Mode)
        {
        case RealRootMode::Smux:
            return "smux";
        case RealRootMode::Yamux:
            return "yamux";
        case RealRootMode::H2Mux:
            return "h2mux";
        }
        return "unknown";
    }

    /** @brief 记录真实根会话协程完成时的异常。 */
    struct RealMatrixCompletion final
    {
        /** @brief 保持本 lane 的根状态存活。 */
        std::shared_ptr<RootState> State;
        /** @brief 指向 lane 作用域中的异常结果槽。 */
        std::exception_ptr* Failure;

        /**
         * @brief 保存协程异常、登记缺失的终态并标记场景完成。
         * @param Error 协程完成时交付的异常；无异常时为空。
         */
        inline auto operator()(std::exception_ptr Error) const
            -> void
        {
            *Failure = Error;
            if (Error)
            {
                State->Failure = Error;
                State->Harness->Stop();
            }
            if (State->MeasureTerminal.load(std::memory_order_acquire) == RealMeasureTerminal::Pending)
            {
                MarkRealMeasureFailure(State);
            }
            State->ScenarioCompleted.store(true, std::memory_order_release);
        }
    };

    /**
     * @brief 在指定事件循环中运行一个矩阵 lane 并登记退出。
     * @param State 保存 lane 测量窗口和场景结果的根状态。
     * @param IoContext 驱动场景协程的事件循环。
     */
    inline auto RunRealMatrixLane(const std::shared_ptr<RootState>& State,
        const std::shared_ptr<Net::io_context>& IoContext)
        -> void
    {
        std::exception_ptr Failure;
        Net::co_spawn(*IoContext, RunRealScenario(State), RealMatrixCompletion{State, &Failure});
        IoContext->run();
        if (Failure)
        {
            State->Failure = Failure;
        }
        if (!State->ScenarioCompleted.load(std::memory_order_acquire))
        {
            State->FailureMessage = "matrix lane io_context returned before scenario completion";
            State->Failure = std::make_exception_ptr(std::runtime_error(State->FailureMessage));
        }
        State->Exited.store(true, std::memory_order_release);
        State->Window->ExitedLanes.fetch_add(1U, std::memory_order_acq_rel);
        NotifyRealMeasureWindow(State->Window);
    }

    /**
     * @brief 检查是否仅启用矩阵阶段跟踪。
     * @return 环境变量 PRISM_MUX_MATRIX_TRACE 等于 stage 时为 true，否则为 false。
     */
    [[nodiscard]] inline auto IsRealMatrixLowTraceEnabled() noexcept
        -> bool;

    /**
     * @brief 运行多 lane 真实根会话测量矩阵并收集结果。
     * @param Request 模式、lane 数、预算及诊断选项。
     * @return 包含测量、线程、超时和采样状态的矩阵结果。
     */
    inline auto RunRealMatrix(const RealMatrixRequest Request)
        -> RealMatrixResult
    {
        const auto Budget = SelectRealMatrixBudget(Request.Budget);
        auto Window = std::make_shared<RealMeasureWindow>(Request.Lanes);
        std::vector<RealMatrixLane> MatrixLanes;
        MatrixLanes.reserve(Request.Lanes);
        for (std::size_t Lane = 0; Lane < Request.Lanes; ++Lane)
        {
            auto Context = std::make_shared<Net::io_context>();
            auto State = MakeRealRootState(Request.Mode, Context->get_executor());
            State->ExpectedHash = ExpectedRealHash();
            State->Window = Window;
            State->Diagnostic = Request.Diagnostic;
            State->Trace.StageOnly = IsRealMatrixLowTraceEnabled();
            State->Trace.Enabled = Request.TraceStages || State->Trace.StageOnly;
            State->DiagnosticRound = Request.Round;
            State->DiagnosticLane = Lane + 1U;
            State->FailurePoint = Request.FailurePoint;
            MatrixLanes.push_back(RealMatrixLane{std::move(Context), std::move(State), {}, false});
        }
        RealMatrixResult Result;
        std::thread Sampler;
        PrepareRealMatrixSampler(
            RealMatrixSamplerRequest{&Request, Window, &MatrixLanes, &Result, &Sampler, Budget});
        std::chrono::steady_clock::time_point Started;
        std::chrono::steady_clock::time_point Finished;
        if (!Result.ThreadCreationFailed)
        {
            StartRealMatrixLanes(MatrixLanes, Request, Result);
        }
        if (!Result.ThreadCreationFailed)
        {
            Result.Prepared = true;
            const auto Ready = WaitRealMatrixReady(Window, Budget->WorkDeadline);
            if (!Ready)
            {
                Result.DeadlineExceeded = true;
                PrintRealMatrixLaneTimeout(MatrixLanes, "ready");
                CancelRealMatrixLanes(MatrixLanes, "real matrix ready deadline exceeded");
            }
            else if (Window->SamplerFailed.load(std::memory_order_acquire))
            {
                Result.SamplerFailed = true;
                CancelRealMatrixLanes(MatrixLanes, "real matrix sampler failed");
            }
            else if (Window->Ready.load(std::memory_order_acquire) != MatrixLanes.size() &&
                !RealMatrixWindowComplete(Window))
            {
                CancelRealMatrixLanes(MatrixLanes, "real matrix ready gate failed");
            }
            else
            {
                std::optional<PrismMuxPerfAllocation::Scope> AllocationScope;
                Started = std::chrono::steady_clock::now();
                if (!Request.Diagnostic)
                {
                    Window->Before = CurrentRealProcessMetrics();
                    AllocationScope.emplace();
                    Window->BeginNanoseconds.store(Started.time_since_epoch().count(),
                        std::memory_order_release);
                    Window->Active.store(true, std::memory_order_release);
                }
                for (const auto& Lane : MatrixLanes)
                {
                    PostRealGate(Lane.State, RealGate::Start);
                }
                if (!WaitRealMatrixOutcome(Window, Budget->WorkDeadline))
                {
                    Result.DeadlineExceeded = true;
                    PrintRealMatrixLaneTimeout(MatrixLanes, "transfer");
                    CancelRealMatrixLanes(MatrixLanes, "real matrix transfer deadline exceeded");
                }
                else if (Window->SamplerFailed.load(std::memory_order_acquire))
                {
                    Result.SamplerFailed = true;
                    CancelRealMatrixLanes(MatrixLanes, "real matrix sampler failed");
                }
                if (!Request.Diagnostic)
                {
                    Finished = std::chrono::steady_clock::now();
                    Window->EndNanoseconds.store(Finished.time_since_epoch().count(),
                        std::memory_order_release);
                    Window->Active.store(false, std::memory_order_release);
                    PrismMuxPerfAllocation::Active.store(false, std::memory_order_release);
                    Window->After = CurrentRealProcessMetrics();
                }
                for (const auto& Lane : MatrixLanes)
                {
                    PostRealGate(Lane.State, RealGate::End);
                }
            }
        }
        const auto Bytes = FinalizeRealMatrix(
            RealMatrixFinalizeRequest{&MatrixLanes, &Request, &Result, Window, &Sampler, Budget});
        if (!Request.Diagnostic && !Result.DeadlineExceeded && !Result.ThreadCreationFailed &&
            Window->Ready.load(std::memory_order_acquire) == MatrixLanes.size())
        {
            double ElapsedSeconds = 0.0;
            if (Finished > Started)
            {
                ElapsedSeconds = std::chrono::duration<double>(Finished - Started).count();
            }
            PrintRealMatrixReport(
                RealMatrixSummary{Request.Mode, Request.Lanes, Request.Round, Window, Bytes, ElapsedSeconds});
        }
        return Result;
    }

    /**
     * @brief 检查是否启用矩阵诊断。
     * @return 环境变量 PRISM_MUX_MATRIX_DIAG 等于 1 时为 true，否则为 false。
     */
    [[nodiscard]] inline auto IsRealMatrixDiagnosticEnabled() noexcept
        -> bool
    {
        const auto* Value = std::getenv("PRISM_MUX_MATRIX_DIAG");
        return Value != nullptr && std::string_view(Value) == "1";
    }

    /**
     * @brief 检查是否启用矩阵完整阶段跟踪。
     * @return 环境变量 PRISM_MUX_MATRIX_TRACE 等于 1 时为 true，否则为 false。
     */
    [[nodiscard]] inline auto IsRealMatrixTraceEnabled() noexcept
        -> bool
    {
        const auto* Value = std::getenv("PRISM_MUX_MATRIX_TRACE");
        return Value != nullptr && std::string_view(Value) == "1";
    }

    /**
     * @brief 检查是否启用阶段级跟踪。
     * @return 环境变量值为 stage 时为 true。
     */
    [[nodiscard]] inline auto IsRealMatrixLowTraceEnabled() noexcept
        -> bool
    {
        const auto* Value = std::getenv("PRISM_MUX_MATRIX_TRACE");
        return Value != nullptr && std::string_view(Value) == "stage";
    }
} // namespace Prism::Testing::MuxRealRoot
