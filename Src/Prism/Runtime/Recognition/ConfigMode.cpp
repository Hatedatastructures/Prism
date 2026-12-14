/** @file ConfigMode.cpp @brief 配置识别协调器实现。 */
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Runtime/Recognition/Controller.hpp>
#include <Prism/Runtime/Recognition/Profile/ConfigMode.hpp>

#include <boost/asio/dispatch.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <system_error>
#include <utility>

namespace Prism::Recognition
{
    auto ConfigMode::Recognize(SharedIoTransport Inbound, ProbeBuf& Buffer, RecognitionControl Control)
        -> Net::awaitable<RecognizeResult>
    {
        RecognizeResult Result;
        Result.Mode = RecognitionMode::Configured;
        if (Profile_)
        {
            Result.Mode = Profile_->Mode();
        }
        if (!Profile_ || !Inbound || Profile_->Mode() != RecognitionMode::Configured ||
            Profile_->CandidateCount() == 0U)
        {
            co_return Result;
        }

        const auto Executor = Inbound->Executor();
        if (!Prism::Executor::RunningInThisThread(Executor))
        {
            co_await Net::dispatch(Executor, Net::use_awaitable);
        }

        auto Handle = Profile_->FindCandidate(Profile_->ConfiguredCandidate());
        InitializeResult(Result, Handle);
        const auto Deadline = EffectiveDeadline(Control);
        if (!detail::ArmControl(Control, Inbound, Deadline))
        {
            SetStatus(ResultStatusRequest{&Result, RecognitionStatus::IoError,
                std::make_error_code(std::errc::operation_not_supported)});
            co_return Result;
        }

        const auto Required = Handle.MinimumBytes();
        co_return co_await RunProbe(ConfiguredProbeState{std::move(Result), std::move(Handle),
            std::move(Inbound), &Buffer, std::move(Control), Deadline, Required});
    }

    auto ConfigMode::RunProbe(ConfiguredProbeState State)
        -> Net::awaitable<RecognizeResult>
    {
        while (true)
        {
            if (SetControlTerminal(TerminalRequest{&State.Result, &State.Control, State.Deadline,
                    State.Buffer, &State.Inbound}))
            {
                co_return std::move(State.Result);
            }
            // 不透明候选与常规明文均采用有界探测窗口，直接命中 ProbeBuf 2 KiB 内联缓冲，避免 64 KiB 零填充。
            constexpr std::size_t OpaqueWindow = 1024U;
            constexpr std::size_t DefaultWindow = ProbeBuf::InlineCapacity;
            const auto Budget = Profile_->Budget().MaxProbeBytes;
            auto Window = (std::min)(Budget, DefaultWindow);
            if (State.Handle.Kind() == CandidateKind::Opaque)
            {
                Window = (std::min)(Budget, OpaqueWindow);
            }
            const auto UseWindow = State.Handle.UseAvailableWindow() && !State.HasPrepareBoundary;
            State.HasPrepareBoundary = false;
            Net::awaitable<ProbeFillResult> FillOperation;
            if (UseWindow)
            {
                FillOperation = State.Buffer->ReadSome(*State.Inbound, Window);
            }
            else
            {
                FillOperation = State.Buffer->Ensure(*State.Inbound, State.Required);
            }
            const auto FillRace = co_await detail::AwaitWithControl(std::move(FillOperation),
                ControlRaceRequest{State.Control, State.Deadline});
            if (FillRace.Controlled)
            {
                detail::SetControlStatus(State.Result, FillRace.Event);
                co_return detail::CompleteBufferResult(std::move(State.Result), *State.Buffer, State.Inbound);
            }
            auto Fill = std::move(FillRace.Value);
            State.Result.ProbeBytes = State.Buffer->Size();
            if (SetControlTerminal(TerminalRequest{&State.Result, &State.Control, State.Deadline,
                    State.Buffer, &State.Inbound}))
            {
                co_return std::move(State.Result);
            }
            detail::NormalizeCandidateStatus(Fill);
            if (Fill.Status != RecognitionStatus::Accepted && !detail::HasBufferedEof(Fill, *State.Buffer))
            {
                SetStatus(ResultStatusRequest{&State.Result, Fill.Status, Fill.Error,
                    Fill.Status == RecognitionStatus::Polluted});
                co_return detail::CompleteBufferResult(std::move(State.Result), *State.Buffer, State.Inbound);
            }

            const auto Snapshot = State.Buffer->Snapshot();
            const auto Progress = InspectProbe(State, Snapshot);
            if (Progress == ProbeProgress::Complete)
            {
                co_return std::move(State.Result);
            }
            if (Progress == ProbeProgress::NeedMore)
            {
                continue;
            }
            auto Prepared = co_await PrepareCandidate(State, Snapshot);
            if (!Prepared.Candidate)
            {
                if (Prepared.NeedMore)
                {
                    continue;
                }
                co_return std::move(State.Result);
            }
            co_return co_await CommitPrepared(
                CommitRequest{std::move(State.Result), std::move(*Prepared.Candidate), State.Handle,
                    std::move(State.Inbound), State.Buffer, std::move(State.Control), State.Deadline});
        }
    }

    auto ConfigMode::InspectProbe(ConfiguredProbeState& State, const ProbeSnapshot& Snapshot)
        -> ProbeProgress
    {
        const auto Match = State.Handle.Inspect(Snapshot);
        if (Match == MatchState::NeedMore)
        {
            if (State.Buffer->Size() >= Profile_->Budget().MaxProbeBytes)
            {
                SetStatus(ResultStatusRequest{&State.Result, RecognitionStatus::BudgetExceeded, {}});
                State.Result =
                    detail::CompleteBufferResult(std::move(State.Result), *State.Buffer, State.Inbound);
                return ProbeProgress::Complete;
            }
            State.Required = (std::min)(Profile_->Budget().MaxProbeBytes,
                (std::max)(State.Handle.NextBoundary(Snapshot), detail::TlsProbeRequired(Snapshot)));
            return ProbeProgress::NeedMore;
        }
        if (Match == MatchState::Rejected)
        {
            SetStatus(ResultStatusRequest{&State.Result, RecognitionStatus::NoMatch, {}});
            State.Result =
                detail::CompleteBufferResult(std::move(State.Result), *State.Buffer, State.Inbound);
            return ProbeProgress::Complete;
        }
        if (!detail::IsTlsRouteCandidate(State.Handle))
        {
            return ProbeProgress::Ready;
        }

        const auto Route = detail::ResolveSniRoute(*Profile_, Snapshot);
        State.Result.Carrier.EchOffered = Route.HasEchOffer;
        if (Route.NeedMore)
        {
            if (State.Buffer->Size() >= Profile_->Budget().MaxProbeBytes)
            {
                SetStatus(ResultStatusRequest{&State.Result, RecognitionStatus::BudgetExceeded, {}});
                State.Result =
                    detail::CompleteBufferResult(std::move(State.Result), *State.Buffer, State.Inbound);
                return ProbeProgress::Complete;
            }
            State.Required = (std::min)(Profile_->Budget().MaxProbeBytes,
                (std::max)(State.Buffer->Size() + 1, Route.Required));
            return ProbeProgress::NeedMore;
        }
        if (Route.HasEchOffer && State.Handle.UsesNativeTls())
        {
            return ProbeProgress::Ready;
        }
        if (Route.Applicable && (!Route.Candidate || *Route.Candidate != State.Handle.Id()))
        {
            SetStatus(ResultStatusRequest{&State.Result, RecognitionStatus::NoMatch, {}});
            State.Result =
                detail::CompleteBufferResult(std::move(State.Result), *State.Buffer, State.Inbound);
            return ProbeProgress::Complete;
        }
        return ProbeProgress::Ready;
    }

    auto ConfigMode::PrepareCandidate(ConfiguredProbeState& State, const ProbeSnapshot& Snapshot)
        -> Net::awaitable<PreparedProbeResult>
    {
        auto PreparedRace = co_await Prepare(
            PrepareRequest{State.Handle, Snapshot, &State.Control, State.Deadline, &State.Result});
        if (PreparedRace.Controlled)
        {
            detail::SetControlStatus(State.Result, PreparedRace.Event);
            State.Result =
                detail::CompleteBufferResult(std::move(State.Result), *State.Buffer, State.Inbound);
            co_return PreparedProbeResult{};
        }
        if (SetControlTerminal(
                TerminalRequest{&State.Result, &State.Control, State.Deadline, State.Buffer, &State.Inbound}))
        {
            co_return PreparedProbeResult{};
        }

        auto PreparedResult = std::move(PreparedRace.Value);
        detail::NormalizeCandidateStatus(PreparedResult);
        PreparedResult.Candidate = State.Handle.Id();
        if (PreparedResult.NeedMore && !PreparedResult.Polluted)
        {
            if (State.Handle.Kind() == CandidateKind::Opaque && State.Result.CryptoTrials > 0)
            {
                --State.Result.CryptoTrials;
            }
            if (State.Buffer->Size() >= Profile_->Budget().MaxProbeBytes)
            {
                SetStatus(ResultStatusRequest{&State.Result, RecognitionStatus::BudgetExceeded, {}});
                State.Result =
                    detail::CompleteBufferResult(std::move(State.Result), *State.Buffer, State.Inbound);
                co_return PreparedProbeResult{};
            }
            const auto Next = PreparedResult.RequiredBytes.value_or(State.Buffer->Size() + 1);
            State.HasPrepareBoundary = PreparedResult.RequiredBytes && Next > State.Buffer->Size();
            State.Required =
                (std::min)(Profile_->Budget().MaxProbeBytes, (std::max)(State.Buffer->Size() + 1, Next));
            co_return PreparedProbeResult{std::nullopt, true};
        }
        if (PreparedResult.Status != RecognitionStatus::Accepted || PreparedResult.Polluted)
        {
            auto Status = PreparedResult.Status;
            if (PreparedResult.Polluted)
            {
                Status = RecognitionStatus::Polluted;
            }
            SetStatus(ResultStatusRequest{&State.Result, Status, PreparedResult.Error,
                PreparedResult.Polluted || Status == RecognitionStatus::Polluted});
            State.Result =
                detail::CompleteBufferResult(std::move(State.Result), *State.Buffer, State.Inbound);
            co_return PreparedProbeResult{};
        }
        co_return PreparedProbeResult{
            std::optional<CandidatePrep>{std::in_place, State.Handle, std::move(PreparedResult)}, false};
    }

    auto ConfigMode::EffectiveDeadline(const RecognitionControl& Control) const
        -> RecognitionControl::Clock::time_point
    {
        const auto Limit = RecognitionControl::Clock::time_point::max();
        if (Profile_->Budget().Timeout.count() <= 0)
        {
            return Control.Deadline;
        }
        const auto BudgetDeadline = RecognitionControl::Clock::now() + Profile_->Budget().Timeout;
        if (Control.Deadline == Limit)
        {
            return BudgetDeadline;
        }
        return (std::min)(Control.Deadline, BudgetDeadline);
    }

    auto ConfigMode::InitializeResult(RecognizeResult& Result, const CandidateHandle& Handle)
        -> void
    {
        Result.Candidate = Handle.Id();
        Result.CandidateName = Handle.Name();
        Result.detected = Handle.Protocol();
        Result.scheme = Handle.Scheme();
        if (Result.scheme.empty())
        {
            Result.scheme = Result.CandidateName;
        }
    }

    auto ConfigMode::SetStatus(ResultStatusRequest Request)
        -> void
    {
        detail::SetResultStatus(std::move(Request));
    }

    auto ConfigMode::SetControlTerminal(TerminalRequest Request)
        -> bool
    {
        auto& Result = *Request.Result;
        const auto& Control = *Request.Control;
        if (Control.IsCancelled())
        {
            if (Request.InvokeCancel)
            {
                detail::InvokeCancel(Control);
            }
            detail::SetControlStatus(Result, RecognitionControlEvent::Cancelled);
            Result = detail::CompleteBufferResult(std::move(Result), *Request.Buffer, *Request.Inbound);
            return true;
        }
        if (Request.Deadline != RecognitionControl::Clock::time_point::max() &&
            RecognitionControl::Clock::now() >= Request.Deadline)
        {
            if (Request.InvokeCancel)
            {
                detail::InvokeCancel(Control);
            }
            detail::SetControlStatus(Result, RecognitionControlEvent::TimedOut);
            Result = detail::CompleteBufferResult(std::move(Result), *Request.Buffer, *Request.Inbound);
            return true;
        }
        return false;
    }

    auto ConfigMode::RemainingBudget(const RecognitionBudget& Budget,
        const RecognitionControl::Clock::time_point Deadline)
        -> RecognitionBudget
    {
        auto Result = Budget;
        if (Deadline != RecognitionControl::Clock::time_point::max())
        {
            const auto Now = RecognitionControl::Clock::now();
            if (Now >= Deadline)
            {
                Result.Timeout = std::chrono::milliseconds{0};
            }
            else
            {
                Result.Timeout = std::chrono::duration_cast<std::chrono::milliseconds>(Deadline - Now);
            }
        }
        return Result;
    }

    auto ConfigMode::CommitPrepared(CommitRequest Request)
        -> Net::awaitable<RecognizeResult>
    {
        auto Result = std::move(Request.Result);
        auto Prepared = std::move(Request.Prepared);
        const auto Handle = Request.Handle;
        auto Inbound = std::move(Request.Inbound);
        auto Control = std::move(Request.Control);
        auto* Buffer = Request.Buffer;
        const auto Deadline = Request.Deadline;
        if (SetControlTerminal(TerminalRequest{&Result, &Control, Deadline, Buffer, &Inbound}))
        {
            co_return Result;
        }

        const auto Data = Buffer->Data();
        Result.ProbeBytes = Data.size();
        if (!Data.empty())
        {
            Result.HasFirstByte = true;
            Result.FirstByte = Data.front();
        }
        auto Replay = Buffer->Replay(Inbound);
        if (!Replay)
        {
            const auto Failure = Replay.error();
            SetStatus(
                ResultStatusRequest{&Result, RecognitionStatus::IoError, Prism::Fault::ToNative(Failure)});
            Result.FaultCode = Failure.Code;
            Result.NativeError = Failure.Native;
            // 尚未提交候选；把原载体交回会话 owner 负责关闭和排空。
            Result.ProbeBytes = Buffer->Size();
            Result.transport = std::move(Inbound);
            co_return Result;
        }
        if (Handle.DirectReplayCommit() && Prepared.IsValid())
        {
            CommitResult Committed;
            Committed.Candidate = Handle.Id();
            Committed.Status = RecognitionStatus::Accepted;
            Committed.Transport = std::move(*Replay);
            NormalizeCommit(Result, Committed, Handle);
            Result.PreparedState = Prepared.Result().PreparedIngress;
            co_return Result;
        }
        CommitContext Context;
        Context.Candidate = Handle.Id();
        Context.Inbound = std::move(*Replay);
        Context.Bytes = Buffer->Bytes();
        Context.Trace = Trace_;
        auto CommittedRace = co_await detail::AwaitWithControl(Prepared.Commit(std::move(Context)),
            ControlRaceRequest{Control, Deadline});
        auto Committed = std::move(CommittedRace.Value);
        if (CommittedRace.Controlled)
        {
            const auto CleanupFailure =
                co_await detail::CleanupTransports({std::move(Committed.Transport), Inbound});
            detail::SetControlStatus(Result, CommittedRace.Event);
            detail::RethrowCleanupFailure(CleanupFailure);
            co_return detail::CompleteNoTransportResult(std::move(Result), *Buffer);
        }

        if (SetControlTerminal(TerminalRequest{&Result, &Control, Deadline, Buffer, &Inbound, false}))
        {
            const auto CleanupFailure =
                co_await detail::CleanupTransports({std::move(Committed.Transport), Inbound});
            Result.transport.reset();
            detail::RethrowCleanupFailure(CleanupFailure);
            co_return Result;
        }

        detail::NormalizeCandidateStatus(Committed);
        NormalizeCommit(Result, Committed, Handle);
        if (Committed.Status == RecognitionStatus::Accepted && !Committed.Polluted)
        {
            if (!Committed.Transport)
            {
                const auto CleanupFailure = co_await detail::CleanupTransports({{}, Inbound});
                SetStatus(ResultStatusRequest{&Result, RecognitionStatus::IoError,
                    std::make_error_code(std::errc::operation_not_supported)});
                detail::RethrowCleanupFailure(CleanupFailure);
            }
            else
            {
                Result.transport = std::move(Committed.Transport);
                Result.PreparedState = Prepared.Result().PreparedIngress;
            }
        }
        else
        {
            const auto CleanupFailure =
                co_await detail::CleanupTransports({std::move(Committed.Transport), Inbound});
            Result.transport.reset();
            detail::RethrowCleanupFailure(CleanupFailure);
        }
        co_return Result;
    }

    auto ConfigMode::Prepare(PrepareRequest Request)
        -> Net::awaitable<detail::ControlRaceResult<PrepareResult>>
    {
        detail::ControlRaceResult<PrepareResult> Outcome;
        const auto& Handle = Request.Handle;
        const auto& Snapshot = Request.Snapshot;
        const auto& Control = *Request.Control;
        const auto Deadline = Request.Deadline;
        auto& Result = *Request.Result;
        if (!Handle.HasPrepare())
        {
            PrepareResult Prepared;
            Prepared.Candidate = Handle.Id();
            Prepared.Status = RecognitionStatus::Accepted;
            Outcome.Value = std::move(Prepared);
            co_return Outcome;
        }
        if (Control.IsCancelled())
        {
            PrepareResult Prepared;
            Prepared.Candidate = Handle.Id();
            Prepared.Status = RecognitionStatus::IoError;
            Prepared.Error = std::make_error_code(std::errc::operation_canceled);
            Outcome.Value = std::move(Prepared);
            co_return Outcome;
        }
        if (Deadline != RecognitionControl::Clock::time_point::max() &&
            RecognitionControl::Clock::now() >= Deadline)
        {
            PrepareResult Prepared;
            Prepared.Candidate = Handle.Id();
            Prepared.Status = RecognitionStatus::TimedOut;
            Prepared.Error = std::make_error_code(std::errc::timed_out);
            Outcome.Value = std::move(Prepared);
            co_return Outcome;
        }
        const bool CryptoTrial = Handle.Kind() == CandidateKind::Opaque;
        if (CryptoTrial && Result.CryptoTrials >= Profile_->Budget().MaxCryptoTrials)
        {
            PrepareResult Prepared;
            Prepared.Candidate = Handle.Id();
            Prepared.Status = RecognitionStatus::BudgetExceeded;
            Outcome.Value = std::move(Prepared);
            co_return Outcome;
        }
        // 结构解析与 opaque 认证试探分开计数，不能因提供 prepare 就消耗 crypto 预算。
        if (CryptoTrial)
        {
            ++Result.CryptoTrials;
        }
        if (Handle.InspectSatisfiesPrepare())
        {
            // 候选工厂已证明结构检查覆盖 Prepare，认证由 ingress 在提交后执行。
            PrepareResult Accepted;
            Accepted.Candidate = Handle.Id();
            Accepted.Status = RecognitionStatus::Accepted;
            Outcome.Value = std::move(Accepted);
            co_return Outcome;
        }
        PrepareContext Context;
        Context.Candidate = Handle.Id();
        Context.Snapshot = Snapshot;
        Context.Budget = RemainingBudget(Profile_->Budget(), Deadline);
        // 同步声明的候选在已有快照上直接完成认证准备,跳过协程、双 channel 与控制竞速。
        // 短路的语义与原路径一致:取消与截止时间已在上方检查,认证失败与 NeedMore 按同一结果出口。
        if (auto Synced = Handle.TrySyncPrepare(Context))
        {
            Outcome.Value = std::move(*Synced);
            co_return Outcome;
        }
        co_return co_await detail::AwaitWithControl(Handle.Prepare(std::move(Context)),
            ControlRaceRequest{Control, Deadline});
    }

    auto ConfigMode::NormalizeCommit(RecognizeResult& Result, CommitResult& Committed,
        const CandidateHandle& Handle)
        -> void
    {
        detail::NormalizeCandidateStatus(Committed);
        Committed.Candidate = Handle.Id();
        Result.Candidate = Handle.Id();
        if (Committed.Polluted || Committed.Status == RecognitionStatus::Polluted)
        {
            Committed.Status = RecognitionStatus::Polluted;
            Result.Polluted = true;
        }
        detail::SetResultStatus(
            ResultStatusRequest{&Result, Committed.Status, Committed.Error, Committed.Polluted});
        Result.transport = Committed.Transport;
        Result.FaultCode = Committed.FaultCode;
        Result.NativeError = Committed.NativeError;
        const auto EchOffered = Result.Carrier.EchOffered;
        Result.Carrier = Committed.Metadata;
        Result.Carrier.EchOffered = Result.Carrier.EchOffered || EchOffered;
    }
} // namespace Prism::Recognition
