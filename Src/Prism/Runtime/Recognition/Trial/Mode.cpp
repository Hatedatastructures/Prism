/** @file Mode.cpp @brief 串行混合试探识别协调器实现。 */
#include <Prism/Runtime/Recognition/Controller.hpp>
#include <Prism/Runtime/Recognition/Trial/Mode.hpp>
#include <Prism/Runtime/Recognition/Trial/Picker.hpp>
#include <Prism/Runtime/Recognition/Trial/Planner.hpp>
#include <Prism/Runtime/Recognition/Trial/Types.hpp>

#include <boost/asio/dispatch.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Recognition
{
    namespace
    {
        /** @brief 候选只按明文结构决定，未执行准备回调。 */
        [[nodiscard]] auto IsStructuralOnlyCleartext(const CandidateHandle& Handle) noexcept
            -> bool
        {
            return Handle.Kind() == CandidateKind::Cleartext && !Handle.HasPrepare();
        }

        /** @brief 候选在准备阶段执行密文认证。 */
        [[nodiscard]] auto IsAuthenticatedOpaque(const CandidateHandle& Handle) noexcept
            -> bool
        {
            return Handle.Kind() == CandidateKind::Opaque && Handle.RequiresAuthentication() &&
                Handle.HasPrepare();
        }
    } // namespace

    auto TrialPick::ResolveRoute(const ProbeSnapshot& Snapshot) const
        -> detail::RouteDecision
    {
        return detail::ResolveSniRoute(*Profile_, Snapshot);
    }

    auto TrialPick::RestrictToRoute(std::vector<CandidateId> Candidates,
        const std::optional<CandidateId>& RouteCandidate) const
        -> std::vector<CandidateId>
    {
        if (!RouteCandidate)
        {
            return Candidates;
        }
        Candidates.erase(std::remove_if(Candidates.begin(), Candidates.end(),
                             [&RouteCandidate](const auto Id) { return Id != *RouteCandidate; }),
            Candidates.end());
        return Candidates;
    }

    auto TrialPick::RemoveRejected(std::vector<CandidateId> Candidates,
        const std::vector<CandidateId>& Rejected)
        -> std::vector<CandidateId>
    {
        Candidates.erase(std::remove_if(Candidates.begin(), Candidates.end(), [&Rejected](const auto Id)
                             { return std::find(Rejected.begin(), Rejected.end(), Id) != Rejected.end(); }),
            Candidates.end());
        return Candidates;
    }

    auto TrialPick::SelectWinner(const std::vector<CandidatePrep>& Prepared)
        -> MixedTrialWinner
    {
        if (Prepared.empty())
        {
            return {};
        }
        // 密码学证据支配规则（CE-32）：已通过密文认证的不透明候选优先于未认证的明文形状候选。
        const bool HasAuthenticatedOpaque = std::any_of(Prepared.begin(), Prepared.end(),
            [](const auto& Candidate) { return IsAuthenticatedOpaque(Candidate.Handle()); });
        const CandidatePrep* Winner = nullptr;
        for (const auto& Candidate : Prepared)
        {
            if (HasAuthenticatedOpaque && IsStructuralOnlyCleartext(Candidate.Handle()))
            {
                continue;
            }
            if (Winner == nullptr || Candidate.Handle().Priority() > Winner->Handle().Priority())
            {
                Winner = &Candidate;
            }
        }
        if (Winner == nullptr)
        {
            return {};
        }
        const auto Priority = Winner->Handle().Priority();
        std::size_t Count = 0;
        for (const auto& Candidate : Prepared)
        {
            if (HasAuthenticatedOpaque && IsStructuralOnlyCleartext(Candidate.Handle()))
            {
                continue;
            }
            if (Candidate.Handle().Priority() == Priority)
            {
                ++Count;
            }
        }
        if (Count == 1)
        {
            return MixedTrialWinner{Winner->Id(), false};
        }

        std::optional<CandidateId> AuthenticatedOpaque;
        for (const auto& Candidate : Prepared)
        {
            const auto Handle = Candidate.Handle();
            if (HasAuthenticatedOpaque && IsStructuralOnlyCleartext(Handle))
            {
                continue;
            }
            if (Handle.Priority() != Priority)
            {
                continue;
            }
            if (IsAuthenticatedOpaque(Handle))
            {
                if (AuthenticatedOpaque)
                {
                    return MixedTrialWinner{Winner->Id(), true};
                }
                AuthenticatedOpaque = Candidate.Id();
                continue;
            }
            if (!IsStructuralOnlyCleartext(Handle))
            {
                return MixedTrialWinner{Winner->Id(), true};
            }
        }
        if (AuthenticatedOpaque)
        {
            return MixedTrialWinner{*AuthenticatedOpaque, false};
        }
        return MixedTrialWinner{Winner->Id(), true};
    }

    auto TrialPick::InitializeResult(RecognizeResult& Result, const CandidateHandle& Handle)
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

    auto TrialPick::NormalizeCommit(RecognizeResult& Result, CommitResult& Committed,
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
        Result.Carrier = Committed.Metadata;
    }

    auto TrialPlan::AllCandidates() const
        -> std::vector<CandidateId>
    {
        std::vector<CandidateId> Result;
        if (!Profile_)
        {
            return Result;
        }
        Result.reserve(Profile_->CandidateCount());
        for (std::size_t Index = 0; Index < Profile_->CandidateCount(); ++Index)
        {
            Result.push_back(Profile_->CandidateIdAt(Index));
        }
        return Result;
    }

    auto TrialPlan::MinimumBoundary(const std::vector<CandidateId>& Candidates) const
        -> std::size_t
    {
        if (!Profile_)
        {
            return 1;
        }
        std::size_t Result = Profile_->Budget().MaxProbeBytes;
        for (const auto Id : Candidates)
        {
            Result = (std::min)(Result, Profile_->FindCandidate(Id).MinimumBytes());
        }
        return (std::max)(std::size_t{1}, Result);
    }

    auto TrialPlan::IndexedCandidates(const ProbeBuf& Buffer) const
        -> std::vector<CandidateId>
    {
        if (!Profile_ || Buffer.Data().empty())
        {
            return {};
        }
        const auto FirstByte = std::to_integer<std::uint8_t>(Buffer.Data().front());
        const auto Bitmap = Profile_->LookupCandidates(FirstByte);
        const auto Ordered = AllCandidates();
        std::vector<CandidateId> Result;
        Result.reserve(Bitmap.Count());
        for (const auto Id : Ordered)
        {
            if (Bitmap.Test(Id))
            {
                Result.push_back(Id);
            }
        }
        return Result;
    }

    auto TrialPlan::InspectCandidates(const std::vector<CandidateId>& Candidates,
        const ProbeSnapshot& Snapshot) const
        -> MixedTrialInspection
    {
        MixedTrialInspection Result;
        Result.Active.reserve(Candidates.size());
        for (const auto Id : Candidates)
        {
            const auto Handle = Profile_->FindCandidate(Id);
            const auto State = Handle.Inspect(Snapshot);
            if (State == MatchState::Rejected)
            {
                continue;
            }
            Result.Active.push_back(Id);
            if (State == MatchState::Structural || State == MatchState::Authenticated)
            {
                Result.Structural.push_back(Id);
            }
            if (State == MatchState::NeedMore)
            {
                Result.NeedMore = true;
                const auto Minimum = Handle.MinimumBytes();
                auto Boundary = Minimum;
                if (Snapshot.Size() >= Minimum)
                {
                    Boundary = Handle.NextBoundary(Snapshot);
                }
                if (Result.Required == 0)
                {
                    Result.Required = Boundary;
                }
                else
                {
                    Result.Required = (std::min)(Result.Required, Boundary);
                }
            }
        }
        return Result;
    }

    TrialMode::TrialState::TrialState(TrialInput Input)
        : Result(std::move(Input.Result)), Inbound(std::move(Input.Inbound)), Buffer(Input.Buffer),
          Control(std::move(Input.Control)), Plan(Input.Profile), Decision(Input.Profile),
          Cleanup(std::move(Input.Profile), std::move(Input.Trace))
    {
        Deadline = Cleanup.EffectiveDeadline(Control);
        Active = Plan.AllCandidates();
        Required = Plan.MinimumBoundary(Active);
    }

    auto TrialMode::Recognize(SharedIoTransport Inbound, ProbeBuf& Buffer, RecognitionControl Control)
        -> Net::awaitable<RecognizeResult>
    {
        RecognizeResult Result;
        Result.Mode = RecognitionMode::MixedTrial;
        if (Profile_)
        {
            Result.Mode = Profile_->Mode();
        }
        if (!Profile_ || !Inbound || Profile_->CandidateCount() == 0 ||
            (Profile_->Mode() != RecognitionMode::MixedTrial &&
                Profile_->Mode() != RecognitionMode::Deterministic))
        {
            co_return Result;
        }

        co_await Net::dispatch(Inbound->Executor(), Net::use_awaitable);

        co_return co_await RunTrial(TrialState{TrialInput{Profile_, std::move(Result), std::move(Inbound),
            &Buffer, std::move(Control), Trace_}});
    }

    auto TrialMode::ProbeWindow(const TrialState& State) const
        -> std::size_t
    {
        constexpr std::size_t InitialWindow = 2048;
        if (!State.Indexed)
        {
            if (!State.Buffer->Empty())
            {
                return 0;
            }
            return (std::min)(InitialWindow, Profile_->Budget().MaxProbeBytes);
        }
        if (State.Buffer->Size() >= State.Required)
        {
            return 0;
        }
        constexpr std::size_t MaxWindow = 2048;
        if (State.PreparedNeedMore)
        {
            return (std::min)(MaxWindow, Profile_->Budget().MaxProbeBytes - State.Buffer->Size());
        }
        bool HasCleartext = false;
        bool HasPendingOpaque = false;
        for (const auto Id : State.Active)
        {
            const auto Handle = Profile_->FindCandidate(Id);
            if (IsStructuralOnlyCleartext(Handle))
            {
                HasCleartext = true;
            }
            if (!IsAuthenticatedOpaque(Handle))
            {
                continue;
            }
            if (State.Buffer->Size() < Handle.MinimumBytes())
            {
                HasPendingOpaque = true;
            }
        }
        if (!HasCleartext)
        {
            return 0;
        }
        if (!HasPendingOpaque)
        {
            return 0;
        }
        return (std::min)(MaxWindow, Profile_->Budget().MaxProbeBytes - State.Buffer->Size());
    }

    auto TrialMode::EnsureProbe(TrialState& State)
        -> Net::awaitable<bool>
    {
        // 上一轮的只读快照不再参与决策；释放本地引用避免增量预读反复复制缓冲。
        State.Snapshot = {};
        if (State.Cleanup.SetControlTerminal(MixedTrialTerminalRequest{&State.Result, &State.Control,
                State.Deadline, State.Buffer, &State.Inbound}))
        {
            co_return false;
        }

        const auto Window = ProbeWindow(State);
        State.PreparedNeedMore = false;
        Net::awaitable<ProbeFillResult> Read;
        if (Window == 0)
        {
            Read = State.Buffer->Ensure(*State.Inbound, State.Required);
        }
        else
        {
            Read = State.Buffer->ReadSome(*State.Inbound, Window);
        }
        const auto FillRace = co_await detail::AwaitWithControl(std::move(Read),
            ControlRaceRequest{State.Control, State.Deadline});
        if (FillRace.Controlled)
        {
            detail::SetControlStatus(State.Result, FillRace.Event);
            State.Result =
                detail::CompleteBufferResult(std::move(State.Result), *State.Buffer, State.Inbound);
            co_return false;
        }

        auto Fill = std::move(FillRace.Value);
        State.Result.ProbeBytes = State.Buffer->Size();
        if (State.Cleanup.SetControlTerminal(MixedTrialTerminalRequest{&State.Result, &State.Control,
                State.Deadline, State.Buffer, &State.Inbound}))
        {
            co_return false;
        }
        detail::NormalizeCandidateStatus(Fill);
        if (Fill.Status != RecognitionStatus::Accepted && !detail::HasBufferedEof(Fill, *State.Buffer))
        {
            detail::SetResultStatus(ResultStatusRequest{&State.Result, Fill.Status, Fill.Error,
                Fill.Status == RecognitionStatus::Polluted});
            State.Result =
                detail::CompleteBufferResult(std::move(State.Result), *State.Buffer, State.Inbound);
            co_return false;
        }
        co_return true;
    }

    auto TrialMode::InspectProbe(TrialState& State)
        -> ProbeProgress
    {
        if (!State.Indexed)
        {
            State.Active = State.Plan.IndexedCandidates(*State.Buffer);
            State.Indexed = true;
            if (State.Active.empty())
            {
                detail::SetResultStatus(ResultStatusRequest{&State.Result, RecognitionStatus::NoMatch, {}});
                State.Result =
                    detail::CompleteBufferResult(std::move(State.Result), *State.Buffer, State.Inbound);
                return ProbeProgress::Complete;
            }
        }

        State.Snapshot = State.Buffer->Snapshot();
        const auto Current = State.Plan.InspectCandidates(State.Active, State.Snapshot);
        State.Active = Current.Active;
        State.CandidateRequired = Current.Required;
        if (State.Active.empty())
        {
            detail::SetResultStatus(ResultStatusRequest{&State.Result, RecognitionStatus::NoMatch, {}});
            State.Result =
                detail::CompleteBufferResult(std::move(State.Result), *State.Buffer, State.Inbound);
            return ProbeProgress::Complete;
        }

        if (detail::HasTlsRouteCandidate(*Profile_, State.Active))
        {
            const auto Route = State.Decision.ResolveRoute(State.Snapshot);
            if (Route.NeedMore)
            {
                if (State.Buffer->Size() >= Profile_->Budget().MaxProbeBytes)
                {
                    detail::SetResultStatus(
                        ResultStatusRequest{&State.Result, RecognitionStatus::BudgetExceeded, {}});
                    State.Result =
                        detail::CompleteBufferResult(std::move(State.Result), *State.Buffer, State.Inbound);
                    return ProbeProgress::Complete;
                }
                State.Required = (std::min)(Profile_->Budget().MaxProbeBytes,
                    (std::max)(State.Buffer->Size() + 1, Route.Required));
                return ProbeProgress::NeedMore;
            }
            if (Route.Applicable)
            {
                State.Active = State.Decision.RestrictToRoute(std::move(State.Active), Route.Candidate);
                if (State.Active.empty())
                {
                    detail::SetResultStatus(
                        ResultStatusRequest{&State.Result, RecognitionStatus::NoMatch, {}});
                    State.Result =
                        detail::CompleteBufferResult(std::move(State.Result), *State.Buffer, State.Inbound);
                    return ProbeProgress::Complete;
                }
            }
        }

        State.Structural = Current.Structural;
        State.Structural.erase(
            std::remove_if(State.Structural.begin(), State.Structural.end(), [&State](const auto Id)
                { return std::find(State.Active.begin(), State.Active.end(), Id) == State.Active.end(); }),
            State.Structural.end());
        if (!State.Structural.empty())
        {
            return ProbeProgress::Ready;
        }
        if (Current.NeedMore)
        {
            if (State.Buffer->Size() >= Profile_->Budget().MaxProbeBytes)
            {
                detail::SetResultStatus(
                    ResultStatusRequest{&State.Result, RecognitionStatus::BudgetExceeded, {}});
                State.Result =
                    detail::CompleteBufferResult(std::move(State.Result), *State.Buffer, State.Inbound);
                return ProbeProgress::Complete;
            }
            const auto TlsRequired = detail::TlsProbeRequired(State.Snapshot);
            State.Required = (std::min)(Profile_->Budget().MaxProbeBytes,
                (std::max)(State.Buffer->Size() + 1, (std::max)(Current.Required, TlsRequired)));
            return ProbeProgress::NeedMore;
        }
        detail::SetResultStatus(ResultStatusRequest{&State.Result, RecognitionStatus::NoMatch, {}});
        State.Result = detail::CompleteBufferResult(std::move(State.Result), *State.Buffer, State.Inbound);
        return ProbeProgress::Complete;
    }

    auto TrialMode::PrepareTrial(TrialState& State)
        -> Net::awaitable<std::optional<MixedTrialAttemptResult>>
    {
        TrialPrepare Attempt(
            MixedTrialAttemptContext{Profile_, &State.Result, &State.Control, State.Deadline});
        auto TrialRace = co_await Attempt.Prepare(std::move(State.Structural), State.Snapshot);
        if (TrialRace.Controlled)
        {
            detail::SetControlStatus(State.Result, TrialRace.Event);
            State.Result =
                detail::CompleteBufferResult(std::move(State.Result), *State.Buffer, State.Inbound);
            co_return std::nullopt;
        }
        if (State.Cleanup.SetControlTerminal(MixedTrialTerminalRequest{&State.Result, &State.Control,
                State.Deadline, State.Buffer, &State.Inbound}))
        {
            co_return std::nullopt;
        }
        co_return std::move(TrialRace.Value);
    }

    auto TrialMode::RunTrial(TrialState State)
        -> Net::awaitable<RecognizeResult>
    {
        if (!detail::ArmControl(State.Control, State.Inbound, State.Deadline))
        {
            detail::SetResultStatus(ResultStatusRequest{&State.Result, RecognitionStatus::IoError,
                std::make_error_code(std::errc::operation_not_supported)});
            co_return std::move(State.Result);
        }

        while (true)
        {
            if (!co_await EnsureProbe(State))
            {
                co_return std::move(State.Result);
            }

            if (Profile_->Classifier().IsCompiled())
            {
                auto Verdict = Profile_->ClassifySync(State.Buffer->Data());
                State.Result.CryptoTrials += Verdict.CryptoTrials;
                if (Verdict.Decision == FastDecision::Accepted)
                {
                    const auto Handle = Profile_->FindCandidate(Verdict.Winner);
                    PrepareResult FastPrepared;
                    FastPrepared.Candidate = Verdict.Winner;
                    FastPrepared.Status = RecognitionStatus::Accepted;
                    FastPrepared.PreparedState = std::move(Verdict.PreparedState);
                    FastPrepared.PreparedIngress = std::move(Verdict.PreparedIngress);
                    CandidatePrep Prepared(Handle, std::move(FastPrepared));
                    TrialPick::InitializeResult(State.Result, Handle);
                    co_return co_await State.Cleanup.CommitPrepared(
                        MixedTrialCommitRequest{std::move(State.Result), std::move(Prepared), Handle,
                            std::move(State.Inbound), State.Buffer, std::move(State.Control), State.Deadline});
                }
                if (Verdict.Decision == FastDecision::NeedMore)
                {
                    State.Indexed = true;
                    State.Required = (std::min)(Profile_->Budget().MaxProbeBytes,
                        (std::max)(State.Buffer->Size() + 1U, Verdict.RequiredBytes));
                    continue;
                }
                if (Verdict.Decision == FastDecision::NoMatch)
                {
                    detail::SetResultStatus(ResultStatusRequest{&State.Result, RecognitionStatus::NoMatch, {}});
                    co_return detail::CompleteBufferResult(std::move(State.Result), *State.Buffer,
                        State.Inbound);
                }
                if (Verdict.Decision == FastDecision::Ambiguous)
                {
                    detail::SetResultStatus(
                        ResultStatusRequest{&State.Result, RecognitionStatus::Ambiguous, {}});
                    co_return detail::CompleteBufferResult(std::move(State.Result), *State.Buffer,
                        State.Inbound);
                }
                if (Verdict.Decision == FastDecision::BudgetExceeded)
                {
                    detail::SetResultStatus(
                        ResultStatusRequest{&State.Result, RecognitionStatus::BudgetExceeded, {}});
                    co_return detail::CompleteBufferResult(std::move(State.Result), *State.Buffer,
                        State.Inbound);
                }
            }

            const auto Progress = InspectProbe(State);
            if (Progress == ProbeProgress::Complete)
            {
                co_return std::move(State.Result);
            }
            if (Progress == ProbeProgress::NeedMore)
            {
                continue;
            }

            auto Trial = co_await PrepareTrial(State);
            if (!Trial)
            {
                co_return std::move(State.Result);
            }
            auto TrialResult = std::move(*Trial);
            State.Active = TrialPick::RemoveRejected(std::move(State.Active), TrialResult.Rejected);
            if (TrialResult.NeedMore)
            {
                State.PreparedNeedMore = true;
                if (State.Buffer->Size() >= Profile_->Budget().MaxProbeBytes)
                {
                    detail::SetResultStatus(
                        ResultStatusRequest{&State.Result, RecognitionStatus::BudgetExceeded, {}});
                    co_return detail::CompleteBufferResult(std::move(State.Result), *State.Buffer,
                        State.Inbound);
                }
                State.Required = (std::min)(Profile_->Budget().MaxProbeBytes,
                    (std::max)(State.Buffer->Size() + 1, TrialResult.Required));
                continue;
            }
            if (TrialResult.Terminal)
            {
                if (TrialResult.Candidate != InvalidCandidate)
                {
                    TrialPick::InitializeResult(State.Result, Profile_->FindCandidate(TrialResult.Candidate));
                }
                State.Result.Candidate = TrialResult.Candidate;
                detail::SetResultStatus(ResultStatusRequest{&State.Result, TrialResult.Status,
                    TrialResult.Error, TrialResult.Polluted});
                co_return detail::CompleteBufferResult(std::move(State.Result), *State.Buffer, State.Inbound);
            }
            if (TrialResult.Prepared.empty())
            {
                if (!State.Active.empty())
                {
                    const auto TlsRequired = detail::TlsProbeRequired(State.Snapshot);
                    State.Required = (std::min)(Profile_->Budget().MaxProbeBytes,
                        (std::max)(State.Buffer->Size() + 1,
                            (std::max)(State.CandidateRequired, TlsRequired)));
                    continue;
                }
                detail::SetResultStatus(ResultStatusRequest{&State.Result, RecognitionStatus::NoMatch, {}});
                co_return detail::CompleteBufferResult(std::move(State.Result), *State.Buffer, State.Inbound);
            }

            const auto Winner = TrialPick::SelectWinner(TrialResult.Prepared);
            if (Winner.Ambiguous)
            {
                detail::SetResultStatus(ResultStatusRequest{&State.Result, RecognitionStatus::Ambiguous, {}});
                co_return detail::CompleteBufferResult(std::move(State.Result), *State.Buffer, State.Inbound);
            }
            const auto WinnerIt = std::find_if(TrialResult.Prepared.begin(), TrialResult.Prepared.end(),
                [&Winner](const auto& Candidate) { return Candidate.Id() == Winner.Candidate; });
            auto Prepared = std::move(*WinnerIt);
            const auto Handle = Prepared.Handle();
            TrialPick::InitializeResult(State.Result, Handle);
            co_return co_await State.Cleanup.CommitPrepared(
                MixedTrialCommitRequest{std::move(State.Result), std::move(Prepared), Handle,
                    std::move(State.Inbound), State.Buffer, std::move(State.Control), State.Deadline});
        }
    }
} // namespace Prism::Recognition
