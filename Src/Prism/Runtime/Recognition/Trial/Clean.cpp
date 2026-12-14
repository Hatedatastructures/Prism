/** @file Clean.cpp @brief MixedTrial 控制终态与传输清理实现。 */
#include <Prism/Runtime/Recognition/Controller.hpp>
#include <Prism/Runtime/Recognition/Trial/Clean.hpp>
#include <Prism/Runtime/Recognition/Trial/Types.hpp>

#include <algorithm>
#include <chrono>
#include <exception>
#include <system_error>
#include <utility>

namespace Prism::Recognition
{
    auto TrialClean::EffectiveDeadline(const RecognitionControl& Control) const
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

    auto TrialClean::SetControlTerminal(MixedTrialTerminalRequest Request) const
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

    auto TrialClean::CommitPrepared(MixedTrialCommitRequest Request) const
        -> Net::awaitable<RecognizeResult>
    {
        auto Result = std::move(Request.Result);
        auto Prepared = std::move(Request.Prepared);
        const auto Handle = Request.Handle;
        auto Inbound = std::move(Request.Inbound);
        auto Control = std::move(Request.Control);
        auto* Buffer = Request.Buffer;
        const auto Deadline = Request.Deadline;
        if (SetControlTerminal(MixedTrialTerminalRequest{&Result, &Control, Deadline, Buffer, &Inbound}))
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
            detail::SetResultStatus(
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
            TrialPick::NormalizeCommit(Result, Committed, Handle);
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
        if (SetControlTerminal(
                MixedTrialTerminalRequest{&Result, &Control, Deadline, Buffer, &Inbound, false}))
        {
            const auto CleanupFailure =
                co_await detail::CleanupTransports({std::move(Committed.Transport), Inbound});
            Result.transport.reset();
            detail::RethrowCleanupFailure(CleanupFailure);
            co_return Result;
        }

        TrialPick::NormalizeCommit(Result, Committed, Handle);
        if (Committed.Status == RecognitionStatus::Accepted && !Committed.Polluted)
        {
            if (!Committed.Transport)
            {
                const auto CleanupFailure = co_await detail::CleanupTransports({{}, Inbound});
                detail::SetResultStatus(ResultStatusRequest{&Result, RecognitionStatus::IoError,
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
} // namespace Prism::Recognition
