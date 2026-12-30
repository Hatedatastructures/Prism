/**
 * @file Config.cpp
 * @brief 识别控制与清理辅助实现。
 */
#include <Prism/Runtime/Recognition/Controller.hpp>
#include <Prism/Runtime/Recognition/ProbeBuffer.hpp>

#include <boost/asio/deferred.hpp>
#include <boost/asio/experimental/parallel_group.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <chrono>
#include <system_error>
#include <utility>

namespace Prism::Recognition::detail
{
    auto IsCancellationError(const std::error_code& Error) noexcept
        -> bool
    {
        return Error == std::make_error_code(std::errc::operation_canceled) ||
            Prism::Fault::ToCode(Error) == Prism::Fault::Code::Canceled;
    }

    auto HasBufferedEof(const ProbeFillResult& Fill, const ProbeBuf& Buffer) noexcept
        -> bool
    {
        const auto Terminal = Buffer.Terminal();
        const auto IsEof = Terminal.Code == Prism::Fault::Code::Eof ||
            (Terminal.Native && Prism::Fault::ToCode(Terminal.Native) == Prism::Fault::Code::Eof);
        return Fill.Status == RecognitionStatus::IoError && Fill.Added != 0U && IsEof;
    }

    namespace
    {
        auto CaptureCleanupFailure(std::exception_ptr& Failure, const Prism::Fault::Failure& Cause)
            -> void
        {
            if (Failure)
            {
                return;
            }
            try
            {
                throw std::system_error(Prism::Fault::ToNative(Cause));
            }
            catch (...)
            {
                Failure = std::current_exception();
            }
        }

        /** @brief 记录识别清理请求的提交异常和关闭、排空状态。 */
        struct CleanupSubmission final
        {
            std::exception_ptr Failure;
            bool DrainRequired{false};
        };

        auto SubmitTransportCleanup(SharedIoTransport Transport)
            -> CleanupSubmission
        {
            CleanupSubmission Result;
            if (!Transport)
            {
                return Result;
            }

            bool Open = true;
            try
            {
                Open = Transport->IsOpen();
            }
            catch (...)
            {
                Result.Failure = std::current_exception();
            }
            if (!Open && !Result.Failure)
            {
                Result.DrainRequired = true;
                return Result;
            }

            try
            {
                const auto Cancel = Transport->Cancel();
                if (!Cancel)
                {
                    CaptureCleanupFailure(Result.Failure, Cancel.error());
                }
            }
            catch (...)
            {
                if (!Result.Failure)
                {
                    Result.Failure = std::current_exception();
                }
            }
            try
            {
                const auto Close = Transport->Close();
                Result.DrainRequired = static_cast<bool>(Close);
                if (!Close)
                {
                    CaptureCleanupFailure(Result.Failure, Close.error());
                }
            }
            catch (...)
            {
                if (!Result.Failure)
                {
                    Result.Failure = std::current_exception();
                }
            }
            return Result;
        }
    } // namespace

    auto RequestTransportCleanup(SharedIoTransport Transport)
        -> std::exception_ptr
    {
        return SubmitTransportCleanup(std::move(Transport)).Failure;
    }

    auto CleanupTransport(SharedIoTransport Transport)
        -> Net::awaitable<std::exception_ptr>
    {
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        auto Submission = SubmitTransportCleanup(Transport);
        if (!Transport || !Submission.DrainRequired)
        {
            co_return Submission.Failure;
        }

        const auto Activity = Transport->Activity();
        if (!Activity)
        {
            CaptureCleanupFailure(Submission.Failure,
                Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            co_return Submission.Failure;
        }

        try
        {
            const auto Drained = co_await Activity->Drain();
            if (!Drained)
            {
                CaptureCleanupFailure(Submission.Failure, Drained.error());
            }
        }
        catch (...)
        {
            if (!Submission.Failure)
            {
                Submission.Failure = std::current_exception();
            }
        }
        co_return Submission.Failure;
    }

    auto InvokeCancel(const RecognitionControl& Control)
        -> void
    {
        if (Control.CancelTransport)
        {
            Control.CancelTransport();
        }
    }

    auto ContainsTransport(const SharedIoTransport& Outer, const SharedIoTransport& Target) noexcept
        -> bool
    {
        if (!Outer || !Target)
        {
            return false;
        }
        auto* Current = Outer.get();
        while (Current)
        {
            if (Current == Target.get())
            {
                return true;
            }
            // 本段在入站 executor 同步遍历，借用不跨挂起或最终退休。
            Current = Current->NextLayer();
        }
        return false;
    }

    auto CleanupTransports(CleanupTransportsRequest Request)
        -> Net::awaitable<std::exception_ptr>
    {
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        const bool Aliased = Request.Returned && Request.Inbound &&
            (Request.Returned.get() == Request.Inbound.get() ||
                ContainsTransport(Request.Returned, Request.Inbound) ||
                ContainsTransport(Request.Inbound, Request.Returned));
        auto Failure = co_await CleanupTransport(std::move(Request.Returned));
        if (!Aliased)
        {
            const auto InboundFailure = co_await CleanupTransport(std::move(Request.Inbound));
            if (!Failure)
            {
                Failure = InboundFailure;
            }
        }
        co_return Failure;
    }

    auto RethrowCleanupFailure(std::exception_ptr Failure)
        -> void
    {
        if (Failure)
        {
            std::rethrow_exception(std::move(Failure));
        }
    }

    auto ArmedCancellation::operator()()
        -> void
    {
        std::exception_ptr Failure;
        if (Cancel)
        {
            try
            {
                Cancel();
            }
            catch (...)
            {
                Failure = std::current_exception();
            }
        }
        const auto CleanupFailure = RequestTransportCleanup(Inbound);
        if (!Failure)
        {
            Failure = CleanupFailure;
        }
        RethrowCleanupFailure(std::move(Failure));
    }

    auto ArmCancellation(RecognitionControl::CancelFn Cancel, const SharedIoTransport& Inbound)
        -> RecognitionControl::CancelFn
    {
        return ArmedCancellation{std::move(Cancel), Inbound};
    }

    auto ArmControl(RecognitionControl& Control, const SharedIoTransport& Inbound,
        const RecognitionControl::Clock::time_point Deadline)
        -> bool
    {
        Control.Deadline = Deadline;
        const bool HasWait = static_cast<bool>(Control.CancelChannel);
        if (HasWait && (!Control.WaitCancellationSafe || !Control.CancelTransport))
        {
            return false;
        }
        if (Control.Cancelled && !HasWait && !Control.IsCancelled())
        {
            return false;
        }
        if (Control.CancelTransport)
        {
            Control.CancelTransport = ArmCancellation(std::move(Control.CancelTransport), Inbound);
        }
        else if (!HasWait || Deadline != RecognitionControl::Clock::time_point::max())
        {
            Control.CancelTransport = ArmCancellation({}, Inbound);
        }
        return true;
    }

    auto SetResultStatus(ResultStatusRequest Request)
        -> void
    {
        auto& Result = *Request.Result;
        const auto Status = Request.Status;
        const auto& Error = Request.Error;
        const auto Polluted = Request.Polluted;
        Result.Status = Status;
        Result.Error = Error;
        Result.Polluted = Result.Polluted || Polluted || Status == RecognitionStatus::Polluted;
        if (IsCancellationError(Error))
        {
            Result.Status = RecognitionStatus::IoError;
            Result.Cancelled = true;
        }
        Result.success = Result.Status == RecognitionStatus::Accepted && !Result.Polluted;
    }

    auto CompleteBufferResult(RecognizeResult Result, ProbeBuf& Buffer, const SharedIoTransport& Inbound)
        -> RecognizeResult
    {
        const auto Data = Buffer.Data();
        Result.ProbeBytes = Data.size();
        if (!Data.empty())
        {
            Result.HasFirstByte = true;
            Result.FirstByte = Data.front();
        }
        auto Replay = Buffer.Replay(Inbound);
        if (!Replay)
        {
            const auto Failure = Replay.error();
            const bool HasPriorFailure = Result.Error || Result.FaultCode != Prism::Fault::Code::Success ||
                (Result.Status != RecognitionStatus::NoMatch && Result.Status != RecognitionStatus::Accepted);
            Result.transport = Inbound;
            if (!HasPriorFailure)
            {
                SetResultStatus(ResultStatusRequest{&Result, RecognitionStatus::IoError,
                    Prism::Fault::ToNative(Failure)});
                Result.FaultCode = Failure.Code;
                Result.NativeError = Failure.Native;
            }
            else if (Result.Error)
            {
                if (Result.FaultCode == Prism::Fault::Code::Success)
                {
                    Result.FaultCode = Prism::Fault::ToCode(Result.Error);
                }
                if (!Result.NativeError)
                {
                    Result.NativeError = Result.Error;
                }
            }
            return Result;
        }
        Result.transport = std::move(*Replay);
        return Result;
    }

    auto CompleteNoTransportResult(RecognizeResult Result, ProbeBuf& Buffer)
        -> RecognizeResult
    {
        const auto Data = Buffer.Data();
        Result.ProbeBytes = Data.size();
        if (!Data.empty())
        {
            Result.HasFirstByte = true;
            Result.FirstByte = Data.front();
        }
        Result.transport.reset();
        return Result;
    }

    auto SetControlStatus(RecognizeResult& Result, const RecognitionControlEvent Event)
        -> void
    {
        if (Event == RecognitionControlEvent::Cancelled)
        {
            SetResultStatus(ResultStatusRequest{&Result, RecognitionStatus::IoError,
                std::make_error_code(std::errc::operation_canceled)});
            Result.FaultCode = Prism::Fault::Code::Canceled;
            Result.Cancelled = true;
            return;
        }
        SetResultStatus(ResultStatusRequest{&Result, RecognitionStatus::TimedOut,
            std::make_error_code(std::errc::timed_out)});
        Result.FaultCode = Prism::Fault::Code::Timeout;
    }

    auto EffectiveDeadline(const RecognitionBudget& Budget, const RecognitionControl& Control) noexcept
        -> RecognitionControl::Clock::time_point
    {
        const auto Limit = RecognitionControl::Clock::time_point::max();
        if (Budget.Timeout.count() <= 0)
        {
            return Control.Deadline;
        }
        const auto BudgetDeadline = RecognitionControl::Clock::now() + Budget.Timeout;
        if (Control.Deadline == Limit)
        {
            return BudgetDeadline;
        }
        return (std::min)(Control.Deadline, BudgetDeadline);
    }

    auto RemainingBudget(const RecognitionBudget& Budget,
        const RecognitionControl::Clock::time_point Deadline) noexcept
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

    auto InitializeCandidateResult(RecognizeResult& Result, const CandidateHandle& Handle)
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

    auto SetControlTerminal(TerminalCheckRequest Request)
        -> bool
    {
        auto& Result = *Request.Result;
        const auto& Control = *Request.Control;
        if (Control.IsCancelled())
        {
            if (Request.InvokeCancel)
            {
                InvokeCancel(Control);
            }
            SetControlStatus(Result, RecognitionControlEvent::Cancelled);
            Result = CompleteBufferResult(std::move(Result), *Request.Buffer, *Request.Inbound);
            return true;
        }
        if (Request.Deadline != RecognitionControl::Clock::time_point::max() &&
            RecognitionControl::Clock::now() >= Request.Deadline)
        {
            if (Request.InvokeCancel)
            {
                InvokeCancel(Control);
            }
            SetControlStatus(Result, RecognitionControlEvent::TimedOut);
            Result = CompleteBufferResult(std::move(Result), *Request.Buffer, *Request.Inbound);
            return true;
        }
        return false;
    }

    auto NormalizeCommitResult(NormalizeCommitRequest Request)
        -> void
    {
        auto& Result = *Request.Result;
        auto& Committed = *Request.Committed;
        const auto& Handle = Request.Handle;
        NormalizeCandidateStatus(Committed);
        Committed.Candidate = Handle.Id();
        Result.Candidate = Handle.Id();
        if (Committed.Polluted || Committed.Status == RecognitionStatus::Polluted)
        {
            Committed.Status = RecognitionStatus::Polluted;
            Result.Polluted = true;
        }
        SetResultStatus(ResultStatusRequest{&Result, Committed.Status, Committed.Error, Committed.Polluted});
        Result.transport = Committed.Transport;
        Result.FaultCode = Committed.FaultCode;
        Result.NativeError = Committed.NativeError;
        const auto EchOffered = Result.Carrier.EchOffered;
        Result.Carrier = Committed.Metadata;
        if (Request.PreserveEchOffered)
        {
            Result.Carrier.EchOffered = Result.Carrier.EchOffered || EchOffered;
        }
    }

    auto CommitPreparedCandidate(CommitPreparedInput Request)
        -> Net::awaitable<RecognizeResult>
    {
        auto Result = std::move(Request.Result);
        auto Prepared = std::move(Request.Prepared);
        const auto Handle = Request.Handle;
        auto Inbound = std::move(Request.Inbound);
        auto Control = std::move(Request.Control);
        auto* Buffer = Request.Buffer;
        const auto Deadline = Request.Deadline;
        const bool PreserveEch = Request.PreserveEchOffered;
        if (SetControlTerminal(TerminalCheckRequest{&Result, &Control, Deadline, Buffer, &Inbound}))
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
            SetResultStatus(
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
            NormalizeCommitResult(NormalizeCommitRequest{&Result, &Committed, Handle, PreserveEch});
            Result.PreparedState = Prepared.Result().PreparedIngress;
            co_return Result;
        }
        CommitContext Context;
        Context.Candidate = Handle.Id();
        Context.Inbound = std::move(*Replay);
        Context.Bytes = Buffer->Bytes();
        Context.Trace = std::move(Request.Trace);
        auto CommittedRace =
            co_await AwaitWithControl(Prepared.Commit(std::move(Context)), ControlRaceRequest{Control, Deadline});
        auto Committed = std::move(CommittedRace.Value);
        if (CommittedRace.Controlled)
        {
            const auto CleanupFailure =
                co_await CleanupTransports({std::move(Committed.Transport), Inbound});
            SetControlStatus(Result, CommittedRace.Event);
            RethrowCleanupFailure(CleanupFailure);
            co_return CompleteNoTransportResult(std::move(Result), *Buffer);
        }
        if (SetControlTerminal(TerminalCheckRequest{&Result, &Control, Deadline, Buffer, &Inbound, false}))
        {
            const auto CleanupFailure =
                co_await CleanupTransports({std::move(Committed.Transport), Inbound});
            Result.transport.reset();
            RethrowCleanupFailure(CleanupFailure);
            co_return Result;
        }

        NormalizeCommitResult(NormalizeCommitRequest{&Result, &Committed, Handle, PreserveEch});
        if (Committed.Status == RecognitionStatus::Accepted && !Committed.Polluted)
        {
            if (!Committed.Transport)
            {
                const auto CleanupFailure = co_await CleanupTransports({{}, Inbound});
                SetResultStatus(ResultStatusRequest{&Result, RecognitionStatus::IoError,
                    std::make_error_code(std::errc::operation_not_supported)});
                RethrowCleanupFailure(CleanupFailure);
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
                co_await CleanupTransports({std::move(Committed.Transport), Inbound});
            Result.transport.reset();
            RethrowCleanupFailure(CleanupFailure);
        }
        co_return Result;
    }
} // namespace Prism::Recognition::detail
