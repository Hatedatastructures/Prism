/** @file Config.cpp @brief 识别控制与清理辅助实现。 */
#include <Prism/Runtime/Recognition/Controller.hpp>
#include <Prism/Runtime/Recognition/ProbeBuffer.hpp>

#include <boost/asio/deferred.hpp>
#include <boost/asio/experimental/parallel_group.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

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

    auto WaitForWinner(RetirementSignal& Retired, Net::awaitable<RecognitionControlEvent> Source)
        -> Net::awaitable<std::optional<RecognitionControlEvent>>
    {
        const auto Executor = co_await Net::this_coro::executor;
        const auto [Order, RetireError, Failure, Event] =
            co_await Net::experimental::make_parallel_group(Retired.async_receive(Net::deferred),
                Net::co_spawn(Executor, std::move(Source), Net::deferred))
                .async_wait(Net::experimental::wait_for_one(), Net::deferred);
        if (Order.front() == 0U)
        {
            if (RetireError != Net::experimental::error::channel_closed)
            {
                throw boost::system::system_error(RetireError);
            }
            co_return std::nullopt;
        }
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
        co_return Event;
    }

    auto JoinOperation(RetirementSignal& Retired)
        -> Net::awaitable<void>
    {
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        boost::system::error_code Error;
        co_await Retired.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        if (Error != Net::experimental::error::channel_closed)
        {
            throw boost::system::system_error(Error);
        }
    }

    static auto WaitForCaller(RecognitionControl::WaitFn Caller)
        -> Net::awaitable<RecognitionControlEvent>
    {
        const auto State = co_await Net::this_coro::cancellation_state;
        auto Event = RecognitionControlEvent::Cancelled;
        try
        {
            Event = co_await Caller();
        }
        catch (const boost::system::system_error& Error)
        {
            if (!IsCancellationError(Error.code()))
            {
                throw;
            }
        }
        catch (const std::system_error& Error)
        {
            if (!IsCancellationError(Error.code()))
            {
                throw;
            }
        }
        // 竞速取消落败等待时，即使回调把中止转成普通返回，也不能触发载体取消。
        if (State.cancelled() != Net::cancellation_type::none)
        {
            throw boost::system::system_error(Net::error::operation_aborted);
        }
        co_return Event;
    }

    auto WaitForControlSource(RecognitionControl::WaitFn Caller,
        const RecognitionControl::Clock::time_point Deadline)
        -> Net::awaitable<RecognitionControlEvent>
    {
        if (Caller && Deadline == RecognitionControl::Clock::time_point::max())
        {
            co_return co_await WaitForCaller(std::move(Caller));
        }
        const auto Executor = co_await Net::this_coro::executor;
        Net::steady_timer Timer(Executor, Deadline);
        if (!Caller)
        {
            co_await Timer.async_wait(Net::use_awaitable);
            co_return RecognitionControlEvent::TimedOut;
        }
        const auto [Order, Failure, Event, TimerError] =
            co_await Net::experimental::make_parallel_group(
                Net::co_spawn(Executor, WaitForCaller(std::move(Caller)), Net::deferred),
                Timer.async_wait(Net::deferred))
                .async_wait(Net::experimental::wait_for_one(), Net::deferred);
        if (Order.front() == 0U)
        {
            if (Failure)
            {
                std::rethrow_exception(Failure);
            }
            co_return Event;
        }
        if (TimerError)
        {
            throw boost::system::system_error(TimerError);
        }
        co_return RecognitionControlEvent::TimedOut;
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
        if (Control.Wait && (!Control.WaitCancellationSafe || !Control.CancelTransport))
        {
            return false;
        }
        if (Control.Cancelled && !Control.Wait && !Control.IsCancelled())
        {
            return false;
        }
        if (Control.CancelTransport)
        {
            Control.CancelTransport = ArmCancellation(std::move(Control.CancelTransport), Inbound);
        }
        else if (!Control.Wait || Deadline != RecognitionControl::Clock::time_point::max())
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
        Result.ProbeBytes = Buffer.Size();
        Result.preread.assign(Buffer.Data().begin(), Buffer.Data().end());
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
        Result.ProbeBytes = Buffer.Size();
        Result.preread.assign(Buffer.Data().begin(), Buffer.Data().end());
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
} // namespace Prism::Recognition::detail
