/**
 * @file Shutdown.cpp
 * @brief 原生 QUIC 流 FIN、关闭结果与发送错误处理。
 */
#include <Prism/Protocols/Quic/Session/Providers.hpp>
#include <Prism/Protocols/Quic/Session/Reservation.hpp>
#include <Prism/Protocols/Quic/Session/Types.hpp>
#include <Prism/Protocols/Quic/Transfer/Admission.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <memory>
#include <new>
#include <ngtcp2/ngtcp2.h>
#include <optional>
#include <system_error>
#include <utility>

namespace Prism::Quic::Detail
{
    namespace
    {
        /**
         * @brief 构造立即交付关闭失败的协程。
         * @param Failure 要交付的失败原因。
         * @return 等待结束后返回该失败原因。
         */
        [[nodiscard]] auto FailedShutdown(Prism::Fault::Failure Failure)
            -> Net::awaitable<StreamProvider::ShutdownResult>
        {
            co_return std::unexpected(std::move(Failure));
        }

        /**
         * @brief 判断关闭的流是否已成功确认本地 FIN。
         * @param State 待检查的流状态。
         * @return 流已关闭、FIN 已提交且偏移已知并获确认、无终止错误时为 true，否则为 false。
         */
        [[nodiscard]] auto IsAcknowledgedFinClose(const StreamState& State) noexcept
            -> bool
        {
            return State.Closed && State.FinSubmitted && State.FinOffsetKnown && State.FinAcknowledged &&
                !State.PeerReset && !State.PeerStopSending && !State.StreamCloseFailure.Failed() &&
                !State.LocalWriteFailure.Failed();
        }

        /**
         * @brief 判断流或连接是否已进入终态。
         * @param State 待检查的流状态。
         * @param Connection 所属连接。
         * @return 任一对象已终止时为 true，否则为 false。
         */
        [[nodiscard]] auto IsAcknowledgementTerminal(const StreamState& State,
            const QuicSession& Connection) noexcept
            -> bool
        {
            return State.Closed || State.NativeTerminal.load(std::memory_order_acquire) ||
                Connection.Health().Closed;
        }
    } // namespace

    auto StreamState::RecordPeerStop(const std::uint64_t ApplicationErrorCode) noexcept
        -> void
    {
        // 流关闭也会清空发送队列，只能在 STOP_SENDING 到达时检查确认进度。
        PeerStoppedAfterDelivery = !Closed && !PeerReset && !PeerStopSending && ApplicationErrorCode == 0U &&
            !LocalWriteFailure.Failed() && !StreamCloseFailure.Failed() && SentOffset > 0U && SentBuffers.empty();
        PeerStopSending = true;
        PeerApplicationErrorCode = ApplicationErrorCode;
        PeerWriteFailure = std::make_error_code(std::errc::broken_pipe);
        LocalWriteClosed = true;
        if (!LocalWriteFailure.Failed())
        {
            LocalWriteFailure = Prism::Fault::FromNative(PeerWriteFailure);
        }
    }

    auto StreamState::PeerShutdownFailure() const noexcept
        -> Prism::Fault::Failure
    {
        if (StreamCloseFailure.Failed())
        {
            return StreamCloseFailure;
        }
        if (LocalWriteFailure.Failed() && LocalWriteFailure.Native != PeerWriteFailure)
        {
            return LocalWriteFailure;
        }
        if (PeerStoppedAfterDelivery && PeerStopSending && PeerFin && !PeerReset && PeerApplicationErrorCode == 0U)
        {
            return {Prism::Fault::Code::Canceled, PeerWriteFailure};
        }
        if (PeerWriteFailure)
        {
            return Prism::Fault::FromNative(PeerWriteFailure);
        }
        return Prism::Fault::FromNative(std::make_error_code(std::errc::connection_reset));
    }

    auto QuicCore::ForwardStreamShutdown(std::shared_ptr<QuicSession> Owner,
        std::shared_ptr<StreamState> State)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (Cancellation.cancelled() != Net::cancellation_type::none)
            co_return std::unexpected(Prism::Fault::FromNative(ToStdError(Prism::Error::Canceled)));
        try
        {
            co_return co_await Net::co_spawn(Owner->Executor_, Owner->ShutdownStreamWrite(std::move(State)),
                Net::use_awaitable);
        }
        catch (const boost::system::system_error& Error)
        {
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (const std::system_error& Error)
        {
            co_return std::unexpected(Prism::Fault::FromNative(Error.code()));
        }
        catch (const std::bad_alloc&)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        }
        catch (...)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        }
    }

    auto QuicSession::ShutdownStreamWrite(std::shared_ptr<StreamState> State)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const auto Self = shared_from_this();
        using ShutdownResult = std::expected<void, Prism::Fault::Failure>;
        co_await Net::this_coro::throw_if_cancelled(false);
        OperationReservation Activity{Self};
        const auto Current = co_await Net::this_coro::executor;
        if (Current != Executor_)
        {
            co_return co_await ForwardStreamShutdown(Self, std::move(State));
        }
        if (!State)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        if (State->FinSenderDrained)
        {
            co_return ShutdownResult{};
        }
        if (State->PeerStopSending)
        {
            co_return std::unexpected(State->PeerShutdownFailure());
        }
        if (IsAcknowledgedFinClose(*State))
        {
            State->FinSenderDrained = true;
            State->LocalWriteFailure = {};
            co_return ShutdownResult{};
        }
        if (!Activity || Closed_ || !Conn_ || State->Closed)
        {
            if (State->LocalWriteFailure.Failed())
            {
                co_return std::unexpected(State->LocalWriteFailure);
            }
            if (SendFailure_.Failed())
            {
                co_return std::unexpected(SendFailure_);
            }
            co_return std::unexpected(Prism::Fault::FromNative(ToStdError(Prism::Error::BrokenPipe)));
        }

        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (Cancellation.cancelled() != Net::cancellation_type::none)
            co_return std::unexpected(Prism::Fault::FromNative(ToStdError(Prism::Error::Canceled)));
        State->LocalWriteClosed = true;
        State->LocalWriteFailure = {};
        if (SendFailure_.Failed())
        {
            State->LocalWriteFailure = SendFailure_;
            co_return std::unexpected(SendFailure_);
        }
        try
        {
            co_return co_await QueueStreamFin(State);
        }
        catch (const boost::system::system_error& Error)
        {
            if (SendFailure_.Failed())
            {
                State->LocalWriteFailure = Prism::Fault::Failure{SendFailure_};
            }
            else
            {
                State->LocalWriteFailure =
                    Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
            }
        }
        catch (const std::system_error& Error)
        {
            if (SendFailure_.Failed())
            {
                State->LocalWriteFailure = Prism::Fault::Failure{SendFailure_};
            }
            else
            {
                State->LocalWriteFailure = Prism::Fault::FromNative(Error.code());
            }
        }
        catch (const std::bad_alloc&)
        {
            if (SendFailure_.Failed())
            {
                State->LocalWriteFailure = Prism::Fault::Failure{SendFailure_};
            }
            else
            {
                State->LocalWriteFailure = Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable};
            }
        }
        catch (...)
        {
            if (SendFailure_.Failed())
            {
                State->LocalWriteFailure = Prism::Fault::Failure{SendFailure_};
            }
            else
            {
                State->LocalWriteFailure = Prism::Fault::Failure{Prism::Fault::Code::IoError};
            }
        }
        co_return std::unexpected(State->LocalWriteFailure);
    }

    auto QuicCore::QueueStreamFin(std::shared_ptr<StreamState> State)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        using ShutdownResult = std::expected<void, Prism::Fault::Failure>;
        const auto StoreFailure = [&State](Prism::Fault::Failure Failure) -> ShutdownResult
        {
            State->LocalWriteFailure = Failure;
            return std::unexpected(Failure);
        };
        try
        {
            if (State->FinSubmitted)
            {
                if (!State->FinOffsetKnown)
                {
                    co_return StoreFailure(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                }
                if (!co_await WaitForSendDrain())
                {
                    const auto Failure = [&]() -> Prism::Fault::Failure
                    {
                        if (SendFailure_.Failed())
                        {
                            return Prism::Fault::Failure{SendFailure_};
                        }
                        return Prism::Fault::FromNative(ToStdError(Prism::Error::BrokenPipe));
                    }();
                    co_return StoreFailure(Failure);
                }
                if (State->PeerStopSending)
                {
                    co_return StoreFailure(State->PeerShutdownFailure());
                }
                if (State->Closed && !IsAcknowledgedFinClose(*State))
                {
                    co_return StoreFailure(Prism::Fault::FromNative(ToStdError(Prism::Error::BrokenPipe)));
                }
                State->FinSenderDrained = true;
                State->LocalWriteFailure = {};
                co_return ShutdownResult{};
            }

            const auto Fin = co_await QueueFinUntilAccepted(State);
            if (!Fin)
            {
                co_return StoreFailure(Fin.error());
            }
            if (!co_await WaitForSendDrain())
            {
                const auto Failure = [&]() -> Prism::Fault::Failure
                {
                    if (SendFailure_.Failed())
                    {
                        return Prism::Fault::Failure{SendFailure_};
                    }
                    return Prism::Fault::FromNative(ToStdError(Prism::Error::BrokenPipe));
                }();
                co_return StoreFailure(Failure);
            }
            if (State->PeerStopSending)
            {
                co_return StoreFailure(State->PeerShutdownFailure());
            }
            if (State->Closed && !IsAcknowledgedFinClose(*State))
            {
                co_return StoreFailure(Prism::Fault::FromNative(ToStdError(Prism::Error::BrokenPipe)));
            }
            State->FinSenderDrained = true;
            State->LocalWriteFailure = {};
            co_return ShutdownResult{};
        }
        catch (const boost::system::system_error& Error)
        {
            co_return StoreFailure(Prism::Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (const std::system_error& Error)
        {
            co_return StoreFailure(Prism::Fault::FromNative(Error.code()));
        }
        catch (const std::bad_alloc&)
        {
            co_return StoreFailure(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        }
        catch (...)
        {
            co_return StoreFailure(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        }
    }

    auto QuicCore::TryQueueFinPacket(const std::shared_ptr<StreamState>& State)
        -> std::expected<FinPacketAttempt, Prism::Fault::Failure>
    {
        auto Reserved = OutboundReservation::TryReserve(Self(), false);
        if (!Reserved)
        {
            return FinPacketAttempt::Retry;
        }
        auto& Reservation = *Reserved;
        auto& Packet = Reservation.Packet();
        ngtcp2_path_storage PathStorage{};
        auto Local = LocalEndpoint();
        auto* Path = MakePath(PathStorage, Local, Peer_);
        ngtcp2_pkt_info PacketInfo{};
        ngtcp2_ssize Accepted = -1;
        const auto PacketLength = ngtcp2_conn_writev_stream(Conn_, Path, &PacketInfo,
            reinterpret_cast<std::uint8_t*>(Packet.Data.data()), Packet.Data.size(), &Accepted,
            NGTCP2_WRITE_STREAM_FLAG_FIN, State->Id, nullptr, 0, Now());
        if (Closed_ || !Conn_)
        {
            CloseOnExecutor();
            return std::unexpected(Prism::Fault::FromNative(ToStdError(Prism::Error::BrokenPipe)));
        }
        if (RandomFailed_)
        {
            const auto Error = ToStdError(Prism::Error::IoError);
            FailOutbound(Error);
            return std::unexpected(Prism::Fault::FromNative(Error));
        }
        if (PacketLength == NGTCP2_ERR_STREAM_DATA_BLOCKED)
        {
            RefreshPumpTimer();
            return FinPacketAttempt::FlowBlocked;
        }
        if (PacketLength < 0)
        {
            const auto NativeValue = static_cast<int>(PacketLength);
            const auto Failure = NgTcp2IoFailure(NativeValue);
            if (ngtcp2_err_is_fatal(NativeValue))
                FailOutbound(Prism::Fault::ToNative(Failure));
            return std::unexpected(Failure);
        }
        if (Accepted > 0)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        }
        if (PacketLength > 0)
        {
            const auto Queued = Reservation.Queue(static_cast<std::size_t>(PacketLength), *Path);
            if (!Queued)
            {
                RecordBoundedFailure(Queued.error());
                FailOutbound(ToStdError(Prism::Error::IoError));
                return std::unexpected(Queued.error());
            }
            if (Closed_ || !Conn_)
            {
                return std::unexpected(Prism::Fault::FromNative(ToStdError(Prism::Error::BrokenPipe)));
            }
            ngtcp2_conn_update_pkt_tx_time(Conn_, Now());
            RefreshPumpTimer();
            if (Accepted == 0)
            {
                State->FinOffset = State->SentOffset;
                State->FinOffsetKnown = true;
                State->FinSubmitted = true;
                return FinPacketAttempt::Submitted;
            }
        }
        else
        {
            ngtcp2_conn_update_pkt_tx_time(Conn_, Now());
            RefreshPumpTimer();
        }
        return FinPacketAttempt::Retry;
    }

    auto QuicCore::QueueFinUntilAccepted(std::shared_ptr<StreamState> State)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        using ShutdownResult = std::expected<void, Prism::Fault::Failure>;
        const auto FailureFor = [this](const std::error_code Fallback) -> Prism::Fault::Failure
        {
            if (SendFailure_.Failed())
                return SendFailure_;
            return Prism::Fault::FromNative(Fallback);
        };
        const auto ClosedFailure = [&](const std::error_code Fallback) -> Prism::Fault::Failure
        {
            if (State->PeerStopSending)
                return State->PeerShutdownFailure();
            return FailureFor(Fallback);
        };
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (Closed_ || !Conn_ || State->Closed || State->PeerStopSending)
            co_return std::unexpected(ClosedFailure(ToStdError(Prism::Error::BrokenPipe)));

        bool FinQueued = false;
        while (!Closed_ && Conn_)
        {
            const auto SpaceError = co_await WaitForOutboundSpace(State, Cancellation.slot());
            if (SpaceError || Closed_ || !Conn_ || State->Closed || State->PeerStopSending)
            {
                if (SpaceError && !State->PeerStopSending)
                    co_return std::unexpected(FailureFor(static_cast<std::error_code>(SpaceError)));
                co_return std::unexpected(ClosedFailure(ToStdError(Prism::Error::BrokenPipe)));
            }
            FinPacketAttempt Attempt = FinPacketAttempt::Retry;
            {
                const auto PermitError = co_await WaitForWritePermit(Cancellation.slot());
                if (PermitError)
                    co_return std::unexpected(ClosedFailure(static_cast<std::error_code>(PermitError)));
                WritePermitRelease Permit{WritePermit_};
                if (Cancellation.cancelled() != Net::cancellation_type::none)
                    co_return std::unexpected(Prism::Fault::FromNative(ToStdError(Prism::Error::Canceled)));
                if (Closed_ || !Conn_ || State->Closed || State->PeerStopSending)
                    co_return std::unexpected(ClosedFailure(ToStdError(Prism::Error::BrokenPipe)));
                if (!HasOutboundSpace())
                {
                    continue;
                }
                const auto Queued = TryQueueFinPacket(State);
                if (!Queued)
                    co_return std::unexpected(Queued.error());
                Attempt = *Queued;
            }
            if (Attempt == FinPacketAttempt::Submitted)
            {
                FinQueued = true;
                break;
            }
            if (Attempt == FinPacketAttempt::FlowBlocked)
            {
                boost::system::error_code FlowError;
                if (ngtcp2_conn_get_max_data_left2(Conn_) == 0U)
                {
                    WaiterReservation FlowWaiter{PendingFlowWaiters_};
                    co_await FlowNotify_.async_receive(Net::redirect_error(Net::use_awaitable, FlowError));
                }
                else
                {
                    WaiterReservation FlowWaiter{State->PendingFlowWaiters};
                    co_await State->FlowNotify.async_receive(
                        Net::redirect_error(Net::use_awaitable, FlowError));
                }
                if (FlowError || Closed_ || !Conn_ || State->Closed || State->PeerStopSending)
                    co_return std::unexpected(ClosedFailure(ToStdError(Prism::Error::BrokenPipe)));
                continue;
            }
            RefreshPumpTimer();
            WaiterReservation ProgressWaiter{PendingWriteProgressWaiters_};
            boost::system::error_code ProgressError;
            co_await WriteProgressNotify_.async_receive(Net::bind_cancellation_slot(
                Cancellation.slot(), Net::redirect_error(Net::use_awaitable, ProgressError)));
            if (Cancellation.cancelled() != Net::cancellation_type::none)
                co_return std::unexpected(Prism::Fault::FromNative(ToStdError(Prism::Error::Canceled)));
            if (ProgressError || Closed_ || !Conn_ || State->Closed || State->PeerStopSending)
            {
                if (State->PeerStopSending)
                    co_return std::unexpected(State->PeerShutdownFailure());
                if (State->Closed)
                    co_return std::unexpected(Prism::Fault::FromNative(ToStdError(Prism::Error::BrokenPipe)));
                if (ProgressError)
                    co_return std::unexpected(FailureFor(static_cast<std::error_code>(ProgressError)));
                break;
            }
        }
        if (Conn_)
            ngtcp2_conn_update_pkt_tx_time(Conn_, Now());
        if (!FinQueued)
        {
            if (Closed_ || !Conn_)
                co_return std::unexpected(FailureFor(ToStdError(Prism::Error::BrokenPipe)));
            co_return std::unexpected(FailureFor(ToStdError(Prism::Error::IoError)));
        }
        co_return ShutdownResult{};
    }

    auto QuicSession::CloseStream(const std::shared_ptr<StreamState>& State)
        -> void
    {
        if (!State || Closed_)
        {
            return;
        }
        State->Closed = true;
        State->LocalWriteClosed = true;
        (void)State->Notify.try_send(boost::system::error_code{});
        (void)State->FinAcknowledgedNotify.try_send(boost::system::error_code{});
        (void)WakeStreamFlowWaiter(*State);
        (void)WakeFlowWaiters();
        WakeOutboundWriter(true);
        if (State->FinSenderDrained && State->PeerFin)
        {
            State->StreamCloseFailure = {};
            return;
        }
        if (Conn_)
        {
            // 已发送或已排队 FIN 的正常半关闭绝不能发 RESET_STREAM 冲毁在途响应字节，仅对未收齐的读侧发 STOP_SENDING。
            int Result = 0;
            if (State->FinSubmitted || State->FinSenderDrained)
            {
                if (!State->PeerFin)
                {
                    Result = ngtcp2_conn_shutdown_stream_read(Conn_, 0, State->Id, 0);
                }
            }
            else
            {
                Result = ngtcp2_conn_shutdown_stream(Conn_, 0, State->Id, 0);
            }
            if (Result < 0)
            {
                if (!State->StreamCloseFailure.Failed())
                {
                    State->StreamCloseFailure = NgTcp2IoFailure(Result);
                }
                return;
            }
            State->StreamCloseFailure = {};
            QueueFlush();
        }
    }

    auto StreamState::AcknowledgeSentData(const std::uint64_t Offset, const std::uint64_t DataLength)
        -> void
    {
        if (DataLength != 0U)
        {
            if (SentBuffers.empty() || DataLength > (std::numeric_limits<std::uint64_t>::max)() - Offset)
            {
                return;
            }
            const auto AcknowledgedEnd = Offset + DataLength;
            std::size_t StartIndex = 0U;
            if (SentBuffers.front()->EndOffset <= Offset)
            {
                const auto StartIt = std::lower_bound(SentBuffers.begin(), SentBuffers.end(), Offset,
                    [](const auto& Sent, const std::uint64_t Value) { return Sent->EndOffset <= Value; });
                StartIndex = static_cast<std::size_t>(StartIt - SentBuffers.begin());
            }
            std::size_t CompletedCount = 0U;
            std::size_t FirstCompleted = 0U;
            std::size_t LastCompleted = 0U;
            for (std::size_t Index = StartIndex; Index < SentBuffers.size(); ++Index)
            {
                const auto& Sent = SentBuffers[Index];
                if (Sent->BeginOffset >= AcknowledgedEnd)
                {
                    break;
                }
                const auto RangeBegin = (std::max)(Offset, Sent->BeginOffset);
                const auto RangeEnd = (std::min)(AcknowledgedEnd, Sent->EndOffset);
                if (RangeEnd > RangeBegin)
                {
                    Sent->AcknowledgedBytes += RangeEnd - RangeBegin;
                }
                const auto SentLength = Sent->EndOffset - Sent->BeginOffset;
                if (Sent->SubmissionComplete && Sent->AcknowledgedBytes >= SentLength)
                {
                    if (CompletedCount == 0U)
                    {
                        FirstCompleted = Index;
                    }
                    LastCompleted = Index;
                    ++CompletedCount;
                }
            }
            if (CompletedCount == 0U)
            {
                return;
            }
            std::size_t Popped = 0U;
            if (FirstCompleted == 0U)
            {
                while (!SentBuffers.empty())
                {
                    const auto& Front = SentBuffers.front();
                    const auto SentLength = Front->EndOffset - Front->BeginOffset;
                    if (!Front->SubmissionComplete || Front->AcknowledgedBytes < SentLength)
                    {
                        break;
                    }
                    auto Completed = std::move(SentBuffers.front());
                    SentBuffers.pop_front();
                    RecycleSentData(std::move(Completed));
                    ++Popped;
                }
                if (Popped >= CompletedCount)
                {
                    return;
                }
            }
            std::size_t EraseBegin = 0U;
            if (FirstCompleted > Popped)
            {
                EraseBegin = FirstCompleted - Popped;
            }
            std::size_t EraseEnd = 0U;
            if (LastCompleted >= Popped)
            {
                EraseEnd = LastCompleted - Popped;
            }
            for (std::size_t Pos = EraseEnd + 1U; Pos > EraseBegin; --Pos)
            {
                const std::size_t Target = Pos - 1U;
                if (Target >= SentBuffers.size())
                {
                    continue;
                }
                const auto& Sent = SentBuffers[Target];
                const auto SentLength = Sent->EndOffset - Sent->BeginOffset;
                if (Sent->SubmissionComplete && Sent->AcknowledgedBytes >= SentLength)
                {
                    SentBuffers.erase(SentBuffers.begin() + static_cast<std::ptrdiff_t>(Target));
                }
            }
            return;
        }
        if (!FinSubmitted || !FinOffsetKnown || FinOffset != Offset)
        {
            return;
        }
        FinAcknowledged = true;
        (void)FinAcknowledgedNotify.try_send(boost::system::error_code{});
    }

    auto QuicSession::OnStreamDataAcknowledged(const std::int64_t StreamId, const std::uint64_t Offset,
        const std::uint64_t DataLength)
        -> void
    {
        const auto It = Streams_.find(StreamId);
        if (It == Streams_.end() || !It->second)
        {
            return;
        }
        WakeWriteProgressWaiters();
        It->second->AcknowledgeSentData(Offset, DataLength);
    }

    auto QuicSession::OnStreamReset(const std::int64_t StreamId, const std::uint64_t FinalSize,
        const std::uint64_t ApplicationErrorCode)
        -> void
    {
        const auto It = Streams_.find(StreamId);
        if (It == Streams_.end() || !It->second || It->second->Closed)
        {
            return;
        }
        auto& State = *It->second;
        State.PeerReset = true;
        State.PeerFinalSize = FinalSize;
        State.PeerApplicationErrorCode = ApplicationErrorCode;
        State.PeerReadFailure = std::make_error_code(std::errc::connection_reset);
        (void)State.Notify.try_send(boost::system::error_code{});
    }

    auto QuicSession::OnPeerStopSending(const std::int64_t StreamId, const std::uint64_t ApplicationErrorCode)
        -> void
    {
        const auto It = Streams_.find(StreamId);
        if (It == Streams_.end() || !It->second || It->second->Closed)
        {
            return;
        }
        auto& State = *It->second;
        State.RecordPeerStop(ApplicationErrorCode);
        (void)State.Notify.try_send(boost::system::error_code{});
        (void)State.FinAcknowledgedNotify.try_send(boost::system::error_code{});
        (void)WakeStreamFlowWaiter(*It->second);
        (void)WakeFlowWaiters();
        WakeOutboundWriter(true);
        if (!Conn_)
        {
            return;
        }
        const auto Result = ngtcp2_conn_shutdown_stream_write(Conn_, 0, StreamId, ApplicationErrorCode);
        if (Result < 0)
        {
            if (!SendFailure_.Failed())
                SendFailure_ = NgTcp2IoFailure(Result);
            State.LocalWriteFailure = SendFailure_;
            RecordBoundedFailure({Prism::Fault::Code::Blocked});
            return;
        }
        FlushPending_ = true;
    }

    auto NativeStream::WaitForWriteAcknowledgement()
        -> Net::awaitable<ShutdownResult>
    {
        const auto Provider = weak_from_this().lock();
        if (!Provider || !Activity_)
        {
            return FailedShutdown(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        auto Reservation = Activity_->BeginOperation(Provider);
        if (!Reservation)
        {
            auto TerminalObservation = Activity_->BeginTerminalObservation(Provider);
            if (!TerminalObservation)
            {
                return FailedShutdown(TerminalObservation.error());
            }
            return AcknowledgementOwned(Provider, std::move(*TerminalObservation));
        }
        return AcknowledgementOwned(Provider, std::move(*Reservation));
    }

    auto NativeStream::AcknowledgementOwned(std::shared_ptr<NativeStream> Owner,
        StreamAction::Operation ProviderReservation)
        -> Net::awaitable<ShutdownResult>
    {
        (void)ProviderReservation;
        if (!Owner || !Owner->State_)
        {
            co_return std::unexpected(Prism::Fault::FromNative(ToStdError(Prism::Error::BrokenPipe)));
        }
        const auto State = Owner->State_;
        const auto Connection = Owner->Owner_.lock();
        std::optional<QuicCore::OperationReservation> NativeReservation;
        if (Connection)
        {
            NativeReservation.emplace(Connection);
        }
        try
        {
            const auto Current = co_await Net::this_coro::executor;
            if (Current != State->Executor)
            {
                co_return co_await Net::co_spawn(State->Executor,
                    AcknowledgementOwned(std::move(Owner), std::move(ProviderReservation)),
                    Net::use_awaitable);
            }
            if (!Connection)
            {
                co_return std::unexpected(Prism::Fault::FromNative(ToStdError(Prism::Error::BrokenPipe)));
            }
            if ((!NativeReservation || !*NativeReservation) && !State->FinAcknowledged)
            {
                co_return std::unexpected(Prism::Fault::FromNative(ToStdError(Prism::Error::BrokenPipe)));
            }
            if (!State->FinSenderDrained)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            while (!State->FinAcknowledged)
            {
                if (State->PeerStopSending)
                    co_return std::unexpected(State->PeerShutdownFailure());
                if (State->LocalWriteFailure.Failed())
                    co_return std::unexpected(State->LocalWriteFailure);
                if (IsAcknowledgementTerminal(*State, *Connection))
                {
                    co_return std::unexpected(Prism::Fault::FromNative(ToStdError(Prism::Error::BrokenPipe)));
                }
                boost::system::error_code NotifyError;
                co_await State->FinAcknowledgedNotify.async_receive(
                    Net::redirect_error(Net::use_awaitable, NotifyError));
                if (NotifyError && !State->FinAcknowledged)
                {
                    co_return std::unexpected(
                        Prism::Fault::FromNative(static_cast<std::error_code>(NotifyError)));
                }
            }
            co_return ShutdownResult{};
        }
        catch (const boost::system::system_error& Error)
        {
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (const std::system_error& Error)
        {
            co_return std::unexpected(Prism::Fault::FromNative(Error.code()));
        }
        catch (...)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        }
    }
} // namespace Prism::Quic::Detail
