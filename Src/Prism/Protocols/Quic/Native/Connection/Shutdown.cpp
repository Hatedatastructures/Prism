/**
 * @file Shutdown.cpp
 * @brief 原生 QUIC 流 FIN、typed 关闭结果和首个发送错误 owner。
 */
#include <Prism/Protocols/Quic/Native/Connection/Providers.hpp>
#include <Prism/Protocols/Quic/Native/Stream/Detail/Admission.hpp>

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
        [[nodiscard]] auto FailedShutdown(Prism::Fault::Failure Failure)
            -> Net::awaitable<StreamProvider::ShutdownResult>
        {
            co_return std::unexpected(std::move(Failure));
        }

        /** @brief 本地 FIN 已确认且对端未 reset/stop时，自然 stream close 是成功半关闭。 */
        [[nodiscard]] auto IsAcknowledgedFinClose(const StreamState& State) noexcept -> bool
        {
            return State.Closed && State.FinSubmitted && State.FinOffsetKnown && State.FinAcknowledged &&
                !State.PeerReset && !State.PeerStopSending && !State.StreamCloseFailure.Failed() &&
                !State.LocalWriteFailure.Failed();
        }

        /** @brief 确认未到达时，检查 stream 或连接是否已进入终态。 */
        [[nodiscard]] auto IsAcknowledgementTerminal(const StreamState& State,
            const NativeConnection& Connection) noexcept -> bool
        {
            return State.Closed || State.NativeTerminal.load(std::memory_order_acquire) ||
                Connection.Health().Closed;
        }
    } // namespace

    [[nodiscard]] inline auto PeerStreamFailure(const StreamState& State) -> Prism::Fault::Failure
    {
        return Prism::Fault::FromNative(State.PeerWriteFailure
                ? State.PeerWriteFailure
                : std::make_error_code(std::errc::connection_reset));
    }

    auto NativeConnection::ForwardStreamShutdown(std::shared_ptr<NativeConnection> Owner,
        std::shared_ptr<StreamState> State) -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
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

    auto NativeConnection::ShutdownStreamWrite(std::shared_ptr<StreamState> State)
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
            co_return std::unexpected(PeerStreamFailure(*State));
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
            State->LocalWriteFailure = SendFailure_.Failed()
                ? SendFailure_
                : Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
        }
        catch (const std::system_error& Error)
        {
            State->LocalWriteFailure =
                SendFailure_.Failed() ? SendFailure_ : Prism::Fault::FromNative(Error.code());
        }
        catch (const std::bad_alloc&)
        {
            State->LocalWriteFailure = SendFailure_.Failed()
                ? SendFailure_
                : Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable};
        }
        catch (...)
        {
            State->LocalWriteFailure =
                SendFailure_.Failed() ? SendFailure_ : Prism::Fault::Failure{Prism::Fault::Code::IoError};
        }
        co_return std::unexpected(State->LocalWriteFailure);
    }

    auto NativeConnection::QueueStreamFin(std::shared_ptr<StreamState> State)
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
                    const auto Failure = SendFailure_.Failed()
                        ? SendFailure_
                        : Prism::Fault::FromNative(ToStdError(Prism::Error::BrokenPipe));
                    co_return StoreFailure(Failure);
                }
                if (State->PeerStopSending)
                {
                    co_return StoreFailure(PeerStreamFailure(*State));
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
                const auto Failure = SendFailure_.Failed()
                    ? SendFailure_
                    : Prism::Fault::FromNative(ToStdError(Prism::Error::BrokenPipe));
                co_return StoreFailure(Failure);
            }
            if (State->PeerStopSending)
            {
                co_return StoreFailure(PeerStreamFailure(*State));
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

    auto NativeConnection::TryQueueFinPacket(const std::shared_ptr<StreamState>& State)
        -> std::expected<FinPacketAttempt, Prism::Fault::Failure>
    {
        OutboundReservation Reservation{*this, false};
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

    auto NativeConnection::QueueFinUntilAccepted(std::shared_ptr<StreamState> State)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        using ShutdownResult = std::expected<void, Prism::Fault::Failure>;
        const auto FailureFor = [this](const std::error_code Fallback) -> Prism::Fault::Failure
        { return SendFailure_.Failed() ? SendFailure_ : Prism::Fault::FromNative(Fallback); };
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (Closed_ || !Conn_ || State->Closed || State->PeerStopSending)
        {
            if (State->PeerStopSending)
                co_return std::unexpected(PeerStreamFailure(*State));
            co_return std::unexpected(FailureFor(ToStdError(Prism::Error::BrokenPipe)));
        }

        Net::steady_timer RetryTimer(Executor_);
        std::size_t RetryCount = 0;
        bool FinQueued = false;
        while (RetryCount < 1000 && !Closed_ && Conn_)
        {
            const auto SpaceError = co_await WaitForOutboundSpace(State, Cancellation.slot());
            if (SpaceError || Closed_ || !Conn_ || State->Closed || State->PeerStopSending)
            {
                if (State->PeerStopSending)
                    co_return std::unexpected(PeerStreamFailure(*State));
                co_return std::unexpected(FailureFor(SpaceError ? static_cast<std::error_code>(SpaceError)
                                                                : ToStdError(Prism::Error::BrokenPipe)));
            }
            FinPacketAttempt Attempt = FinPacketAttempt::Retry;
            {
                const auto PermitError = co_await WaitForWritePermit(Cancellation.slot());
                if (PermitError)
                {
                    if (State->PeerStopSending)
                        co_return std::unexpected(PeerStreamFailure(*State));
                    co_return std::unexpected(FailureFor(static_cast<std::error_code>(PermitError)));
                }
                WritePermitRelease Permit{WritePermit_};
                if (Cancellation.cancelled() != Net::cancellation_type::none)
                {
                    co_return std::unexpected(Prism::Fault::FromNative(ToStdError(Prism::Error::Canceled)));
                }
                if (Closed_ || !Conn_ || State->Closed || State->PeerStopSending)
                {
                    if (State->PeerStopSending)
                        co_return std::unexpected(PeerStreamFailure(*State));
                    co_return std::unexpected(FailureFor(ToStdError(Prism::Error::BrokenPipe)));
                }
                const auto Queued = TryQueueFinPacket(State);
                if (!Queued)
                {
                    co_return std::unexpected(Queued.error());
                }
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
                {
                    if (State->PeerStopSending)
                        co_return std::unexpected(PeerStreamFailure(*State));
                    co_return std::unexpected(FailureFor(ToStdError(Prism::Error::BrokenPipe)));
                }
                continue;
            }

            RetryTimer.expires_after(std::chrono::milliseconds(1));
            boost::system::error_code TimerError;
            co_await RetryTimer.async_wait(Net::redirect_error(Net::use_awaitable, TimerError));
            if (TimerError || Closed_ || !Conn_ || State->Closed || State->PeerStopSending)
            {
                if (State->PeerStopSending)
                    co_return std::unexpected(PeerStreamFailure(*State));
                if (State->Closed)
                    co_return std::unexpected(Prism::Fault::FromNative(ToStdError(Prism::Error::BrokenPipe)));
                if (TimerError)
                    co_return std::unexpected(FailureFor(static_cast<std::error_code>(TimerError)));
                break;
            }
            ++RetryCount;
        }

        if (Conn_)
        {
            ngtcp2_conn_update_pkt_tx_time(Conn_, Now());
        }
        if (!FinQueued)
        {
            co_return std::unexpected(
                FailureFor(ToStdError(Closed_ || !Conn_ ? Prism::Error::BrokenPipe : Prism::Error::IoError)));
        }
        co_return ShutdownResult{};
    }

    auto NativeConnection::CloseStream(const std::shared_ptr<StreamState>& State) -> void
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
        WakeOutboundWriter();
        if (State->FinSenderDrained && State->PeerFin)
        {
            State->StreamCloseFailure = {};
            return;
        }
        if (Conn_)
        {
            const auto Result = ngtcp2_conn_shutdown_stream(Conn_, 0, State->Id, 0);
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

    auto NativeConnection::OnStreamDataAcknowledged(const std::int64_t StreamId, const std::uint64_t Offset,
        const std::uint64_t DataLength) -> void
    {
        const auto It = Streams_.find(StreamId);
        if (It == Streams_.end() || !It->second)
        {
            return;
        }
        WakeWriteProgressWaiters();
        const auto State = It->second;
        if (DataLength != 0)
        {
            if (DataLength > (std::numeric_limits<std::uint64_t>::max)() - Offset)
            {
                return;
            }
            const auto AcknowledgedEnd = Offset + DataLength;
            for (const auto& Sent : State->SentBuffers)
            {
                const auto RangeBegin = (std::max)(Offset, Sent->BeginOffset);
                const auto RangeEnd = (std::min)(AcknowledgedEnd, Sent->EndOffset);
                if (RangeEnd > RangeBegin)
                {
                    Sent->AcknowledgedBytes += RangeEnd - RangeBegin;
                }
            }
            std::erase_if(State->SentBuffers,
                [](const auto& Sent)
                {
                    const auto SentLength = Sent->EndOffset - Sent->BeginOffset;
                    return Sent->SubmissionComplete && Sent->AcknowledgedBytes >= SentLength;
                });
            return;
        }
        if (!State->FinSubmitted || !State->FinOffsetKnown || State->FinOffset != Offset)
        {
            return;
        }
        State->FinAcknowledged = true;
        (void)State->FinAcknowledgedNotify.try_send(boost::system::error_code{});
    }

    auto NativeConnection::OnStreamReset(const std::int64_t StreamId, const std::uint64_t FinalSize,
        const std::uint64_t ApplicationErrorCode) -> void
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

    auto NativeConnection::OnPeerStopSending(const std::int64_t StreamId,
        const std::uint64_t ApplicationErrorCode) -> void
    {
        const auto It = Streams_.find(StreamId);
        if (It == Streams_.end() || !It->second || It->second->Closed)
        {
            return;
        }
        auto& State = *It->second;
        State.PeerStopSending = true;
        State.PeerApplicationErrorCode = ApplicationErrorCode;
        State.PeerWriteFailure = std::make_error_code(std::errc::broken_pipe);
        State.LocalWriteClosed = true;
        State.LocalWriteFailure = Prism::Fault::FromNative(State.PeerWriteFailure);
        (void)State.Notify.try_send(boost::system::error_code{});
        (void)State.FinAcknowledgedNotify.try_send(boost::system::error_code{});
        (void)WakeStreamFlowWaiter(*It->second);
        (void)WakeFlowWaiters();
        WakeOutboundWriter();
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
            BoundedFailureAtomic_.store(true, std::memory_order_release);
            return;
        }
        FlushPending_ = true;
    }

    auto NativeStream::WaitForWriteAcknowledgement() -> Net::awaitable<ShutdownResult>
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
        NativeStreamActivity::Operation ProviderReservation) -> Net::awaitable<ShutdownResult>
    {
        (void)ProviderReservation;
        if (!Owner || !Owner->State_)
        {
            co_return std::unexpected(Prism::Fault::FromNative(ToStdError(Prism::Error::BrokenPipe)));
        }
        const auto State = Owner->State_;
        const auto Connection = Owner->Owner_.lock();
        std::optional<NativeConnection::OperationReservation> NativeReservation;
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
                    co_return std::unexpected(PeerStreamFailure(*State));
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
