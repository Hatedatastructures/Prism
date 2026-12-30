/**
 * @file Stream.cpp
 * @brief 原生 QUIC 流的写入、接收与关闭。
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
#include <exception>
#include <expected>
#include <memory>
#include <new>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Quic::Detail
{
    constexpr std::size_t InitialReceiveBatchBytes = 4U * 1024U;
    constexpr std::size_t ReceiveBatchBytes = 64U * 1024U;

    /**
     * @brief 判断是否需要新建接收批次。
     * @param State 借用的流接收状态。
     * @param PacketBytes 待追加字节数。
     * @return 队列为空、当前批次已满或待追加字节超过剩余容量时返回 true。
     */
    [[nodiscard]] static auto ShouldStartReceiveBatch(const StreamState& State, const std::size_t PacketBytes)
        -> bool
    {
        if (State.Received.empty())
            return true;
        const auto CurrentBytes = State.Received.back().size();
        return CurrentBytes >= ReceiveBatchBytes || PacketBytes > ReceiveBatchBytes - CurrentBytes;
    }

    /**
     * @brief 获取流关闭时的写入失败原因。
     * @param State 借用的流状态。
     * @return 对端写入错误存在时返回该错误，否则返回 BrokenPipe。
     */
    [[nodiscard]] static auto StreamClosedWriteFailure(const StreamState& State)
        -> std::error_code
    {
        if (State.PeerWriteFailure)
            return State.PeerWriteFailure;
        return ToStdError(Prism::Error::BrokenPipe);
    }

    /**
     * @brief 判断连接或流的发送信用是否耗尽。
     * @param Connection 同步借用的有效 ngtcp2 连接。
     * @param StreamId 待检查的流标识。
     * @return 连接或流的可发送额度为零时返回 true。
     */
    [[nodiscard]] static auto HasExhaustedStreamFlowCredit(ngtcp2_conn* Connection,
        const std::int64_t StreamId) noexcept
        -> bool
    {
        return ngtcp2_conn_get_max_data_left2(Connection) == 0U ||
            ngtcp2_conn_get_max_stream_data_left2(Connection, StreamId) == 0U;
    }

    /** @brief 写预约退栈时保留未确认字节，仅在 ACK 或真实流关闭后释放。 */
    class StreamDataSubmission final
    {
    public:
        StreamDataSubmission(std::shared_ptr<StreamState> StateValue,
            std::shared_ptr<SentStreamData> DataValue)
            : State_(std::move(StateValue)), Data_(std::move(DataValue))
        {
        }

        StreamDataSubmission(const StreamDataSubmission&) = delete;

        auto operator=(const StreamDataSubmission&) -> StreamDataSubmission& = delete;

        ~StreamDataSubmission() noexcept
        {
            Data_->SubmissionComplete = true;
            if (Data_->AcknowledgedBytes >= Data_->EndOffset - Data_->BeginOffset)
            {
                if (!State_->SentBuffers.empty() && State_->SentBuffers.front() == Data_)
                {
                    State_->SentBuffers.pop_front();
                }
                else
                {
                    std::erase(State_->SentBuffers, Data_);
                }
                State_->RecycleSentData(std::move(Data_));
            }
            while (!State_->SentBuffers.empty())
            {
                const auto& Front = State_->SentBuffers.front();
                const auto SentLength = Front->EndOffset - Front->BeginOffset;
                if (!Front->SubmissionComplete || Front->AcknowledgedBytes < SentLength)
                {
                    break;
                }
                auto Completed = std::move(State_->SentBuffers.front());
                State_->SentBuffers.pop_front();
                State_->RecycleSentData(std::move(Completed));
            }
        }

    private:
        std::shared_ptr<StreamState> State_;
        std::shared_ptr<SentStreamData> Data_;
    };

    /** @brief 将单次 stream 提交拆成有界重试循环和可独立审查的等待/构建步骤。 */
    struct StreamWriteOperation final
    {
    public:
        static auto Run(QuicSession& Owner, std::shared_ptr<StreamState> State,
            std::shared_ptr<SentStreamData> Data)
            -> Net::awaitable<StreamWriteResult>;

    private:
        /** @brief 保存流写入所用的连接引用、流状态和发送数据。 */
        struct Context final
        {
            QuicSession& Owner;
            std::shared_ptr<StreamState> State;
            std::shared_ptr<SentStreamData> Data;
        };

        /** @brief 记录单次流写入的进度、阻塞条件和错误。 */
        struct Attempt final
        {
            std::size_t Accepted{0};
            bool WriteMore{false};
            bool QueuedPacket{false};
            bool CreditBlocked{false};
            bool RetryAfterDelay{false};
            std::error_code Error;
        };

        [[nodiscard]] static auto WaitForAdmission(Context& Write, Net::cancellation_state Cancellation)
            -> Net::awaitable<std::error_code>;

        [[nodiscard]] static auto WaitForCredit(Context& Write, Net::cancellation_state Cancellation)
            -> Net::awaitable<std::error_code>;

        [[nodiscard]] static auto WaitForRetry(Context& Write, Net::cancellation_state Cancellation)
            -> Net::awaitable<std::error_code>;

        /** @brief 记录单包写入循环中的共享推进状态。 */
        struct BurstState final
        {
            ngtcp2_path* Path{nullptr};
            ngtcp2_tstamp Timestamp{0};
            std::size_t Offset{0};
            std::size_t PacketsQueued{0};
        };

        [[nodiscard]] static auto RecordAcceptedBytes(Context& Write, BurstState& State,
            const ngtcp2_ssize Accepted) noexcept
            -> std::optional<std::size_t>
        {
            if (Accepted <= 0 || static_cast<std::size_t>(Accepted) > Write.Data->Bytes.size() - State.Offset)
            {
                return std::nullopt;
            }
            const auto Count = static_cast<std::size_t>(Accepted);
            State.Offset += Count;
            Write.State->SentOffset += static_cast<std::uint64_t>(Count);
            Write.Data->EndOffset = Write.State->SentOffset;
            return Count;
        }

        [[nodiscard]] static auto TryWritePacket(Context& Write, BurstState& State, Attempt& Result)
            -> bool;

        [[nodiscard]] static auto TryWrite(Context& Write, Net::cancellation_state Cancellation,
            std::size_t Offset)
            -> Attempt;

        [[nodiscard]] static auto TryAcquireAdmissionSync(Context& Write,
            Net::cancellation_state Cancellation) noexcept
            -> std::optional<std::error_code>;

        [[nodiscard]] static auto Finish(Context& Write, StreamWriteResult Result)
            -> StreamWriteResult;
    };

    auto QuicSession::WriteStream(const std::int64_t StreamId, std::vector<std::byte> Data,
        std::error_code& ErrorCode)
        -> Net::awaitable<std::size_t>
    {
        const auto Self = shared_from_this();
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        OperationReservation Activity{Self};
        if (!Activity)
        {
            ErrorCode = ToStdError(Prism::Error::BrokenPipe);
            co_return 0;
        }
        const auto Current = co_await Net::this_coro::executor;
        if (Current != Executor_)
        {
            if (Cancellation.cancelled() != Net::cancellation_type::none)
            {
                ErrorCode = ToStdError(Prism::Error::Canceled);
                co_return 0;
            }
            try
            {
                co_return co_await Net::co_spawn(Executor_,
                    Self->WriteStream(StreamId, std::move(Data), ErrorCode), Net::use_awaitable);
            }
            catch (const boost::system::system_error& Error)
            {
                if (Cancellation.cancelled() != Net::cancellation_type::none)
                {
                    ErrorCode = ToStdError(Prism::Error::Canceled);
                }
                else
                {
                    ErrorCode = static_cast<std::error_code>(Error.code());
                }
            }
            catch (const std::system_error& Error)
            {
                if (Cancellation.cancelled() != Net::cancellation_type::none)
                {
                    ErrorCode = ToStdError(Prism::Error::Canceled);
                }
                else
                {
                    ErrorCode = std::error_code{Error.code()};
                }
            }
            catch (const std::bad_alloc&)
            {
                ErrorCode = std::make_error_code(std::errc::not_enough_memory);
            }
            catch (...)
            {
                ErrorCode = ToStdError(Prism::Error::IoError);
            }
            co_return 0;
        }
        ErrorCode.clear();
        const auto StreamIterator = Streams_.find(StreamId);
        if (StreamIterator == Streams_.end() || !StreamIterator->second)
        {
            ErrorCode = ToStdError(Prism::Error::BrokenPipe);
            co_return 0;
        }
        const auto State = StreamIterator->second;
        if (State->PeerStopSending)
        {
            ErrorCode = State->PeerWriteFailure;
            co_return 0;
        }
        if (Closed_ || !Conn_ || Data.empty())
        {
            if (Data.empty() && !Closed_ && Conn_)
            {
                co_return 0;
            }
            ErrorCode = ToStdError(Prism::Error::BrokenPipe);
            co_return 0;
        }

        if (Cancellation.cancelled() != Net::cancellation_type::none)
        {
            ErrorCode = ToStdError(Prism::Error::Canceled);
            co_return 0;
        }
        auto Retained = std::make_shared<SentStreamData>();
        Retained->Bytes = std::move(Data);
        const auto Result = co_await StreamWriteOperation::Run(*this, State, std::move(Retained));
        ErrorCode = Result.Error;
        co_return Result.Bytes;
    }

    auto QuicSession::WriteStreamOnExecutor(std::shared_ptr<StreamState> State,
        std::shared_ptr<SentStreamData> Data)
        -> Net::awaitable<StreamWriteResult>
    {
        return StreamWriteOperation::Run(*this, std::move(State), std::move(Data));
    }

    /**
     * @brief 将已有发送缓冲登记到流状态，供确认或流关闭前保留。
     * @param State 共享持有的流状态。
     * @param Retained 准备好的拥有型发送缓冲。
     * @return 已登记的发送缓冲共享句柄。
     */
    [[nodiscard]] static auto RegisterStreamData(const std::shared_ptr<StreamState>& State,
        std::shared_ptr<SentStreamData> Retained)
        -> std::shared_ptr<SentStreamData>
    {
        Retained->BeginOffset = State->SentOffset;
        Retained->EndOffset = State->SentOffset;
        State->SentBuffers.push_back(Retained);
        return Retained;
    }

    auto StreamWriteOperation::WaitForAdmission(Context& Write, const Net::cancellation_state Cancellation)
        -> Net::awaitable<std::error_code>
    {
        const auto SpaceError = co_await Write.Owner.WaitForOutboundSpace(Write.State, Cancellation.slot());
        if (SpaceError || Write.Owner.Closed_ || !Write.Owner.Conn_ || Write.State->Closed ||
            Write.State->PeerStopSending)
        {
            if (Cancellation.cancelled() != Net::cancellation_type::none)
                co_return ToStdError(Prism::Error::Canceled);
            if (Write.Owner.Closed_ || !Write.Owner.Conn_ || Write.State->Closed ||
                Write.State->PeerStopSending)
                co_return StreamClosedWriteFailure(*Write.State);
            co_return static_cast<std::error_code>(SpaceError);
        }
        const auto PermitError = co_await Write.Owner.WaitForWritePermit(Cancellation.slot());
        if (!PermitError)
            co_return std::error_code{};
        if (Cancellation.cancelled() != Net::cancellation_type::none)
            co_return ToStdError(Prism::Error::Canceled);
        if (Write.Owner.Closed_ || !Write.Owner.Conn_ || Write.State->Closed || Write.State->PeerStopSending)
            co_return StreamClosedWriteFailure(*Write.State);
        co_return static_cast<std::error_code>(PermitError);
    }

    auto StreamWriteOperation::WaitForCredit(Context& Write, const Net::cancellation_state Cancellation)
        -> Net::awaitable<std::error_code>
    {
        boost::system::error_code FlowError;
        if (ngtcp2_conn_get_max_data_left2(Write.Owner.Conn_) == 0U)
        {
            QuicCore::WaiterReservation FlowWaiter{Write.Owner.PendingFlowWaiters_};
            co_await Write.Owner.FlowNotify_.async_receive(Net::bind_cancellation_slot(Cancellation.slot(),
                Net::redirect_error(Net::use_awaitable, FlowError)));
        }
        else
        {
            QuicCore::WaiterReservation FlowWaiter{Write.State->PendingFlowWaiters};
            co_await Write.State->FlowNotify.async_receive(Net::bind_cancellation_slot(Cancellation.slot(),
                Net::redirect_error(Net::use_awaitable, FlowError)));
        }
        if (Cancellation.cancelled() != Net::cancellation_type::none ||
            FlowError == Net::error::operation_aborted)
            co_return ToStdError(Prism::Error::Canceled);
        if (FlowError || Write.Owner.Closed_ || !Write.Owner.Conn_ || Write.State->Closed ||
            Write.State->PeerStopSending)
            co_return StreamClosedWriteFailure(*Write.State);
        co_return std::error_code{};
    }

    auto StreamWriteOperation::WaitForRetry(Context& Write, const Net::cancellation_state Cancellation)
        -> Net::awaitable<std::error_code>
    {
        QuicCore::WaiterReservation ProgressWaiter{Write.Owner.PendingWriteProgressWaiters_};
        boost::system::error_code ProgressError;
        co_await Write.Owner.WriteProgressNotify_.async_receive(Net::bind_cancellation_slot(
            Cancellation.slot(), Net::redirect_error(Net::use_awaitable, ProgressError)));
        if (Cancellation.cancelled() != Net::cancellation_type::none)
            co_return ToStdError(Prism::Error::Canceled);
        if (Write.Owner.Closed_ || !Write.Owner.Conn_ || Write.State->Closed || Write.State->PeerStopSending)
            co_return StreamClosedWriteFailure(*Write.State);
        co_return static_cast<std::error_code>(ProgressError);
    }

    auto StreamWriteOperation::TryWritePacket(Context& Write, BurstState& State, Attempt& Result)
        -> bool
    {
        if (Write.Owner.Closed_ || !Write.Owner.Conn_ || Write.State->Closed ||
            Write.State->PeerStopSending || Write.State->LocalWriteClosed)
        {
            if (Result.Accepted == 0U && !Result.QueuedPacket)
            {
                Result.Error = StreamClosedWriteFailure(*Write.State);
            }
            return false;
        }
        auto Reserved = QuicCore::OutboundReservation::TryReserve(Write.Owner, false);
        if (!Reserved)
        {
            if (Result.Accepted == 0U && !Result.QueuedPacket)
            {
                Result.RetryAfterDelay = true;
            }
            return false;
        }
        auto& Reservation = *Reserved;
        auto& Packet = Reservation.Packet();
        ngtcp2_pkt_info PacketInfo{};
        ngtcp2_ssize Accepted = -1;
        ngtcp2_vec Vector{reinterpret_cast<std::uint8_t*>(Write.Data->Bytes.data() + State.Offset),
            Write.Data->Bytes.size() - State.Offset};
        const auto PacketLength = ngtcp2_conn_writev_stream(Write.Owner.Conn_, State.Path, &PacketInfo,
            reinterpret_cast<std::uint8_t*>(Packet.Data.data()), Packet.Data.size(), &Accepted,
            NGTCP2_STREAM_DATA_FLAG_NONE, Write.State->Id, &Vector, 1, State.Timestamp);
        if (Write.Owner.Closed_ || !Write.Owner.Conn_)
        {
            Write.Owner.CloseOnExecutor();
            if (Result.Accepted == 0U && !Result.QueuedPacket)
            {
                Result.Error = StreamClosedWriteFailure(*Write.State);
            }
            return false;
        }
        if (Write.Owner.RandomFailed_)
        {
            Result.Error = ToStdError(Prism::Error::IoError);
            Write.Owner.FailOutbound(Result.Error);
            return false;
        }
        if (PacketLength == NGTCP2_ERR_WRITE_MORE)
        {
            const auto Recorded = RecordAcceptedBytes(Write, State, Accepted);
            if (!Recorded)
            {
                Result.Error = ToStdError(Prism::Error::IoError);
                return false;
            }
            Result.Accepted += *Recorded;
            Result.WriteMore = true;
            return false;
        }
        if (PacketLength == NGTCP2_ERR_STREAM_DATA_BLOCKED)
        {
            if (Result.Accepted == 0U && !Result.QueuedPacket)
            {
                Result.CreditBlocked = true;
            }
            return false;
        }
        if (PacketLength < 0)
        {
            Result.Error =
                std::error_code{static_cast<int>(PacketLength), Prism::Quic::Detail::NgTcp2ErrorCategory()};
            if (ngtcp2_err_is_fatal(static_cast<int>(PacketLength)))
            {
                Write.Owner.FailOutbound(Result.Error);
            }
            return false;
        }
        if (Accepted > 0)
        {
            const auto Recorded = RecordAcceptedBytes(Write, State, Accepted);
            if (!Recorded)
            {
                Result.Error = ToStdError(Prism::Error::IoError);
                return false;
            }
            Result.Accepted += *Recorded;
        }
        if (PacketLength > 0)
        {
            if (const auto Queued = Reservation.Queue(static_cast<std::size_t>(PacketLength), *State.Path);
                !Queued)
            {
                Write.Owner.RecordBoundedFailure(Queued.error());
                Result.Error = ToStdError(Prism::Error::IoError);
                Write.Owner.FailOutbound(Result.Error);
                return false;
            }
            Result.QueuedPacket = true;
            ++State.PacketsQueued;
            if (Write.Owner.Closed_ || !Write.Owner.Conn_)
            {
                if (Result.Accepted == 0U)
                {
                    Result.Error = StreamClosedWriteFailure(*Write.State);
                }
                return false;
            }
        }
        if (PacketLength == 0 || Accepted <= 0)
        {
            if (Result.Accepted == 0U && !Result.QueuedPacket)
            {
                const bool NoStreamProgress = Accepted <= 0;
                Result.CreditBlocked =
                    NoStreamProgress && HasExhaustedStreamFlowCredit(Write.Owner.Conn_, Write.State->Id);
                Result.RetryAfterDelay = !Result.CreditBlocked;
            }
            return false;
        }
        return true;
    }

    auto StreamWriteOperation::TryWrite(Context& Write, const Net::cancellation_state Cancellation,
        const std::size_t Offset)
        -> Attempt
    {
        Attempt Result;
        QuicCore::WritePermitRelease Permit{Write.Owner.WritePermit_};
        if (Cancellation.cancelled() != Net::cancellation_type::none)
        {
            Result.Error = ToStdError(Prism::Error::Canceled);
            return Result;
        }
        if (Write.Owner.Closed_ || !Write.Owner.Conn_ || Write.State->Closed ||
            Write.State->PeerStopSending || Write.State->LocalWriteClosed)
        {
            Result.Error = StreamClosedWriteFailure(*Write.State);
            return Result;
        }
        constexpr std::size_t MaxPacketsPerBurst = 64U;
        ngtcp2_path_storage PathStorage{};
        const auto Local = Write.Owner.LocalEndpoint();
        BurstState State{MakePath(PathStorage, Local, Write.Owner.Peer_), Now(), Offset, 0U};
        while (State.Offset < Write.Data->Bytes.size() && State.PacketsQueued < MaxPacketsPerBurst &&
            Write.Owner.OutboundDataPackets_ < QuicLimits::MaxOutboundDataPackets)
        {
            if (!TryWritePacket(Write, State, Result))
            {
                break;
            }
        }
        if (State.PacketsQueued != 0U && Write.Owner.Conn_)
        {
            ngtcp2_conn_update_pkt_tx_time(Write.Owner.Conn_, State.Timestamp);
        }
        return Result;
    }

    auto StreamWriteOperation::TryAcquireAdmissionSync(Context& Write,
        const Net::cancellation_state Cancellation) noexcept
        -> std::optional<std::error_code>
    {
        if (Cancellation.cancelled() != Net::cancellation_type::none)
            return ToStdError(Prism::Error::Canceled);
        if (Write.Owner.Closed_ || !Write.Owner.Conn_ || Write.State->Closed || Write.State->PeerStopSending)
            return StreamClosedWriteFailure(*Write.State);
        if (Write.Owner.NativeCallbackDepth_ != 0U || !Write.Owner.HasOutboundSpace())
            return std::nullopt;
        boost::system::error_code PermitError;
        const bool Acquired = Write.Owner.WritePermit_.try_receive(
            [&PermitError](const boost::system::error_code Value) { PermitError = Value; });
        if (!Acquired)
            return std::nullopt;
        if (!PermitError)
            return std::error_code{};
        return static_cast<std::error_code>(PermitError);
    }

    auto StreamWriteOperation::Finish(Context& Write, const StreamWriteResult Result)
        -> StreamWriteResult
    {
        if (Write.Owner.Conn_)
        {
            ngtcp2_conn_update_pkt_tx_time(Write.Owner.Conn_, Now());
            Write.Owner.RefreshPumpTimer();
        }
        // 已提交的数据由连接保留至确认或流关闭；后续 UDP 发送由连接级循环推进。
        // 发送失败通过连接关闭、后续写入或最终排空交付。
        return Result;
    }

    auto StreamWriteOperation::Run(QuicSession& Owner, std::shared_ptr<StreamState> State,
        std::shared_ptr<SentStreamData> Data)
        -> Net::awaitable<StreamWriteResult>
    {
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        Context Write{Owner, State, RegisterStreamData(State, std::move(Data))};
        StreamDataSubmission Submission{Write.State, Write.Data};
        std::size_t Offset = 0;
        std::error_code ErrorCode;
        while (Offset < Write.Data->Bytes.size() && !Owner.Closed_ && Owner.Conn_ && !Write.State->Closed &&
            !Write.State->PeerStopSending)
        {
            if (const auto Immediate = TryAcquireAdmissionSync(Write, Cancellation))
                ErrorCode = *Immediate;
            else
                ErrorCode = co_await WaitForAdmission(Write, Cancellation);
            if (ErrorCode)
                break;
            const auto AttemptResult = TryWrite(Write, Cancellation, Offset);
            if (AttemptResult.WriteMore)
            {
                Offset += AttemptResult.Accepted;
                continue;
            }
            if (AttemptResult.Error)
            {
                ErrorCode = AttemptResult.Error;
                break;
            }
            Owner.RefreshPumpTimer();
            Offset += AttemptResult.Accepted;
            if (AttemptResult.CreditBlocked)
            {
                ErrorCode = co_await WaitForCredit(Write, Cancellation);
                if (ErrorCode)
                    break;
                continue;
            }
            if (AttemptResult.RetryAfterDelay)
            {
                ErrorCode = co_await WaitForRetry(Write, Cancellation);
                if (ErrorCode)
                    break;
            }
        }
        co_return Finish(Write, StreamWriteResult{Offset, ErrorCode});
    }

    auto QuicCore::ScheduleReadFlush() noexcept
        -> void
    {
        if (Closed_ || ReadFlushPosted_)
            return;
        ReadFlushPosted_ = true;
        try
        {
            Net::post(Executor_,
                [Weak = WeakOwner()]()
                {
                    if (const auto Owner = Weak.lock())
                    {
                        Owner->ReadFlushPosted_ = false;
                        if (!Owner->Closed_)
                            Owner->QueueFlush();
                    }
                });
        }
        catch (...)
        {
            ReadFlushPosted_ = false;
        }
    }

    auto QuicSession::OnStreamReadConsumed(const std::int64_t StreamId, const std::size_t Bytes)
        -> void
    {
        if (Closed_ || !Conn_ || Bytes == 0)
        {
            return;
        }
        const auto Stream = Streams_.find(StreamId);
        if (Stream != Streams_.end() && Stream->second && !Stream->second->Closed &&
            ngtcp2_conn_extend_max_stream_offset(Conn_, StreamId, Bytes) != 0)
        {
            CloseOnExecutor();
            return;
        }
        ngtcp2_conn_extend_max_offset(Conn_, Bytes);
        ScheduleReadFlush();
    }

    auto QuicCore::OnTerminalStreamReadConsumed(const std::size_t Bytes)
        -> void
    {
        if (Closed_ || !Conn_ || Bytes == 0)
        {
            return;
        }
        ngtcp2_conn_extend_max_offset(Conn_, Bytes);
        ScheduleReadFlush();
    }

    auto QuicCore::MakeStream(const std::int64_t StreamId, const bool Incoming, const bool Unidirectional)
        -> std::expected<SharedStreamProvider, Prism::Fault::Failure>
    {
        auto State = std::make_shared<StreamState>(Executor_, StreamId);
        State->PeerInitiated = Incoming;
        State->Unidirectional = Unidirectional;
        State->Owner = WeakOwner();
        std::shared_ptr<NativeStream> Provider;
        auto ShouldCreateProvider = !Incoming;
        if (!ShouldCreateProvider)
        {
            if (Unidirectional)
            {
                ShouldCreateProvider = static_cast<bool>(OnUnidirectional_);
            }
            else
            {
                ShouldCreateProvider = static_cast<bool>(OnStream_);
            }
        }
        if (ShouldCreateProvider)
        {
            Provider = std::make_shared<NativeStream>(WeakOwner(), State);
        }
        Streams_[StreamId] = State;
        if (Incoming && Unidirectional)
        {
            if (OnUnidirectional_)
            {
                const auto Accepted = OnUnidirectional_(Provider);
                if (!Accepted)
                    return std::unexpected(Accepted.error());
            }
            else
            {
                if (IncomingUnidirectionalStreams_.size() >= QuicLimits::MaxPendingIncomingStreams)
                {
                    Streams_.erase(StreamId);
                    return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
                }
                State->PendingAccept = true;
                IncomingUnidirectionalStreams_.push_back(State);
                (void)IncomingUnidirectionalNotify_.try_send(boost::system::error_code{});
            }
        }
        else if (Incoming)
        {
            if (OnStream_)
            {
                const auto Accepted = OnStream_(Provider);
                if (!Accepted)
                    return std::unexpected(Accepted.error());
            }
            else
            {
                if (IncomingStreams_.size() >= QuicLimits::MaxPendingIncomingStreams)
                {
                    Streams_.erase(StreamId);
                    return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
                }
                State->PendingAccept = true;
                IncomingStreams_.push_back(State);
                (void)IncomingNotify_.try_send(boost::system::error_code{});
            }
        }
        return Provider;
    }

    auto QuicCore::OnStreamOpen(const std::int64_t StreamId)
        -> int
    {
        if (Streams_.contains(StreamId))
        {
            return 0;
        }
        const bool Unidirectional = (StreamId & 2) != 0;
        bool PeerInitiated = false;
        if (Role_ == EndpointRole::Server)
        {
            PeerInitiated = (StreamId & 1) == 0;
        }
        else
        {
            PeerInitiated = (StreamId & 1) == 1;
        }
        try
        {
            const auto Made = MakeStream(StreamId, PeerInitiated, Unidirectional);
            if (!Made)
            {
                RecordBoundedFailure({Prism::Fault::Code::Blocked});
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }
        }
        catch (...)
        {
            Fatal_->Publish(std::current_exception());
            RecordBoundedFailure({Prism::Fault::Code::Blocked});
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        return 0;
    }

    auto QuicCore::OnStreamData(const std::int64_t StreamId, const std::uint32_t Flags,
        const std::span<const std::byte> Data)
        -> int
    {
        try
        {
            if (!Streams_.contains(StreamId))
            {
                const auto Opened = OnStreamOpen(StreamId);
                if (Opened != 0)
                    return Opened;
            }
            const auto StreamIterator = Streams_.find(StreamId);
            if (StreamIterator == Streams_.end() || !StreamIterator->second)
            {
                return 0;
            }
            auto& State = StreamIterator->second;
            if (State->PeerReset)
            {
                return 0;
            }
            AppendStreamReceiveData(*State, Data);
            if ((Flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0)
            {
                State->PeerFin = true;
            }
            (void)State->Notify.try_send(boost::system::error_code{});
            return 0;
        }
        catch (...)
        {
            Fatal_->Publish(std::current_exception());
            RecordBoundedFailure({Prism::Fault::Code::Blocked});
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }

    auto AppendStreamReceiveData(StreamState& State, const std::span<const std::byte> Data)
        -> void
    {
        if (Data.empty())
            return;
        const bool FirstBatch = State.Received.empty();
        if (ShouldStartReceiveBatch(State, Data.size()))
        {
            std::size_t TargetBatchBytes = ReceiveBatchBytes;
            if (FirstBatch && State.SpareReceived.empty())
            {
                TargetBatchBytes = InitialReceiveBatchBytes;
            }
            if (!State.SpareReceived.empty())
            {
                auto Recycled = std::move(State.SpareReceived.back());
                State.SpareReceived.pop_back();
                Recycled.clear();
                if (Recycled.capacity() < Data.size())
                    Recycled.reserve((std::max)(TargetBatchBytes, Data.size()));
                State.Received.push_back(std::move(Recycled));
            }
            else
            {
                State.Received.emplace_back();
                State.Received.back().reserve((std::max)(TargetBatchBytes, Data.size()));
            }
        }
        State.Received.back().insert(State.Received.back().end(), Data.begin(), Data.end());
    }

    auto QuicCore::OnStreamClose(const std::int64_t StreamId, const std::uint32_t Flags,
        const std::uint64_t ApplicationErrorCode)
        -> void
    {
        const auto StreamIterator = Streams_.find(StreamId);
        if (StreamIterator == Streams_.end() || !StreamIterator->second)
        {
            return;
        }
        const auto State = StreamIterator->second;
        State->SentBuffers.clear();
        std::vector<std::vector<std::byte>>{}.swap(State->SpareReceived);
        std::vector<std::shared_ptr<SentStreamData>>{}.swap(State->SpareSent);
        if (!State->Closed && !State->PeerStopSending &&
            (Flags & NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET) != 0U)
        {
            State->PeerReset = true;
            State->PeerApplicationErrorCode = ApplicationErrorCode;
            State->PeerReadFailure = std::make_error_code(std::errc::connection_reset);
        }
        else if (!State->Closed && !State->PeerReset && !State->PeerStopSending)
        {
            State->PeerFin = true;
        }
        State->Closed = true;
        if (State->PeerInitiated && !State->StreamCreditReturned && !State->PendingAccept && Conn_)
        {
            if (State->Unidirectional)
            {
                ngtcp2_conn_extend_max_streams_uni(Conn_, 1);
            }
            else
            {
                ngtcp2_conn_extend_max_streams_bidi(Conn_, 1);
            }
            State->StreamCreditReturned = true;
            FlushPending_ = true;
        }
        (void)State->Notify.try_send(boost::system::error_code{});
        (void)WakeStreamFlowWaiter(*State);
        (void)WakeFlowWaiters();
        (void)State->FinAcknowledgedNotify.try_send(boost::system::error_code{});
        WakeOutboundWriter(true);
        Streams_.erase(StreamIterator);
        State->NativeTerminal.store(true, std::memory_order_release);
        if (const auto Activity = State->Activity.lock())
        {
            Activity->MarkNativeTerminal(State->StreamCloseFailure);
        }
    }

} // namespace Prism::Quic::Detail
