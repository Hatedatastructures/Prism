/**
 * @file StreamControl.cpp
 * @brief HTTP/2 流状态、流控和输出操作实现
 */

#include <Prism/Protocols/Http/V2/Detail/StreamControl.hpp>
#include <Prism/Protocols/Http/V2/Wire/Hpack.hpp>

#include <array>
#include <iterator>
#include <utility>

namespace Prism::Http2::Detail
{
    namespace
    {
        /** @brief 耗尽的窗口已有可归还的消费信用。 */
        [[nodiscard]] auto HasExhaustedCredit(const std::uint32_t Window, const std::size_t Consumed) noexcept
            -> bool
        {
            return Window == 0 && Consumed != 0;
        }

        /** @brief 流仍可接收远端 DATA。 */
        [[nodiscard]] auto HasOpenReceiveStream(const StreamCtrl::StreamState* State) noexcept
            -> bool
        {
            return State && !State->RemoteClosed;
        }

        /** @brief 流窗口已耗尽且有可归还信用。 */
        [[nodiscard]] auto HasExhaustedStreamCredit(const StreamCtrl::StreamState* State) noexcept
            -> bool
        {
            return HasOpenReceiveStream(State) &&
                HasExhaustedCredit(State->ReceiveWindow, State->ConsumedReceive);
        }
    } // namespace

    auto ClosedStreamHistory::Record(const std::uint32_t StreamId)
        -> void
    {
        auto& Ranges = Ranges_[StreamId & 1U];
        const auto Index = StreamId / 2U;
        const auto Next = Ranges.upper_bound(Index);
        if (Next != Ranges.begin())
        {
            const auto Previous = std::prev(Next);
            if (Previous->second >= Index)
                return;
            if (Previous->second + 1U == Index)
            {
                Previous->second = Index;
                if (Next != Ranges.end() && Next->first == Index + 1U)
                {
                    Previous->second = Next->second;
                    Ranges.erase(Next);
                }
                return;
            }
        }
        if (Next != Ranges.end() && Next->first == Index + 1U)
        {
            auto Node = Ranges.extract(Next);
            Node.key() = Index;
            Ranges.insert(std::move(Node));
            return;
        }
        constexpr std::size_t MaxClosedStreamRanges = 4096U;
        if (Ranges.size() >= MaxClosedStreamRanges)
        {
            Ranges.erase(Ranges.begin());
        }
        Ranges.emplace(Index, Index);
    }

    auto ClosedStreamHistory::Contains(const std::uint32_t StreamId) const noexcept
        -> bool
    {
        const auto& Ranges = Ranges_[StreamId & 1U];
        const auto Index = StreamId / 2U;
        const auto Next = Ranges.upper_bound(Index);
        return Next != Ranges.begin() && std::prev(Next)->second >= Index;
    }

    StreamCtrl::StreamCtrl(ConnState& Connection, CodecState& Codec, Session& Events)
        : Connection_(Connection), Codec_(Codec), Events_(Events)
    {
    }

    auto StreamCtrl::OpenStream(const HeaderList& Headers, bool EndStream)
        -> std::expected<std::int32_t, Prism::Fault::Failure>
    {
        if (Connection_.IsServer())
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
        }
        const auto StreamId = NextClientStreamId();
        if (!StreamId)
        {
            return std::unexpected(StreamId.error());
        }
        const auto HeaderResult = SubmitHeadersFrame(*StreamId, Headers, EndStream);
        if (!HeaderResult)
        {
            Streams_.erase(*StreamId);
            return std::unexpected(HeaderResult.error());
        }
        return *StreamId;
    }

    auto StreamCtrl::SubmitHeaders(const std::int32_t StreamId, const HeaderList& Headers,
        const bool EndStream)
        -> std::expected<void, Prism::Fault::Failure>
    {
        return SubmitHeadersFrame(StreamId, Headers, EndStream);
    }

    auto StreamCtrl::SubmitData(const std::int32_t StreamId, std::span<const std::byte> Data,
        const bool EndStream)
        -> SubmitDataStatus
    {
        const std::array<std::span<const std::byte>, 2> Parts{Data, {}};
        return SubmitDataParts(StreamId, Parts, EndStream);
    }

    auto StreamCtrl::SubmitDataParts(const std::int32_t StreamId,
        const std::array<std::span<const std::byte>, 2>& Parts, const bool EndStream)
        -> SubmitDataStatus
    {
        const auto First = Parts[0];
        const auto Second = Parts[1];
        if (WritesClosed_)
            return SubmitDataStatus::Closed;
        constexpr auto MaxDataBytes = std::size_t{0x7FFFFFFFU};
        if (StreamId <= 0 || First.size() > MaxDataBytes || Second.size() > MaxDataBytes - First.size())
        {
            return SubmitDataStatus::Invalid;
        }
        const auto StreamIterator = Streams_.find(StreamId);
        if (StreamIterator == Streams_.end())
        {
            if (IsClosedStream(StreamId))
            {
                return SubmitDataStatus::Closed;
            }
            return SubmitDataStatus::Invalid;
        }
        if (StreamIterator->second.LocalClosed)
        {
            return SubmitDataStatus::Closed;
        }
        const auto RequiredBytes = static_cast<std::uint64_t>(First.size() + Second.size());
        if (RequiredBytes != 0 &&
            (Connection_.ConnectionSendWindow() < 0 || StreamIterator->second.SendWindow < 0 ||
                RequiredBytes > static_cast<std::uint64_t>(Connection_.ConnectionSendWindow()) ||
                RequiredBytes > static_cast<std::uint64_t>(StreamIterator->second.SendWindow)))
        {
            return SubmitDataStatus::Blocked;
        }
        const auto FramePayloadLimit = static_cast<std::size_t>(PeerMaxFrameSize_);
        const auto TotalBytes = First.size() + Second.size();
        if (TotalBytes != 0)
        {
            const auto FrameCount = 1U + (TotalBytes - 1U) / FramePayloadLimit;
            const auto FrameHeaderBytes = FrameCount * FrameHeaderSize;
            Connection_.ReserveOutputBytes(TotalBytes + FrameHeaderBytes);
        }
        if (TotalBytes == 0)
        {
            auto Flags = FlagNone;
            if (EndStream)
            {
                Flags = FlagEndStream;
            }
            Connection_.QueueFrame({FrameType::Data, Flags, static_cast<std::uint32_t>(StreamId), {}});
        }
        auto FirstOffset = std::size_t{0};
        auto SecondOffset = std::size_t{0};
        while (FirstOffset < First.size() || SecondOffset < Second.size())
        {
            const auto FirstCount = (std::min)(First.size() - FirstOffset, FramePayloadLimit);
            const auto SecondCount = (std::min)(Second.size() - SecondOffset, FramePayloadLimit - FirstCount);
            const auto Last =
                FirstOffset + FirstCount == First.size() && SecondOffset + SecondCount == Second.size();
            auto Flags = FlagNone;
            if (Last && EndStream)
            {
                Flags = FlagEndStream;
            }
            Connection_.QueueFrame({FrameType::Data, Flags, static_cast<std::uint32_t>(StreamId),
                First.subspan(FirstOffset, FirstCount), Second.subspan(SecondOffset, SecondCount)});
            const auto Count = FirstCount + SecondCount;
            Connection_.ConnectionSendWindow() -= static_cast<std::uint32_t>(Count);
            StreamIterator->second.SendWindow -= static_cast<std::uint32_t>(Count);
            FirstOffset += FirstCount;
            SecondOffset += SecondCount;
        }
        if (EndStream)
        {
            StreamIterator->second.LocalClosed = true;
            WakeWaiters(StreamIterator->second.WritableWaiters);
            if (StreamIterator->second.RemoteClosed)
            {
                ClosedStreams_.Record(static_cast<std::uint32_t>(StreamId));
                RetireStream(StreamId);
            }
        }
        return SubmitDataStatus::Accepted;
    }

    auto StreamCtrl::AppendData(const OutboundDataFrame Frame, std::vector<std::byte>& Output)
        -> SubmitDataStatus
    {
        const auto [StreamId, Data, EndStream] = Frame;
        if (WritesClosed_)
            return SubmitDataStatus::Closed;
        if (StreamId <= 0 || Data.size() > 0x7FFFFFFFU)
        {
            return SubmitDataStatus::Invalid;
        }
        const auto StreamIterator = Streams_.find(StreamId);
        if (StreamIterator == Streams_.end())
        {
            if (IsClosedStream(StreamId))
            {
                return SubmitDataStatus::Closed;
            }
            return SubmitDataStatus::Invalid;
        }
        if (StreamIterator->second.LocalClosed)
        {
            return SubmitDataStatus::Closed;
        }
        const auto RequiredBytes = static_cast<std::uint64_t>(Data.size());
        if (RequiredBytes != 0 &&
            (Connection_.ConnectionSendWindow() < 0 || StreamIterator->second.SendWindow < 0 ||
                RequiredBytes > static_cast<std::uint64_t>(Connection_.ConnectionSendWindow()) ||
                RequiredBytes > static_cast<std::uint64_t>(StreamIterator->second.SendWindow)))
        {
            return SubmitDataStatus::Blocked;
        }
        if (!Data.empty() && Data.size() > PeerMaxFrameSize_)
        {
            return SubmitDataStatus::Invalid;
        }
        auto Flags = FlagNone;
        if (EndStream)
        {
            Flags = FlagEndStream;
        }
        if (!AppendFrame(Output, {FrameType::Data, Flags, static_cast<std::uint32_t>(StreamId), Data}))
        {
            return SubmitDataStatus::Invalid;
        }
        if (!Data.empty())
        {
            Connection_.ConnectionSendWindow() -= static_cast<std::uint32_t>(Data.size());
            StreamIterator->second.SendWindow -= static_cast<std::uint32_t>(Data.size());
        }
        if (EndStream)
        {
            StreamIterator->second.LocalClosed = true;
            WakeWaiters(StreamIterator->second.WritableWaiters);
            if (StreamIterator->second.RemoteClosed)
            {
                ClosedStreams_.Record(static_cast<std::uint32_t>(StreamId));
                RetireStream(StreamId);
            }
        }
        return SubmitDataStatus::Accepted;
    }

    auto StreamCtrl::AwaitWritable(const std::int32_t StreamId, const std::size_t RequiredBytes)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (StreamId <= 0 || RequiredBytes == 0 || RequiredBytes > 0x7FFFFFFFU)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        while (true)
        {
            co_await Net::dispatch(Connection_.Executor(), Net::use_awaitable);
            if (Cancellation.cancelled() != Net::cancellation_type::none)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            }
            if (WritesClosed_)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ConnectionAborted});
            }
            const auto StreamIterator = Streams_.find(StreamId);
            if (StreamIterator == Streams_.end())
            {
                auto Code = Prism::Fault::Code::InvalidArgument;
                if (IsClosedStream(StreamId))
                {
                    Code = Prism::Fault::Code::ConnectionAborted;
                }
                co_return std::unexpected(Prism::Fault::Failure{Code});
            }
            if (StreamIterator->second.LocalClosed)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ConnectionAborted});
            }
            if (HasSendWindow(StreamIterator->second, RequiredBytes))
            {
                co_return std::expected<void, Prism::Fault::Failure>{};
            }
            const auto Waiter = std::make_shared<Net::steady_timer>(Connection_.Executor());
            Waiter->expires_at((Net::steady_timer::time_point::max)());
            PruneWaiters(ConnectionWaiters_);
            PruneWaiters(StreamIterator->second.WritableWaiters);
            ConnectionWaiters_.emplace_back(Waiter);
            StreamIterator->second.WritableWaiters.emplace_back(Waiter);
            boost::system::error_code WaitError;
            co_await Waiter->async_wait(Net::redirect_error(Net::use_awaitable, WaitError));
            if (Cancellation.cancelled() != Net::cancellation_type::none)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            }
            if (WaitError && WaitError != Net::error::operation_aborted)
            {
                co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(WaitError)));
            }
        }
    }

    auto StreamCtrl::WritableBytes(const std::int32_t StreamId) const noexcept
        -> std::size_t
    {
        const auto Iterator = Streams_.find(StreamId);
        if (WritesClosed_ || Iterator == Streams_.end() || Iterator->second.LocalClosed)
            return 0;
        const auto Window = (std::min)(Connection_.ConnectionSendWindow(), Iterator->second.SendWindow);
        if (Window > 0)
        {
            return static_cast<std::size_t>(Window);
        }
        return 0;
    }

    auto StreamCtrl::CloseWrites()
        -> void
    {
        if (WritesClosed_)
            return;
        WritesClosed_ = true;
        WakeWaiters(ConnectionWaiters_);
        for (auto& [StreamId, State] : Streams_)
        {
            (void)StreamId;
            WakeWaiters(State.WritableWaiters);
        }
    }

    auto StreamCtrl::SetCreditPolicy(const ReceiveCreditPolicy Policy)
        -> void
    {
        CreditPolicy_ = Policy;
    }

    auto StreamCtrl::RecordReceived(const std::int32_t StreamId, const std::size_t Bytes)
        -> void
    {
        if (CreditPolicy_ != ReceiveCreditPolicy::Deferred)
            return;
        if (auto* State = Find(StreamId))
        {
            State->OutstandingReceive += Bytes;
            // 先前消费可能不足批量阈值；后续 DATA 耗尽窗口时也必须归还。
            (void)RestoreExhaustedReceiveCredit(StreamId, State);
        }
    }

    auto StreamCtrl::ConsumeData(const std::int32_t StreamId, const std::size_t Bytes)
        -> bool
    {
        if (StreamId <= 0 || Bytes == 0)
            return false;
        const auto StreamIterator = Streams_.find(StreamId);
        if (CreditPolicy_ == ReceiveCreditPolicy::Automatic && LocalInitialWindow_ <= DefaultInitialWindow)
        {
            if (StreamIterator == Streams_.end())
                return false;
            RestoreReceiveWindow(ConnectionStreamId, Bytes, Connection_.ConnectionReceiveWindow());
            RestoreReceiveWindow(static_cast<std::uint32_t>(StreamId), Bytes,
                StreamIterator->second.ReceiveWindow);
            return true;
        }
        const auto Retired = RetiredReceive_.find(StreamId);
        if (StreamIterator == Streams_.end() && Retired == RetiredReceive_.end())
            return false;
        std::size_t* Outstanding = nullptr;
        StreamState* State = nullptr;
        if (StreamIterator == Streams_.end())
        {
            Outstanding = &Retired->second;
        }
        else
        {
            State = &StreamIterator->second;
            Outstanding = &State->OutstandingReceive;
        }
        std::size_t Consumed = Bytes;
        if (CreditPolicy_ == ReceiveCreditPolicy::Deferred)
        {
            Consumed = (std::min)(Bytes, *Outstanding);
            if (Consumed == 0)
                return false;
            *Outstanding -= Consumed;
        }
        ConsumedConnection_ += Consumed;
        if (HasOpenReceiveStream(State))
            State->ConsumedReceive += Consumed;
        // 批量归还阈值随有效窗口缩放：Deferred 连接窗口上限 1 MiB 按 256 KiB 批量归还，
        // Automatic 大窗口按 512 KiB 批量归还，64 KiB 默认窗口保持 32 KiB。
        auto EffectiveWindow = static_cast<std::size_t>(LocalInitialWindow_);
        if (CreditPolicy_ == ReceiveCreditPolicy::Deferred)
        {
            EffectiveWindow = (std::min)(EffectiveWindow, std::size_t{1024U * 1024U});
        }
        auto CreditBatch = (std::min)(EffectiveWindow / 4U, std::size_t{512U * 1024U});
        if (CreditBatch < 32U * 1024U)
        {
            CreditBatch = (std::min)(EffectiveWindow / 2U, std::size_t{32U * 1024U});
        }
        if (CreditBatch == 0U)
        {
            CreditBatch = 1U;
        }
        bool Queued = RestoreExhaustedReceiveCredit(StreamId, State);
        if (ConsumedConnection_ >= CreditBatch)
        {
            RestoreReceiveWindow(ConnectionStreamId, ConsumedConnection_,
                Connection_.ConnectionReceiveWindow());
            ConsumedConnection_ = 0;
            Queued = true;
        }
        if (HasOpenReceiveStream(State))
        {
            if (State->ConsumedReceive >= CreditBatch)
            {
                RestoreReceiveWindow(static_cast<std::uint32_t>(StreamId), State->ConsumedReceive,
                    State->ReceiveWindow);
                State->ConsumedReceive = 0;
                Queued = true;
            }
        }
        if (Retired != RetiredReceive_.end() && Retired->second == 0)
            RetiredReceive_.erase(Retired);
        return Queued;
    }

    auto StreamCtrl::RetireStream(const std::int32_t StreamId)
        -> void
    {
        const auto Iterator = Streams_.find(StreamId);
        if (Iterator == Streams_.end())
            return;
        if (CreditPolicy_ == ReceiveCreditPolicy::Deferred && Iterator->second.OutstandingReceive != 0)
            RetiredReceive_[StreamId] = Iterator->second.OutstandingReceive;
        Streams_.erase(Iterator);
    }

    auto StreamCtrl::DiscardStream(const std::int32_t StreamId)
        -> void
    {
        if (CreditPolicy_ != ReceiveCreditPolicy::Deferred)
            return;
        if (auto* State = Find(StreamId))
        {
            State->RemoteClosed = true;
            (void)ConsumeData(StreamId, State->OutstandingReceive);
        }
        else if (const auto Iterator = RetiredReceive_.find(StreamId); Iterator != RetiredReceive_.end())
        {
            (void)ConsumeData(StreamId, Iterator->second);
        }
    }

    auto StreamCtrl::ConsumeClosedStreamData(const std::size_t Bytes)
        -> void
    {
        if (Bytes == 0)
            return;
        RestoreReceiveWindow(ConnectionStreamId, Bytes, Connection_.ConnectionReceiveWindow());
    }

    auto StreamCtrl::ResetStream(const std::int32_t StreamId, const std::uint32_t ErrorCode)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (StreamId <= 0)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        const auto StreamIterator = Streams_.find(StreamId);
        if (StreamIterator == Streams_.end())
        {
            return std::unexpected(Prism::Fault::Failure{MissingStreamCode(StreamId)});
        }
        const auto Payload = EncodeRstStream(ErrorCode);
        Connection_.QueueFrame(
            {FrameType::RstStream, FlagNone, static_cast<std::uint32_t>(StreamId), Payload});
        ClosedStreams_.Record(static_cast<std::uint32_t>(StreamId));
        WakeWaiters(StreamIterator->second.WritableWaiters);
        DiscardStream(StreamId);
        Streams_.erase(StreamId);
        return {};
    }

    auto StreamCtrl::SendSettings(std::span<const SettingsEntry> Entries)
        -> void
    {
        for (const auto& Entry : Entries)
        {
            if (Entry.Id == SettingsMaxFrameSize)
            {
                Connection_.SetLocalMaxFrameSize(Entry.Value);
            }
            else if (Entry.Id == SettingsInitialWindowSize)
            {
                LocalInitialWindow_ = Entry.Value;
            }
            else if (Entry.Id == SettingsMaxConcurrentStreams)
            {
                constexpr std::size_t InFlightStreamHeadroom = 64U;
                constexpr std::size_t HardMaxTrackedStreams = 4096U;
                const auto Advertised = static_cast<std::size_t>(Entry.Value);
                if (Advertised >= HardMaxTrackedStreams - InFlightStreamHeadroom)
                {
                    MaxTrackedStreams_ = HardMaxTrackedStreams;
                }
                else
                {
                    MaxTrackedStreams_ = Advertised + InFlightStreamHeadroom;
                }
            }
        }
        const auto Payload = EncodeSettings(Entries);
        Connection_.QueueFrame({FrameType::Settings, FlagNone, ConnectionStreamId, Payload});
        auto TargetConnectionWindow = LocalInitialWindow_;
        if (CreditPolicy_ == ReceiveCreditPolicy::Deferred)
        {
            if (ReceiveWindowAdvertised_)
                return;
            TargetConnectionWindow = std::uint32_t{1024U * 1024U};
            ReceiveWindowAdvertised_ = true;
        }
        if (Connection_.ConnectionReceiveWindow() < TargetConnectionWindow)
        {
            const auto Increase = TargetConnectionWindow - Connection_.ConnectionReceiveWindow();
            RestoreReceiveWindow(ConnectionStreamId, Increase, Connection_.ConnectionReceiveWindow());
        }
    }

    auto StreamCtrl::SendPing(std::span<const std::byte, 8> Opaque)
        -> void
    {
        const std::vector<std::byte> Payload(Opaque.begin(), Opaque.end());
        Connection_.QueueFrame({FrameType::Ping, FlagNone, ConnectionStreamId, Payload});
    }

    auto StreamCtrl::SendGoaway(const std::uint32_t LastStreamId, const std::uint32_t ErrorCode)
        -> void
    {
        GoawayParams Params;
        Params.LastStreamId = LastStreamId;
        Params.ErrorCode = ErrorCode;
        const auto Payload = EncodeGoaway(Params);
        Connection_.QueueFrame({FrameType::Goaway, FlagNone, ConnectionStreamId, Payload});
    }

    auto StreamCtrl::ValidateIncomingStream(const std::uint32_t StreamId, std::error_code& ErrorCode) const
        -> bool
    {
        if (StreamId == ConnectionStreamId)
        {
            ErrorCode = make_error_code(Error::ProtocolError);
            return false;
        }
        if (const auto* State = Find(static_cast<std::int32_t>(StreamId)))
        {
            if (State->RemoteClosed)
            {
                ErrorCode = make_error_code(Error::ProtocolError);
                return false;
            }
            return true;
        }
        bool InvalidParity;
        if (Connection_.IsServer())
        {
            InvalidParity = StreamId % 2U == 0;
        }
        else
        {
            InvalidParity = StreamId % 2U != 0;
        }
        if (InvalidParity)
        {
            ErrorCode = make_error_code(Error::ProtocolError);
            return false;
        }
        if (IsClosedStream(static_cast<std::int32_t>(StreamId)))
            return true;
        if (StreamId <= LastRxStream_)
        {
            ErrorCode = make_error_code(Error::ProtocolError);
            return false;
        }
        if (Streams_.size() >= MaxTrackedStreams_)
        {
            ErrorCode = make_error_code(Error::ProtocolError);
            return false;
        }
        return true;
    }

    auto StreamCtrl::RegisterIncomingStream(const std::uint32_t StreamId)
        -> void
    {
        if (!Find(static_cast<std::int32_t>(StreamId)))
        {
            const auto [Iterator, Inserted] =
                Streams_.emplace(static_cast<std::int32_t>(StreamId), StreamState{});
            if (Inserted)
            {
                Iterator->second.ReceiveWindow = LocalInitialWindow_;
                Iterator->second.SendWindow = PeerInitialWindow_;
            }
            LastRxStream_ = (std::max)(LastRxStream_, StreamId);
        }
    }

    auto StreamCtrl::ApplyPeerSettings(const std::vector<SettingsEntry>& Entries, std::error_code& ErrorCode)
        -> bool
    {
        for (const auto& Entry : Entries)
        {
            if (Entry.Id == SettingsEnablePush &&
                (Entry.Value > 1 || (!Connection_.IsServer() && Entry.Value != 0)))
            {
                ErrorCode = make_error_code(Error::ProtocolError);
                return false;
            }
            if (Entry.Id == SettingsInitialWindowSize && Entry.Value > 0x7FFFFFFFU)
            {
                ErrorCode = make_error_code(Error::ProtocolError);
                return false;
            }
            if (Entry.Id == SettingsMaxFrameSize &&
                (Entry.Value < DefaultFramePayload || Entry.Value > 0xFFFFFFU))
            {
                ErrorCode = make_error_code(Error::ProtocolError);
                return false;
            }
        }
        for (const auto& Entry : Entries)
        {
            if (Entry.Id == SettingsInitialWindowSize)
            {
                const auto Delta =
                    static_cast<std::int64_t>(Entry.Value) - static_cast<std::int64_t>(PeerInitialWindow_);
                constexpr std::int64_t MaxHttp2Window = 0x7FFFFFFFLL;
                for (const auto& [StreamId, State] : Streams_)
                {
                    (void)StreamId;
                    if (Delta > 0 && State.SendWindow > MaxHttp2Window - Delta)
                    {
                        ErrorCode = make_error_code(Error::ProtocolError);
                        return false;
                    }
                }
                for (auto& [StreamId, State] : Streams_)
                {
                    (void)StreamId;
                    State.SendWindow += Delta;
                    WakeWaiters(State.WritableWaiters);
                }
                PeerInitialWindow_ = Entry.Value;
            }
            else if (Entry.Id == SettingsMaxFrameSize)
            {
                PeerMaxFrameSize_ = Entry.Value;
            }
        }
        return true;
    }

    auto StreamCtrl::ApplyStreamWindowUpdate(const std::int32_t StreamId, const std::uint32_t Increment,
        std::error_code& ErrorCode)
        -> bool
    {
        const auto* State = Find(StreamId);
        if (!State)
        {
            if (IsClosedStream(StreamId))
                return true;
            ErrorCode = make_error_code(Error::ProtocolError);
            return false;
        }
        if (State->SendWindow > 0x7FFFFFFFU - Increment)
        {
            ErrorCode = make_error_code(Error::ProtocolError);
            return false;
        }
        auto* MutableState = Find(StreamId);
        MutableState->SendWindow += Increment;
        WakeWaiters(MutableState->WritableWaiters);
        return true;
    }

    auto StreamCtrl::OnStreamCloseIf(const std::int32_t StreamId, const std::uint32_t ErrorCode)
        -> void
    {
        if (const auto Iterator = Streams_.find(StreamId); Iterator != Streams_.end())
        {
            WakeWaiters(Iterator->second.WritableWaiters);
        }
        if (StreamId > 0)
            ClosedStreams_.Record(static_cast<std::uint32_t>(StreamId));
        DiscardStream(StreamId);
        Streams_.erase(StreamId);
        if (Events_.OnStreamClose)
        {
            Events_.OnStreamClose({StreamId, StreamReceiveClosureKind::Reset, ErrorCode});
        }
    }

    auto StreamCtrl::OnRemoteEnd(const std::int32_t StreamId, const std::uint32_t ErrorCode)
        -> void
    {
        auto* State = Find(StreamId);
        if (!State)
        {
            return;
        }
        State->RemoteClosed = true;
        if (Events_.OnStreamClose)
        {
            Events_.OnStreamClose({StreamId, StreamReceiveClosureKind::EndStream, ErrorCode});
        }
        if (const auto* Current = Find(StreamId); Current && Current->LocalClosed)
        {
            ClosedStreams_.Record(static_cast<std::uint32_t>(StreamId));
            RetireStream(StreamId);
        }
    }

    auto StreamCtrl::WakeConnectionWaiters()
        -> void
    {
        WakeWaiters(ConnectionWaiters_);
    }

    auto StreamCtrl::HasSendWindow(const StreamState& State, const std::size_t RequiredBytes) const noexcept
        -> bool
    {
        if (Connection_.ConnectionSendWindow() < 0 || State.SendWindow < 0)
        {
            return false;
        }
        return RequiredBytes <= static_cast<std::uint64_t>(Connection_.ConnectionSendWindow()) &&
            RequiredBytes <= static_cast<std::uint64_t>(State.SendWindow);
    }

    auto StreamCtrl::PruneWaiters(std::vector<std::weak_ptr<Net::steady_timer>>& Waiters)
        -> void
    {
        Waiters.erase(std::remove_if(Waiters.begin(), Waiters.end(),
                          [](const auto& Waiter) { return Waiter.expired(); }),
            Waiters.end());
    }

    auto StreamCtrl::WakeWaiters(std::vector<std::weak_ptr<Net::steady_timer>>& Waiters)
        -> void
    {
        for (const auto& WeakWaiter : Waiters)
        {
            if (const auto Waiter = WeakWaiter.lock())
            {
                (void)Waiter->cancel();
            }
        }
        Waiters.clear();
    }

    auto StreamCtrl::RestoreReceiveWindow(const std::uint32_t StreamId, const std::size_t Bytes,
        std::uint32_t& Window)
        -> void
    {
        constexpr std::uint64_t MaxWindowIncrement = 0x7FFFFFFFU;
        constexpr std::uint32_t MaxWindow = 0x7FFFFFFFU;
        std::uint64_t Remaining = Bytes;
        while (Remaining != 0 && Window < MaxWindow)
        {
            const auto Capacity = static_cast<std::uint64_t>(MaxWindow - Window);
            const auto Increment = (std::min)({Remaining, Capacity, MaxWindowIncrement});
            if (Increment == 0)
            {
                return;
            }
            Window += static_cast<std::uint32_t>(Increment);
            const auto Payload = EncodeWindowUpdate(static_cast<std::uint32_t>(Increment));
            Connection_.QueueFrame({FrameType::WindowUpdate, FlagNone, StreamId, Payload});
            Remaining -= Increment;
        }
    }

    auto StreamCtrl::RestoreExhaustedReceiveCredit(const std::int32_t StreamId, StreamState* State)
        -> bool
    {
        bool Queued = false;
        auto& ConnectionWindow = Connection_.ConnectionReceiveWindow();
        if (HasExhaustedCredit(ConnectionWindow, ConsumedConnection_))
        {
            RestoreReceiveWindow(ConnectionStreamId, ConsumedConnection_, ConnectionWindow);
            ConsumedConnection_ = 0;
            Queued = true;
        }
        if (HasExhaustedStreamCredit(State))
        {
            RestoreReceiveWindow(static_cast<std::uint32_t>(StreamId), State->ConsumedReceive,
                State->ReceiveWindow);
            State->ConsumedReceive = 0;
            Queued = true;
        }
        return Queued;
    }

    auto StreamCtrl::SubmitHeadersFrame(const std::int32_t StreamId, const HeaderList& Headers,
        const bool EndStream)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (StreamId <= 0)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        const auto StreamIterator = Streams_.find(StreamId);
        if (StreamIterator == Streams_.end())
        {
            return std::unexpected(Prism::Fault::Failure{MissingStreamCode(StreamId)});
        }
        if (StreamIterator->second.LocalClosed)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ConnectionAborted});
        }
        const auto Block = Codec_.EncodeHeaders(Headers);
        if (Block.size() <= PeerMaxFrameSize_)
        {
            auto Flags = static_cast<std::uint8_t>(FlagEndHeaders);
            if (EndStream)
            {
                Flags |= FlagEndStream;
            }
            Connection_.QueueFrame({FrameType::Headers, Flags, static_cast<std::uint32_t>(StreamId), Block});
        }
        else
        {
            auto Offset = std::size_t{0};
            while (Offset < Block.size())
            {
                const auto Count =
                    (std::min)(static_cast<std::size_t>(PeerMaxFrameSize_), Block.size() - Offset);
                const std::vector<std::byte> Fragment(Block.begin() + static_cast<std::ptrdiff_t>(Offset),
                    Block.begin() + static_cast<std::ptrdiff_t>(Offset + Count));
                const auto First = Offset == 0;
                const auto Last = Offset + Count == Block.size();
                if (First)
                {
                    auto Flags = FlagNone;
                    if (EndStream)
                    {
                        Flags = FlagEndStream;
                    }
                    Connection_.QueueFrame(
                        {FrameType::Headers, Flags, static_cast<std::uint32_t>(StreamId), Fragment});
                }
                else
                {
                    auto Flags = FlagNone;
                    if (Last)
                    {
                        Flags = FlagEndHeaders;
                    }
                    Connection_.QueueFrame(
                        {FrameType::Continuation, Flags, static_cast<std::uint32_t>(StreamId), Fragment});
                }
                Offset += Count;
            }
        }
        if (EndStream)
        {
            StreamIterator->second.LocalClosed = true;
            WakeWaiters(StreamIterator->second.WritableWaiters);
            if (StreamIterator->second.RemoteClosed)
            {
                ClosedStreams_.Record(static_cast<std::uint32_t>(StreamId));
                RetireStream(StreamId);
            }
        }
        return {};
    }

    auto StreamCtrl::NextClientStreamId()
        -> std::expected<std::int32_t, Prism::Fault::Failure>
    {
        if (NextClientId_ > 0x7FFFFFFF - 2)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        }
        const auto StreamId = NextClientId_;
        NextClientId_ += 2;
        auto& State = Streams_[StreamId];
        State = {};
        State.ReceiveWindow = LocalInitialWindow_;
        State.SendWindow = PeerInitialWindow_;
        return StreamId;
    }

    auto StreamCtrl::MissingStreamCode(const std::int32_t StreamId) const noexcept
        -> Prism::Fault::Code
    {
        if (IsClosedStream(StreamId))
            return Prism::Fault::Code::ConnectionAborted;
        return Prism::Fault::Code::InvalidArgument;
    }
} // namespace Prism::Http2::Detail
