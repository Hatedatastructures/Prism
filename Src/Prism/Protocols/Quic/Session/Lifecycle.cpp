/**
 * @file Lifecycle.cpp
 * @brief 实现原生 QUIC 连接启动、握手、关闭和资源排空。
 */
#include <Prism/Protocols/Quic/Engine/Connection.hpp>
#include <Prism/Protocols/Quic/Registry.hpp>
#include <Prism/Protocols/Quic/Session/Reservation.hpp>
#include <Prism/Protocols/Quic/Session/Types.hpp>

#include <boost/asio/this_coro.hpp>

#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace Prism::Quic::Detail
{
    auto QuicCore::EmitLifecycle(const Prism::Quic::ServerLifecycleStage Stage,
        const std::int64_t Code) noexcept
        -> void
    {
        if (!OnLifecycle_)
        {
            return;
        }
        try
        {
            OnLifecycle_(Prism::Quic::ServerLifecycleEvent{Stage, Code});
        }
        catch (...)
        {
        }
    }

    auto QuicSession::Start()
        -> void
    {
        auto Self = shared_from_this();
        auto Start = [Self = std::move(Self)]() mutable -> void { Self->StartOnExecutor(); };
        Net::dispatch(Executor_, std::move(Start));
    }

    auto QuicCore::RecordBoundedFailure(Prism::Fault::Failure Reason) noexcept
        -> void
    {
        if (Reason.Succeeded())
            Reason = {Prism::Fault::Code::Blocked};
        BoundedFailure_.Record(Reason);
    }

    auto QuicCore::StartOnExecutor()
        -> void
    {
        if (Started_ || Closed_)
        {
            return;
        }
        Started_ = true;
        if (!HasTransportCarrier() || (Role_ == EndpointRole::Server && !Sender_))
        {
            RecordBoundedFailure({Prism::Fault::Code::InvalidArgument});
            SignalHandshake(false);
            CloseOnExecutor();
            return;
        }

        if (!ExternalReceive_ && Socket_->get_executor() != Executor_)
        {
            RecordBoundedFailure({Prism::Fault::Code::Blocked});
            CloseOnExecutor();
            return;
        }

        if (!ExternalReceive_)
        {
            SocketToken_ = AcquireSocketToken(Socket_);
            if (!SocketToken_)
            {
                RecordBoundedFailure({Prism::Fault::Code::ResourceUnavailable});
                CloseOnExecutor();
                return;
            }
        }
        SocketReadyAtomic_.store(true, std::memory_order_release);

        if (!TlsContext_)
        {
            SignalHandshake(false);
            CloseOnExecutor();
            return;
        }

        if (Role_ == EndpointRole::Client && (!InitializeClient() || !InitializeTls(false)))
        {
            SignalHandshake(false);
            CloseOnExecutor();
            return;
        }

        if (Role_ == EndpointRole::Client)
        {
            QueueFlush();
        }

        const auto ReceiveLoopStarted = [&]() -> bool
        {
            if (ExternalReceive_)
            {
                return StartTrackedLoop(LoopKind::IngressReceive);
            }
            return StartTrackedLoop(LoopKind::Receive);
        }();
        if (!ReceiveLoopStarted)
        {
            RecordBoundedFailure({Prism::Fault::Code::Blocked});
            CloseOnExecutor();
            return;
        }
        PumpTimer_.Initialize();
        if (!StartTrackedLoop(LoopKind::Pump))
        {
            RecordBoundedFailure({Prism::Fault::Code::Blocked});
            CloseOnExecutor();
            return;
        }
        if (ProtocolExecutor_ != Executor_)
        {
            DatagramWriteStarted_ = true;
            if (!StartTrackedLoop(LoopKind::DatagramWrite))
            {
                DatagramWriteStarted_ = false;
                RecordBoundedFailure({Prism::Fault::Code::Blocked});
                CloseOnExecutor();
                return;
            }
        }
        ReceiveLoopReadyAtomic_.store(true, std::memory_order_release);
    }

    auto QuicSession::Close()
        -> void
    {
        if (ClosedAtomic_.load(std::memory_order_acquire))
            return;
        auto Self = shared_from_this();
        auto Close = [Self = std::move(Self)]() mutable -> void { Self->CloseOnExecutor(); };
        Net::dispatch(Executor_, std::move(Close));
    }

    auto QuicSession::Drain()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return DrainOwned(shared_from_this());
    }

    /** @brief native owner 在创建等待任务时保活；实际关闭始终运行在固定 executor。 */
    auto QuicCore::DrainOwned(std::shared_ptr<QuicSession> Owner)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_return co_await Net::co_spawn(Owner->Executor_, Owner->DrainOnExecutor(), Net::use_awaitable);
    }

    auto QuicCore::DrainOnExecutor()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        CloseOnExecutor();
        const auto Drained = co_await Loops_.Drain();
        const auto IngressDrained = co_await DrainReceiveIngress();
        if (!Drained)
            co_return std::unexpected(Drained.error());
        if (!IngressDrained)
            co_return std::unexpected(IngressDrained.error());
        Prism::Fault::Failure DrainFailure{};
        if (Fatal_->HasFailure())
            DrainFailure = Prism::Fault::Failure{Prism::Fault::Code::Blocked};
        else if (SendFailure_.Failed())
            DrainFailure = SendFailure_;
        else
        {
            for (const auto& [StreamId, State] : Streams_)
            {
                (void)StreamId;
                if (State && State->StreamCloseFailure.Failed())
                {
                    DrainFailure = State->StreamCloseFailure;
                    break;
                }
            }
        }
        if (DrainFailure.Succeeded())
            DrainFailure = BoundedFailure_.Load();
        RetireCallbackOwnersOnExecutor();
        if (DrainFailure.Failed())
            co_return std::unexpected(DrainFailure);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto QuicCore::RetireCallbackOwnersOnExecutor() noexcept
        -> void
    {
        OnEstablished_ = {};
        OnStream_ = {};
        OnUnidirectional_ = {};
        OnDatagram_ = {};
        OnClosed_ = {};
        OnExporter_ = {};
        OnLifecycle_ = {};
        Random_ = {};
        Sender_.reset();
        Socket_.reset();
        TlsContext_ = nullptr;
        TlsContextOwner_.reset();
        Datagram_.reset();
        ReceiveNotify_.cancel();
        ReceiveProducerNotify_.cancel();
        PumpTimer_.Reset();
        ReceiveIngress_.Seal();
        ReceiveIngress_.Clear();
        while (!Streams_.empty())
        {
            const auto It = Streams_.begin();
            const auto State = It->second;
            Streams_.erase(It);
            if (!State)
            {
                continue;
            }
            State->NativeTerminal.store(true, std::memory_order_release);
            if (const auto Activity = State->Activity.lock())
            {
                Activity->MarkNativeTerminal(State->StreamCloseFailure);
            }
        }
        IncomingStreams_.clear();
        IncomingUnidirectionalStreams_.clear();
        Outbound_.clear();
        LocalCid_ = {};
        RemoteCid_ = {};
        ServerName_.clear();
        ExpectedAlpn_.clear();
        ExpectedServerName_.clear();
        CallbackOwnersRetiredAtomic_.store(true, std::memory_order_release);
    }

    auto QuicSession::ReceivePacket(const Udp::endpoint& From, const std::span<const std::byte> Data)
        -> bool
    {
        ReceiveProducers_.fetch_add(1U, std::memory_order_acq_rel);
        bool Accepted = false;
        try
        {
            if (!ExternalReceive_ || ClosedAtomic_.load(std::memory_order_acquire) || !Socket_ ||
                !LocalEndpoint_ || Data.empty())
            {
                LeaveReceiveProducer();
                return false;
            }
            Accepted = ReceiveIngress_.Push(From, Data);
            if (Accepted && !ReceiveWakePending_.exchange(true, std::memory_order_seq_cst))
            {
                try
                {
                    (void)ReceiveNotify_.try_send(boost::system::error_code{});
                }
                catch (...)
                {
                    ReceiveWakePending_.store(false, std::memory_order_release);
                }
            }
        }
        catch (...)
        {
            Accepted = false;
        }
        LeaveReceiveProducer();
        return Accepted;
    }

    auto QuicSession::ReceivePacketBatch(
        const std::span<const Prism::Contract::QuicIngressPacketView> Packets)
        -> std::size_t
    {
        if (Packets.empty())
            return 0U;
        ReceiveProducers_.fetch_add(1U, std::memory_order_acq_rel);
        std::size_t Accepted = 0U;
        try
        {
            if (!ExternalReceive_ || ClosedAtomic_.load(std::memory_order_acquire) || !Socket_ ||
                !LocalEndpoint_)
            {
                LeaveReceiveProducer();
                return 0U;
            }
            Accepted = ReceiveIngress_.PushBatch(Packets);
            if (Accepted != 0U && !ReceiveWakePending_.exchange(true, std::memory_order_seq_cst))
            {
                try
                {
                    (void)ReceiveNotify_.try_send(boost::system::error_code{});
                }
                catch (...)
                {
                    ReceiveWakePending_.store(false, std::memory_order_release);
                }
            }
        }
        catch (...)
        {
            Accepted = 0U;
        }
        LeaveReceiveProducer();
        return Accepted;
    }

    auto QuicCore::LeaveReceiveProducer() noexcept
        -> void
    {
        if (ReceiveProducers_.fetch_sub(1U, std::memory_order_acq_rel) != 1U)
            return;
        if (!ClosedAtomic_.load(std::memory_order_acquire))
            return;
        try
        {
            (void)ReceiveProducerNotify_.try_send(boost::system::error_code{});
        }
        catch (...)
        {
        }
    }

    auto QuicCore::RunIngressReceiveLoop()
        -> Net::awaitable<void>
    {
        OwnedIngressPacket Packet;
        while (!Closed_)
        {
            // 每轮先清空 queue 再等待 buffered token；空检查与等待之间的 produce 仍会留下唤醒。
            constexpr std::size_t BurstLimit = 128U;
            std::size_t BurstCount = 0U;
            bool HasDeferredFlush = false;
            ngtcp2_tstamp BurstTime = 0;
            while (!Closed_ && ReceiveIngress_.Pop(Packet))
            {
                EmitLifecycle(Prism::Quic::ServerLifecycleStage::PacketReceived,
                    static_cast<std::int64_t>(Packet.Payload.size()));
                const bool DeferFlush = HandshakeSignaled_;
                if (DeferFlush && BurstTime == 0)
                    BurstTime = Now();
                ngtcp2_tstamp PacketTime = 0;
                if (DeferFlush)
                    PacketTime = BurstTime;
                const auto Result =
                    DecodeAndRead(Packet.Peer, Packet.Payload, DecodeReadOptions{DeferFlush, PacketTime});
                if (Result == DecodeResult::Fatal)
                {
                    SignalHandshake(false);
                    CloseOnExecutor();
                    break;
                }
                if (DeferFlush)
                {
                    HasDeferredFlush = true;
                    ++BurstCount;
                    if (BurstCount >= BurstLimit)
                    {
                        FlushAfterReceiveBurst();
                        HasDeferredFlush = false;
                        BurstCount = 0U;
                        BurstTime = 0;
                    }
                }
            }
            if (HasDeferredFlush && !Closed_)
            {
                FlushAfterReceiveBurst();
            }
            if (Closed_)
                break;
            ReceiveWakePending_.store(false, std::memory_order_seq_cst);
            if (ReceiveIngress_.Size() != 0U)
            {
                continue;
            }

            boost::system::error_code ReceiveError;
            co_await ReceiveNotify_.async_receive(Net::redirect_error(Net::use_awaitable, ReceiveError));
            if (ReceiveError && !Closed_)
            {
                CloseOnExecutor();
                break;
            }
        }
    }

    auto QuicCore::SealReceiveIngress() noexcept
        -> void
    {
        ReceiveIngress_.Seal();
        try
        {
            ReceiveNotify_.cancel();
        }
        catch (...)
        {
        }
        if (ReceiveProducers_.load(std::memory_order_acquire) == 0U)
            ReceiveIngress_.Clear();
    }

    auto QuicCore::DrainReceiveIngress()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        while (ReceiveProducers_.load(std::memory_order_acquire) != 0U)
        {
            boost::system::error_code Error;
            co_await ReceiveProducerNotify_.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error && ReceiveProducers_.load(std::memory_order_acquire) != 0U)
                co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
        }
        ReceiveIngress_.Clear();
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto QuicSession::WaitHandshake()
        -> Net::awaitable<bool>
    {
        const auto Self = shared_from_this();
        const auto Current = co_await Net::this_coro::executor;
        if (Current != Executor_)
        {
            co_return co_await Net::co_spawn(Executor_, Self->WaitHandshake(), Net::use_awaitable);
        }
        OperationReservation Reservation{Self};
        if (!Reservation)
        {
            co_return false;
        }
        if (HandshakeSignaled_)
        {
            co_return HandshakeResult_;
        }
        boost::system::error_code ReceiveError;
        const auto Result =
            co_await HandshakeNotify_.async_receive(Net::redirect_error(Net::use_awaitable, ReceiveError));
        if (ReceiveError)
        {
            co_return false;
        }
        co_return Result;
    }

    auto QuicSession::MarkProtocolReady()
        -> Net::awaitable<bool>
    {
        const auto Self = shared_from_this();
        const auto Current = co_await Net::this_coro::executor;
        if (Current != Executor_)
        {
            co_return co_await Net::co_spawn(Executor_, Self->MarkProtocolReady(), Net::use_awaitable);
        }
        OperationReservation Reservation{Self};
        if (!Reservation)
        {
            co_return false;
        }
        if (Closed_ || !HandshakeSignaled_ || !HandshakeResult_)
        {
            co_return false;
        }
        ProtocolReadyAtomic_.store(true, std::memory_order_release);
        co_return true;
    }

    auto QuicSession::ExportKeyingMaterial(std::span<std::uint8_t> Output,
        std::span<const std::uint8_t> Label, std::string_view Context) const
        -> bool
    {
        if (!Ssl_ || !HandshakeResult_ || Output.empty() || Label.empty())
        {
            return false;
        }
        return SSL_export_keying_material(Ssl_, Output.data(), Output.size(),
                   reinterpret_cast<const char*>(Label.data()), Label.size(),
                   reinterpret_cast<const std::uint8_t*>(Context.data()), Context.size(), 1) == 1;
    }

    auto QuicSession::Health() const noexcept
        -> Prism::Quic::QuicConnHealth
    {
        return {SocketReadyAtomic_.load(std::memory_order_acquire),
            ReceiveLoopReadyAtomic_.load(std::memory_order_acquire),
            HandshakeReadyAtomic_.load(std::memory_order_acquire),
            ProtocolReadyAtomic_.load(std::memory_order_acquire),
            ClosedAtomic_.load(std::memory_order_acquire), BoundedFailure_.Load().Failed(),
            DroppedDatagramsAtomic_.load(std::memory_order_relaxed)};
    }

    auto QuicSession::State() const noexcept
        -> Prism::Quic::QuicConnState
    {
        return {HandshakeReadyAtomic_.load(std::memory_order_acquire),
            ClosedAtomic_.load(std::memory_order_acquire)};
    }

    auto QuicSession::IsRetired() const noexcept
        -> bool
    {
        return ClosedAtomic_.load(std::memory_order_acquire) &&
            NativeHandlesRetiredAtomic_.load(std::memory_order_acquire) &&
            CallbackOwnersRetiredAtomic_.load(std::memory_order_acquire) && Loops_.IsSealed() &&
            Loops_.Active() == 0 && !Loops_.IsBlocked();
    }

    auto QuicCore::CloseOnExecutor()
        -> void
    {
        if (Closing_)
        {
            return;
        }
        if (NativeCallbackDepth_ != 0)
        {
            DeferCloseFromCallback();
            return;
        }
        if (Closed_ && !Conn_ && !Ssl_ && !SocketToken_ && !CloseDeferred_)
        {
            NativeHandlesRetiredAtomic_.store(true, std::memory_order_release);
            return;
        }
        OperationReservation ClosingActivity{SharedOwner()};
        Closing_ = true;
        try
        {
            FinishCloseOnExecutor();
        }
        catch (...)
        {
            Closing_ = false;
            throw;
        }
        Closing_ = false;
    }

    auto QuicCore::DeferCloseFromCallback()
        -> void
    {
        if (CloseDeferred_)
            return;
        CloseDeferred_ = true;
        Closed_ = true;
        ClosedAtomic_.store(true, std::memory_order_release);
        if (!Loops_.Enter())
        {
            RecordBoundedFailure({Prism::Fault::Code::Blocked});
            Loops_.Block();
            return;
        }
        Loops_.Seal();
        const auto Self = SharedOwner();
        try
        {
            Net::post(Executor_, [Self] { Self->FinishDeferredCloseOnExecutor(); });
        }
        catch (...)
        {
            Fatal_->Publish(std::current_exception());
            RecordBoundedFailure({Prism::Fault::Code::Blocked});
            Loops_.Block();
            Loops_.Leave();
        }
    }

    auto QuicCore::FinishDeferredCloseOnExecutor() noexcept
        -> void
    {
        try
        {
            CloseOnExecutor();
        }
        catch (...)
        {
            Fatal_->Publish(std::current_exception());
            Loops_.Block();
        }
        Loops_.Leave();
    }

    auto QuicCore::SchedulePendingFlush() noexcept
        -> void
    {
        if (Closed_ || !FlushPending_)
            return;
        PumpTimer_.Cancel();
    }

    auto QuicCore::FinishCloseOnExecutor()
        -> void
    {
        Closed_ = true;
        ClosedAtomic_.store(true, std::memory_order_release);
        Loops_.Seal();
        SealReceiveIngress();
        const auto ReceiptError = [&]() -> std::error_code
        {
            if (SendFailure_.Failed())
            {
                return Prism::Fault::ToNative(SendFailure_);
            }
            return ToStdError(Prism::Error::BrokenPipe);
        }();
        CompleteOutboundReceipts(ReceiptError);
        if (const auto Cancellation = SendCancellation_; SendInFlight_ && Cancellation)
        {
            Cancellation->emit(Net::cancellation_type::all);
        }
        EmitLifecycle(Prism::Quic::ServerLifecycleStage::Closed);
        if (!CloseNotified_)
        {
            CloseNotified_ = true;
            if (OnClosed_)
            {
                try
                {
                    OnClosed_();
                }
                catch (...)
                {
                }
            }
        }
        SocketReadyAtomic_.store(false, std::memory_order_release);
        ReceiveLoopReadyAtomic_.store(false, std::memory_order_release);
        HandshakeReadyAtomic_.store(false, std::memory_order_release);
        ProtocolReadyAtomic_.store(false, std::memory_order_release);
        SignalHandshake(false);
        if (Socket_ && !ExternalReceive_ && (SocketToken_ || !Started_))
        {
            boost::system::error_code ErrorCode;
            Socket_->cancel(ErrorCode);
            if (Role_ == EndpointRole::Client)
            {
                Socket_->close(ErrorCode);
            }
        }
        if (SocketToken_)
        {
            ReleaseSocketToken(Socket_, SocketToken_);
            SocketToken_.reset();
        }
        std::vector<std::byte>{}.swap(ClientUsoStaging_);
        PumpTimer_.Cancel();
        IncomingNotify_.cancel();
        IncomingUnidirectionalNotify_.cancel();
        HandshakeNotify_.cancel();
        WritePermit_.cancel();
        ReceiptPermit_.cancel();
        WriteProgressNotify_.cancel();
        SendWake_.cancel();
        SendNotify_.cancel();
        FlowNotify_.cancel();
        OutboundSpaceNotify_.cancel();
        if (Datagram_)
        {
            Datagram_->Notify.cancel();
            Datagram_->CrossNotify.cancel();
            Datagram_->Outbound.cancel();
        }
        for (const auto& [StreamId, State] : Streams_)
        {
            (void)StreamId;
            if (State)
            {
                State->Closed = true;
                State->NativeTerminal.store(true, std::memory_order_release);
                (void)State->FinAcknowledgedNotify.try_send(boost::system::error_code{});
                if (SendFailure_.Failed() && !State->LocalWriteFailure.Failed())
                {
                    State->LocalWriteFailure = SendFailure_;
                }
                State->Notify.cancel();
                State->FlowNotify.cancel();
                if (const auto Activity = State->Activity.lock())
                {
                    Activity->MarkNativeTerminal(State->StreamCloseFailure);
                }
            }
        }
        if (Datagram_)
        {
            Self().CloseDatagram(Datagram_);
        }
        IncomingStreams_.clear();
        IncomingUnidirectionalStreams_.clear();
        if (Conn_)
        {
            ngtcp2_conn_del(Conn_);
            Conn_ = nullptr;
        }
        for (const auto& [StreamId, State] : Streams_)
        {
            (void)StreamId;
            if (State)
            {
                State->SentBuffers.clear();
                std::vector<std::vector<std::byte>>{}.swap(State->SpareReceived);
                std::vector<std::shared_ptr<SentStreamData>>{}.swap(State->SpareSent);
            }
        }
        if (Ssl_)
        {
            SSL_set_app_data(Ssl_, nullptr);
            SSL_free(Ssl_);
            Ssl_ = nullptr;
        }
        CloseDeferred_ = false;
        NativeHandlesRetiredAtomic_.store(true, std::memory_order_release);
    }

    auto QuicCore::SignalHandshake(const bool Success)
        -> void
    {
        if (HandshakeSignaled_)
        {
            return;
        }
        HandshakeSignaled_ = true;
        HandshakeResult_ = Success;
        if (Success && Role_ == EndpointRole::Server)
            Paths_.Confirm({LocalEndpoint(), Peer_});
        HandshakeReadyAtomic_.store(Success, std::memory_order_release);
        for (std::size_t Index = 0; Index < 16; ++Index)
        {
            (void)HandshakeNotify_.try_send(boost::system::error_code{}, Success);
        }
    }

    auto QuicCore::OnHandshakeComplete()
        -> int
    {
        try
        {
            std::string Alpn;
            const unsigned char* Selected = nullptr;
            unsigned int Length = 0;
            if (Ssl_)
            {
                SSL_get0_alpn_selected(Ssl_, &Selected, &Length);
            }
            if (Selected != nullptr && Length != 0U)
            {
                Alpn.assign(reinterpret_cast<const char*>(Selected), Length);
            }
            if (!ExpectedAlpn_.empty() && Alpn != ExpectedAlpn_)
            {
                EmitLifecycle(Prism::Quic::ServerLifecycleStage::AlpnRejected);
                SignalHandshake(false);
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }
            if (!ExpectedServerName_.empty())
            {
                const char* ServerName = nullptr;
                if (Ssl_)
                {
                    ServerName = SSL_get_servername(Ssl_, TLSEXT_NAMETYPE_host_name);
                }
                if (!ServerName || ExpectedServerName_ != ServerName)
                {
                    EmitLifecycle(Prism::Quic::ServerLifecycleStage::ServerNameRejected);
                    SignalHandshake(false);
                    return NGTCP2_ERR_CALLBACK_FAILURE;
                }
            }
            SignalHandshake(true);
            EmitLifecycle(Prism::Quic::ServerLifecycleStage::TlsHandshakeComplete);
            if (OnExporter_)
            {
                try
                {
                    const std::weak_ptr<QuicSession> Weak = WeakOwner();
                    const auto Accepted = OnExporter_(
                        [Weak](std::span<std::uint8_t> Output, std::span<const std::uint8_t> Label,
                            std::string_view Context) -> bool
                        {
                            const auto Owner = Weak.lock();
                            return Owner && Owner->ExportKeyingMaterial(Output, Label, Context);
                        });
                    if (!Accepted)
                    {
                        RecordBoundedFailure(Accepted.error());
                        return NGTCP2_ERR_CALLBACK_FAILURE;
                    }
                }
                catch (...)
                {
                    Fatal_->Publish(std::current_exception());
                    RecordBoundedFailure({Prism::Fault::Code::Blocked});
                    return NGTCP2_ERR_CALLBACK_FAILURE;
                }
            }
            if (OnEstablished_)
            {
                EmitLifecycle(Prism::Quic::ServerLifecycleStage::Established);
                try
                {
                    const auto Accepted = OnEstablished_(std::move(Alpn));
                    if (!Accepted)
                    {
                        RecordBoundedFailure(Accepted.error());
                        return NGTCP2_ERR_CALLBACK_FAILURE;
                    }
                }
                catch (...)
                {
                    Fatal_->Publish(std::current_exception());
                    RecordBoundedFailure({Prism::Fault::Code::Blocked});
                    return NGTCP2_ERR_CALLBACK_FAILURE;
                }
            }
            if (OnDatagram_)
            {
                try
                {
                    const auto Provider = Self().DatagramProvider();
                    if (!Provider)
                    {
                        RecordBoundedFailure({Prism::Fault::Code::Blocked});
                        return NGTCP2_ERR_CALLBACK_FAILURE;
                    }
                    const auto Accepted = OnDatagram_(Provider);
                    if (!Accepted)
                    {
                        RecordBoundedFailure(Accepted.error());
                        return NGTCP2_ERR_CALLBACK_FAILURE;
                    }
                }
                catch (...)
                {
                    Fatal_->Publish(std::current_exception());
                    RecordBoundedFailure({Prism::Fault::Code::Blocked});
                    return NGTCP2_ERR_CALLBACK_FAILURE;
                }
            }
            return 0;
        }
        catch (...)
        {
            Fatal_->Publish(std::current_exception());
            RecordBoundedFailure({Prism::Fault::Code::Blocked});
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }

} // namespace Prism::Quic::Detail
