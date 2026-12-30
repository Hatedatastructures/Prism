/**
 * @file PumpLoop.cpp
 * @brief 原生 QUIC 定时冲刷泵与生命周期循环追踪实现。
 */
#include <Prism/Protocols/Quic/Engine/Connection.hpp>

#include <Prism/Protocols/Quic/Session/Hooks.hpp>
#include <Prism/Protocols/Quic/Session/Reservation.hpp>
#include <Prism/Protocols/Quic/Session/Types.hpp>
#include <Prism/Protocols/Quic/Transfer/Admission.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <limits>
#include <utility>

namespace Prism::Quic::Detail
{
    auto QuicCore::RunPumpLoop()
        -> Net::awaitable<void>
    {
        while (!Closed_ && !RandomFailed_)
        {
            if (FlushPending_ && OutboundControlPackets_ < QuicLimits::MaxOutboundControlPackets)
            {
                QueueFlush();
                if (Closed_ || RandomFailed_)
                    co_return;
            }
            // pacing/ expiry 必须保留亚毫秒精度：BBR/拥塞控制的 pacing 间隔典型为几十到几百微秒，
            // 旧实现向上取整到整毫秒并加 1ms 地板，把每个 pacing tick 放大到毫秒级，
            // 吞吐被硬性封顶且空转 CPU。空闲连接无近期 expiry 时采用 5s 上限，消除 10 次/秒空唤醒。
            auto Delay = std::chrono::nanoseconds(5LL * 1000LL * 1000LL * 1000LL);
            if (Conn_)
            {
                const auto Current = Now();
                const auto Expiry = ngtcp2_conn_get_expiry2(Conn_);
                if (Expiry != std::numeric_limits<ngtcp2_tstamp>::max())
                {
                    if (Expiry <= Current)
                    {
                        const auto Result = ngtcp2_conn_handle_expiry(Conn_, Current);
                        if (Result != 0 || RandomFailed_ || Closed_)
                        {
                            CloseOnExecutor();
                            co_return;
                        }
                        QueueFlush();
                        WakeDatagramRetries();
                        WakeWriteProgressWaiters();
                        continue;
                    }
                    const auto Remaining = Expiry - Current;
                    const auto MaxDelayTicks = static_cast<ngtcp2_duration>(
                        std::chrono::duration_cast<std::chrono::nanoseconds>(Delay).count());
                    if (Remaining < MaxDelayTicks)
                    {
                        Delay = std::chrono::nanoseconds(Remaining);
                    }
                    if (Delay <= std::chrono::nanoseconds::zero())
                    {
                        // 到期即跑，不再人为放大到毫秒。
                        Delay = std::chrono::nanoseconds(1);
                    }
                }
            }
            const auto TimerError = co_await PumpTimer_.Wait(Delay);
            if (Closed_)
            {
                co_return;
            }
            if (!TimerError && Conn_)
            {
                const auto Current = Now();
                if (ngtcp2_conn_get_expiry2(Conn_) <= Current)
                {
                    const auto Result = ngtcp2_conn_handle_expiry(Conn_, Current);
                    if (Result != 0 || RandomFailed_ || Closed_)
                    {
                        CloseOnExecutor();
                        co_return;
                    }
                    WakeDatagramRetries();
                }
                QueueFlush();
                WakeWriteProgressWaiters();
            }
        }
        if (RandomFailed_ && !Closed_)
        {
            CloseOnExecutor();
        }
    }

    auto QuicCore::RefreshPumpTimer()
        -> void
    {
        if (!Closed_ && Conn_)
        {
            AdvancePumpTimer(ngtcp2_conn_get_expiry2(Conn_));
        }
    }

    auto QuicCore::AdvancePumpTimer(const ngtcp2_tstamp Deadline)
        -> void
    {
        if (Deadline == std::numeric_limits<ngtcp2_tstamp>::max())
        {
            return;
        }
        const auto Next = std::chrono::steady_clock::time_point{
            std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                std::chrono::nanoseconds(static_cast<std::chrono::nanoseconds::rep>(Deadline)))};
        PumpTimer_.Advance(Next);
    }

    auto QuicCore::QueueFlush()
        -> void
    try
    {
        if (NativeCallbackDepth_ != 0)
        {
            FlushPending_ = true;
            return;
        }
        if (OpenOutboundReservations_ != 0)
        {
            FlushPending_ = true;
            return;
        }
        if (Closed_ || RandomFailed_ || !Conn_ || !HasTransportCarrier())
        {
            if ((RandomFailed_ && !Closed_) || (CloseDeferred_ && !Closing_))
            {
                CloseOnExecutor();
            }
            return;
        }
        FlushPending_ = false;
        std::size_t WrittenPackets = 0U;
        ngtcp2_path_storage PathStorage{};
        const auto Local = LocalEndpoint();
        auto* Path = MakePath(PathStorage, Local, Peer_);
        const auto FlushTime = Now();
        for (std::size_t Count = 0; Count < 128; ++Count)
        {
            auto Reserved = OutboundReservation::TryReserve(Self(), true);
            if (!Reserved)
            {
                FlushPending_ = true;
                break;
            }
            auto& Reservation = *Reserved;
            auto& Packet = Reservation.Packet();
            ngtcp2_pkt_info PacketInfo{};
            const auto Length = ngtcp2_conn_write_pkt(Conn_, Path, &PacketInfo,
                reinterpret_cast<std::uint8_t*>(Packet.Data.data()), Packet.Data.size(), FlushTime);
            if (Closed_)
            {
                CloseOnExecutor();
                return;
            }
            if (RandomFailed_)
            {
                CloseOnExecutor();
                return;
            }
            if (Length < 0)
            {
                FailOutbound(std::error_code{static_cast<int>(Length), NgTcp2ErrorCategory()});
                return;
            }
            if (Length == 0)
            {
                break;
            }
            const auto Queued = Reservation.Queue(static_cast<std::size_t>(Length), *Path);
            if (!Queued)
            {
                RecordBoundedFailure(Queued.error());
                FailOutbound(ToStdError(Prism::Error::IoError));
                return;
            }
            ++WrittenPackets;
            if (Closed_ || !Conn_)
            {
                return;
            }
        }
        if (WrittenPackets != 0U)
        {
            ngtcp2_conn_update_pkt_tx_time(Conn_, FlushTime);
            RefreshPumpTimer();
        }
    }
    catch (const boost::system::system_error& Error)
    {
        FailOutbound(static_cast<std::error_code>(Error.code()));
    }
    catch (const std::system_error& Error)
    {
        FailOutbound(Error.code());
    }
    catch (const std::bad_alloc&)
    {
        FailOutbound(std::make_error_code(std::errc::not_enough_memory));
    }
    catch (...)
    {
        Fatal_->Publish(std::current_exception());
        FailOutbound(ToStdError(Prism::Error::IoError));
    }

    auto QuicCore::RunTrackedLoop(const LoopKind Kind)
        -> Net::awaitable<void>
    {
        if (Kind == LoopKind::Receive)
        {
            co_await RunReceiveLoop();
        }
        else if (Kind == LoopKind::IngressReceive)
        {
            co_await RunIngressReceiveLoop();
        }
        else if (Kind == LoopKind::Pump)
        {
            co_await RunPumpLoop();
        }
        else if (Kind == LoopKind::Send)
        {
            co_await RunSendLoop();
        }
        else
        {
            co_await RunDatagramWriteLoop();
        }
    }

    auto QuicCore::StartTrackedLoop(const LoopKind Kind)
        -> bool
    {
        if (!Loops_.Enter())
        {
            return false;
        }
        const auto Self = SharedOwner();
        auto Work = [Self, Kind]() -> Net::awaitable<void> { co_await Self->RunTrackedLoop(Kind); };
        try
        {
            if (Kind == LoopKind::Send)
            {
                const auto Cancellation = std::make_shared<Net::cancellation_signal>();
                SendCancellation_ = Cancellation;
                auto Complete = [Self, Cancellation](std::exception_ptr Error)
                {
                    if (Self->SendCancellation_ == Cancellation)
                        Self->SendCancellation_.reset();
                    Self->CompleteTrackedLoop(LoopKind::Send, std::move(Error));
                };
                Net::co_spawn(Executor_, std::move(Work),
                    Net::bind_cancellation_slot(Cancellation->slot(), std::move(Complete)));
            }
            else
            {
                auto Complete = [Self, Kind](std::exception_ptr Error)
                { Self->CompleteTrackedLoop(Kind, std::move(Error)); };
                Net::co_spawn(Executor_, std::move(Work), std::move(Complete));
            }
        }
        catch (...)
        {
            const auto Failure = std::current_exception();
            if (Kind == LoopKind::Send && !SendFailure_.Failed())
            {
                SendFailure_ = Prism::Fault::FromException(Failure, Prism::Fault::Code::IoError,
                    Prism::Fault::Code::IoError);
            }
            if (Kind == LoopKind::Send)
                SendCancellation_.reset();
            Fatal_->Publish(Failure);
            Loops_.Leave();
            return false;
        }
        return true;
    }

    auto QuicCore::CompleteTrackedLoop(const LoopKind Kind, std::exception_ptr Error) noexcept
        -> void
    {
        if (Error)
        {
            Fatal_->Publish(std::move(Error));
            RecordBoundedFailure({Prism::Fault::Code::Blocked});
            CloseOnExecutor();
        }
        else if (Kind != LoopKind::Send && Kind != LoopKind::DatagramWrite && !Closed_)
        {
            RecordBoundedFailure({Prism::Fault::Code::Blocked});
            CloseOnExecutor();
        }
        if (Kind == LoopKind::Send)
        {
            SendLoopSpawned_ = false;
            Sending_ = false;
            if (!Closed_ && !Outbound_.empty())
            {
                StartSendLoop();
            }
            if (!Sending_)
            {
                for (std::size_t Index = 0; Index < PendingSendDrainWaiters_; ++Index)
                {
                    if (!SendNotify_.try_send(boost::system::error_code{}))
                        break;
                }
            }
        }
        Loops_.Leave();
    }

    auto QuicCore::StartSendLoop()
        -> void
    {
        if (Closed_ || OpenOutboundReservations_ != 0 || Outbound_.empty())
        {
            return;
        }
        Sending_ = true;
        if (!SendLoopSpawned_)
        {
            SendLoopSpawned_ = true;
            if (!StartTrackedLoop(LoopKind::Send))
            {
                SendLoopSpawned_ = false;
                Sending_ = false;
                RecordBoundedFailure({Prism::Fault::Code::Blocked});
                CloseOnExecutor();
            }
            return;
        }
        (void)SendWake_.try_send(boost::system::error_code{});
    }

} // namespace Prism::Quic::Detail
