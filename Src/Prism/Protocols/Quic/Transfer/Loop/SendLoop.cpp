/**
 * @file SendLoop.cpp
 * @brief 原生 QUIC 出站发包循环、写槽预约与流控唤醒实现。
 */
#include <Prism/Protocols/Quic/Engine/Connection.hpp>

#include <Prism/Protocols/Quic/Session/Reservation.hpp>
#include <Prism/Protocols/Quic/Session/Types.hpp>
#include <Prism/Protocols/Quic/Transfer/Admission.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/experimental/channel_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/system/system_error.hpp>

#if defined(_WIN32)
#include <Mswsock.h>
#include <Windows.h>
#ifndef UDP_SEND_MSG_SIZE
#define UDP_SEND_MSG_SIZE 2
#endif
#elif defined(__linux__)
#include <cerrno>
#include <netinet/udp.h>
#include <sys/socket.h>
#endif

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <system_error>
#include <utility>

namespace Prism::Quic::Detail
{
    /** @brief 发送批次的槽位、回执提交与后续写入唤醒。 */
    struct SendLoopOperation final
    {
        [[nodiscard]] static auto CompleteBatch(QuicSession& Owner, const std::size_t BatchCount,
            const std::error_code& NativeError)
            -> std::weak_ptr<DatagramSendControl>
        {
            std::weak_ptr<DatagramSendControl> CompletedReceipt;
            for (std::size_t Index = 0; Index < BatchCount && !Owner.Outbound_.empty(); ++Index)
            {
                auto& Front = Owner.Outbound_.front();
                const auto Control = Front.Control;
                const auto Receipt = Front.Receipt;
                if (Index == 0)
                {
                    CompletedReceipt =
                        std::exchange(Owner.SendingReceipt_, std::weak_ptr<DatagramSendControl>{});
                    Owner.SendingReceipt_.reset();
                }
                Owner.ReleaseOutboundSlot(Control);
                const auto CurrentReceipt = [&]() -> std::weak_ptr<DatagramSendControl>
                {
                    if (Index == 0)
                    {
                        return CompletedReceipt;
                    }
                    return Receipt;
                }();
                if (!NativeError && Index + 1 < BatchCount)
                {
                    Owner.CompleteDatagramReceipt(CurrentReceipt, {});
                }
                else if (!NativeError && Index + 1 == BatchCount)
                {
                    Owner.CompleteDatagramReceipt(CurrentReceipt, {});
                }
                Owner.Outbound_.pop_front();
                if (NativeError)
                {
                    Owner.SendingReceipt_ = CurrentReceipt;
                    break;
                }
            }
            return CompletedReceipt;
        }

        /** @brief 结束在途发送并保留关闭或原生发送错误。 */
        [[nodiscard]] static auto FinishSend(QuicSession& Owner, const boost::system::error_code& SendError,
            std::error_code& NativeError)
            -> bool
        {
            Owner.SendInFlight_ = false;
            if (Owner.Closed_)
            {
                const auto ReceiptError = [&]() -> std::error_code
                {
                    if (Owner.SendFailure_.Failed())
                    {
                        return Prism::Fault::ToNative(Owner.SendFailure_);
                    }
                    return ToStdError(Prism::Error::BrokenPipe);
                }();
                Owner.CompleteOutboundReceipts(ReceiptError);
                return false;
            }
            if (!NativeError && SendError)
            {
                NativeError = static_cast<std::error_code>(SendError);
            }
            return true;
        }

        /** @brief 判断发送错误是否属于可继续推进的瞬态 UDP 错误。 */
        [[nodiscard]] static auto IsTransientSendError(const boost::system::error_code& SendError,
            const std::error_code& NativeError) noexcept
            -> bool
        {
            return SendError == Net::error::message_size || SendError == Net::error::no_buffer_space ||
                SendError == Net::error::no_memory || SendError == Net::error::would_block ||
                SendError == Net::error::try_again || SendError == Net::error::interrupted ||
                SendError == Net::error::host_unreachable || SendError == Net::error::network_unreachable ||
                NativeError == std::make_error_code(std::errc::message_size) ||
                NativeError == std::make_error_code(std::errc::no_buffer_space);
        }

        /** @brief 服务端按同对端尝试同步批量发送，免去协程帧与错误向量分配。 */
        [[nodiscard]] static auto TrySendServerBatchSync(QuicSession& Owner,
            boost::system::error_code& SendError) noexcept
            -> std::optional<std::size_t>
        {
            const auto Peer = Owner.Outbound_.front().Peer;
            std::array<std::span<const std::byte>, 128> BatchSpans{};
            std::size_t Count = 0;
            for (const auto& Pending : Owner.Outbound_)
            {
                if (Count >= BatchSpans.size() || Pending.Peer != Peer || Pending.Length == 0)
                    break;
                BatchSpans[Count] = std::span<const std::byte>{Pending.Data.data(), Pending.Length};
                ++Count;
            }
            if (Count == 0U)
                return std::size_t{0U};
            return Owner.Sender_->TrySendBatchSync(
                std::span<const std::span<const std::byte>>{BatchSpans.data(), Count}, Peer, SendError);
        }

        /** @brief 服务端按同对端打包最多 128 个出站包并经共享发送器批量发送。 */
        [[nodiscard]] static auto SendServerBatch(QuicSession& Owner, boost::system::error_code& SendError)
            -> Net::awaitable<std::size_t>
        {
            const auto Peer = Owner.Outbound_.front().Peer;
            std::array<std::span<const std::byte>, 128> BatchSpans{};
            std::size_t Count = 0;
            for (const auto& Pending : Owner.Outbound_)
            {
                if (Count >= BatchSpans.size() || Pending.Peer != Peer || Pending.Length == 0)
                    break;
                BatchSpans[Count] = std::span<const std::byte>{Pending.Data.data(), Pending.Length};
                ++Count;
            }
            const auto BatchResults = co_await Owner.Sender_->SendBatch(
                std::span<const std::span<const std::byte>>{BatchSpans.data(), Count}, Peer);
            for (const auto& Result : BatchResults)
            {
                if (Result)
                {
                    SendError = Result;
                    break;
                }
            }
            if (BatchResults.size() < Count)
                co_return BatchResults.size();
            co_return Count;
        }

        static auto NotifySendDrained(QuicSession& Owner) noexcept
            -> void
        {
            Owner.Sending_ = false;
            for (std::size_t Index = 0U; Index < Owner.PendingSendDrainWaiters_; ++Index)
            {
                if (!Owner.SendNotify_.try_send(boost::system::error_code{}))
                    break;
            }
        }

        static auto WakeAfterSend(QuicSession& Owner)
            -> void
        {
            if (Owner.OpenOutboundReservations_ == 0)
                Owner.ClearRolledBackOutbound();
            Owner.WakeDatagramRetries();
            Owner.WakeOutboundWriter();
            if (Owner.FlushPending_ && Owner.OutboundControlPackets_ < QuicLimits::MaxOutboundControlPackets)
            {
                Owner.QueueFlush();
            }
        }
        /** @brief 单次客户端 USO 分段发送的载荷总长与单段长度。 */
        struct UsoSegments final
        {
            /** @brief 合并暂存区内的总字节数。 */
            std::size_t TotalBytes{0};
            /** @brief 单个 UDP 分段的字节数。 */
            std::size_t SegmentBytes{0};
        };

        /** @brief 客户端 USO 分段发送的探测与执行结果。 */
        enum class UsoSendResult : std::uint8_t
        {
            /** @brief 聚合批次已通过内核分段发送完成。 */
            Success,
            /** @brief 当前 socket 或平台不支持分段卸载。 */
            Unsupported,
            /** @brief 本次尝试未完成，应回落逐包发送。 */
            Failed,
        };

        /** @brief 使用平台 UDP 分段卸载一次发送多段同尺寸客户端数据包。 */
        [[nodiscard]] static auto SendClientUsoSegments(QuicSession& Owner, const Udp::endpoint& Peer,
            const UsoSegments Segments) noexcept
            -> UsoSendResult
        {
#ifdef _WIN32
            auto SendMsg = reinterpret_cast<LPFN_WSASENDMSG>(Owner.ClientUsoSendFn_);
            if (SendMsg == nullptr)
            {
                GUID Guid = WSAID_WSASENDMSG;
                DWORD Bytes = 0;
                if (WSAIoctl(Owner.Socket_->native_handle(), SIO_GET_EXTENSION_FUNCTION_POINTER, &Guid,
                        sizeof(Guid), &SendMsg, sizeof(SendMsg), &Bytes, nullptr, nullptr) != 0 ||
                    SendMsg == nullptr)
                {
                    return UsoSendResult::Unsupported;
                }
                Owner.ClientUsoSendFn_ = reinterpret_cast<void*>(SendMsg);
            }
            WSABUF Buffer{static_cast<ULONG>(Segments.TotalBytes),
                reinterpret_cast<CHAR*>(Owner.ClientUsoStaging_.data())};
            std::array<std::uint8_t, WSA_CMSG_SPACE(sizeof(DWORD))> Control{};
            WSAMSG Message{};
            Message.name = const_cast<sockaddr*>(Peer.data());
            Message.namelen = static_cast<int>(Peer.size());
            Message.lpBuffers = &Buffer;
            Message.dwBufferCount = 1;
            Message.Control.buf = reinterpret_cast<char*>(Control.data());
            Message.Control.len = static_cast<ULONG>(Control.size());
            auto* Header = WSA_CMSG_FIRSTHDR(&Message);
            Header->cmsg_level = IPPROTO_UDP;
            Header->cmsg_type = UDP_SEND_MSG_SIZE;
            Header->cmsg_len = WSA_CMSG_LEN(sizeof(DWORD));
            *reinterpret_cast<DWORD*>(WSA_CMSG_DATA(Header)) = static_cast<DWORD>(Segments.SegmentBytes);
            DWORD Sent = 0;
            const auto Result =
                SendMsg(Owner.Socket_->native_handle(), &Message, 0, &Sent, nullptr, nullptr);
            if (Result == 0 && Sent == Segments.TotalBytes)
            {
                Owner.ClientUsoState_ = ConnState::ClientUsoSupport::Supported;
                return UsoSendResult::Success;
            }
            const auto Error = WSAGetLastError();
            if (Result != 0 &&
                (Error == WSAEINVAL || Error == WSAEPFNOSUPPORT || Error == WSAEOPNOTSUPP ||
                    Error == WSAEPROTONOSUPPORT))
            {
                return UsoSendResult::Unsupported;
            }
            return UsoSendResult::Failed;
#elif defined(__linux__) && defined(UDP_SEGMENT)
            iovec Buffer{};
            Buffer.iov_base = Owner.ClientUsoStaging_.data();
            Buffer.iov_len = Segments.TotalBytes;
            std::array<std::uint8_t, CMSG_SPACE(sizeof(std::uint16_t))> Control{};
            msghdr Message{};
            Message.msg_name = const_cast<sockaddr*>(Peer.data());
            Message.msg_namelen = static_cast<socklen_t>(Peer.size());
            Message.msg_iov = &Buffer;
            Message.msg_iovlen = 1;
            Message.msg_control = Control.data();
            Message.msg_controllen = Control.size();
            auto* Header = CMSG_FIRSTHDR(&Message);
            Header->cmsg_level = SOL_UDP;
            Header->cmsg_type = UDP_SEGMENT;
            Header->cmsg_len = CMSG_LEN(sizeof(std::uint16_t));
            const auto SegmentLength = static_cast<std::uint16_t>(Segments.SegmentBytes);
            std::memcpy(CMSG_DATA(Header), &SegmentLength, sizeof(SegmentLength));
            const auto Sent = ::sendmsg(Owner.Socket_->native_handle(), &Message, MSG_DONTWAIT);
            if (Sent >= 0 && static_cast<std::size_t>(Sent) == Segments.TotalBytes)
            {
                Owner.ClientUsoState_ = ConnState::ClientUsoSupport::Supported;
                return UsoSendResult::Success;
            }
            if (Sent < 0 && (errno == EINVAL || errno == EOPNOTSUPP || errno == ENOPROTOOPT))
            {
                return UsoSendResult::Unsupported;
            }
            return UsoSendResult::Failed;
#else
            (void)Owner;
            (void)Peer;
            (void)Segments;
            return UsoSendResult::Unsupported;
#endif
        }

        /** @brief 尝试合并连续同对端同尺寸（含允许更短尾段）客户端包并通过 USO 一次发送。 */
        [[nodiscard]] static auto TrySendClientUsoRun(QuicSession& Owner, const std::size_t StartIndex,
            const std::size_t MaxBurst)
            -> std::size_t
        {
            const auto& Outbound = Owner.Outbound_;
            const auto& First = Outbound[StartIndex];
            if (Owner.ClientUsoState_ == ConnState::ClientUsoSupport::Unsupported ||
                First.Length < 256U || First.Length > 1472U)
            {
                return 0U;
            }
            constexpr std::size_t StagingBytes = 64000U;
            const auto Limit = (std::min)(Outbound.size(), MaxBurst);
            std::size_t RunLength = 1U;
            std::size_t TotalBytes = First.Length;
            while (StartIndex + RunLength < Limit)
            {
                const auto& Next = Outbound[StartIndex + RunLength];
                if (Next.Peer != First.Peer || Next.Length == 0U || Next.Length > First.Length ||
                    TotalBytes + Next.Length > StagingBytes)
                {
                    break;
                }
                TotalBytes += Next.Length;
                ++RunLength;
                if (Next.Length < First.Length)
                    break;
            }
            if (RunLength < 2U)
            {
                return 0U;
            }
            if (Owner.ClientUsoStaging_.size() < StagingBytes)
            {
                Owner.ClientUsoStaging_.resize(StagingBytes);
            }
            std::size_t Offset = 0U;
            for (std::size_t Segment = 0U; Segment < RunLength; ++Segment)
            {
                const auto Len = Outbound[StartIndex + Segment].Length;
                std::memcpy(Owner.ClientUsoStaging_.data() + Offset,
                    Outbound[StartIndex + Segment].Data.data(), Len);
                Offset += Len;
            }
            const auto Sent = SendClientUsoSegments(Owner, First.Peer, UsoSegments{Offset, First.Length});
            if (Sent == UsoSendResult::Success)
            {
                return RunLength;
            }
            if (Sent == UsoSendResult::Unsupported)
            {
                Owner.ClientUsoState_ = ConnState::ClientUsoSupport::Unsupported;
                std::vector<std::byte>{}.swap(Owner.ClientUsoStaging_);
            }
            return 0U;
        }

        /** @brief 客户端 UDP 非阻塞 USO 聚合与批量同步直发，免去协程帧分配。 */
        [[nodiscard]] static auto TrySendClientBurstSync(QuicSession& Owner,
            boost::system::error_code& SendError) noexcept
            -> std::optional<std::size_t>
        {
            constexpr std::size_t MaxClientSyncBurst = 128U;
            auto& Socket = *Owner.Socket_;
            if (!Socket.non_blocking())
                return std::nullopt;
            const auto& Outbound = Owner.Outbound_;
            std::size_t SyncSent = 0U;
            while (SyncSent < MaxClientSyncBurst && SyncSent < Outbound.size())
            {
                const auto& Packet = Outbound[SyncSent];
                if (Packet.Length == 0U)
                    break;
                const auto UsoSent = TrySendClientUsoRun(Owner, SyncSent, MaxClientSyncBurst);
                if (UsoSent > 0U)
                {
                    SyncSent += UsoSent;
                    continue;
                }
                boost::system::error_code DirectError;
                const auto Sent =
                    Socket.send_to(Net::buffer(Packet.Data.data(), Packet.Length), Packet.Peer, 0, DirectError);
                if (!DirectError)
                {
                    if (Sent != Packet.Length)
                    {
                        if (SyncSent == 0U)
                        {
                            SendError = boost::system::errc::make_error_code(boost::system::errc::message_size);
                            return std::size_t{1U};
                        }
                        break;
                    }
                    ++SyncSent;
                    continue;
                }
                if (DirectError == Net::error::would_block || DirectError == Net::error::try_again)
                    break;
                if (SyncSent == 0U)
                {
                    SendError = DirectError;
                    return std::size_t{1U};
                }
                break;
            }
            if (SyncSent == 0U)
                return std::nullopt;
            return SyncSent;
        }

        /** @brief 客户端非阻塞直发受阻或阻塞套接字时回退单包异步发送。 */
        [[nodiscard]] static auto SendClientOneAsync(QuicSession& Owner, boost::system::error_code& SendError)
            -> Net::awaitable<std::size_t>
        {
            auto& Socket = *Owner.Socket_;
            const auto& Packet = Owner.Outbound_.front();
            const auto Sent = co_await Socket.async_send_to(Net::buffer(Packet.Data.data(), Packet.Length),
                Packet.Peer, Net::redirect_error(Net::use_awaitable, SendError));
            if (!SendError && Sent != Packet.Length)
                SendError = boost::system::errc::make_error_code(boost::system::errc::message_size);
            co_return 1U;
        }
    };

    auto QuicCore::RunSendLoop()
        -> Net::awaitable<void>
    {
        while (!Closed_)
        {
            while (!Closed_ && OpenOutboundReservations_ == 0 && !Outbound_.empty())
            {
                boost::system::error_code SendError;
                std::error_code NativeError;
                SendInFlight_ = true;
                std::size_t BatchCount = 1;
                try
                {
                    if (Role_ == EndpointRole::Server)
                    {
                        if (const auto Sync = SendLoopOperation::TrySendServerBatchSync(Self(), SendError))
                            BatchCount = *Sync;
                        else
                            BatchCount = co_await SendLoopOperation::SendServerBatch(Self(), SendError);
                    }
                    else if (const auto Sync = SendLoopOperation::TrySendClientBurstSync(Self(), SendError))
                        BatchCount = *Sync;
                    else
                        BatchCount = co_await SendLoopOperation::SendClientOneAsync(Self(), SendError);
                }
                catch (const boost::system::system_error& Error)
                {
                    SendError = Error.code();
                }
                catch (const std::system_error& Error)
                {
                    NativeError = Error.code();
                }
                catch (...)
                {
                    Fatal_->Publish(std::current_exception());
                    RecordBoundedFailure({Prism::Fault::Code::Blocked});
                    NativeError = ToStdError(Prism::Error::IoError);
                }
                if (!SendLoopOperation::FinishSend(Self(), SendError, NativeError))
                    co_return;
                // 保留首包回执到本轮退栈，失败时由关闭路径统一回收。
                const auto CompletedReceipt =
                    SendLoopOperation::CompleteBatch(Self(), BatchCount, NativeError);
                (void)CompletedReceipt;
                if (Closed_ &&
                    (SendError == Net::error::operation_aborted ||
                        SendError == Net::experimental::error::channel_cancelled ||
                        NativeError == std::make_error_code(std::errc::operation_canceled)))
                {
                    co_return;
                }
                if (NativeError)
                {
                    if (SendLoopOperation::IsTransientSendError(SendError, NativeError) && !Closed_)
                    {
                        SendLoopOperation::WakeAfterSend(Self());
                        continue;
                    }
                    if (!SendFailure_.Failed())
                        SendFailure_ = Prism::Fault::FromNative(NativeError);
                    CloseOnExecutor();
                    co_return;
                }
                if (!Closed_)
                {
                    SendLoopOperation::WakeAfterSend(Self());
                    if (Role_ != EndpointRole::Server && BatchCount >= 128U && !Outbound_.empty())
                    {
                        co_await Net::post(Executor_, Net::use_awaitable);
                    }
                }
            }
            if (Closed_)
                break;
            SendLoopOperation::NotifySendDrained(Self());
            SendWake_.reset();
            if (Closed_)
                break;
            if (OpenOutboundReservations_ == 0 && !Outbound_.empty())
            {
                Sending_ = true;
                continue;
            }
            boost::system::error_code WakeError;
            co_await SendWake_.async_receive(Net::redirect_error(Net::use_awaitable, WakeError));
            if (WakeError || Closed_)
                break;
            Sending_ = true;
        }
    }

    auto QuicCore::RunDatagramWriteLoop()
        -> Net::awaitable<void>
    {
        const auto Self = SharedOwner();
        while (!Closed_ && Datagram_ && !Datagram_->Closed)
        {
            boost::system::error_code ReceiveError;
            auto Data = co_await Datagram_->Outbound.async_receive(
                Net::redirect_error(Net::use_awaitable, ReceiveError));
            if (ReceiveError)
            {
                if (ReceiveError == Net::experimental::error::channel_cancelled)
                {
                    if (!Closed_ && Datagram_ && !Datagram_->Closed)
                        continue;
                    co_return;
                }
                if (!Closed_)
                    FailOutbound(static_cast<std::error_code>(ReceiveError));
                co_return;
            }
            std::error_code WriteError;
            const auto Written =
                co_await Self->WriteDatagramOnExecutor(Data, WriteError, DatagramSendScope::AcceptedQueue);
            if (WriteError || Written != Data.size())
            {
                if (Datagram_ && Datagram_->Closed && WriteError == ToStdError(Prism::Error::BrokenPipe))
                    co_return;
                if (!WriteError)
                    WriteError = ToStdError(Prism::Error::IoError);
                FailOutbound(WriteError);
                co_return;
            }
        }
    }

    auto QuicCore::WaitForSendDrain()
        -> Net::awaitable<bool>
    {
        while (!Closed_ && (Sending_ || !Outbound_.empty()))
        {
            if (PendingSendDrainWaiters_ >= QuicLimits::MaxPendingWriteWaiters)
            {
                co_return false;
            }
            WaiterReservation Waiter{PendingSendDrainWaiters_};
            boost::system::error_code NotifyError;
            co_await SendNotify_.async_receive(Net::redirect_error(Net::use_awaitable, NotifyError));
            if (NotifyError)
            {
                co_return false;
            }
        }
        co_return !Closed_;
    }

    auto QuicCore::WaitForWritePermit(Net::cancellation_slot Slot)
        -> Net::awaitable<boost::system::error_code>
    {
        if (Closed_)
            co_return Net::error::operation_aborted;
        boost::system::error_code Error;
        const auto Acquired =
            WritePermit_.try_receive([&Error](const boost::system::error_code Value) { Error = Value; });
        if (Acquired)
            co_return Error;
        if (PendingWriteWaiters_ >= QuicLimits::MaxPendingWriteWaiters)
        {
            co_return Net::error::no_buffer_space;
        }
        WaiterReservation Waiter{PendingWriteWaiters_};
        co_await WritePermit_.async_receive(
            Net::bind_cancellation_slot(Slot, Net::redirect_error(Net::use_awaitable, Error)));
        co_return Error;
    }

    auto QuicCore::WaitForOutboundSpace(std::shared_ptr<StreamState> State, Net::cancellation_slot Slot,
        const std::atomic<bool>* CancelRequested)
        -> Net::awaitable<boost::system::error_code>
    {
        /** @brief 判断本次调用者是否已请求取消，包括早于异步挂接到达的取消。 */
        const auto IsCancelRequested = [CancelRequested]() noexcept
        { return CancelRequested && CancelRequested->load(std::memory_order_acquire); };
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (Cancellation.cancelled() != Net::cancellation_type::none || IsCancelRequested())
            co_return Net::error::operation_aborted;
        if (NativeCallbackDepth_ != 0)
        {
            co_await Net::post(Executor_, Net::use_awaitable);
        }
        while (!Closed_ && Conn_ && !HasOutboundSpace() &&
            (!State || (!State->Closed && !State->PeerStopSending)))
        {
            if (IsCancelRequested())
                co_return Net::error::operation_aborted;
            WaiterReservation Waiter{PendingOutboundSpaceWaiters_};
            boost::system::error_code Error;
            co_await OutboundSpaceNotify_.async_receive(
                Net::bind_cancellation_slot(Slot, Net::redirect_error(Net::use_awaitable, Error)));
            if (Error)
            {
                co_return Error;
            }
        }
        if (Closed_ || !Conn_ || (State && (State->Closed || State->PeerStopSending)))
        {
            co_return Net::error::operation_aborted;
        }
        if (Cancellation.cancelled() != Net::cancellation_type::none || IsCancelRequested())
            co_return Net::error::operation_aborted;
        co_return boost::system::error_code{};
    }

    auto QuicCore::HasOutboundSpace() const noexcept
        -> bool
    {
        return OutboundDataPackets_ < QuicLimits::MaxOutboundDataPackets;
    }

    auto QuicCore::ReleaseOutboundSlot(const bool Control) noexcept
        -> void
    {
        auto& Count = [&]() -> std::size_t&
        {
            if (Control)
            {
                return OutboundControlPackets_;
            }
            return OutboundDataPackets_;
        }();
        if (Count == 0)
        {
            std::terminate();
        }
        --Count;
    }

    auto QuicCore::ClearRolledBackOutbound()
        -> void
    {
        if (RolledBackOutboundPackets_ == 0)
            return;
        if (OpenOutboundReservations_ != 0 || SendInFlight_)
            std::terminate();
        for (const auto& Packet : Outbound_)
        {
            if (Packet.Length == 0)
                ReleaseOutboundSlot(Packet.Control);
        }
        std::erase_if(Outbound_, [](const QuicPacket& Packet) { return Packet.Length == 0; });
        RolledBackOutboundPackets_ = 0;
    }

    auto QuicCore::RetireOutboundReservation()
        -> void
    {
        if (OpenOutboundReservations_ == 0)
            std::terminate();
        --OpenOutboundReservations_;
        if (OpenOutboundReservations_ == 0 && !SendInFlight_)
        {
            if (Closed_)
            {
                const auto Error = [&]() -> std::error_code
                {
                    if (SendFailure_.Failed())
                    {
                        return Prism::Fault::ToNative(SendFailure_);
                    }
                    return ToStdError(Prism::Error::BrokenPipe);
                }();
                CompleteOutboundReceipts(Error);
            }
            else if (RolledBackOutboundPackets_ != 0)
            {
                ClearRolledBackOutbound();
                WakeOutboundWriter();
            }
        }
        StartSendLoop();
        if (FlushPending_)
            QueueFlush();
    }

    auto QuicCore::WakeOutboundWriter(const bool All)
        -> void
    {
        const auto Available = QuicLimits::MaxOutboundDataPackets - OutboundDataPackets_;
        const auto Count = [&]() -> std::size_t
        {
            if (All)
            {
                return PendingOutboundSpaceWaiters_;
            }
            return (std::min)(PendingOutboundSpaceWaiters_, Available);
        }();
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            if (!OutboundSpaceNotify_.try_send(boost::system::error_code{}))
                break;
        }
    }

    auto QuicCore::WakeWriteProgressWaiters()
        -> void
    {
        const boost::system::error_code Ready{};
        std::size_t Sent = 0U;
        while (Sent < PendingWriteProgressWaiters_ && WriteProgressNotify_.try_send(Ready))
            ++Sent;
    }

    auto QuicCore::WakeFlowWaiters()
        -> std::size_t
    {
        const boost::system::error_code Ready{};
        std::size_t Sent = 0U;
        while (Sent < PendingFlowWaiters_ && FlowNotify_.try_send(Ready))
            ++Sent;
        return Sent;
    }

    auto QuicCore::FailOutbound(const std::error_code Error)
        -> void
    {
        if (!SendFailure_.Failed())
            SendFailure_ = Prism::Fault::FromNative(Error);
        RecordBoundedFailure({Prism::Fault::Code::Blocked});
        CloseOnExecutor();
    }

    auto QuicCore::CompleteOutboundReceipts(const std::error_code Error)
        -> void
    {
        CompleteDatagramReceipt(SendingReceipt_, Error);
        SendingReceipt_.reset();
        if (SendInFlight_ || OpenOutboundReservations_ != 0)
        {
            // sender 或未提交预约仍借用队列项时，只交付回执，等借用退栈再释放存储。
            for (const auto& Packet : Outbound_)
            {
                if (Packet.Length != 0)
                    CompleteDatagramReceipt(Packet.Receipt, Error);
            }
            return;
        }
        for (const auto& Packet : Outbound_)
        {
            if (Packet.Length != 0)
                CompleteDatagramReceipt(Packet.Receipt, Error);
            ReleaseOutboundSlot(Packet.Control);
        }
        Outbound_.clear();
        RolledBackOutboundPackets_ = 0;
    }
} // namespace Prism::Quic::Detail
