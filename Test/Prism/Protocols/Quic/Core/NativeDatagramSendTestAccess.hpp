/** @file NativeDatagramSendTestAccess.hpp @brief 仅供 QUIC 发送生命周期测试访问门控状态。 */
#pragma once

#include <Prism/Protocols/Quic/Native/Connection/Providers.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>

namespace Prism::Quic::Detail
{
    template <typename T>
    concept HasPendingFlowWaiters = requires(T& State) { State.PendingFlowWaiters; };

    template <typename T>
    concept HasFlowWakeCount = requires(T& State) { State.FlowWakeCount; };

    template <typename T>
    concept HasFlowNotify = requires(T& State) { State.FlowNotify; };

    template <typename T>
    concept HasWakeStreamFlowWaiter = requires(T& State) { WakeStreamFlowWaiter(State); };

    template <HasPendingFlowWaiters T>
    auto AddPendingFlowWaiters(std::size_t& Count, const std::shared_ptr<T>& State) noexcept -> void
    {
        if (State)
            Count += State->PendingFlowWaiters;
    }

    template <typename T>
    auto AddPendingFlowWaiters(std::size_t&, const std::shared_ptr<T>&) noexcept -> void
    {
    }

    template <HasPendingFlowWaiters T>
    [[nodiscard]] auto ReadPendingFlowWaiters(const std::shared_ptr<T>& State) noexcept -> std::size_t
    {
        return State ? State->PendingFlowWaiters : 0U;
    }

    template <typename T>
    [[nodiscard]] auto ReadPendingFlowWaiters(const std::shared_ptr<T>&) noexcept -> std::size_t
    {
        return 0U;
    }

    template <HasFlowWakeCount T>
    [[nodiscard]] auto ReadFlowWakeCount(const std::shared_ptr<T>& State) noexcept -> std::size_t
    {
        return State ? State->FlowWakeCount : 0U;
    }

    template <typename T>
    [[nodiscard]] auto ReadFlowWakeCount(const std::shared_ptr<T>&) noexcept -> std::size_t
    {
        return 0U;
    }

    template <HasWakeStreamFlowWaiter T>
    [[nodiscard]] auto WakeTargetFlowWaiter(T& State) -> decltype(WakeStreamFlowWaiter(State))
    {
        return WakeStreamFlowWaiter(State);
    }

    template <typename T>
    [[nodiscard]] auto WakeTargetFlowWaiter(T&) noexcept -> std::size_t
    {
        return 0U;
    }

    template <HasFlowNotify T>
    auto DrainTargetFlowNotifications(const std::shared_ptr<T>& State) -> void
    {
        if (!State)
            return;
        while (State->FlowNotify.try_receive([](boost::system::error_code) {}))
        {
        }
    }

    template <typename T>
    auto DrainTargetFlowNotifications(const std::shared_ptr<T>&) -> void
    {
    }

    struct NativeDatagramSendTestAccess final
    {
        [[nodiscard]] static auto Owner(NativeDatagram& Provider) -> std::shared_ptr<NativeConnection>
        {
            return Provider.Owner_.lock();
        }

        [[nodiscard]] static auto Executor(const NativeConnection& Connection) -> Net::any_io_executor
        {
            return Connection.Executor_;
        }

        [[nodiscard]] static auto State(NativeDatagram& Provider) -> std::shared_ptr<DatagramState>
        {
            return Provider.State_;
        }

        [[nodiscard]] static auto IsConnectionClosed(const NativeConnection& Connection) noexcept -> bool
        {
            return Connection.Closed_ || !Connection.Conn_;
        }

        /** @brief 在单线程 native 域中确认 writer 两次同步接收空探针并重新等待。 */
        [[nodiscard]] static auto ProbeWaitingWriter(NativeConnection& Connection) -> bool
        {
            const auto CanProbe = Connection.Datagram_ && Connection.DatagramWriteStarted_ &&
                !Connection.Datagram_->Outbound.ready();
            if (!CanProbe)
                return false;
            for (std::size_t Index = 0; Index < 2U; ++Index)
            {
                if (!Connection.Datagram_->Outbound.try_send_via_dispatch(boost::system::error_code{},
                        DatagramWireBuffer{}))
                    return false;
                if (Connection.Datagram_->Outbound.ready())
                    return false;
            }
            return true;
        }

        [[nodiscard]] static auto TakeWritePermit(NativeConnection& Connection) -> bool
        {
            return Connection.WritePermit_.try_receive([](boost::system::error_code) {});
        }

        [[nodiscard]] static auto ReturnWritePermit(NativeConnection& Connection) noexcept -> bool
        {
            return Connection.WritePermit_.try_send(boost::system::error_code{});
        }

        [[nodiscard]] static auto TakeReceiptPermits(NativeConnection& Connection) -> std::size_t
        {
            std::size_t Count = 0;
            while (Connection.ReceiptPermit_.try_receive([](boost::system::error_code) {}))
                ++Count;
            return Count;
        }

        [[nodiscard]] static auto ReturnReceiptPermits(NativeConnection& Connection, std::size_t Count)
            -> bool
        {
            for (std::size_t Index = 0; Index < Count; ++Index)
                if (!Connection.ReceiptPermit_.try_send(boost::system::error_code{}))
                    return false;
            return true;
        }

        [[nodiscard]] static auto ReceiptCapacity() noexcept -> std::size_t
        {
            return NativeConnection::MaxOutboundReceipts;
        }

        [[nodiscard]] static auto HasReceiptWaiter(const NativeConnection& Connection) noexcept -> bool
        {
            return Connection.PendingReceiptWaiters_ != 0U;
        }

        [[nodiscard]] static auto HasWriteWaiter(const NativeConnection& Connection) noexcept -> bool
        {
            return Connection.PendingWriteWaiters_ != 0U;
        }

        [[nodiscard]] static auto PendingFlowWaiters(const NativeConnection& Connection) noexcept
            -> std::size_t
        {
            std::size_t Count = Connection.PendingFlowWaiters_;
            for (const auto& [StreamId, State] : Connection.Streams_)
            {
                (void)StreamId;
                AddPendingFlowWaiters(Count, State);
            }
            return Count;
        }

        [[nodiscard]] static auto PendingFlowWaiters(const NativeConnection& Connection,
            const std::int64_t StreamId) noexcept -> std::size_t
        {
            const auto Iterator = Connection.Streams_.find(StreamId);
            return Iterator != Connection.Streams_.end() ? ReadPendingFlowWaiters(Iterator->second) : 0U;
        }

        [[nodiscard]] static auto PendingConnectionFlowWaiters(const NativeConnection& Connection) noexcept
            -> std::size_t
        {
            return Connection.PendingFlowWaiters_;
        }

        [[nodiscard]] static auto FlowWakeCount(const NativeConnection& Connection,
            const std::int64_t StreamId) noexcept -> std::size_t
        {
            const auto Iterator = Connection.Streams_.find(StreamId);
            return Iterator != Connection.Streams_.end() ? ReadFlowWakeCount(Iterator->second) : 0U;
        }

        static auto WakeConnectionFlowWaiters(NativeConnection& Connection) -> std::size_t
        {
            return Connection.WakeFlowWaiters();
        }

        static auto SetConnectionFlowWaiters(NativeConnection& Connection, const std::size_t Count) noexcept
            -> void
        {
            Connection.PendingFlowWaiters_ = Count;
        }

        static auto WakeFlowWaiters(NativeConnection& Connection) -> std::size_t
        {
            std::size_t Sent = Connection.WakeFlowWaiters();
            for (const auto& [StreamId, State] : Connection.Streams_)
            {
                (void)StreamId;
                if (State)
                    Sent += WakeTargetFlowWaiter(*State);
            }
            return Sent;
        }

        static auto DrainFlowNotifications(NativeConnection& Connection) noexcept -> void
        {
            while (Connection.FlowNotify_.try_receive([](boost::system::error_code) {}))
            {
            }
            for (auto& [StreamId, State] : Connection.Streams_)
            {
                (void)StreamId;
                DrainTargetFlowNotifications(State);
            }
        }

        [[nodiscard]] static auto HasOutboundSpaceWaiter(const NativeConnection& Connection) noexcept -> bool
        {
            return Connection.PendingOutboundSpaceWaiters_ != 0U;
        }

        /** @brief 检查 native write path 是否仍持有未提交的 outbound packet。 */
        [[nodiscard]] static auto HasOpenOutboundReservation(const NativeConnection& Connection) noexcept
            -> bool
        {
            return Connection.OpenOutboundReservations_ != 0U;
        }

        [[nodiscard]] static auto WaitForSendDrain(NativeConnection& Connection) -> Net::awaitable<bool>
        {
            co_return co_await Connection.WaitForSendDrain();
        }

        [[nodiscard]] static auto HasActiveDatagramSend(const NativeConnection& Connection) noexcept -> bool
        {
            return Connection.Datagram_ && Connection.Datagram_->ActiveSends;
        }

        [[nodiscard]] static auto IsSendDrainPending(const NativeConnection& Connection) noexcept -> bool
        {
            return Connection.Sending_ || !Connection.Outbound_.empty();
        }

        [[nodiscard]] static auto PendingSendDrainWaiters(const NativeConnection& Connection) noexcept
            -> std::size_t
        {
            return Connection.PendingSendDrainWaiters_;
        }

        [[nodiscard]] static auto StreamCreditRemaining(const NativeConnection& Connection,
            const std::int64_t StreamId) noexcept -> std::uint64_t
        {
            return Connection.Conn_ ? ngtcp2_conn_get_max_stream_data_left2(Connection.Conn_, StreamId) : 0U;
        }

        [[nodiscard]] static auto ConnectionCreditRemaining(const NativeConnection& Connection) noexcept
            -> std::uint64_t
        {
            return Connection.Conn_ ? ngtcp2_conn_get_max_data_left2(Connection.Conn_) : 0U;
        }

        static auto ExtendConnectionCredit(NativeConnection& Connection, const std::size_t Bytes) -> void
        {
            Connection.OnTerminalStreamReadConsumed(Bytes);
        }

        [[nodiscard]] static auto CongestionWindowRemaining(const NativeConnection& Connection) noexcept
            -> std::uint64_t
        {
            return Connection.Conn_ ? ngtcp2_conn_get_cwnd_left2(Connection.Conn_) : 0U;
        }

        [[nodiscard]] static auto OpenOutboundReservations(const NativeConnection& Connection) noexcept
            -> std::size_t
        {
            return Connection.OpenOutboundReservations_;
        }

        [[nodiscard]] static auto IsWritePermitReady(const NativeConnection& Connection) noexcept -> bool
        {
            return Connection.WritePermit_.ready();
        }

        [[nodiscard]] static auto OutboundQueueEntries(const NativeConnection& Connection) noexcept
            -> std::size_t
        {
            return Connection.Outbound_.size();
        }

        [[nodiscard]] static auto FrontOutboundPacketLength(const NativeConnection& Connection) noexcept
            -> std::size_t
        {
            return Connection.Outbound_.empty() ? 0U : Connection.Outbound_.front().Length;
        }

        [[nodiscard]] static auto OutboundDataPackets(const NativeConnection& Connection) noexcept
            -> std::size_t
        {
            return Connection.OutboundDataPackets_;
        }

        [[nodiscard]] static auto OutboundControlPackets(const NativeConnection& Connection) noexcept
            -> std::size_t
        {
            return Connection.OutboundControlPackets_;
        }

        [[nodiscard]] static auto IsOutboundSendActive(const NativeConnection& Connection) noexcept -> bool
        {
            return Connection.Sending_;
        }

        [[nodiscard]] static auto HasOutboundDataSpace(const NativeConnection& Connection) noexcept -> bool
        {
            return Connection.HasOutboundSpace();
        }

        static auto WakeOutboundWriter(NativeConnection& Connection) noexcept -> void
        {
            Connection.WakeOutboundWriter();
        }

        [[nodiscard]] static auto PendingWriteWaiters(const NativeConnection& Connection) noexcept
            -> std::size_t
        {
            return Connection.PendingWriteWaiters_;
        }

        [[nodiscard]] static auto MaxTxPacketBytes() noexcept -> std::size_t
        {
            return NativeConnection::MaxTxPacketBytes;
        }

        [[nodiscard]] static auto MaxOutboundDataPackets() noexcept -> std::size_t
        {
            return NativeConnection::MaxOutboundDataPackets;
        }

        /** @brief 只占用 outbound data 槽计数，制造确定性的空间等待。 */
        static auto FillOutboundDataSlots(NativeConnection& Connection) noexcept -> void
        {
            Connection.OutboundDataPackets_ = NativeConnection::MaxOutboundDataPackets;
        }

        /** @brief 释放一个模拟 outbound data 槽并唤醒空间等待者。 */
        static auto ReleaseOneOutboundDataSlot(NativeConnection& Connection) noexcept -> void
        {
            if (Connection.OutboundDataPackets_ == 0U)
                std::terminate();
            --Connection.OutboundDataPackets_;
            Connection.WakeOutboundWriter();
        }

        /** @brief 清除模拟槽计数；调用者必须先确认真实发送已排空。 */
        static auto ClearSimulatedOutboundDataSlots(NativeConnection& Connection) noexcept -> void
        {
            Connection.OutboundDataPackets_ = 0U;
            Connection.WakeOutboundWriter();
        }

        /** @brief 在连接 executor 上打开一个用于写许可隔离验证的双向流。 */
        [[nodiscard]] static auto OpenBidirectionalStream(NativeConnection& Connection)
            -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>
        {
            co_return co_await Connection.OpenStream(false);
        }
    };
} // namespace Prism::Quic::Detail
