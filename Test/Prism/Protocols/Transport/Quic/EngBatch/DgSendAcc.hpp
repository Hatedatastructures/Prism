/** @file DgSendAcc.hpp @brief 仅供 QUIC 发送生命周期测试访问门控状态。 */
#pragma once

#include <Prism/Protocols/Transport/Quic/Session/Providers.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>

namespace Prism::Quic::Detail
{
    /**
     * @brief 检查状态是否提供流控等待者计数。
     * @tparam T 待检查的状态类型。
     */
    template <typename T>
    concept HasPendingFlowWaiters = requires(T& State) { State.PendingFlowWaiters; };

    /**
     * @brief 检查状态是否提供流控唤醒计数。
     * @tparam T 待检查的状态类型。
     */
    template <typename T>
    concept HasFlowWakeCount = requires(T& State) { State.FlowWakeCount; };

    /**
     * @brief 检查状态是否提供流控通知通道。
     * @tparam T 待检查的状态类型。
     */
    template <typename T>
    concept HasFlowNotify = requires(T& State) { State.FlowNotify; };

    /**
     * @brief 检查类型是否支持唤醒一个流控等待者。
     * @tparam T 待检查的状态类型。
     */
    template <typename T>
    concept HasWakeStreamFlowWaiter = requires(T& State) { WakeStreamFlowWaiter(State); };

    /**
     * @brief 累加状态当前登记的流控写入等待者。
     * @tparam T 提供等待者计数的状态类型。
     * @param[in,out] Count 接收累加值的计数。
     * @param State 可空的共享状态，仅非空时读取。
     */
    template <HasPendingFlowWaiters T>
    auto AddPendingFlowWaiters(std::size_t& Count, const std::shared_ptr<T>& State) noexcept
        -> void
    {
        if (State)
            Count += State->PendingFlowWaiters;
    }

    /**
     * @brief 对不支持等待者计数的状态保持总数不变。
     * @tparam T 不支持等待者计数的状态类型。
     * @param 1 保持不变的计数。
     * @param 2 不参与访问的共享状态。
     */
    template <typename T>
    auto AddPendingFlowWaiters(std::size_t&, const std::shared_ptr<T>&) noexcept
        -> void
    {
    }

    /**
     * @brief 读取状态当前登记的流控写入等待者。
     * @tparam T 提供等待者计数的状态类型。
     * @param State 可空的共享状态，仅非空时读取。
     * @return 状态存在时返回等待者数，否则返回零。
     */
    template <HasPendingFlowWaiters T>
    [[nodiscard]] auto ReadPendingFlowWaiters(const std::shared_ptr<T>& State) noexcept
        -> std::size_t
    {
        if (State)
        {
            return State->PendingFlowWaiters;
        }
        return 0U;
    }

    /**
     * @brief 对不支持等待者计数的状态返回零。
     * @tparam T 不支持等待者计数的状态类型。
     * @param 1 不参与访问的共享状态。
     * @return 始终返回零。
     */
    template <typename T>
    [[nodiscard]] auto ReadPendingFlowWaiters(const std::shared_ptr<T>&) noexcept
        -> std::size_t
    {
        return 0U;
    }

    /**
     * @brief 读取状态已成功投递的流控唤醒次数。
     * @tparam T 提供唤醒计数的状态类型。
     * @param State 可空的共享状态，仅非空时读取。
     * @return 状态存在时返回投递次数，否则返回零。
     */
    template <HasFlowWakeCount T>
    [[nodiscard]] auto ReadFlowWakeCount(const std::shared_ptr<T>& State) noexcept
        -> std::size_t
    {
        if (State)
        {
            return State->FlowWakeCount;
        }
        return 0U;
    }

    /**
     * @brief 对不支持唤醒计数的状态返回零。
     * @tparam T 不支持唤醒计数的状态类型。
     * @param 1 不参与访问的共享状态。
     * @return 始终返回零。
     */
    template <typename T>
    [[nodiscard]] auto ReadFlowWakeCount(const std::shared_ptr<T>&) noexcept
        -> std::size_t
    {
        return 0U;
    }

    /**
     * @brief 尝试唤醒目标状态登记的一个流控等待者。
     * @tparam T 支持流控唤醒的状态类型。
     * @param State 目标状态；调用期间保持有效。
     * @return 底层唤醒结果；成功投递通常为 1，否则为 0。
     */
    template <HasWakeStreamFlowWaiter T>
    [[nodiscard]] auto WakeTargetFlowWaiter(T& State)
        -> decltype(WakeStreamFlowWaiter(State))
    {
        return WakeStreamFlowWaiter(State);
    }

    /**
     * @brief 对不支持流控唤醒的状态返回零。
     * @tparam T 不支持流控唤醒的状态类型。
     * @param 1 不参与唤醒的状态。
     * @return 始终返回零。
     */
    template <typename T>
    [[nodiscard]] auto WakeTargetFlowWaiter(T&) noexcept
        -> std::size_t
    {
        return 0U;
    }

    /**
     * @brief 取出并丢弃状态中的全部流控通知。
     * @tparam T 提供流控通知通道的状态类型。
     * @param State 可空的共享状态；非空时同步排空其通知。
     */
    template <HasFlowNotify T>
    auto DrainTargetFlowNotifications(const std::shared_ptr<T>& State)
        -> void
    {
        if (!State)
            return;
        while (State->FlowNotify.try_receive([](boost::system::error_code) {}))
        {
        }
    }

    /**
     * @brief 对不支持通知通道的状态不作处理。
     * @tparam T 不支持通知通道的状态类型。
     * @param 1 不参与访问的共享状态。
     */
    template <typename T>
    auto DrainTargetFlowNotifications(const std::shared_ptr<T>&)
        -> void
    {
    }

    /** @brief 供发送生命周期测试读取和控制连接内部状态。 */
    struct DgSendAcc final
    {
        /**
         * @brief 取得数据报提供者当前关联的连接。
         * @param Provider 仅用于读取弱引用的提供者。
         * @return 连接仍存在时返回共享句柄，否则返回空句柄。
         */
        [[nodiscard]] static auto Owner(NativeDatagram& Provider)
            -> std::shared_ptr<QuicSession>
        {
            return Provider.Owner_.lock();
        }

        /**
         * @brief 复制原生连接的执行器。
         * @param Connection 待查询的连接。
         * @return 连接保存的执行器副本；连接为空配置时可能为空。
         */
        [[nodiscard]] static auto Executor(const QuicSession& Connection)
            -> Net::any_io_executor
        {
            return Connection.Executor_;
        }

        /**
         * @brief 取得数据报提供者共享持有的接收状态。
         * @param Provider 仅用于读取共享状态的提供者。
         * @return 提供者保存的共享状态。
         */
        [[nodiscard]] static auto State(NativeDatagram& Provider)
            -> std::shared_ptr<DatagramState>
        {
            return Provider.State_;
        }

        /**
         * @brief 检查连接关闭标记或原生连接句柄状态。
         * @param Connection 待查询的连接。
         * @return 已设置关闭标记或原生连接缺失时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsConnectionClosed(const QuicSession& Connection) noexcept
            -> bool
        {
            return Connection.Closed_ || !Connection.Conn_;
        }

        /**
         * @brief 检查写入循环能否同步消费两次空探针。
         * @param Connection 在原生连接执行域访问的连接。
         * @return 两次探针均被同步消费时为 true，否则为 false。
         */
        [[nodiscard]] static auto ProbeWaitingWriter(QuicSession& Connection)
            -> bool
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

        /**
         * @brief 同步尝试取走写入许可。
         * @param Connection 待修改的连接；须在其执行域串行访问。
         * @return 成功取走许可时返回 true，通道为空或关闭时返回 false。
         */
        [[nodiscard]] static auto TakeWritePermit(QuicSession& Connection)
            -> bool
        {
            return Connection.WritePermit_.try_receive([](boost::system::error_code) {});
        }

        /**
         * @brief 同步尝试归还写入许可。
         * @param Connection 待修改的连接；须在其执行域串行访问。
         * @return 通道接纳许可时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto ReturnWritePermit(QuicSession& Connection) noexcept
            -> bool
        {
            return Connection.WritePermit_.try_send(boost::system::error_code{});
        }

        /**
         * @brief 同步取走当前可用的全部发送回执许可。
         * @param Connection 待修改的连接；须在其执行域串行访问。
         * @return 实际取走的许可数量。
         */
        [[nodiscard]] static auto TakeReceiptPermits(QuicSession& Connection)
            -> std::size_t
        {
            std::size_t Count = 0;
            while (Connection.ReceiptPermit_.try_receive([](boost::system::error_code) {}))
                ++Count;
            return Count;
        }

        /**
         * @brief 尝试归还指定数量的发送回执许可。
         * @param Connection 待修改的连接；须在其执行域串行访问。
         * @param Count 最多尝试归还的许可数。
         * @return 全部许可均被通道接纳时返回 true，否则返回 false。
         * @note 返回 false 时，此前已成功归还的许可不会回滚。
         */
        [[nodiscard]] static auto ReturnReceiptPermits(QuicSession& Connection, std::size_t Count)
            -> bool
        {
            for (std::size_t Index = 0; Index < Count; ++Index)
                if (!Connection.ReceiptPermit_.try_send(boost::system::error_code{}))
                    return false;
            return true;
        }

        /**
         * @brief 查询发送回执许可的固定容量。
         * @return 编译期配置的最大回执许可数。
         */
        [[nodiscard]] static auto ReceiptCapacity() noexcept
            -> std::size_t
        {
            return QuicLimits::MaxOutboundReceipts;
        }

        /**
         * @brief 检查是否存在等待发送回执的调用者。
         * @param Connection 待查询的连接。
         * @return 等待者计数非零时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto HasReceiptWaiter(const QuicSession& Connection) noexcept
            -> bool
        {
            return Connection.PendingReceiptWaiters_ != 0U;
        }

        /**
         * @brief 检查是否存在等待写入许可的调用者。
         * @param Connection 待查询的连接。
         * @return 等待者计数非零时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto HasWriteWaiter(const QuicSession& Connection) noexcept
            -> bool
        {
            return Connection.PendingWriteWaiters_ != 0U;
        }

        /**
         * @brief 汇总连接与全部流登记的流控写入等待者。
         * @param Connection 待查询的连接；须在其执行域读取流表。
         * @return 连接和活动流当前登记的等待者总数。
         */
        [[nodiscard]] static auto PendingFlowWaiters(const QuicSession& Connection) noexcept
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

        /**
         * @brief 读取指定流登记的流控写入等待者。
         * @param Connection 待查询的连接；须在其执行域读取流表。
         * @param StreamId 要查找的 QUIC 流标识。
         * @return 流存在时返回其等待者数，否则返回零。
         */
        [[nodiscard]] static auto PendingFlowWaiters(const QuicSession& Connection,
            const std::int64_t StreamId) noexcept
            -> std::size_t
        {
            const auto Iterator = Connection.Streams_.find(StreamId);
            if (Iterator != Connection.Streams_.end())
            {
                return ReadPendingFlowWaiters(Iterator->second);
            }
            return 0U;
        }

        /**
         * @brief 读取连接级流控写入等待者。
         * @param Connection 待查询的连接。
         * @return 连接级等待者计数。
         */
        [[nodiscard]] static auto PendingConnectionFlowWaiters(const QuicSession& Connection) noexcept
            -> std::size_t
        {
            return Connection.PendingFlowWaiters_;
        }

        /**
         * @brief 读取指定流已成功投递的流控唤醒次数。
         * @param Connection 待查询的连接；须在其执行域读取流表。
         * @param StreamId 要查找的 QUIC 流标识。
         * @return 流存在时返回唤醒次数，否则返回零。
         */
        [[nodiscard]] static auto FlowWakeCount(const QuicSession& Connection,
            const std::int64_t StreamId) noexcept
            -> std::size_t
        {
            const auto Iterator = Connection.Streams_.find(StreamId);
            if (Iterator != Connection.Streams_.end())
            {
                return ReadFlowWakeCount(Iterator->second);
            }
            return 0U;
        }

        /**
         * @brief 尝试唤醒连接级流控等待者。
         * @param Connection 待修改的连接；须在其执行域串行访问。
         * @return 成功投递通知的等待者数量。
         */
        static auto WakeConnectionFlowWaiters(QuicSession& Connection)
            -> std::size_t
        {
            return Connection.WakeFlowWaiters();
        }

        /**
         * @brief 设置连接级流控写入等待者计数。
         * @param Connection 待修改的连接。
         * @param Count 要保存的非负等待者数量。
         */
        static auto SetConnectionFlowWaiters(QuicSession& Connection, const std::size_t Count) noexcept
            -> void
        {
            Connection.PendingFlowWaiters_ = Count;
        }

        /**
         * @brief 尝试唤醒连接及每个活动流的一个流控等待者。
         * @param Connection 待修改的连接；须在其执行域串行访问。
         * @return 连接和流成功投递的通知总数。
         */
        static auto WakeFlowWaiters(QuicSession& Connection)
            -> std::size_t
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

        /**
         * @brief 同步取走连接和全部流中的流控通知。
         * @param Connection 待修改的连接；须在其执行域串行访问。
         */
        static auto DrainFlowNotifications(QuicSession& Connection) noexcept
            -> void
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

        /**
         * @brief 检查是否存在等待 outbound 数据空间的调用者。
         * @param Connection 待查询的连接。
         * @return 等待者计数非零时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto HasOutboundSpaceWaiter(const QuicSession& Connection) noexcept
            -> bool
        {
            return Connection.PendingOutboundSpaceWaiters_ != 0U;
        }

        /**
         * @brief 检查 native write path 是否仍持有未提交的 outbound packet。
         * @param Connection 待查询的连接。
         * @return 仍存在打开预约时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto HasOpenOutboundReservation(const QuicSession& Connection) noexcept
            -> bool
        {
            return Connection.OpenOutboundReservations_ != 0U;
        }

        /**
         * @brief 等待发送循环与发送队列排空。
         * @param Connection 原生连接；等待期间保持有效。
         * @return 排空且连接仍开放时返回 true；关闭、等待者达上限或通知失败时返回 false。
         */
        [[nodiscard]] static auto WaitForSendDrain(QuicSession& Connection)
            -> Net::awaitable<bool>
        {
            co_return co_await Connection.WaitForSendDrain();
        }

        /**
         * @brief 检查接收状态是否登记了活动数据报发送。
         * @param Connection 待查询的连接。
         * @return 接收状态存在且发送链非空时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto HasActiveDatagramSend(const QuicSession& Connection) noexcept
            -> bool
        {
            return Connection.Datagram_ && Connection.Datagram_->ActiveSends;
        }

        /**
         * @brief 检查发送循环是否仍有活动或队列包。
         * @param Connection 待查询的连接。
         * @return 正在发送或发送队列非空时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsSendDrainPending(const QuicSession& Connection) noexcept
            -> bool
        {
            return Connection.Sending_ || !Connection.Outbound_.empty();
        }

        /**
         * @brief 读取发送排空等待者数量。
         * @param Connection 待查询的连接。
         * @return 当前登记的等待者数。
         */
        [[nodiscard]] static auto PendingSendDrainWaiters(const QuicSession& Connection) noexcept
            -> std::size_t
        {
            return Connection.PendingSendDrainWaiters_;
        }

        /**
         * @brief 读取指定流剩余的发送额度。
         * @param Connection 待查询的连接。
         * @param StreamId 要查询的 QUIC 流标识。
         * @return 原生连接存在时返回剩余额度，否则返回零。
         */
        [[nodiscard]] static auto StreamCreditRemaining(const QuicSession& Connection,
            const std::int64_t StreamId) noexcept
            -> std::uint64_t
        {
            if (Connection.Conn_)
            {
                return ngtcp2_conn_get_max_stream_data_left2(Connection.Conn_, StreamId);
            }
            return 0U;
        }

        /**
         * @brief 读取连接剩余的发送额度。
         * @param Connection 待查询的连接。
         * @return 原生连接存在时返回剩余额度，否则返回零。
         */
        [[nodiscard]] static auto ConnectionCreditRemaining(const QuicSession& Connection) noexcept
            -> std::uint64_t
        {
            if (Connection.Conn_)
            {
                return ngtcp2_conn_get_max_data_left2(Connection.Conn_);
            }
            return 0U;
        }

        /**
         * @brief 按已消费的字节增加连接接收额度并触发发送。
         * @param Connection 待修改的连接。
         * @param Bytes 已消费并准备扩展额度的字节数。
         */
        static auto ExtendConnectionCredit(QuicSession& Connection, const std::size_t Bytes)
            -> void
        {
            Connection.OnTerminalStreamReadConsumed(Bytes);
        }

        /**
         * @brief 读取拥塞窗口剩余容量。
         * @param Connection 待查询的连接。
         * @return 原生连接存在时返回剩余容量，否则返回零。
         */
        [[nodiscard]] static auto CongestionWindowRemaining(const QuicSession& Connection) noexcept
            -> std::uint64_t
        {
            if (Connection.Conn_)
            {
                return ngtcp2_conn_get_cwnd_left2(Connection.Conn_);
            }
            return 0U;
        }

        /**
         * @brief 读取尚未提交或回滚的 outbound 预约数。
         * @param Connection 待查询的连接。
         * @return 当前打开的发送槽预约数。
         */
        [[nodiscard]] static auto OpenOutboundReservations(const QuicSession& Connection) noexcept
            -> std::size_t
        {
            return Connection.OpenOutboundReservations_;
        }

        /**
         * @brief 检查写入许可通道当前是否有可同步取得的许可。
         * @param Connection 待查询的连接。
         * @return 可立即取得许可时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsWritePermitReady(const QuicSession& Connection) noexcept
            -> bool
        {
            return Connection.WritePermit_.ready();
        }

        /**
         * @brief 读取发送队列中的包数量。
         * @param Connection 待查询的连接。
         * @return 队列当前包数。
         */
        [[nodiscard]] static auto OutboundQueueEntries(const QuicSession& Connection) noexcept
            -> std::size_t
        {
            return Connection.Outbound_.size();
        }

        /**
         * @brief 读取发送队列首包的编码长度。
         * @param Connection 待查询的连接。
         * @return 队首存在时返回长度，否则返回零。
         */
        [[nodiscard]] static auto FrontOutboundPacketLength(const QuicSession& Connection) noexcept
            -> std::size_t
        {
            if (Connection.Outbound_.empty())
            {
                return 0U;
            }
            return Connection.Outbound_.front().Length;
        }

        /**
         * @brief 读取已占用数据包发送槽数。
         * @param Connection 待查询的连接。
         * @return 数据包槽计数。
         */
        [[nodiscard]] static auto OutboundDataPackets(const QuicSession& Connection) noexcept
            -> std::size_t
        {
            return Connection.OutboundDataPackets_;
        }

        /**
         * @brief 读取已占用控制包发送槽数。
         * @param Connection 待查询的连接。
         * @return 控制包槽计数。
         */
        [[nodiscard]] static auto OutboundControlPackets(const QuicSession& Connection) noexcept
            -> std::size_t
        {
            return Connection.OutboundControlPackets_;
        }

        /**
         * @brief 检查发送循环当前是否活动。
         * @param Connection 待查询的连接。
         * @return 发送循环正在运行时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto IsOutboundSendActive(const QuicSession& Connection) noexcept
            -> bool
        {
            return Connection.Sending_;
        }

        /**
         * @brief 检查是否仍有 outbound 数据包空间。
         * @param Connection 待查询的连接。
         * @return 数据包槽未满时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto HasOutboundDataSpace(const QuicSession& Connection) noexcept
            -> bool
        {
            return Connection.HasOutboundSpace();
        }

        /**
         * @brief 通知当前可用的 outbound 空间等待者。
         * @param Connection 待修改的连接；须在其执行域串行访问。
         */
        static auto WakeOutboundWriter(QuicSession& Connection) noexcept
            -> void
        {
            Connection.WakeOutboundWriter();
        }

        /**
         * @brief 读取等待写入许可的调用者数量。
         * @param Connection 待查询的连接。
         * @return 当前等待者数。
         */
        [[nodiscard]] static auto PendingWriteWaiters(const QuicSession& Connection) noexcept
            -> std::size_t
        {
            return Connection.PendingWriteWaiters_;
        }

        /**
         * @brief 查询原生最大发送包字节数。
         * @return 编译期配置的最大发送包字节数。
         */
        [[nodiscard]] static auto MaxTxPacketBytes() noexcept
            -> std::size_t
        {
            return QuicLimits::MaxTxPacketBytes;
        }

        /**
         * @brief 查询 outbound 数据包槽容量。
         * @return 编译期配置的最大数据包槽数。
         */
        [[nodiscard]] static auto MaxOutboundDataPackets() noexcept
            -> std::size_t
        {
            return QuicLimits::MaxOutboundDataPackets;
        }

        /**
         * @brief 只占用 outbound data 槽计数，制造确定性的空间等待。
         * @param Connection 待修改的连接；调用方先确认真实发送已排空。
         */
        static auto FillOutboundDataSlots(QuicSession& Connection) noexcept
            -> void
        {
            Connection.OutboundDataPackets_ = QuicLimits::MaxOutboundDataPackets;
        }

        /**
         * @brief 释放一个模拟 outbound data 槽并唤醒空间等待者。
         * @param Connection 待修改的连接；模拟槽计数须大于零。
         */
        static auto ReleaseOneOutboundDataSlot(QuicSession& Connection) noexcept
            -> void
        {
            if (Connection.OutboundDataPackets_ == 0U)
                std::terminate();
            --Connection.OutboundDataPackets_;
            Connection.WakeOutboundWriter();
        }

        /**
         * @brief 清除模拟槽计数并唤醒等待者。
         * @param Connection 待修改的连接；调用方先确认真实发送已排空。
         */
        static auto ClearSimulatedOutboundDataSlots(QuicSession& Connection) noexcept
            -> void
        {
            Connection.OutboundDataPackets_ = 0U;
            Connection.WakeOutboundWriter();
        }

        /**
         * @brief 在连接 executor 上打开用于写许可隔离验证的双向流。
         * @param Connection 原生连接。
         * @return 等待打开结束，成功时交付流提供者，失败时交付错误。
         */
        [[nodiscard]] static auto OpenBidirectionalStream(QuicSession& Connection)
            -> Net::awaitable<std::expected<SharedStreamProvider, Prism::Fault::Failure>>
        {
            co_return co_await Connection.OpenStream(false);
        }
    };
} // namespace Prism::Quic::Detail
