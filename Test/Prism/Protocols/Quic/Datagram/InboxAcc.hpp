/** @file InboxAcc.hpp @brief QUIC 数据报收件箱测试的连接访问辅助。 */
#pragma once

#include <Prism/Foundation/Error.hpp>

#include <Prism/Protocols/Quic/Native.hpp>

#include <Prism/Protocols/Quic/Native/NativeConn.hpp>

#include <Prism/Protocols/Quic/Native/Connection/Providers.hpp>

#include <Prism/Protocols/Quic/Native/Connection/State.hpp>

#include <Prism/Protocols/Quic/Native/Datagram/DgramInbox.hpp>

#include <boost/asio.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>

#include <boost/asio/cancellation_signal.hpp>

#include <boost/asio/experimental/channel.hpp>

#include <gtest/gtest.h>

#include <array>

#include <chrono>

#include <cstddef>

#include <exception>

#include <memory>

#include <optional>

#include <span>

#include <system_error>

#include <vector>


namespace Prism::Quic::Detail
{
    /** @brief 在测试中访问连接的数据报队列和发送定时器。 */
    struct NativeConnDatagramTestAccess final
    {
        /**
         * @brief 直接把数据报复制到连接收件箱。
         * @param Connection 提供收件箱的连接。
         * @param Data 调用期间借用的数据报载荷。
         * @return 收件箱存在且按预算成功入队时为 true，否则为 false。
         */
        [[nodiscard]] static auto EnqueueWithoutNotification(NativeConn& Connection,
            const std::span<const std::byte> Data)
            -> bool
        {
            return Connection.Datagram_ && Connection.Datagram_->Inbox.Enqueue(Data);
        }

        /**
         * @brief 标记发送排空仍处于挂起状态。
         * @param Connection 要修改发送状态的连接。
         */
        static auto MarkSendDrainPending(NativeConn& Connection) noexcept
            -> void
        {
            Connection.Sending_ = true;
        }

        /**
         * @brief 清除发送排空挂起标记。
         * @param Connection 要修改发送状态的连接。
         */
        static auto ClearSendDrainPending(NativeConn& Connection) noexcept
            -> void
        {
            Connection.Sending_ = false;
        }

        /**
         * @brief 等待连接发送状态排空。
         * @param Connection 须保持有效至协程结束的连接。
         * @return 等待结束时连接仍打开且待发送状态清空时为 true；关闭或等待失败时为 false。
         */
        [[nodiscard]] static auto WaitForSendDrain(NativeConn& Connection)
            -> boost::asio::awaitable<bool>
        {
            co_return co_await Connection.WaitForSendDrain();
        }

        /**
         * @brief 直接设置连接泵定时器的绝对期限。
         * @param Connection 要修改定时器的连接。
         * @param Deadline 以 steady clock 纳秒表示的绝对期限。
         */
        static auto SetPumpTimerDeadline(NativeConn& Connection, const ngtcp2_tstamp Deadline)
            -> void
        {
            const auto Expiry = boost::asio::steady_timer::time_point{
                std::chrono::duration_cast<boost::asio::steady_timer::duration>(
                    std::chrono::nanoseconds(static_cast<std::chrono::nanoseconds::rep>(Deadline)))};
            (void)Connection.PumpTimer_.expires_at(Expiry);
        }

        /**
         * @brief 读取连接泵定时器的绝对期限。
         * @param Connection 要查询定时器的连接。
         * @return 以 steady clock 纳秒表示的当前绝对期限。
         */
        [[nodiscard]] static auto PumpTimerDeadline(const NativeConn& Connection)
            -> ngtcp2_tstamp
        {
            const auto Armed = std::chrono::duration_cast<std::chrono::nanoseconds>(
                Connection.PumpTimer_.expiry().time_since_epoch())
                                   .count();
            return static_cast<ngtcp2_tstamp>(Armed);
        }

        /**
         * @brief 仅在待处理期限更早时提前泵定时器。
         * @param Connection 要修改定时器的连接。
         * @param Deadline 以 steady clock 纳秒表示的候选绝对期限。
         */
        static auto AdvancePumpTimer(NativeConn& Connection, const ngtcp2_tstamp Deadline)
            -> void
        {
            Connection.AdvancePumpTimer(Deadline);
        }

        /**
         * @brief 等待连接泵定时器完成一次触发或调整。
         * @param Connection 须保持有效至协程结束的连接。
         * @return 等待结束的错误码；提前调整定时器时返回 operation_aborted。
         */
        [[nodiscard]] static auto WaitForPumpTimer(NativeConn& Connection)
            -> boost::asio::awaitable<boost::system::error_code>
        {
            boost::system::error_code Error;
            co_await Connection.PumpTimer_.async_wait(
                boost::asio::redirect_error(boost::asio::use_awaitable, Error));
            co_return Error;
        }
    };
} // namespace Prism::Quic::Detail
