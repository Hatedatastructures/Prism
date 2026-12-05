/**
 * @file BoundQueue.hpp
 * @brief 拥有并限制 HTTP/3 异步事件队列。
 * @details 队列在所属执行器上串行记账。
 * @note 关闭后须待会话任务排空再释放队列。
 */

#pragma once

#include <Prism/Protocols/Http3/HeaderCap.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <cstddef>
#include <memory>
#include <utility>
#include <vector>

namespace Prism::Http3::Detail
{
    namespace Net = boost::asio;

    /**
     * @brief 限制事件数量和载荷字节数的异步队列。
     * @tparam Event 含载荷和预算状态的事件类型。
     */
    template <class Event>
    class BoundQueue final
    {
    public:
        /** @brief 事件的共享所有权。 */
        using EventPointer = std::shared_ptr<Event>;
        /** @brief 交付事件的异步通道。 */
        using Channel = Net::experimental::channel<void(boost::system::error_code, EventPointer)>;

        /** @brief 作用域结束时归还事件预算。 */
        class Reservation final
        {
        public:
            /**
             * @brief 借用队列和待归还预算的事件。
             * @param Queue 事件所属队列，须活到本对象销毁。
             * @param Value 待归还预算的事件，须活到本对象销毁。
             */
            Reservation(BoundQueue& Queue, Event& Value) noexcept : Queue_(Queue), Value_(Value)
            {
            }

            /** @brief 归还事件仍持有的预算。 */
            ~Reservation()
            {
                Queue_.Release(Value_);
            }

            /**
             * @brief 禁止复制预算归还守卫。
             * @param 1 不可复制的守卫。
             */
            Reservation(const Reservation&) = delete;

            /**
             * @brief 禁止复制赋值预算归还守卫。
             * @param 1 不可复制赋值的守卫。
             * @return 此操作已禁用，不会返回。
             */
            auto operator=(const Reservation&)
                -> Reservation& = delete;

        private:
            /** @brief 借用的事件队列。 */
            BoundQueue& Queue_;
            /** @brief 借用的事件。 */
            Event& Value_;
        };

        /**
         * @brief 创建事件通道。
         * @param Executor 通道使用的执行器。
         */
        explicit BoundQueue(Net::any_io_executor Executor)
            : Channel_(std::make_unique<Channel>(std::move(Executor), HeaderLimits::MaxPendingEvents))
        {
        }

        /**
         * @brief 为事件预约数量和字节预算。
         * @param[in,out] Value 尚未预约预算的事件；成功时写入预约状态。
         * @param Bytes 需要预约的字节数。
         * @return 未超过预算时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Reserve(Event& Value, const std::size_t Bytes) noexcept
            -> bool
        {
            if (PendingCount_ >= HeaderLimits::MaxPendingEvents ||
                PendingBytes_ > HeaderLimits::MaxPendingEventBytes ||
                Bytes > HeaderLimits::MaxPendingEventBytes - PendingBytes_)
            {
                return false;
            }
            ++PendingCount_;
            PendingBytes_ += Bytes;
            Value.BudgetReserved = true;
            Value.BudgetBytes = Bytes;
            return true;
        }

        /**
         * @brief 归还事件已持有的预算；未预约时不执行操作。
         * @param[in,out] Value 待归还预算的事件。
         */
        auto Release(Event& Value) noexcept
            -> void
        {
            if (!Value.BudgetReserved)
            {
                return;
            }
            if (PendingCount_ != 0)
            {
                --PendingCount_;
            }
            if (Value.BudgetBytes <= PendingBytes_)
            {
                PendingBytes_ -= Value.BudgetBytes;
            }
            Value.BudgetReserved = false;
            Value.BudgetBytes = 0;
        }

        /**
         * @brief 预约预算并尝试向通道发布事件。
         * @param Value 按值接收的事件；已有预约时沿用其预算。
         * @return 入队成功返回 true；事件为空、预算不足或通道不可用时返回 false。
         * @note 通道发送失败时归还事件预算。
         */
        [[nodiscard]] auto Publish(EventPointer Value)
            -> bool
        {
            if (!Channel_ || !Value)
            {
                if (Value)
                {
                    Release(*Value);
                }
                return false;
            }
            if (!Value->BudgetReserved && !Reserve(*Value, Value->Data.size()))
            {
                return false;
            }
            if (Channel_->try_send(boost::system::error_code{}, Value))
            {
                return true;
            }
            Release(*Value);
            return false;
        }

        /**
         * @brief 等待并接收一个事件。
         * @return 收到事件时返回共享指针；通道不可用或接收失败时返回空指针。
         * @note 等待期间须保活队列；接收不归还预算，处理结束后须调用 Release。
         */
        [[nodiscard]] auto Receive()
            -> Net::awaitable<EventPointer>
        {
            if (!Channel_)
            {
                co_return nullptr;
            }
            boost::system::error_code Error;
            auto Value = co_await Channel_->async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                co_return nullptr;
            }
            co_return Value;
        }

        /** @brief 关闭事件通道并通知等待接收的操作。 */
        auto Close() noexcept
            -> void
        {
            if (Channel_)
            {
                Channel_->close();
            }
        }

        /** @brief 销毁事件通道并清空预算计数；调用前须排空会话任务。 */
        auto Retire() noexcept
            -> void
        {
            Channel_.reset();
            PendingCount_ = 0;
            PendingBytes_ = 0;
        }

    private:
        /** @brief 持有事件的通道。 */
        std::unique_ptr<Channel> Channel_;
        /** @brief 已预约的事件数量。 */
        std::size_t PendingCount_{0};
        /** @brief 已预约的事件载荷字节数。 */
        std::size_t PendingBytes_{0};
    };
} // namespace Prism::Http3::Detail
