/**
 * @file SendProbe.hpp
 * @brief 控制两个关联的发送顺序。
 */
#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

namespace Prism::Testing::Hysteria2Terminal
{
    namespace Net = boost::asio;

    /** @brief 协调并观察并发数据报发送的测试探针。 */
    class SendProbe final
    {
    public:
        /**
         * @brief 创建发送协调探针。
         * @param Executor 驱动收发通知通道的执行器。
         */
        explicit SendProbe(Net::any_io_executor Executor)
            : Release_(Executor, 1), Started_(std::move(Executor), 1)
        {
        }

        /**
         * @brief 协调一个关联发送等待另一个发送开始。
         * @param Index 为 0 时表示首个发送，其余值表示第二个发送。
         * @param Payload 本次发送载荷，当前只用于保持调用形态。
         * @return 等待协调完成时返回 true；通知通道接收失败时返回 false。
         */
        auto Send(std::size_t Index, std::vector<std::uint8_t> Payload)
            -> Net::awaitable<bool>
        {
            (void)Payload;
            if (Index == 0U)
            {
                FirstStarted_ = true;
                (void)Started_.try_send(boost::system::error_code{}, true);
                boost::system::error_code ErrorValue;
                (void)co_await Release_.async_receive(Net::redirect_error(Net::use_awaitable, ErrorValue));
                if (ErrorValue)
                    co_return false;
            }
            else
            {
                if (!FirstStarted_)
                {
                    boost::system::error_code ErrorValue;
                    (void)co_await Started_.async_receive(
                        Net::redirect_error(Net::use_awaitable, ErrorValue));
                    if (ErrorValue)
                        co_return false;
                }
                SecondStarted_ = true;
            }
            co_return true;
        }

        /** @brief 尝试释放正在等待的首个发送。 */
        auto ReleaseFirst()
            -> void
        {
            (void)Release_.try_send(boost::system::error_code{}, true);
        }

        /** @brief 首个发送是否已进入探针。 */
        bool FirstStarted_{false};
        /** @brief 第二个发送是否已进入探针。 */
        bool SecondStarted_{false};

    private:
        /** @brief 释放首个发送的通知通道。 */
        Net::experimental::channel<void(boost::system::error_code, bool)> Release_;
        /** @brief 通知第二个发送可以继续的通道。 */
        Net::experimental::channel<void(boost::system::error_code, bool)> Started_;
    };
} // namespace Prism::Testing::Hysteria2Terminal
