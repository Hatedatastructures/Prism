/** @file IdleDone.hpp @brief 空闲中继任务的完成通知与结果。 */
#pragma once

#include <Prism/Network/Transport/Relay/Lane.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/channel.hpp>

#include <array>
#include <cstddef>
#include <exception>
#include <utility>

namespace
{
    namespace Net = boost::asio;

    /** @brief 保存中继任务的完成通知和结果。 */
    struct IdleDone final
    {
        /**
         * @brief 创建可通知最多八条中继完成的状态。
         * @param Executor 完成通知通道使用的执行器。
         */
        explicit IdleDone(Net::any_io_executor Executor) : Done(std::move(Executor), 8)
        {
        }

        /** @brief 交付已完成中继结果槽下标的通知通道。 */
        Net::experimental::channel<void(boost::system::error_code, std::size_t)> Done;
        /** @brief 按中继下标保存的完成结果。 */
        std::array<Prism::Transport::RelayLaneResult, 8> Results{};
        /** @brief 按中继下标保存的完成异常。 */
        std::array<std::exception_ptr, 8> Errors{};
    };
} // namespace
