/** @file Deadline.hpp @brief 单个已接收数据报的解析、交换与应答期限。 */
#pragma once
#include <Prism/Foundation/Fault/Code.hpp>
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <chrono>

namespace Prism::Protocols
{
    /** @brief 单次数据报交换的计时设置。 */
    struct DatagramDeadline final
    {
        /** @brief 计时器使用的执行器。 */
        boost::asio::any_io_executor Executor;
        /** @brief 交换期限；非正值禁用计时。 */
        std::chrono::milliseconds Timeout;
    };

    /**
     * @brief 等待一次数据报交换或期限到达。
     * @param Operation 按值接管的交换；其借用资源须保持有效至协程完成。
     * @param Deadline 计时器执行器和期限。
     * @return 等待竞速结束；超时返回 Timeout，否则返回交换结果。
     * @details 超时后取消交换并等待其退出。
     * @note 套接字和载体的最终关闭由协议会话负责。
     */
    [[nodiscard]] auto AwaitDatagramDeadline(
        boost::asio::awaitable<Prism::Fault::Code> Operation,
        DatagramDeadline Deadline)
        -> boost::asio::awaitable<Prism::Fault::Code>;
}
