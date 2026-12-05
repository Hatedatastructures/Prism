/** @file DirectFix.hpp @brief 直连中继测试的端点夹具。 */
#pragma once

#include <Prism/Transport/Reliable.hpp>
#include <boost/asio.hpp>

#include <memory>

namespace
{
    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;

    /** @brief 为直连中继测试持有监听器、客户端和服务端载体。 */
    struct DirectFix final
    {
        /**
         * @brief 创建回环监听器及尚未连接的客户端 socket。
         * @param Executor 监听器和客户端 socket 使用的执行器。
         */
        explicit DirectFix(Net::any_io_executor Executor)
            : Acceptor(Executor, Tcp::endpoint(Net::ip::address_v4::loopback(), 0)),
              Client(Executor)
        {
        }

        /** @brief 使用系统分配端口的回环监听器。 */
        Tcp::acceptor Acceptor;
        /** @brief 测试主动连接侧的 socket。 */
        Tcp::socket Client;
        /** @brief 测试建立后保存的服务端可靠载体。 */
        std::shared_ptr<Prism::Transport::Reliable> Server;
    };
} // namespace
