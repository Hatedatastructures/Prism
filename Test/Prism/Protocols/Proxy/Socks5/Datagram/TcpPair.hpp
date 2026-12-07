/**
 * @file TcpPair.hpp
 * @brief SOCKS5 UDP 测试共享的本地 TCP 控制连接。
 * @details socket 由调用方持有。
 */
#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/use_awaitable.hpp>

namespace Prism::Socks5UdpTestSupport
{
    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;

    /** @brief 保存一对测试用 TCP 控制连接端点。 */
    struct TcpPair final
    {
        /**
         * @brief 用同一执行器创建两端套接字。
         * @param Executor 两端套接字使用的执行器。
         */
        explicit TcpPair(Net::any_io_executor Executor) : Client(Executor), Server(Executor)
        {
        }

        /** @brief 客户端套接字。 */
        Tcp::socket Client;
        /** @brief 服务端套接字。 */
        Tcp::socket Server;
    };

    /**
     * @brief 连接并接收一对本地 TCP 套接字。
     * @param Io 驱动本地连接的事件循环。
     * @param[out] Pair 接收两端套接字，须保持有效至协程结束。
     * @return 等待连接和接收完成；I/O 失败通过协程异常报告。
     */
    [[nodiscard]] inline auto MakeTcpPair(Net::io_context& Io, TcpPair& Pair)
        -> Net::awaitable<void>
    {
        Tcp::acceptor Acceptor(Io, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        co_await Pair.Client.async_connect(Acceptor.local_endpoint(), Net::use_awaitable);
        co_await Acceptor.async_accept(Pair.Server, Net::use_awaitable);
        Acceptor.close();
    }
} // namespace Prism::Socks5UdpTestSupport
