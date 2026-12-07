/**
 * @file Transport.hpp
 * @brief DNS 上游传输的收发和连接池概念。
 * @note 解析、建连和收发共用一次尝试的绝对截止时刻；传输状态持有 socket 和定时器。
 */

#pragma once

#include <Prism/Network/Dns/Config.hpp>
#include <Prism/Network/Dns/TryExpiry.hpp>

#include <boost/asio.hpp>
#include <boost/system/error_code.hpp>

#include <cstdint>
#include <expected>
#include <span>

namespace Prism::Network::Dns
{

    namespace Net = boost::asio;

    /**
     * @brief 以 error_code 表达成功值或失败的结果类型。
     * @tparam T 成功时的值类型。
     */
    template <typename T>
    using EcResult = std::expected<T, boost::system::error_code>;

    /**
     * @concept TransportLink
     * @brief 一次 DNS 字节帧的收发单元。
     * @tparam T 需要提供收发、关闭和状态查询的传输类型。
     * @note Send 借用查询报文至操作完成；Receive 返回去除传输封装的应答，Close 关闭底层套接字。
     */
    template <typename T>
    concept TransportLink =
        requires(T LinkObject, std::span<const std::uint8_t> Wire, Detail::TryExpiry Deadline) {
            LinkObject.Send(Wire, Deadline);
            LinkObject.Receive(Deadline);
            LinkObject.Close();
            LinkObject.IsOpen();
        };

    /**
     * @concept PoolableTransport
     * @brief 在收发能力上提供建连操作的可池化传输。
     * @tparam T 需要满足 TransportLink 并提供 Connect 的传输类型。
     */
    template <typename T>
    concept PoolableTransport = TransportLink<T> &&
        requires(T LinkObject, const Net::ip::tcp::endpoint& Endpoint, const Server& ServerConfig,
            Detail::TryExpiry Deadline) { LinkObject.Connect(Endpoint, ServerConfig, Deadline); };

} // namespace Prism::Network::Dns
