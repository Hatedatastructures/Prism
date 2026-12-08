/**
 * @file Address.hpp
 * @brief 将 SOCKS5 UDP 端点转换为协议地址。
 */
#pragma once

#include <Prism/Protocols/Proxy/Socks5/Types.hpp>

#include <boost/asio/ip/udp.hpp>

namespace Prism::Socks5::Detail
{
    /**
     * @brief 将 UDP 端点转换为 SOCKS5 地址。
     * @param Endpoint 调用期间借用的端点。
     * @return 按值拥有 IPv4 或 IPv6 文本及端口的地址。
     */
    [[nodiscard]] auto EndpointToAddress(const boost::asio::ip::udp::endpoint& Endpoint)
        -> Address;
} // namespace Prism::Socks5::Detail
