/**
 * @file Tunnel.hpp
 * @brief TrustTunnel 流与数据报连接工厂接口。
 */
#pragma once

#include <Prism/Protocols/Trusttunnel/Conn.hpp>
#include <Prism/Protocols/Trusttunnel/Dgram.hpp>
#include <Prism/Protocols/Trusttunnel/Types.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>

#include <boost/asio/awaitable.hpp>

#include <expected>
#include <cstdint>
#include <string>

namespace Prism::Trusttunnel
{
    namespace Net = boost::asio;

    /** @brief 发起 TrustTunnel 连接所需的上游、凭据和目标。 */
    struct ConnectParameters final
    {
        /** @brief 按值接收的共享上游传输。 */
        SharedIoCarrier Upstream;
        /** @brief 客户端认证配置。 */
        ClientConfig Configuration;
        /** @brief CONNECT 目标主机。 */
        std::string Target;
        /** @brief CONNECT 目标端口。 */
        std::uint16_t Port{0};
    };

    /** @brief 服务端握手后的目标和流连接。 */
    struct AcceptedConnection final
    {
        /** @brief 握手解析出的目标主机。 */
        std::string Target;
        /** @brief 持有的流连接。 */
        SharedConn Connection;
    };

    /** @brief 服务端握手后的目标和数据报传输。 */
    struct AcceptedDatagram final
    {
        /** @brief 握手解析出的目标主机。 */
        std::string Target;
        /** @brief 持有的数据报传输。 */
        SharedDgram Datagram;
    };

    /**
     * @brief 创建客户端流连接并写出 CONNECT 握手。
     * @param Parameters 按值接收的上游、配置和目标。
     * @return 等待握手写入结束；成功返回连接，失败返回错误。
     */
    [[nodiscard]] auto Connect(ConnectParameters Parameters)
        -> Net::awaitable<std::expected<SharedConn, Prism::Fault::Failure>>;

    /**
     * @brief 握手后创建客户端数据报传输。
     * @param Parameters 按值接收的上游、配置和目标。
     * @return 等待创建结束；成功返回数据报传输，失败返回错误。
     */
    [[nodiscard]] auto ConnectPacket(ConnectParameters Parameters)
        -> Net::awaitable<std::expected<SharedDgram, Prism::Fault::Failure>>;

    /**
     * @brief 读取并校验服务端 CONNECT 握手。
     * @param Upstream 按值接收的共享上游传输。
     * @param Configuration 按值接收的认证配置。
     * @return 等待握手结束；成功返回目标和流连接，失败返回错误。
     */
    [[nodiscard]] auto Accept(SharedIoCarrier Upstream, ServerConfig Configuration)
        -> Net::awaitable<std::expected<AcceptedConnection, Prism::Fault::Failure>>;

    /**
     * @brief 读取服务端握手后创建数据报传输。
     * @param Upstream 按值接收的共享上游传输。
     * @param Configuration 按值接收的认证配置。
     * @return 等待创建结束；成功返回目标和数据报传输，失败返回错误。
     */
    [[nodiscard]] auto AcceptPacket(SharedIoCarrier Upstream, ServerConfig Configuration)
        -> Net::awaitable<std::expected<AcceptedDatagram, Prism::Fault::Failure>>;
} // namespace Prism::Trusttunnel
