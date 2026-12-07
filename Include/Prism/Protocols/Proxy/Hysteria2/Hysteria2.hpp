/**
 * @file Hysteria2.hpp
 * @brief Hysteria2 简化流连接入口。
 */

#pragma once

#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Http3Auth.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Packet/Packet.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Packet/Session.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Session/Admission.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Session/Session.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Session/StreamSession.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Types.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Wire.hpp>
#include <Prism/Protocols/Transport/Quic/PacketLink.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <string>
#include <tuple>
#include <utility>

namespace Prism::Hysteria2
{

    // =========================================================================
    // 配置（客户端与服务端字段分开定义）
    // =========================================================================

    /**
     * @struct ClientConfig
     * @brief Hysteria2 客户端认证配置。
     */
    struct ClientConfig
    {
        /** @brief 客户端认证密码。 */
        std::string password;
    };

    /**
     * @struct ServerConfig
     * @brief Hysteria2 服务端认证配置。
     */
    struct ServerConfig
    {
        /** @brief 服务端认证密码。 */
        std::string password;
        /** @brief 用于服务端认证的共享认证器。 */
        Prism::SharedAuthenticator AuthenticatorOwner{};
    };

    // =========================================================================
    // 工厂（自由函数，握手在内部完成）
    // =========================================================================

    /**
     * @brief 创建客户端流连接并发送握手。
     * @param Upstream 按值移交的共享载体。
     * @param Config 客户端配置，须保持有效至协程结束。
     * @param Target 目标地址，须保持有效至协程结束。
     * @return 等待握手写入结束后返回错误码和连接；失败时连接为空。
     * @note 成功表示握手已写入下层，不代表服务端已接受；调用方负责关闭并等待排空。
     *       失败不保证底层资源已物理退休。
     */
    [[nodiscard]] auto Connect(SharedIoTransport Upstream, const ClientConfig& Config, const Address& Target)
        -> Net::awaitable<std::pair<Error, SharedConn>>;

    /**
     * @brief 接收服务端流连接并处理认证握手。
     * @param Upstream 按值移交的共享载体。
     * @param Config 服务端配置，须保持有效至协程结束。
     * @return 等待握手结束后返回错误码、解析的消息和连接；失败时连接为空，消息可能部分更新。
     * @note 成功后调用方负责关闭并等待排空；失败不保证底层资源已物理退休。
     */
    [[nodiscard]] auto Accept(SharedIoTransport Upstream, const ServerConfig& Config)
        -> Net::awaitable<std::tuple<Error, Message, SharedConn>>;

} // namespace Prism::Hysteria2
