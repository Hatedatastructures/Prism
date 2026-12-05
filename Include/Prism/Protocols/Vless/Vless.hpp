/**
 * @file Vless.hpp
 * @brief VLESS 协议入口（聚合头 + 工厂函数）
 */

#pragma once

#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <expected>
#include <memory>
#include <string>
#include <cstdint>

#include <Prism/Account/AuthPort.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Common/ExactIo.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Protocols/Vless/AddrCodec.hpp>
#include <Prism/Protocols/Vless/Parser.hpp>
#include <Prism/Protocols/Vless/ReqCodec.hpp>
#include <Prism/Protocols/Vless/UdpCodec.hpp>
#include <Prism/Protocols/Vless/Conn.hpp>
#include <Prism/Protocols/Vless/Dgram.hpp>
#include <Prism/Protocols/Vless/Types.hpp>
#include <Prism/Protocols/Vless/UdpTunnel.hpp>

namespace Prism::Vless
{

    /** @brief 服务端认证后返回的请求与流连接。 */
    struct AcceptedConnection final
    {
        /** @brief 已解析的请求头。 */
        RequestHeader Request;
        /** @brief 共享持有的协议连接。 */
        SharedConn Connection;
    };

    /** @brief 服务端 UDP 命令接受结果。 */
    struct AcceptedDatagram final
    {
        /** @brief 已解析的 UDP 请求头。 */
        RequestHeader Request;
        /** @brief 共享持有的数据报连接。 */
        SharedDgram Connection;
    };

    // =========================================================================
    // 配置（客户端与服务端字段分开定义）
    // =========================================================================

    /** @brief VLESS 客户端认证配置。 */
    struct ClientConfig
    {
        /** @brief 客户端握手使用的 16 字节 UUID。 */
        std::array<std::uint8_t, UuidLen> uuid{};
    };

    /** @brief VLESS 服务端认证和命令配置。 */
    struct ServerConfig
    {
        /** @brief 未提供认证器时用于校验请求的 16 字节 UUID。 */
        std::array<std::uint8_t, UuidLen> uuid{};
        /** @brief 是否允许 UDP 命令；不限制 MUX 命令。 */
        bool EnableUdp = true;
        /** @brief 可选的共享认证器；提供时用于认证请求中的 UUID。 */
        Prism::SharedAuthenticator AuthenticatorOwner{};
    };

    /**
     * @struct ConnectParameters
     * @brief VLESS 客户端连接装配参数
     * @details 配置和目标须保持有效至协程完成。
     */
    struct ConnectParameters
    {
        /** @brief 共享持有的上游载体。 */
        SharedIoCarrier Upstream;
        /** @brief 借用的客户端配置。 */
        const ClientConfig& Config;
        /** @brief 借用的目标地址。 */
        const Address& Target;
        /** @brief 请求命令。 */
        Command Cmd{Command::Tcp};
    };

    // =========================================================================
    // 工厂（自由函数，握手在内部完成）
    // =========================================================================

    /**
     * @brief 创建客户端流连接并完成握手（sing DialConn 语义）
     * @param Params 客户端连接参数；配置和目标须保持有效至协程完成。
     * @return 等待握手结束；成功返回协议连接，失败返回完整 Failure。
     */
    [[nodiscard]] auto Connect(ConnectParameters Params)
        -> Net::awaitable<std::expected<SharedConn, Prism::Fault::Failure>>;

    /**
     * @brief 创建客户端 UDP 包连接并完成 udp 命令握手
     * @param Upstream 共享持有的上游载体。
     * @param Config 客户端配置，须保持有效至协程完成。
     * @param Target 目标地址，须保持有效至协程完成。
     * @return 等待握手结束；成功返回包连接，失败返回完整 Failure。
     */
    [[nodiscard]] auto ConnectPacket(
        SharedIoCarrier Upstream,
        const ClientConfig& Config,
        const Address& Target)
        -> Net::awaitable<std::expected<SharedDgram, Prism::Fault::Failure>>;

    /**
     * @brief 接收服务端流连接并完成握手（sing Service 语义）
     * @param Upstream 共享持有的上游载体。
     * @param Config 服务端配置，须保持有效至协程完成。
     * @return 等待握手结束；成功返回请求与协议连接，失败返回完整 Failure。
     */
    [[nodiscard]] auto Accept(
        SharedIoCarrier Upstream,
        const ServerConfig& Config)
        -> Net::awaitable<std::expected<AcceptedConnection, Prism::Fault::Failure>>;

    /**
     * @brief 接收服务端 UDP 包连接（udp 命令）
     * @param Upstream 共享持有的上游载体。
     * @param Config 服务端配置，须保持有效至协程完成。
     * @return 等待握手结束；成功返回请求与包连接，失败返回完整 Failure。
     * @note 非 UDP 请求会关闭连接并尝试排空，然后返回错误。
     */
    [[nodiscard]] auto AcceptPacket(
        SharedIoCarrier Upstream,
        const ServerConfig& Config)
        -> Net::awaitable<std::expected<AcceptedDatagram, Prism::Fault::Failure>>;

} // namespace Prism::Vless
