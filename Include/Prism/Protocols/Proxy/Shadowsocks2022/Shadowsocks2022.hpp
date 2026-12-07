/**
 * @file Shadowsocks2022.hpp
 * @brief Shadowsocks 2022 协议入口（聚合头 + 工厂函数）
 * @details 提供客户端和服务端的流连接工厂。
 */

#pragma once
#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Session/Session.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Types.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/Chunk.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/KeyDerive.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/Parser.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/Request.hpp>
#include <Prism/Protocols/Proxy/Shadowsocks2022/Wire/Response.hpp>

#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstdint>
#include <expected>
#include <optional>
#include <string_view>

namespace Prism::Shadowsocks2022
{

    // =========================================================================
    // 配置（客户端与服务端字段分开定义）
    // =========================================================================

    /**
     * @struct ClientConfig
     * @brief SS2022 客户端配置
     * @details 只保存已在配置冷路径解析完成的 16 字节 PSK。
     */
    struct ClientConfig
    {
        /** @brief 唯一客户端预共享密钥；配置冷路径必须先通过 DecodePsk 解析。 */
        std::array<std::uint8_t, 16> Psk{};
    };

    /**
     * @struct ServerConfig
     * @brief SS2022 服务端配置
     * @details 持有 PSK、认证器与协议选项。
     */
    struct ServerConfig
    {
        /** @brief 唯一服务端预共享密钥；配置冷路径必须先通过 DecodePsk 解析。 */
        std::array<std::uint8_t, 16> Psk{};
        /** @brief 时间戳容忍窗口（秒），超过 30 秒时按 30 秒核验。 */
        std::uint64_t TimeWindow{MaxTimestampSkewSeconds};
        /** @brief 可选的共享认证器。 */
        Prism::SharedAuthenticator Authenticator{};
    };

    /** @brief 握手成功后的唯一流会话和解析请求结果。 */
    struct AcceptedConnection final
    {
        /** @brief 握手成功后解析出的请求。 */
        Message Request;
        /** @brief 握手成功后的共享流连接。 */
        SharedConn Connection;
    };

    // =========================================================================
    // 工具
    // =========================================================================

    /**
     * @brief 解析配置中的 16 字节 PSK
     * @param Password Base64 编码的原始 PSK
     * @return 长度正确时返回 PSK，否则返回空
     */
    [[nodiscard]] auto DecodePsk(std::string_view Password)
        -> std::optional<std::array<std::uint8_t, 16>>;

    // =========================================================================
    // 工厂（自由函数，握手在内部完成）
    // =========================================================================

    /**
     * @brief 创建客户端流连接并完成 salt 握手
         * @param Upstream 共享持有的上游传输。
         * @param Config 借用的客户端配置，须保持有效至协程结束。
         * @param Target 借用的目标地址，须保持有效至协程结束。
         * @return 等待握手结束；成功返回共享协议连接，失败返回完整 Failure。
     */
    [[nodiscard]] auto Connect(SharedIoTransport Upstream, const ClientConfig& Config, const Address& Target)
        -> Net::awaitable<std::expected<SharedConn, Prism::Fault::Failure>>;

    /**
     * @brief 接收服务端流连接并完成首包握手
     * @param Upstream 共享持有的上游传输。
     * @param Config 借用的服务端配置，须保持有效至协程结束。
     * @return 等待握手结束；成功返回请求与共享连接，失败返回错误。
     */
    [[nodiscard]] auto Accept(SharedIoTransport Upstream, const ServerConfig& Config)
        -> Net::awaitable<std::expected<AcceptedConnection, Prism::Fault::Failure>>;

} // namespace Prism::Shadowsocks2022
