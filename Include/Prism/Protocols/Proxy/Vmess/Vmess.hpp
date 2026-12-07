/**
 * @file Vmess.hpp
 * @brief VMess 协议入口（聚合头 + 工厂函数）
 */

#pragma once
#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/ExactIo.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Crypto.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Header.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Id.hpp>
#include <Prism/Protocols/Proxy/Vmess/Auth/Kdf.hpp>
#include <Prism/Protocols/Proxy/Vmess/Packet.hpp>
#include <Prism/Protocols/Proxy/Vmess/Session/Session.hpp>
#include <Prism/Protocols/Proxy/Vmess/Types.hpp>
#include <Prism/Protocols/Proxy/Vmess/Wire/Chunk.hpp>
#include <Prism/Protocols/Proxy/Vmess/Wire/Request.hpp>
#include <Prism/Protocols/Proxy/Vmess/Wire/Response.hpp>

#include <boost/asio/awaitable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <variant>

namespace Prism::Vmess
{

    namespace Net = boost::asio;

    /** @brief 服务端认证后返回的请求与流连接。 */
    struct AcceptedConnection final
    {
        /** @brief 已解析的握手请求。 */
        Message Request;
        /** @brief 共享持有的协议连接。 */
        SharedConn Connection;
    };

    /** @brief 服务端 UDP command 接受结果。 */
    struct AcceptedDatagram final
    {
        /** @brief 已解析的 UDP 握手请求。 */
        Message Request;
        /** @brief 共享持有的包连接。 */
        SharedDgram Connection;
    };

    /** @brief 一次 VMess server handshake 的唯一有线会话结果。 */
    using AcceptedSession = std::variant<AcceptedConnection, AcceptedDatagram>;

    // =========================================================================
    // 配置（客户端与服务端字段分开定义）
    // =========================================================================

    /**
     * @struct ClientConfig
     * @brief VMess 客户端配置
     * @details 控制客户端的行为：UUID 认证。构造后只读。
     */
    struct ClientConfig
    {
        /** @brief 客户端 UUID（16 字节，握手认证用）。 */
        std::array<std::uint8_t, 16> uuid{};
    };

    /**
     * @struct ServerConfig
     * @brief VMess 服务端 UUID 校验和 UDP 命令配置。
     */
    struct ServerConfig
    {
        /** @brief 客户端 UUID（16 字节，握手校验用）。 */
        std::array<std::uint8_t, 16> uuid{};
        /** @brief 认证器共享所有权。 */
        Prism::SharedAuthenticator AuthenticatorOwner{};
        /** @brief 是否允许 UDP command（false 时在发送握手响应前拒绝）。 */
        bool EnableUdp = true;
        /** @brief 是否允许 MUX command。 */
        bool EnableMux = true;

        /** @brief 可选的预识别请求。 */
        std::shared_ptr<const PreparedRequest> Prepared;
    };

    /**
     * @struct ConnectParameters
     * @brief VMess 客户端连接装配参数
     * @details 配置和目标须保持有效至协程完成。
     */
    struct ConnectParameters
    {
        /** @brief 共享持有的上游载体。 */
        SharedIoTransport Upstream;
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
     * @brief 创建客户端流连接并完成 AEAD 握手
     * @param Params 客户端连接参数；配置和目标须保持有效至协程完成。
     * @return 等待握手结束；成功返回协议连接，失败返回完整 Failure。
     */
    [[nodiscard]] auto Connect(ConnectParameters Params)
        -> Net::awaitable<std::expected<SharedConn, Prism::Fault::Failure>>;

    /**
     * @brief 创建客户端 UDP 包连接并完成 udp 命令握手
     * @param upstream 共享持有的上游载体。
     * @param cfg 客户端配置，须保持有效至协程完成。
     * @param Target 目标地址，须保持有效至协程完成。
     * @return 等待握手结束；成功返回包连接，失败返回完整 Failure。
     */
    [[nodiscard]] auto ConnectPacket(SharedIoTransport upstream, const ClientConfig& cfg,
        const Address& Target)
        -> Net::awaitable<std::expected<SharedDgram, Prism::Fault::Failure>>;

    /**
     * @brief 接收 VMess 服务端会话并完成一次 AEAD 握手。
     * @param upstream 共享持有的上游载体。
     * @param cfg 服务端配置，须保持有效至协程完成。
     * @return 等待握手结束；成功返回带请求的流或包连接，失败返回完整 Failure。
     */
    [[nodiscard]] auto AcceptSession(SharedIoTransport upstream, const ServerConfig& cfg)
        -> Net::awaitable<std::expected<AcceptedSession, Prism::Fault::Failure>>;

} // namespace Prism::Vmess
