/**
 * @file Trojan.hpp
 * @brief Trojan 协议配置、连接工厂和构建与解析入口。
 * @details 工厂负责创建连接并执行握手。
 */

#pragma once

#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/ExactIo.hpp>
#include <Prism/Protocols/Proxy/Trojan/Session/Packet.hpp>
#include <Prism/Protocols/Proxy/Trojan/Session/Session.hpp>
#include <Prism/Protocols/Proxy/Trojan/Types.hpp>
#include <Prism/Protocols/Proxy/Trojan/Wire/Address.hpp>
#include <Prism/Protocols/Proxy/Trojan/Wire/Credential.hpp>
#include <Prism/Protocols/Proxy/Trojan/Wire/Packet.hpp>
#include <Prism/Protocols/Proxy/Trojan/Wire/Parser.hpp>
#include <Prism/Protocols/Proxy/Trojan/Wire/Request.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <string>

namespace Prism::Trojan
{

    /** @brief 服务端认证后的请求与流连接。 */
    struct AcceptedConnection final
    {
        /** @brief 已解析的请求。 */
        RequestHeader Request;
        /** @brief 协议连接的共享 owner。 */
        SharedConn Connection;
    };

    /** @brief 服务端 UDP_ASSOCIATE 接受结果。 */
    struct AcceptedDatagram final
    {
        /** @brief 已解析的请求。 */
        RequestHeader Request;
        /** @brief 包连接的共享 owner。 */
        SharedDgram Connection;
    };

    // =========================================================================
    // 配置（客户端与服务端字段分开定义）
    // =========================================================================

    /**
     * @struct ClientConfig
     * @brief Trojan 客户端配置
     * @details 控制客户端的行为：密码（凭据派生）。构造后只读。
     */
    struct ClientConfig
    {
        /** @brief 客户端密码（连接构造时派生 SHA224 hex 凭据）。 */
        std::string Password;
    };

    /**
     * @struct ServerConfig
     * @brief Trojan 服务端配置
     * @details 包含认证密码及命令开关。
     * @note 作为握手输入时须保持有效至协程结束。
     */
    struct ServerConfig
    {
        /** @brief 认证密码（连接时算 SHA224 hex 凭据）。 */
        std::string Password;
        /** @brief 是否允许 CONNECT 命令（TCP 转发）。 */
        bool EnableTcp = true;
        /** @brief 是否允许 UDP_ASSOCIATE 命令（UDP 中继）。 */
        bool EnableUdp = false;
        /** @brief 是否允许 MUX 命令。 */
        bool EnableMux = true;
        /** @brief 认证器共享所有权；用于长期存活的 handler/Profile。 */
        Prism::SharedAuthenticator AuthenticatorOwner{};
    };

    /**
     * @struct ConnectParameters
     * @brief Trojan 客户端连接装配参数
     * @details 配置和目标须保持有效至握手结束。
     */
    struct ConnectParameters
    {
        /** @brief 底层承载的共享 owner。 */
        SharedIoTransport Upstream;
        /** @brief 借用的客户端配置。 */
        const ClientConfig& Config;
        /** @brief 借用的目标地址。 */
        const Address& Target;
        /** @brief 客户端请求命令。 */
        Command Cmd{Command::Connect};
    };

    /**
     * @brief 创建客户端连接并发送握手请求。
     * @param Params 按值接收的连接参数；配置和目标须保持有效至协程结束。
     * @return 等待握手发送结束；成功返回连接，失败返回对应错误。
     */
    [[nodiscard]] auto Connect(ConnectParameters Params)
        -> Net::awaitable<std::expected<SharedConn, Prism::Fault::Failure>>;

    /**
     * @brief 创建客户端包连接并发送 UDP_ASSOCIATE 请求。
     * @param Upstream 按值接收的底层承载共享 owner。
     * @param Config 客户端配置，须保持有效至协程结束。
     * @param Target 目标地址，须保持有效至协程结束。
     * @return 等待握手发送结束；成功返回包连接，失败返回错误。
     */
    [[nodiscard]] auto ConnectPacket(SharedIoTransport Upstream, const ClientConfig& Config,
        const Address& Target)
        -> Net::awaitable<std::expected<SharedDgram, Prism::Fault::Failure>>;

    /**
     * @brief 接收服务端流连接并验证握手请求。
     * @param Upstream 按值接收的底层承载共享 owner。
     * @param Config 服务端配置，须保持有效至协程结束。
     * @return 等待握手结束；成功返回请求和连接，失败返回错误。
     */
    [[nodiscard]] auto Accept(SharedIoTransport Upstream, const ServerConfig& Config)
        -> Net::awaitable<std::expected<AcceptedConnection, Prism::Fault::Failure>>;

    /**
     * @brief 接收服务端连接并包装包接口。
     * @param Upstream 按值接收的底层承载共享 owner。
     * @param Config 服务端配置，须保持有效至协程结束。
     * @return 等待握手结束；成功返回请求和包连接，失败返回错误。
     * @details 此函数不单独校验请求命令。
     */
    [[nodiscard]] auto AcceptPacket(SharedIoTransport Upstream, const ServerConfig& Config)
        -> Net::awaitable<std::expected<AcceptedDatagram, Prism::Fault::Failure>>;

} // namespace Prism::Trojan
