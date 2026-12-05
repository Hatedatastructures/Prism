/**
 * @file Shadowtls.hpp
 * @brief ShadowTLS v3 客户端工厂与服务端会话入口。
 * @details 协议内部管理连接及记录状态。
 * @note control 和 relay 状态也由协议私有对象管理。
 */
#pragma once

#include <Prism/Protocols/Shadowtls/Types.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace Prism::Shadowtls
{
    /** @brief 保存标准服务端握手后的首包和连接。 */
    struct ServerHandover final
    {
        /** @brief 已认证的原始 ClientHello record。 */
        std::vector<std::uint8_t> ClientHelloWire;
        /** @brief 已握手连接的共享 owner。 */
        SharedConn Connection;
    };

    /** @brief 简化客户端握手所需的载体和借用输入。 */
    struct ConnectParameters final
    {
        /** @brief 底层载体共享 owner。 */
        SharedIoCarrier Upstream;
        /** @brief 客户端配置，须保持有效至接入协程结束。 */
        const ClientConfig& Config;
        /** @brief 服务端随机数，须保持有效至接入协程结束。 */
        std::span<const std::uint8_t> ServerRandom;
        /** @brief 客户端随机数，须保持有效至接入协程结束。 */
        std::span<const std::uint8_t> ClientRandom;
    };

    /** @brief 标准客户端握手所需的载体和借用输入。 */
    struct StandardConnectParameters final
    {
        /** @brief 底层载体共享 owner。 */
        SharedIoCarrier Upstream;
        /** @brief 客户端配置，须保持有效至接入协程结束。 */
        const ClientConfig& Config;
        /** @brief 原始 ClientHello record，须保持有效至协程复制。 */
        std::span<const std::uint8_t> ClientHelloWire;
    };

    /** @brief 保存标准客户端握手发出的首包和连接。 */
    struct StandardConnectResult final
    {
        /** @brief 实际发送的 ClientHello record。 */
        std::vector<std::uint8_t> ClientHelloWire;
        /** @brief 已握手连接的共享 owner。 */
        SharedConn Connection;
    };

    namespace Detail
    {
        class SrvSession;
    }

    /** @brief 管理一次服务端认证中继及握手移交。 */
    class ServerSession final
    {
    public:
        /**
         * @brief 创建服务端会话。
         * @param Options 按值接收的服务端选项。
         */
        explicit ServerSession(ServerOptions Options);

        /** @brief 销毁服务端会话状态所有者。 */
        ~ServerSession() noexcept;

        /**
         * @brief 禁止复制服务端会话。
         * @param 1 不可复制的会话。
         */
        ServerSession(const ServerSession&) = delete;

        /**
         * @brief 禁止复制赋值服务端会话。
         * @param 1 不可复制的会话。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(const ServerSession&)
            -> ServerSession& = delete;

        /**
         * @brief 禁止移动构造服务端会话。
         * @param 1 不可移动的会话。
         */
        ServerSession(ServerSession&&) = delete;

        /**
         * @brief 禁止移动赋值服务端会话。
         * @param 1 不可赋值的会话。
         * @return 此赋值操作被禁用，不返回结果。
         */
        auto operator=(ServerSession&&)
            -> ServerSession& = delete;

        /**
         * @brief 执行认证中继并移交客户端连接。
         * @param Inbound 按值接收的客户端载体共享 owner。
         * @param Config 按值接收的服务端认证配置。
         * @return 等待握手和移交结束，成功返回连接，失败返回错误。
         * @details 调用方须保持本对象有效至协程结束。
         */
        [[nodiscard]] auto Run(SharedIoCarrier Inbound, ServerConfig Config)
            -> Net::awaitable<Result<SharedConn>>;

    private:
        /** @brief 独占持有的服务端认证中继状态。 */
        std::unique_ptr<Detail::SrvSession> Owner_;
    };

    /**
     * @brief 发送简化客户端握手并取得连接。
     * @param Params 按值接收载体并借用配置和随机数。
     * @return 等待握手结束；成功返回连接，失败返回错误并尝试排空载体。
     */
    [[nodiscard]] auto Connect(ConnectParameters Params)
        -> Net::awaitable<Result<SharedConn>>;

    /**
     * @brief 认证并发送标准 ClientHello。
     * @param Params 按值接收载体并借用配置和 ClientHello。
     * @return 等待发送结束；成功返回首包和连接，失败返回错误并尝试排空载体。
     */
    [[nodiscard]] auto ConnectStandard(StandardConnectParameters Params)
        -> Net::awaitable<Result<StandardConnectResult>>;

    /**
     * @brief 接收并认证简化客户端握手。
     * @param Upstream 按值接收的底层载体共享 owner。
     * @param Config 借用的服务端配置，须保持有效至协程结束。
     * @return 等待握手结束；成功返回连接，失败返回错误并尝试排空载体。
     */
    [[nodiscard]] auto Accept(SharedIoCarrier Upstream, const ServerConfig& Config)
        -> Net::awaitable<Result<SharedConn>>;

    /**
     * @brief 接收并认证标准 ClientHello。
     * @param Upstream 按值接收的底层载体共享 owner。
     * @param Config 借用的服务端配置，须保持有效至协程结束。
     * @return 等待握手结束；成功返回首包和连接，失败返回错误并尝试排空载体。
     */
    [[nodiscard]] auto AcceptStandard(SharedIoCarrier Upstream, const ServerConfig& Config)
        -> Net::awaitable<Result<ServerHandover>>;
}
