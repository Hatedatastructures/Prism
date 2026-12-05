/**
 * @file Restls.hpp
 * @brief Restls 客户端连接工厂与服务端会话入口。
 * @details 协议内部管理认证与转发。
 * @note wire 状态和连接也由协议私有对象管理。
 */
#pragma once

#include <Prism/Protocols/Restls/Types.hpp>

#include <boost/asio/awaitable.hpp>

#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace Prism::Restls
{
    /** @brief Restls 客户端的认证配置。 */
    struct ClientConfig final
    {
        /** @brief 派生记录密钥使用的密码。 */
        std::string password;
    };

    namespace Detail
    {
        class SrvSession;
    }

    /**
     * @brief 管理一个 Restls 服务端握手会话。
     * @note 调用方须在 Run 完成前保持本对象和配置有效。
     */
    class ServerSession final
    {
    public:
        /**
         * @brief 创建服务端会话。
         * @param Options 按值持有的目标拨号能力。
         */
        explicit ServerSession(ServerOptions Options);

        /** @brief 释放会话状态。 */
        ~ServerSession() noexcept;

        /**
         * @brief 禁止复制会话。
         * @param 1 不可复制的会话。
         */
        ServerSession(const ServerSession&) = delete;

        /**
         * @brief 禁止复制赋值会话。
         * @param 1 不可复制的会话。
         * @return 此操作已禁用，不产生赋值结果。
         */
        auto operator=(const ServerSession&)
            -> ServerSession& = delete;

        /**
         * @brief 禁止移动会话。
         * @param 1 不可移动的会话。
         */
        ServerSession(ServerSession&&) = delete;

        /**
         * @brief 禁止移动赋值会话。
         * @param 1 不可移动的会话。
         * @return 此操作已禁用，不产生赋值结果。
         */
        auto operator=(ServerSession&&)
            -> ServerSession& = delete;

        /**
         * @brief 执行服务端握手并接管客户端记录流。
         * @param Inbound 按值持有的客户端载体共享句柄。
         * @param Config 借用的认证和 TLS 版本配置，保持有效至协程完成。
         * @return 等待握手结束；成功返回客户端载体且目标已退役，失败返回错误。
         */
        [[nodiscard]] auto Run(SharedIoCarrier Inbound, const ServerConfig& Config)
            -> Net::awaitable<Result<SharedConn>>;

    private:
        /** @brief 执行握手和传输清理的私有会话。 */
        std::unique_ptr<Detail::SrvSession> Owner_;
    };

    /**
     * @brief 根据已取得的服务端随机数初始化客户端记录流。
     * @param Upstream 按值持有的底层载体共享句柄。
     * @param Config 借用的客户端配置，保持有效至协程完成。
     * @param ServerRandom 32 字节服务端随机数，保持有效至协程完成。
     * @return 等待初始化结束；成功返回记录载体，失败返回错误。
     * @note 初始化失败时尝试关闭并排空底层载体。
     */
    [[nodiscard]] auto Connect(SharedIoCarrier Upstream, const ClientConfig& Config,
                               std::span<const std::uint8_t> ServerRandom)
        -> Net::awaitable<Result<SharedConn>>;

    /**
     * @brief 根据已取得的服务端随机数初始化服务端记录流。
     * @param Upstream 按值持有的底层载体共享句柄。
     * @param Config 借用的服务端配置，保持有效至协程完成。
     * @param ServerRandom 32 字节服务端随机数，保持有效至协程完成。
     * @return 等待初始化结束；成功返回记录载体，失败返回错误。
     * @note 初始化失败时尝试关闭并排空底层载体。
     */
    [[nodiscard]] auto Accept(SharedIoCarrier Upstream, const ServerConfig& Config,
                              std::span<const std::uint8_t> ServerRandom)
        -> Net::awaitable<Result<SharedConn>>;
}
