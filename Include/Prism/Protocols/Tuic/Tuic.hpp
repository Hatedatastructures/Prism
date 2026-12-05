/**
 * @file Tuic.hpp
 * @brief TUIC 协议入口（聚合头 + 工厂函数）
 */

#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <array>
#include <cstddef>
#include <expected>
#include <memory>
#include <string>
#include <tuple>
#include <utility>

#include <Prism/Account/Credential.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Account/AuthPort.hpp>
#include <Prism/Protocols/Quic/Datagram/DgramLink.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <Prism/Protocols/Tuic/Codec.hpp>
#include <Prism/Protocols/Tuic/ConnAdmit.hpp>
#include <Prism/Protocols/Tuic/Connection/Conn.hpp>
#include <Prism/Protocols/Tuic/Dgram.hpp>
#include <Prism/Protocols/Tuic/Types.hpp>
#include <cstdint>

namespace Prism::Tuic
{

    // =========================================================================
    // 配置（客户端与服务端字段分开定义）
    // =========================================================================

    /** @brief TUIC 客户端认证配置。 */
    struct ClientConfig
    {
        /** @brief 客户端 UUID（16 字节）。 */
        std::array<std::uint8_t, 16> uuid{};
        /** @brief 客户端密码，作为 TLS exporter 的上下文。 */
        std::string password;
        /** @brief TUIC v5 独立认证单向流。 */
        SharedIoCarrier AuthStream;
        /** @brief 当前 QUIC TLS 会话的 exporter。 */
        KeyingMaterialExporter Exporter;
    };

    /** @brief TUIC 服务端认证配置。 */
    struct ServerConfig
    {
        /** @brief 服务端 UUID（16 字节）。 */
        std::array<std::uint8_t, 16> uuid{};
        /** @brief TLS exporter 上下文，即密码。 */
        std::string password;
        /** @brief 认证过程中共享持有的账户凭据。 */
        std::shared_ptr<const Prism::Account::Credential> Credential{};
        /** @brief TUIC v5 客户端认证单向流。 */
        SharedIoCarrier AuthStream;
        /** @brief 当前 QUIC TLS 会话的 exporter。 */
        KeyingMaterialExporter Exporter;
        /** @brief 共享持有的认证器。 */
        Prism::SharedAuthenticator AuthenticatorOwner{};
    };

    // =========================================================================
    // 工厂（自由函数，握手在内部完成）
    // =========================================================================

    /**
     * @brief 创建客户端流连接并发送认证帧与 Connect 帧。
     * @param Upstream 共享持有的上游载体。
     * @param Config 客户端配置，须保持有效至协程完成。
     * @param Target 目标地址，须保持有效至协程完成。
     * @return 等待发送结束；返回错误码与协议连接，失败时连接为空。
     * @note 发送成功不表示对端已验证认证帧。
     */
    [[nodiscard]] auto Connect(
        SharedIoCarrier Upstream,
        const ClientConfig& Config,
        const Address& Target)
        -> Net::awaitable<std::pair<Error, SharedConn>>;

    /**
     * @brief 从 QUIC 数据报提供者创建包连接。
     * @param Provider 已认证 QUIC 会话的提供者，按值接收共享所有权。
     * @return 成功返回包连接；空提供者返回 InvalidArgument。
     * @details 调用方负责关闭连接并等待排空。
     */
    [[nodiscard]] auto MakeDgram(Prism::Quic::SharedDatagramProvider Provider)
        -> std::expected<SharedDgram, Prism::Fault::Failure>;

    /**
     * @brief 接收服务端流连接并完成 Connect 握手
     * @param Upstream 共享持有的上游载体。
     * @param Config 服务端配置，须保持有效至协程完成。
     * @return 等待认证和握手结束；返回错误码、消息与协议连接，失败时连接为空。
     */
    [[nodiscard]] auto Accept(
        SharedIoCarrier Upstream,
        const ServerConfig& Config)
        -> Net::awaitable<std::tuple<Error, Message, SharedConn>>;

} // namespace Prism::Tuic
