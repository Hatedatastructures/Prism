/**
 * @file Gun.hpp
 * @brief Gun 客户端与服务端连接工厂。
 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Gun/Conn.hpp>
#include <Prism/Protocols/Gun/CodecTypes.hpp>

#include <boost/asio/awaitable.hpp>

#include <expected>
#include <string>

namespace Prism::Gun
{
    /** @brief Gun 客户端握手所需的拥有型输入。 */
    struct ConnectRequest final
    {
        /** @brief 上游传输的共享句柄。 */
        SharedIoCarrier Upstream;
        /** @brief 握手使用的主机名称。 */
        std::string Host;
        /** @brief 握手配置。 */
        Config Configuration;
    };

    /** @brief Gun 服务端握手结果。 */
    struct AcceptResult final
    {
        /** @brief 客户端请求中的主机名称。 */
        std::string Host;
        /** @brief 已握手连接的共享句柄。 */
        SharedConn Connection;
    };

    /**
     * @brief 建立 Gun 客户端连接并完成握手。
     * @param Request 按值持有的上游传输、主机名称和配置。
     * @return 等待握手结束；成功返回连接共享句柄，失败返回接入或握手错误。
     * @details 握手失败时由接入 owner 协调退休。
     * @note 成功后调用者负责最终关闭和活动排空；写半关闭保留反向读取。
     *       返回错误不保证资源已物理退休。
     */
    [[nodiscard]] auto Connect(ConnectRequest Request)
        -> Net::awaitable<std::expected<SharedConn, Prism::Fault::Failure>>;

    /**
     * @brief 接收 Gun 服务端流并完成握手。
     * @param Upstream 按值持有的上游传输共享句柄。
     * @param Configuration 按值持有的路径和服务约束。
     * @return 等待握手结束；成功返回主机名称和连接，失败返回接入或握手错误。
     * @details 握手失败时由接入 owner 协调退休。
     * @note 成功后调用者负责最终关闭和活动排空；写半关闭保留反向读取。
     *       返回错误不保证资源已物理退休。
     */
    [[nodiscard]] auto Accept(
        SharedIoCarrier Upstream,
        Config Configuration)
        -> Net::awaitable<std::expected<AcceptResult, Prism::Fault::Failure>>;
} // namespace Prism::Gun
