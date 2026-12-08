/**
 * @file Gun.hpp
 * @brief Gun 客户端与服务端连接工厂。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Protocols/Gun/Conn.hpp>
#include <Prism/Protocols/Gun/Wire.hpp>

#include <boost/asio/awaitable.hpp>

#include <expected>
#include <string>

namespace Prism::Gun
{
    /** @brief Gun 服务端握手结果。 */
    struct AcceptResult final
    {
        /** @brief 客户端请求中的主机名称。 */
        std::string Host;
        /** @brief 已握手连接的共享句柄。 */
        SharedConn Connection;
    };

    /**
     * @brief 接收 Gun 服务端流并完成握手。
     * @param Upstream 按值持有的上游传输共享句柄。
     * @param Configuration 按值持有的路径和服务约束。
     * @return 等待握手结束；成功返回主机名称和连接，失败返回接入或握手错误。
     * @details 握手失败时由接入 owner 协调退休。
     * @note 成功后调用者负责最终关闭和活动排空；写半关闭保留反向读取。
     *       返回错误不保证资源已物理退休。
     */
    [[nodiscard]] auto Accept(SharedIoTransport Upstream, Config Configuration)
        -> Net::awaitable<std::expected<AcceptResult, Prism::Fault::Failure>>;
} // namespace Prism::Gun
