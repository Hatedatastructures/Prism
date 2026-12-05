/**
 * @file Registry.hpp
 * @brief 原生 QUIC connection 的 UDP socket 独占登记契约。
 */
#pragma once

#include <boost/asio/ip/udp.hpp>

#include <memory>

namespace Prism::Quic::Detail
{
    /** @brief 标识一次 socket 独占登记的令牌。 */
    struct SocketToken final
    {
    };

    /**
     * @brief 为连接登记独占 socket。
     * @param Socket 待登记的共享 socket 句柄。
     * @return 成功返回登记令牌；socket 为空或已登记时返回空。
     * @note 登记表弱引用 socket；释放令牌本身不会注销登记。
     */
    [[nodiscard]] auto AcquireSocketToken(
        const std::shared_ptr<boost::asio::ip::udp::socket>& Socket)
        -> std::shared_ptr<SocketToken>;

    /**
     * @brief 释放与 socket 和令牌均匹配的登记。
     * @param Socket 已登记的共享 socket 句柄；为空时不操作。
     * @param Token 登记时返回的令牌；为空或不匹配时不移除目标登记。
     * @note 可能同时清理已失效的 socket 项，不关闭 socket。
     */
    auto ReleaseSocketToken(
        const std::shared_ptr<boost::asio::ip::udp::socket>& Socket,
        const std::shared_ptr<SocketToken>& Token)
        -> void;
} // namespace Prism::Quic::Detail
