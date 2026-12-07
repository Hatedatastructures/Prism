/**
 * @file WsFactory.hpp
 * @brief Layering 基准共享的 WebSocket 客户端和服务端工厂。
 */
#pragma once

#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/awaitable.hpp>

#include "../Errors/BenchRes.hpp"

namespace Prism::Tests::Integration::Layering
{
    namespace Net = boost::asio;

    /**
     * @brief Layering 基准共用的 WebSocket 连接和接入工厂。
     */
    class WsFactory final
    {
    public:
        /**
         * @brief 建立 benchmark 客户端 WS carrier。
         * @param Upstream 按值移交的上游传输 owner。
         * @return 等待连接后返回载体；失败时返回错误。
         * @details 沿用上游执行器。
         * @note 取消、写半关闭和最终关闭由返回的 WS 载体转交。
         */
        [[nodiscard]] auto ClientConnect(Prism::SharedIoTransport Upstream) const
            -> Net::awaitable<TransportResult>;

        /**
         * @brief 接受 benchmark 服务端 WS carrier。
         * @param Upstream 按值移交的上游传输 owner。
         * @return 等待接入后返回载体；失败时返回错误。
         * @details 沿用上游执行器。
         * @note 取消、写半关闭和最终关闭由返回的 WS 载体转交。
         */
        [[nodiscard]] auto ServerAccept(Prism::SharedIoTransport Upstream) const
            -> Net::awaitable<TransportResult>;
    };
} // namespace Prism::Tests::Integration::Layering
