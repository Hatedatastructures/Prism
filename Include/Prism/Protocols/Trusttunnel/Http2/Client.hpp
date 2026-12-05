/**
 * @file Client.hpp
 * @brief TrustTunnel HTTP/2 客户端连接工厂接口。
 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Trusttunnel/Http2/Client/Types.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <boost/asio/awaitable.hpp>

#include <expected>

namespace Prism::Trusttunnel
{
    /**
     * @brief 建立经 HTTP/2 CONNECT 的客户端传输。
     * @param Parameters 建连输入；上下文、配置及字符串视图须保持有效至操作完成。
     * @return 等待 CONNECT 完成；成功返回载体共享句柄，失败返回建连或退休错误。
     * @details 失败时尝试退休资源；成功后由调用方关闭。
     */
    [[nodiscard]] auto ConnectHttp2(Http2ConnectParameters Parameters)
        -> boost::asio::awaitable<std::expected<SharedIoCarrier, Prism::Fault::Failure>>;
} // namespace Prism::Trusttunnel
