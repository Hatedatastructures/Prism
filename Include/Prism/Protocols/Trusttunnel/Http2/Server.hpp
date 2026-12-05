/**
 * @file Server.hpp
 * @brief TrustTunnel HTTP/2 CONNECT 服务端公开工厂与 typed 结果。
 */
#pragma once

#include <Prism/Protocols/Trusttunnel/Http2/Server/Types.hpp>

#include <boost/asio/awaitable.hpp>

#include <expected>

namespace Prism::Trusttunnel
{

    namespace Net = boost::asio;

    /**
     * @brief 完成 TLS、HTTP/2 CONNECT 和认证。
     * @param Request 接受连接的输入；TLS 上下文须保持有效至操作完成。
     * @return 等待接受完成；成功返回目标和载体，失败返回认证、传输或退休错误。
     * @details 失败时尝试退休资源；成功后由调用方关闭。
     */
    [[nodiscard]] auto AcceptHttp2(Http2AcceptRequest Request)
        -> Net::awaitable<std::expected<Http2Accepted, Prism::Fault::Failure>>;

} // namespace Prism::Trusttunnel
