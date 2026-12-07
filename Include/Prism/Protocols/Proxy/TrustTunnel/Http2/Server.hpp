/**
 * @file Server.hpp
 * @brief TrustTunnel HTTP/2 CONNECT 服务端公开工厂与请求结果类型。
 * @details TLS context 须保持有效至接受操作完成。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/TrustTunnel/Admission.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ssl/context.hpp>

#include <expected>
#include <memory>
#include <string>

namespace Prism::Trusttunnel
{
    namespace Net = boost::asio;

    /** @brief HTTP/2 服务端操作的成功结果或失败原因。 */
    using Http2ServerResult = std::expected<void, Prism::Fault::Failure>;

    /** @brief 认证成功后的 CONNECT 目标和载体。 */
    struct Http2Accepted final
    {
        /** @brief 客户端请求的 CONNECT authority。 */
        std::string Target;
        /** @brief 认证后载体的共享句柄。 */
        SharedIoTransport Transport;
    };

    /** @brief TrustTunnel HTTP/2 服务端接受连接的输入。 */
    struct Http2AcceptRequest final
    {
        /** @brief 入站载体共享句柄。 */
        SharedIoTransport Raw;
        /** @brief 借用的服务端 TLS 上下文。 */
        boost::asio::ssl::context& SslContext;
        /** @brief 本次连接使用的共享认证绑定。 */
        SharedWireAuthBinding Binding;
    };

    /**
     * @brief 完成 TLS、HTTP/2 CONNECT 和认证。
     * @param Request 接受连接的输入；TLS 上下文须保持有效至操作完成。
     * @return 等待接受完成；成功返回目标和载体，失败返回认证、传输或退休错误。
     * @details 失败时尝试退休资源；成功后由调用方关闭。
     */
    [[nodiscard]] auto AcceptHttp2(Http2AcceptRequest Request)
        -> Net::awaitable<std::expected<Http2Accepted, Prism::Fault::Failure>>;
} // namespace Prism::Trusttunnel
