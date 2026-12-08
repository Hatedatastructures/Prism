/**
 * @file Client.hpp
 * @brief TrustTunnel HTTP/2 客户端连接工厂与参数类型。
 * @details 借用对象和视图须保持有效至建连完成。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Proxy/TrustTunnel/Types.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ssl/context.hpp>

#include <cstdint>
#include <expected>
#include <memory>
#include <string_view>

namespace Prism::Trusttunnel
{
    /** @brief TrustTunnel HTTP/2 客户端建连输入。 */
    struct Http2ConnectParameters final
    {
        /** @brief 上游载体共享句柄。 */
        SharedIoTransport Upstream;
        /** @brief 借用的客户端 TLS 上下文。 */
        boost::asio::ssl::context& SslContext;
        /** @brief 借用的客户端认证配置。 */
        const ClientConfig& Config;
        /** @brief CONNECT 目标主机的借用视图。 */
        std::string_view Target;
        /** @brief CONNECT 目标端口。 */
        std::uint16_t Port{0};
        /** @brief TLS 服务器名称的借用视图。 */
        std::string_view ServerName;
    };

    /** @brief HTTP/2 客户端操作的成功结果或失败原因。 */
    using Http2ClientResult = std::expected<void, Prism::Fault::Failure>;

    /**
     * @brief 建立经 HTTP/2 CONNECT 的客户端传输。
     * @param Parameters 建连输入；上下文、配置及字符串视图须保持有效至操作完成。
     * @return 等待 CONNECT 完成；成功返回载体共享句柄，失败返回建连或退休错误。
     * @details 失败时尝试退休资源；成功后由调用方关闭。
     */
    [[nodiscard]] auto ConnectHttp2(Http2ConnectParameters Parameters)
        -> boost::asio::awaitable<std::expected<SharedIoTransport, Prism::Fault::Failure>>;
} // namespace Prism::Trusttunnel
