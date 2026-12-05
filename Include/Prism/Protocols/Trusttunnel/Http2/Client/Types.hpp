/**
 * @file Types.hpp
 * @brief TrustTunnel HTTP/2 client 的正式参数与结果类型。
 * @details 借用对象和视图须保持有效至建连完成。
 */
#pragma once

#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Trusttunnel/Types.hpp>
#include <Prism/Transport/IoCarrier.hpp>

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
        SharedIoCarrier Upstream;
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

} // namespace Prism::Trusttunnel
