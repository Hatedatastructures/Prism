/** @file Select.hpp @brief 选择原生 QUIC 连接的角色、执行器和 TLS 句柄。 */
#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/ssl/context.hpp>
#include <openssl/ssl.h>

#include <memory>
#include <type_traits>

namespace Prism::Quic
{
    struct ServerOptions;
}

namespace Prism::Quic::Detail
{
    /**
     * @brief 根据端点配置选择连接角色。
     * @tparam EndpointOptions 客户端或服务端配置类型。
     * @tparam Role 连接使用的角色枚举类型。
     * @return 服务端配置返回服务端角色，其余配置返回客户端角色。
     */
    template <typename EndpointOptions, typename Role>
    [[nodiscard]] constexpr auto SelectNativeRole() noexcept -> Role
    {
        if constexpr (std::is_same_v<EndpointOptions, Prism::Quic::ServerOptions>)
        {
            return Role::Server;
        }
        return Role::Client;
    }

    /**
     * @brief 优先选择协议执行器，未配置时使用连接执行器。
     * @param Protocol 借用的可选协议执行器。
     * @param Connection 借用的连接执行器。
     * @return 选中执行器的副本。
     */
    [[nodiscard]] inline auto SelectProtocolExecutor(const boost::asio::any_io_executor& Protocol,
                                                     const boost::asio::any_io_executor& Connection)
        -> boost::asio::any_io_executor
    {
        if (Protocol)
        {
            return Protocol;
        }
        return Connection;
    }

    /**
     * @brief 从共享 TLS 上下文取得原生句柄。
     * @param Owner 借用的上下文所有者，可为空。
     * @return 上下文的借用句柄；所有者为空时返回空指针。
     */
    [[nodiscard]] inline auto NativeTlsContext(const std::shared_ptr<boost::asio::ssl::context>& Owner)
        -> SSL_CTX*
    {
        if (Owner)
        {
            return Owner->native_handle();
        }
        return nullptr;
    }
} // namespace Prism::Quic::Detail
