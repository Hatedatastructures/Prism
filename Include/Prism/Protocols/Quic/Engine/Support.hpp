/**
 * @file Support.hpp
 * @brief 原生 QUIC 使用的错误转换与时钟。
 */
#pragma once

#include <Prism/Infra/Error.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/system/error_code.hpp>
#include <openssl/ssl.h>

#include <chrono>
#include <memory>
#include <ngtcp2/ngtcp2.h>
#include <system_error>
#include <type_traits>

namespace Prism::Quic::Detail
{
    /**
     * @brief 转换 Prism 错误码。
     * @param ErrorCode 待转换的 Prism 错误。
     * @return 对应的标准错误码。
     */
    [[nodiscard]] inline auto ToStdError(const Prism::Error ErrorCode)
        -> std::error_code
    {
        return static_cast<std::error_code>(Prism::make_error_code(ErrorCode));
    }

    /**
     * @brief 将 Boost 错误转换为标准错误码。
     * @param ErrorCode 调用期间借用的 Boost 错误。
     * @return 无错误时返回空错误码，否则保留数值并使用标准 generic 类别。
     */
    [[nodiscard]] inline auto ToStdError(const boost::system::error_code& ErrorCode)
        -> std::error_code
    {
        if (!ErrorCode)
        {
            return {};
        }
        return {ErrorCode.value(), std::generic_category()};
    }

    /**
     * @brief 获取 ngtcp2 使用的单调时钟时间戳。
     * @return steady_clock 距其时钟纪元的纳秒计数。
     */
    [[nodiscard]] inline auto Now()
        -> ngtcp2_tstamp
    {
        return static_cast<ngtcp2_tstamp>(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
                .count());
    }
} // namespace Prism::Quic::Detail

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
    [[nodiscard]] constexpr auto SelectEndpointRole() noexcept
        -> Role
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
    [[nodiscard]] inline auto BorrowSslContext(const std::shared_ptr<boost::asio::ssl::context>& Owner)
        -> SSL_CTX*
    {
        if (Owner)
        {
            return Owner->native_handle();
        }
        return nullptr;
    }
} // namespace Prism::Quic::Detail
