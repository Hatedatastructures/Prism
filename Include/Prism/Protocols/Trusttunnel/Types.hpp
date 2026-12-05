/**
 * @file Types.hpp
 * @brief TrustTunnel 认证配置和基础常量。
 * @note 参考 TrustTunnel 协议规范。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace Prism::Trusttunnel
{

    /** @brief TrustTunnel 客户端认证配置。 */
    struct ClientConfig
    {
        /** @brief HTTP Basic 认证使用的用户名。 */
        std::string username;
        /** @brief HTTP Basic 认证使用的密码。 */
        std::string password;
    };

    /** @brief TrustTunnel 服务端认证配置。 */
    struct ServerConfig
    {
        /** @brief HTTP Basic 认证使用的用户名。 */
        std::string username;
        /** @brief HTTP Basic 认证使用的密码。 */
        std::string password;
    };

    /** @brief HTTP Basic 认证值的前缀。 */
    inline constexpr std::string_view BasicPrefix = "Basic ";

    /** @brief 载荷长度常量（字节）。 */
    inline constexpr std::size_t MaxPayloadLen = 16 * 1024 * 1024;

} // namespace Prism::Trusttunnel
