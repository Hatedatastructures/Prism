/**
 * @file Codec.hpp
 * @brief TrustTunnel Basic 认证头的编码与校验。
 */

#pragma once

#include <string>
#include <string_view>

namespace Prism::Trusttunnel
{

    /** @brief 标准 Base64 编码表。 */
    inline constexpr char base64_table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    /**
     * @brief 构造 Basic 认证头值。
     * @param Username 用户名。
     * @param Password 密码。
     * @return 带 Basic 前缀的用户名和密码 Base64 编码。
     */
    [[nodiscard]] auto BasicAuth(std::string_view Username, std::string_view Password)
        -> std::string;

    /**
     * @brief 校验并解析 Basic 认证头值。
     * @param Authorization 待解析的认证头值。
     * @param[out] Username 成功时写入用户名，解析失败时不变。
     * @param[out] Password 成功时写入密码，解析失败时不变。
     * @return 前缀、规范 Base64 编码和分隔符有效时返回 true，否则返回 false。
     */
    [[nodiscard]] auto ParseBasicAuth(std::string_view Authorization, std::string& Username,
                                      std::string& Password)
        -> bool;

    /**
     * @brief 校验客户端 Basic 认证头。
     * @param Authorization 客户端认证头值。
     * @param ExpectUser 期望用户名。
     * @param ExpectPass 期望密码。
     * @return 解析成功且用户名、密码均匹配时返回 true，否则返回 false。
     */
    [[nodiscard]] auto VerifyBasicAuth(std::string_view Authorization, std::string_view ExpectUser,
                                       std::string_view ExpectPass)
        -> bool;

} // namespace Prism::Trusttunnel
