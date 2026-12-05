/**
 * @file BasicAuth.hpp
 * @brief HTTP/1.1 Basic 凭据转换的私有接口。
 */
#pragma once

#include <Prism/Account/AuthPort.hpp>

#include <string_view>

namespace Prism::Http11::detail
{
    /**
     * @brief 将代理认证头转换为同步 Authenticate 请求。
     * @param Authorization 代理认证头的值。
     * @param Authenticator 同步认证器，不得保存用户名或密码视图。
     * @return 认证成功时返回账户租约；凭据无效或认证失败时返回错误。
     * @details 解码后的视图只在同步认证期间有效。
     */
    [[nodiscard]] auto AuthenticateBasic(
        std::string_view Authorization,
        const Prism::AuthPort& Authenticator)
        -> Prism::AuthenticationResult;
} // namespace Prism::Http11::detail
