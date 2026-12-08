/**
 * @file Auth.hpp
 * @brief 保存账户认证服务及其配置代次。
 */
#pragma once

#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>

namespace Prism::Contract
{
    /**
     * @brief 保存凭据视图、认证器和所属配置代次。
     * @note 凭据视图和认证器应共享同一账户存储快照。
     */
    struct AuthServices final
    {
        /** @brief 保留认证材料所属的配置代次。 */
        Prism::Foundation::GenerationPin Generation;
        /** @brief 持有账户存储状态和凭据域索引的视图。 */
        Prism::Account::CredentialIndexView Credentials;
        /** @brief 共享持有的认证入口。 */
        Prism::SharedAuthenticator Authenticator;

        /**
         * @brief 检查代次保活引用是否与当前服务一致。
         * @param Pin 要检查的代次保活引用。
         * @return 两者均非空、共享所有权且代次标识相同并非零时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Matches(const Prism::Foundation::GenerationPin& Pin) const noexcept
            -> bool
        {
            return Pin && Generation && !Pin.owner_before(Generation) && !Generation.owner_before(Pin) &&
                Pin->Id() == Generation->Id() && Pin->Id().Value() != 0;
        }
    };
} // namespace Prism::Contract
