/** @file AccountCatalog.hpp @brief 冷编译的协议实例凭据域和进程唯一账户 store 装配值。 */
#pragma once
#include <Prism/Account/Usage/Store.hpp>
#include <Prism/Application/AccountIds.hpp>
#include <Prism/Contracts/Services/Auth.hpp>

#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>

namespace Prism::Application
{
    /** @brief 为各协议实例保存认证服务，并共享进程账户存储。 */
    struct AccountCatalog final
    {
        /** @brief 创建空的账户目录。 */
        AccountCatalog() = default;

        /**
         * @brief 复制账户目录并共享其持有的对象。
         * @param 1 要复制的账户目录。
         */
        AccountCatalog(const AccountCatalog&) = default;

        /**
         * @brief 复制赋值账户目录。
         * @param 1 要复制的账户目录。
         * @return 当前账户目录的引用。
         */
        auto operator=(const AccountCatalog&) -> AccountCatalog& = default;

        /**
         * @brief 移动账户目录。
         * @param 1 要移动的账户目录。
         */
        AccountCatalog(AccountCatalog&&) noexcept = default;

        /**
         * @brief 移动赋值账户目录。
         * @param 1 要移动的账户目录。
         * @return 当前账户目录的引用。
         */
        auto operator=(AccountCatalog&&) noexcept -> AccountCatalog& = default;

        /** @brief 释放目录持有的引用和认证服务。 */
        ~AccountCatalog() = default;

        /** @brief 进程共享的账户存储。 */
        std::shared_ptr<Prism::Account::AccountStore> Store;
        /** @brief 进程共享的账户身份注册表。 */
        std::shared_ptr<AccountIdRegistry> Identities;
        /** @brief 未发布配置的身份预留；只在代次发布成功后提交。 */
        std::shared_ptr<AccountIdentityPreparation> IdentityPreparation;
        /** @brief 候选快照的运行时变更；代次发布失败时负责恢复旧代。 */
        std::shared_ptr<Prism::Account::RuntimeReg::RuntimeBindingTransaction> RuntimeTransaction;
        /** @brief 按协议实例标识索引的认证服务。 */
        std::map<std::string, Prism::Contract::AuthServices, std::less<>> Protocols;

        /**
         * @brief 按协议实例标识查找认证服务。
         * @param ProtocolId 协议实例标识。
         * @return 对应服务的指针；不存在时为空，指针有效期不超过该条目和本目录。
         */
        [[nodiscard]] auto Find(std::string_view ProtocolId) const noexcept
            -> const Prism::Contract::AuthServices*
        {
            const auto It = Protocols.find(ProtocolId);
            if (It == Protocols.end())
            {
                return nullptr;
            }
            return &It->second;
        }
    };
} // namespace Prism::Application
