/**
 * @file Account.hpp
 * @brief Prism 账户凭据和协议账户目录装配契约。
 */
#pragma once

#include <Prism/Application/AccountCatalog.hpp>
#include <Prism/Application/App.hpp>
#include <Prism/Application/Configuration/Model/Config.hpp>

#include <expected>
#include <memory>

namespace Prism::Application::Assembly
{

    namespace Configuration = Prism::Application::Configuration;

    /** @brief 准备账户目录所需的配置和进程级服务。 */
    struct AccountPreparationRequest final
    {
        /** @brief 提供账户、协议配置及已解析的密钥。 */
        Configuration::SharedConfigurationGeneration Generation;
        /** @brief 保存账户目录的共享存储。 */
        std::shared_ptr<Prism::Account::AccountStore> Store;
        /** @brief 准备账户和凭据域身份的事务。 */
        std::shared_ptr<AccountIdentityPreparation> IdentityPreparation;
    };

    /** @brief 等待提交的账户目录和账户更新。 */
    struct PreparedAccountCatalog final
    {
        /** @brief 包含存储、身份和各协议认证服务的目录。 */
        AccountCatalog Catalog;
        /** @brief 已准备但尚未提交的账户更新。 */
        Prism::Account::PreparedAccountUpdate Update;
    };

    /**
     * @brief 根据配置准备账户目录及其更新。
     * @param Request 配置、账户存储和身份准备事务，均须有效。
     * @return 成功时返回待提交的目录与更新；失败时返回启动错误。
     * @details 准备过程中可能登记身份和凭据域。
     * @note 内存分配异常可能向外传播，不一定转换为启动错误。
     */
    [[nodiscard]] auto PrepareAccountCatalog(AccountPreparationRequest Request)
        -> std::expected<PreparedAccountCatalog, StartupError>;

} // namespace Prism::Application::Assembly
