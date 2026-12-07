/** @file Material.hpp
 * @brief 冷拥有的账户身份与各凭据域材料，完全不创建运行账本。
 */
#pragma once
#include <Prism/Account/Auth/Credential.hpp>
#include <Prism/Account/Auth/CredentialScope.hpp>
#include <Prism/Infra/Support/EntityId.hpp>

#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace Prism::Account
{
    /** @brief 单个凭据域的身份和凭据材料。 */
    struct CredentialMaterial final
    {
        /** @brief 凭据所属的作用域。 */
        CredentialScope Scope;
        /** @brief 协议认证使用的身份文本。 */
        std::string Identity;
        /** @brief 独占持有的凭据。 */
        Prism::Account::Credential Credential;
    };

    /** @brief 只读持有账户身份和各域凭据，凭据销毁时清理。 */
    class AccountMaterial final
    {
    public:
        /** @brief 创建账户材料所需的身份和凭据。 */
        struct CreateRequest final
        {
            /** @brief 非空账户标识。 */
            Prism::AccountId AccountId;
            /** @brief 用于展示的账户身份。 */
            std::string DisplayIdentity;
            /** @brief 至少包含一项的作用域凭据。 */
            std::vector<CredentialMaterial> Credentials;
        };

        /**
         * @brief 接管并校验账户材料。
         * @param Request 按值移交的身份和凭据。
         * @note 账户标识为空、凭据列表为空或任一作用域/凭据无效时抛出 std::invalid_argument。
         */
        explicit AccountMaterial(CreateRequest Request);

        /**
         * @brief 禁止复制账户材料。
         * @param 1 被禁止复制的账户材料。
         */
        AccountMaterial(const AccountMaterial&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的账户材料。
         * @return 此操作已禁用。
         */
        auto operator=(const AccountMaterial&) -> AccountMaterial& = delete;

        /**
         * @brief 查询账户标识。
         * @return 构造时指定的账户标识。
         */
        [[nodiscard]] auto AccountId() const noexcept
            -> Prism::AccountId
        {
            return AccountId_;
        }

        /**
         * @brief 借用展示用身份。
         * @return 身份文本视图，有效期不超过本对象。
         */
        [[nodiscard]] auto DisplayIdentity() const noexcept
            -> std::string_view
        {
            return DisplayIdentity_;
        }

        /**
         * @brief 借用账户的作用域凭据列表。
         * @return 凭据列表的只读引用，有效期不超过本对象。
         */
        [[nodiscard]] auto Credentials() const noexcept
            -> const std::vector<CredentialMaterial>&
        {
            return Credentials_;
        }

        /**
         * @brief 获取不含凭据的诊断描述。
         * @return 账户标识及脱敏标记。
         */
        [[nodiscard]] auto Redacted() const
            -> std::string;

    private:
        /** @brief 账户标识。 */
        Prism::AccountId AccountId_;
        /** @brief 展示用身份。 */
        std::string DisplayIdentity_;
        /** @brief 独占持有的作用域凭据。 */
        std::vector<CredentialMaterial> Credentials_;
    };
} // namespace Prism::Account
