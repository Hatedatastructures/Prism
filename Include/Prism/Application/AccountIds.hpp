/** @file AccountIds.hpp @brief 进程内账户身份注册和候选身份预留。 */
#pragma once

#include <Prism/Account/Auth/CredentialScope.hpp>
#include <Prism/Account/Usage/Store.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Support/EntityId.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace Prism::Application
{

    class AccountIdRegistry;

    /** @brief 单次配置准备的身份预留；提交移交映射，放弃只释放候选记录。 */
    class AccountIdentityPreparation final
    {
        /** @brief 身份准备使用的领域失败值。 */
        using Failure = Prism::Fault::Failure;

    public:
        /**
         * @brief 禁止复制身份准备对象。
         * @param 1 被禁止复制的准备对象。
         */
        AccountIdentityPreparation(const AccountIdentityPreparation&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的准备对象。
         * @return 此操作已禁用。
         */
        auto operator=(const AccountIdentityPreparation&) -> AccountIdentityPreparation& = delete;

        /**
         * @brief 禁止移动身份准备对象。
         * @param 1 被禁止移动的准备对象。
         */
        AccountIdentityPreparation(AccountIdentityPreparation&&) = delete;

        /**
         * @brief 禁止移动赋值。
         * @param 1 被禁止移动的准备对象。
         * @return 此操作已禁用。
         */
        auto operator=(AccountIdentityPreparation&&) -> AccountIdentityPreparation& = delete;

        /** @brief 放弃尚未提交的候选身份并释放准备独占权。 */
        ~AccountIdentityPreparation();

        /**
         * @brief 获取已有账户身份或为新名称预留候选身份。
         * @param Name 同步借用的账户名称。
         * @return 成功返回账户标识；状态、名称无效、容量不足或登记失败时返回错误。
         * @note 新名称登记失败时可能已消耗本次候选计数；放弃准备时回退计数。
         */
        [[nodiscard]] auto Account(std::string_view Name)
            -> std::expected<Prism::AccountId, Failure>;

        /**
         * @brief 获取已有凭据域或为协议名称预留候选域。
         * @param ProtocolId 同步借用的协议实例标识。
         * @return 成功返回凭据域；状态、名称无效、容量不足或登记失败时返回错误。
         * @note 新名称登记失败时可能已消耗本次候选计数；放弃准备时回退计数。
         */
        [[nodiscard]] auto Scope(std::string_view ProtocolId)
            -> std::expected<Prism::Account::CredentialScope, Failure>;

        /**
         * @brief 读取持有的身份注册表。
         * @return 注册表共享指针的只读引用，有效期不超过此准备对象。
         */
        [[nodiscard]] auto Registry() const noexcept
            -> const std::shared_ptr<AccountIdRegistry>&
        {
            return Owner_;
        }

        /**
         * @brief 校验候选名称并标记可以提交。
         * @return 校验成功时为空结果，状态无效或名称冲突时返回错误。
         * @details 重复调用不会再次校验。
         */
        auto StageCommit() noexcept
            -> std::expected<void, Failure>;

        /**
         * @brief 提交候选名称映射并释放准备独占权。
         * @return 状态有效且已预提交时成功；否则返回错误。
         */
        auto Commit() noexcept
            -> std::expected<void, Failure>;

    private:
        friend class AccountIdRegistry;
        /**
         * @brief 记录注册表和本次预留前的标识计数。
         * @param OwnerValue 提供独占准备权的注册表。
         */
        explicit AccountIdentityPreparation(std::shared_ptr<AccountIdRegistry> OwnerValue) noexcept;

        /** @brief 回退未提交的计数并释放准备独占权。 */
        auto Rollback() noexcept
            -> void;

        /** @brief 本次准备所属的注册表。 */
        std::shared_ptr<AccountIdRegistry> Owner_;
        /** @brief 尚未提交的账户名称和身份。 */
        std::map<std::string, Prism::AccountId, std::less<>> CandidateAccounts_;
        /** @brief 尚未提交的协议名称和凭据域。 */
        std::map<std::string, Prism::Account::CredentialScope, std::less<>> CandidateScopes_;
        /** @brief 准备开始前的下一个账户标识。 */
        const std::uint64_t BaseNextAccount_;
        /** @brief 准备开始前的下一个凭据域标识。 */
        const std::uint32_t BaseNextScope_;
        /** @brief 是否已完成提交前校验。 */
        bool Staged_{false};
        /** @brief 是否已经提交或回退。 */
        bool Completed_{false};
    };

    /**
     * @brief 控制面持有的稳定名称表和进程账户运行时注册表。
     * @details 放弃候选时不占正式名称容量。
     */
    class AccountIdRegistry final : public std::enable_shared_from_this<AccountIdRegistry>
    {
        friend class AccountIdentityPreparation;

    public:
        /** @brief 正式及候选账户名称的容量上限。 */
        static constexpr std::size_t MaxAccounts{4096U};
        /** @brief 正式及候选凭据域名称的容量上限。 */
        static constexpr std::size_t MaxScopes{64U};

        /**
         * @brief 创建空的身份表和账户运行时注册表。
         * @note 创建运行时注册表时的内存分配异常向外传播。
         */
        AccountIdRegistry();

        /**
         * @brief 独占地开始一次候选身份准备。
         * @return 成功返回准备对象；已有准备或无法创建时返回资源错误。
         * @details 注册表须由共享指针持有。
         */
        [[nodiscard]] auto BeginPreparation()
            -> std::expected<std::shared_ptr<AccountIdentityPreparation>, Prism::Fault::Failure>;

        /**
         * @brief 读取账户运行时注册表。
         * @return 共享指针的只读引用，有效期不超过此对象。
         */
        [[nodiscard]] auto RuntimeRegistry() const noexcept
            -> const std::shared_ptr<Prism::Account::RuntimeReg>&
        {
            return RuntimeRegistry_;
        }

        /**
         * @brief 查询已提交的账户名称数量。
         * @return 正式账户名称数，不包括候选名称。
         */
        [[nodiscard]] auto AccountCount() const noexcept
            -> std::size_t
        {
            return Accounts_.size();
        }

        /**
         * @brief 查询已提交的凭据域名称数量。
         * @return 正式凭据域名称数，不包括候选名称。
         */
        [[nodiscard]] auto ScopeCount() const noexcept
            -> std::size_t
        {
            return Scopes_.size();
        }

    private:
        /** @brief 已提交的账户名称和身份。 */
        std::map<std::string, Prism::AccountId, std::less<>> Accounts_;
        /** @brief 已提交的协议名称和凭据域。 */
        std::map<std::string, Prism::Account::CredentialScope, std::less<>> Scopes_;
        /** @brief 共享的账户运行时注册表。 */
        std::shared_ptr<Prism::Account::RuntimeReg> RuntimeRegistry_;
        /** @brief 同一时刻仅允许一次准备的标志。 */
        std::atomic_flag Mutation_ = ATOMIC_FLAG_INIT;
        /** @brief 下一个可预留的账户标识。 */
        std::uint64_t NextAccount_{1U};
        /** @brief 下一个可预留的凭据域标识。 */
        std::uint32_t NextScope_{1U};
    };

} // namespace Prism::Application
