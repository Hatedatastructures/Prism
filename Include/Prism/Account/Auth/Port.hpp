/** @file Port.hpp
 * @brief 已编译凭据域的认证接口及账户租约结果。
 */
#pragma once
#include <Prism/Account/Usage/Store.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <string_view>
#include <utility>

namespace Prism
{
    /** @brief 认证时借用的输入。 */
    using AuthenticationRequest = Account::AcquireRequest;
    /** @brief 认证后取得的账户租约或失败原因。 */
    using AuthenticationResult = std::expected<Account::AccountLease, Fault::Failure>;

    /**
     * @brief 比较两个文本，不因首个不同字节提前退出。
     * @param Left 调用期间借用的左侧文本。
     * @param Right 调用期间借用的右侧文本。
     * @return 内容相同时返回 true，否则返回 false。
     * @note 循环次数取决于较长输入的长度。
     */
    [[nodiscard]] auto ConstantTimeEqual(std::string_view Left, std::string_view Right) noexcept
        -> bool;

    /** @brief 同步检查凭据并在认证成功时交付账户租约。 */
    class AuthPort
    {
    public:
        /** @brief 销毁认证器。 */
        virtual ~AuthPort() = default;

        /**
         * @brief 检查凭据是否存在于认证域。
         * @param Credential 调用期间借用的凭据。
         * @return 匹配时返回 true，不匹配时返回 false；检查失败时返回原因。
         */
        [[nodiscard]] virtual auto InspectCredential(const Account::CredentialView& Credential) const noexcept
            -> std::expected<bool, Fault::Failure> = 0;

        /**
         * @brief 认证请求并尝试取得账户准入租约。
         * @param Request 同步调用期间借用的认证请求。
         * @return 成功返回账户租约；认证、准入或资源失败时返回原因。
         */
        [[nodiscard]] virtual auto Authenticate(const AuthenticationRequest& Request) const noexcept
            -> AuthenticationResult = 0;
    };

    /** @brief 使用预编译凭据域视图完成同步认证。 */
    class DirectoryAuthenticator final : public AuthPort
    {
    public:
        /**
         * @brief 接管已编译的凭据索引视图。
         * @param View 按值接收的凭据域视图。
         */
        explicit DirectoryAuthenticator(Account::CredentialIndexView View) noexcept : View_(std::move(View))
        {
        }

        /**
         * @brief 检查凭据是否匹配该域中的材料。
         * @param Credential 调用期间借用的凭据。
         * @return 匹配时返回 true，不匹配时返回 false；检查失败时返回原因。
         */
        [[nodiscard]] auto InspectCredential(const Account::CredentialView& Credential) const noexcept
            -> std::expected<bool, Fault::Failure> override
        {
            return View_.InspectCredential(Credential);
        }

        /**
         * @brief 通过凭据域视图认证并预约账户额度。
         * @param Request 同步调用期间借用的认证请求。
         * @return 成功返回账户租约；认证、准入或资源失败时返回原因。
         */
        [[nodiscard]] auto Authenticate(const AuthenticationRequest& Request) const noexcept
            -> AuthenticationResult override
        {
            return View_.TryAcquire(Request);
        }

    private:
        /** @brief 已编译的凭据域索引视图。 */
        Account::CredentialIndexView View_;
    };

    /** @brief 始终拒绝认证请求的认证器。 */
    class RejectAuthenticator final : public AuthPort
    {
    public:
        /**
         * @brief 拒绝匹配任意凭据。
         * @param 1 被检查的凭据。
         * @return 始终返回 false。
         */
        [[nodiscard]] auto InspectCredential(const Account::CredentialView&) const noexcept
            -> std::expected<bool, Fault::Failure> override
        {
            return false;
        }

        /**
         * @brief 拒绝认证请求。
         * @param 1 被拒绝的请求。
         * @return 始终返回认证失败。
         */
        [[nodiscard]] auto Authenticate(const AuthenticationRequest&) const noexcept
            -> AuthenticationResult override
        {
            return std::unexpected(Fault::Failure{Fault::Code::AuthFailed});
        }
    };

    /** @brief 共享持有的认证器。 */
    using SharedAuthenticator = std::shared_ptr<AuthPort>;
} // namespace Prism
