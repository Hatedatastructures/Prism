/** @file ProvAcct.hpp @brief 协议测试使用的真实账户和准入发布夹具。 */
#pragma once

#include <Prism/Account/Account.hpp>
#include <Prism/Account/AuthPort.hpp>
#include <Prism/Runtime/GenPublish.hpp>

#include <cstdint>
#include <expected>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace Prism::Testing
{

    /** @brief 测试账户材料使用的凭据域。 */
    inline constexpr Prism::Account::CredScope ProviderScope{1U};

    /** @brief 为提供者绑定测试持有固定配置代次标识。 */
    class ProviderGeneration final : public Prism::Foundation::GenerationLifetime
    {
    public:
        /**
         * @brief 保存测试配置代次标识。
         * @param Value 测试使用的代次标识。
         */
        explicit ProviderGeneration(Prism::GenerationId Value) : Value_(Value)
        {
        }

        /**
         * @brief 读取代次标识。
         * @return 构造时保存的标识。
         */
        auto Id() const noexcept
            -> Prism::GenerationId override
        {
            return Value_;
        }

    private:
        /** @brief 本夹具持有的代次标识。 */
        Prism::GenerationId Value_;
    };

    /**
     * @brief 测试认证器持有账户存储和准入发布对象，并委托凭据检查。
     * @details 共享所有权保持准入对象有效。
     */
    class ProviderAuthenticator final : public Prism::AuthPort
    {
    public:
        /**
         * @brief 创建持有账户和准入发布对象的认证器。
         * @param Store 持有凭据材料的账户存储。
         * @param View 认证器使用的凭据视图。
         * @param Publication 保持账户准入发布对象存活。
         */
        ProviderAuthenticator(std::shared_ptr<Prism::Account::AccountStore> Store,
                              Prism::Account::CredentialIndexView View,
                              std::shared_ptr<Prism::Runtime::GenPublish> Publication)
            : Store_(std::move(Store)), Delegate_(std::move(View)), Publication_(std::move(Publication))
        {
        }

        /**
         * @brief 查询测试凭据是否存在。
         * @param Credential 调用期间借用的凭据。
         * @return 成功返回是否存在；检查失败返回原因。
         */
        [[nodiscard]] auto InspectCredential(const Prism::Account::CredentialView& Credential) const noexcept
            -> std::expected<bool, Prism::Fault::Failure> override
        {
            return Delegate_.InspectCredential(Credential);
        }

        /**
         * @brief 使用持有的凭据视图完成认证。
         * @param Request 调用期间借用的认证请求。
         * @return 认证结果及相应账户准入信息。
         */
        [[nodiscard]] auto Authenticate(const Prism::AuthenticationRequest& Request) const noexcept
            -> Prism::AuthenticationResult override
        {
            return Delegate_.Authenticate(Request);
        }

    private:
        /** @brief 保持凭据所属的账户存储存活。 */
        std::shared_ptr<Prism::Account::AccountStore> Store_;
        /** @brief 实际检查凭据并完成认证的对象。 */
        Prism::DirectoryAuthenticator Delegate_;
        /** @brief 保持账户准入发布对象存活。 */
        std::shared_ptr<Prism::Runtime::GenPublish> Publication_;
    };

    /** @brief 保存单账户测试所需的账户与准入发布对象。 */
    struct ProvAcct final
    {
        /** @brief 账户和凭据材料的存储。 */
        std::shared_ptr<Prism::Account::AccountStore> Store;
        /** @brief 按测试凭据域编译出的视图。 */
        Prism::Account::CredentialIndexView Credentials;
        /** @brief 使用该视图的认证器。 */
        Prism::SharedAuthenticator Authenticator;
        /** @brief 正式账户准入发布对象。 */
        std::shared_ptr<Prism::Runtime::GenPublish> Publication;
        /** @brief 发布对象持有的配置代次。 */
        Prism::Foundation::GenerationPin Generation;
    };

    /**
     * @brief 创建固定标识的测试配置代次。
     * @return 持有该代次的共享句柄。
     */
    inline auto ProviderPin()
        -> Prism::Foundation::GenerationPin
    {
        return std::make_shared<ProviderGeneration>(Prism::GenerationId{1});
    }

    /** @brief 创建单个测试账户的输入。 */
    struct ProviderAccountInput final
    {
        /** @brief 账户标识。 */
        Prism::AccountId Id;
        /** @brief 账户认证凭据。 */
        Prism::Account::Credential CredentialValue;
        /** @brief 凭据材料中的身份。 */
        std::string Identity;
        /** @brief 账户展示名称。 */
        std::string DisplayIdentity;
        /** @brief 账户配额。 */
        Prism::Account::QuotaCfg Quota{};
    };

    /**
     * @brief 发布单个测试账户及其认证材料。
     * @param Input 账户标识、凭据和配额。
     * @param Generation 用于发布的非空代次持有对象。
     * @return 拥有账户存储、认证器和发布对象的共享夹具。
     * @throws std::runtime_error 代次为空，或准备、发布及挂接步骤失败。
     */
    inline auto ProviderAccount(ProviderAccountInput Input, Prism::Foundation::GenerationPin Generation)
        -> std::shared_ptr<ProvAcct>
    {
        if (!Generation)
        {
            throw std::runtime_error("provider account generation pin is missing");
        }
        auto Result = std::make_shared<ProvAcct>();
        Result->Generation = Generation;
        Result->Store = std::make_shared<Prism::Account::AccountStore>();
        std::vector<Prism::Account::CredentialMaterial> Materials;
        Materials.push_back({ProviderScope, std::move(Input.Identity), std::move(Input.CredentialValue)});
        auto Owned = std::make_shared<const Prism::Account::AcctMat>(
            Prism::Account::AcctMat::CreateRequest{Input.Id, std::move(Input.DisplayIdentity),
                                                            std::move(Materials)});
        auto Prepared = Result->Store->PrepareUpsert(
            Prism::Account::AccountDefinition{std::move(Owned), {.Quota = Input.Quota}});
        if (!Prepared)
            throw std::runtime_error("provider account prepare failed");
        if (!Result->Store->Commit(*Prepared))
            throw std::runtime_error("provider account commit failed");
        auto View = Result->Store->CompileScope(ProviderScope);
        if (!View)
            throw std::runtime_error("provider account scope failed");
        Result->Credentials = std::move(*View);
        auto Publication = std::make_shared<Prism::Runtime::GenPublish>();
        auto PreparedPublication = Publication->Prepare({}, std::move(Generation), {Input.Id});
        if (!PreparedPublication)
        {
            throw std::runtime_error("provider account publication prepare failed");
        }
        if (!Publication->Publish(*PreparedPublication))
        {
            throw std::runtime_error("provider account publication failed");
        }
        const auto Attached = Result->Store->RuntimeRegistry()->AttachAdmissionAuthority(Publication);
        if (!Attached)
        {
            throw std::runtime_error("provider account authority attachment failed");
        }
        Result->Publication = std::move(Publication);
        Result->Authenticator =
            std::make_shared<ProviderAuthenticator>(Result->Store, Result->Credentials, Result->Publication);
        return Result;
    }

    /**
     * @brief 使用固定测试代次发布单个账户。
     * @param Input 账户标识、凭据和配额。
     * @return 拥有账户及准入对象的共享夹具。
     * @throws std::runtime_error 准备、发布或挂接失败。
     */
    inline auto ProviderAccount(ProviderAccountInput Input)
        -> std::shared_ptr<ProvAcct>
    {
        return ProviderAccount(std::move(Input), ProviderPin());
    }

    /**
     * @brief 使用固定身份和测试代次发布单个账户。
     * @param Credential 账户认证凭据。
     * @param Id 测试账户标识。
     * @param Quota 测试账户配额。
     * @return 拥有账户及准入对象的共享夹具。
     * @throws std::runtime_error 准备、发布或挂接失败。
     */
    inline auto ProviderAccount(Prism::Account::Credential Credential,
                                Prism::AccountId Id = Prism::AccountId{1},
                                Prism::Account::QuotaCfg Quota = {})
        -> std::shared_ptr<ProvAcct>
    {
        return ProviderAccount(
            ProviderAccountInput{Id, std::move(Credential), "provider-fixture", "Provider Fixture", Quota});
    }

} // namespace Prism::Testing
