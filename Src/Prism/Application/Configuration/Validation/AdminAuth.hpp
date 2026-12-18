/**
 * @file AdminAuth.hpp
 * @brief 管理服务 Fail-Closed 管理员认证配置校验。
 */
#pragma once

#include <Prism/Application/Configuration/Validation/Rule.hpp>
#include <Prism/Application/Configuration/Validation/Secret.hpp>
#include <Prism/Infra/Crypto/PasswordHash.hpp>

#include <optional>
#include <string>
#include <string_view>

namespace Prism::Application::Configuration::Validation
{

    /**
     * @brief 校验管理认证秘密文本是否为合法 scrypt 哈希或强管理员密码。
     * @param Value 同步借用的已解析秘密文本。
     * @return 校验通过时为空结果，否则返回配置错误。
     */
    [[nodiscard]] inline auto ValidateAdminSecretValue(const std::string_view Value)
        -> Result
    {
        if (Value.starts_with("scrypt$"))
        {
            if (!Prism::Crypto::ParsePasswordHash(Value))
            {
                return Failure(ConfigurationErrorCode::InvalidValue, "Operations.Auth.PasswordSecretRef",
                    "resolved scrypt password hash is invalid");
            }
            return {};
        }
        if (Prism::Crypto::IsWeakAdminPassword(Value))
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Operations.Auth.PasswordSecretRef",
                "admin password must be 12..1024 printable chars and not a weak/sample password");
        }
        return {};
    }

    /**
     * @brief 校验管理员认证秘密引用及其解析值。
     * @param Reference 同步借用的秘密引用名。
     * @param Options 同步借用的配置校验选项。
     * @return 引用与解析值有效时为空结果，否则返回配置错误。
     */
    [[nodiscard]] inline auto ValidateAdminSecretReference(const std::string& Reference,
        const ValidationOptions& Options)
        -> Result
    {
        if (const auto TextOk = RequireText(Reference, "Operations.Auth.PasswordSecretRef",
                "PasswordSecretRef must not be whitespace");
            !TextOk)
        {
            return TextOk;
        }
        if (!Options.CheckSecrets)
        {
            return {};
        }
        if (Options.SecretLookup)
        {
            SecretSet::View Secret;
            try
            {
                Secret = Options.SecretLookup(Reference);
            }
            catch (...)
            {
                Secret = {};
            }
            if (Secret.empty())
            {
                return Failure(ConfigurationErrorCode::UnresolvedSecret, "Operations.Auth.PasswordSecretRef",
                    "SecretRef cannot be resolved");
            }
            return ValidateAdminSecretValue(
                {reinterpret_cast<const char*>(Secret.data()), Secret.size()});
        }
        std::optional<std::string> Secret;
        try
        {
            Secret = Options.Secrets.Resolve(Reference);
        }
        catch (...)
        {
            Secret.reset();
        }
        if (!Secret)
        {
            return Failure(ConfigurationErrorCode::UnresolvedSecret, "Operations.Auth.PasswordSecretRef",
                "SecretRef cannot be resolved");
        }
        Detail::SensitiveStringWiper Wiper(*Secret);
        if (Secret->empty())
        {
            return Failure(ConfigurationErrorCode::UnresolvedSecret, "Operations.Auth.PasswordSecretRef",
                "SecretRef cannot be resolved");
        }
        return ValidateAdminSecretValue(*Secret);
    }

    /**
     * @brief 校验管理认证策略与 Fail-Closed 管理员密码来源。
     * @param Configuration 调用期间借用的完整配置。
     * @param Options 调用期间借用的校验选项。
     * @return 全部策略与密码来源有效时为空结果，否则返回首个错误。
     */
    [[nodiscard]] inline auto ValidateOperationsAuth(const PrismConfig& Configuration,
        const ValidationOptions& Options)
        -> Result
    {
        const auto& Auth = Configuration.Operations.Auth;
        const bool BadIdle = Auth.SessionIdleSeconds < 60U || Auth.SessionIdleSeconds > 86400U;
        if (BadIdle)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Operations.Auth.SessionIdleSeconds",
                "SessionIdleSeconds must be between 60 and 86400");
        }
        const bool BadMax = Auth.SessionMaxSeconds < 60U || Auth.SessionMaxSeconds > 86400U ||
            Auth.SessionMaxSeconds < Auth.SessionIdleSeconds;
        if (BadMax)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Operations.Auth.SessionMaxSeconds",
                "SessionMaxSeconds must be between SessionIdleSeconds and 86400");
        }
        const bool BadSessions = Auth.MaxActiveSessions == 0U || Auth.MaxActiveSessions > 64U;
        if (BadSessions)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Operations.Auth.MaxActiveSessions",
                "MaxActiveSessions must be between 1 and 64");
        }
        const bool BadFailures = Auth.MaxAuthFailures == 0U || Auth.MaxAuthFailures > 50U;
        if (BadFailures)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Operations.Auth.MaxAuthFailures",
                "MaxAuthFailures must be between 1 and 50");
        }
        const bool BadBan = Auth.AuthBanSeconds < 10U || Auth.AuthBanSeconds > 86400U;
        if (BadBan)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Operations.Auth.AuthBanSeconds",
                "AuthBanSeconds must be between 10 and 86400");
        }
        const bool BadGlobalThreshold = Auth.GlobalLockThreshold == 0U || Auth.GlobalLockThreshold > 500U;
        if (BadGlobalThreshold)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Operations.Auth.GlobalLockThreshold",
                "GlobalLockThreshold must be between 1 and 500");
        }
        const bool BadGlobalLock = Auth.GlobalLockSeconds < 10U || Auth.GlobalLockSeconds > 86400U;
        if (BadGlobalLock)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Operations.Auth.GlobalLockSeconds",
                "GlobalLockSeconds must be between 10 and 86400");
        }
        const bool HasHash = !Auth.PasswordHash.empty();
        const bool HasRef = !Auth.PasswordSecretRef.empty();
        if (HasHash && HasRef)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Operations.Auth",
                "configure either PasswordHash or PasswordSecretRef, not both");
        }
        if (HasHash && !Prism::Crypto::ParsePasswordHash(Auth.PasswordHash))
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Operations.Auth.PasswordHash",
                "PasswordHash must be a valid scrypt$N$r$p$salt_hex$hash_hex string");
        }
        if (HasRef)
        {
            if (Configuration.Secrets.contains(Auth.PasswordSecretRef))
            {
                return Failure(ConfigurationErrorCode::InvalidValue, "Operations.Auth.PasswordSecretRef",
                    "admin password secret cannot be embedded inline in configuration Secrets");
            }
            if (const auto SecretOk = ValidateAdminSecretReference(Auth.PasswordSecretRef, Options);
                !SecretOk)
            {
                return SecretOk;
            }
        }
        const bool MissingWhenEnabled = Configuration.Operations.Enabled && !HasHash && !HasRef;
        if (MissingWhenEnabled)
        {
            return Failure(ConfigurationErrorCode::MissingField, "Operations.Auth",
                "enabled Operations requires Auth.PasswordHash or Auth.PasswordSecretRef");
        }
        return {};
    }

} // namespace Prism::Application::Configuration::Validation
