/**
 * @file Secret.hpp
 * @brief SecretRef 字段和解析结果校验。
 */
#pragma once

#include <Prism/Application/Configuration/Check/Secrets.hpp>
#include <Prism/Application/Configuration/Prepare.hpp>
#include <Prism/Application/Configuration/Validation/Rule.hpp>

#include <optional>
#include <string>
#include <string_view>

namespace Prism::Application::Configuration::Validation
{
    /** @brief 指定秘密解析选项和监听凭据策略。 */
    struct CredentialCheck final
    {
        /** @brief 调用期间借用的校验选项。 */
        const ValidationOptions& Options;
        /** @brief 存在非回环代理入口时拒绝示例凭据。 */
        bool RejectSample{false};
    };

    /**
     * @brief 检查凭据是否允许用于当前监听范围。
     * @param Value 同步借用的凭据文本。
     * @param Path 同步借用的配置路径。
     * @param Check 调用期间借用的凭据策略。
     * @return 凭据可用时成功，否则返回配置路径和拒绝原因。
     */
    [[nodiscard]] inline auto ValidateCredentialValue(const std::string_view Value,
        const std::string& Path, const CredentialCheck& Check)
        -> Result
    {
        if (Check.RejectSample &&
            (Value == "local-token" || Value == "password" || Value == "change-me" || Value == "changeme"))
        {
            return Failure(ConfigurationErrorCode::InvalidValue, Path,
                "sample credentials require loopback proxy listeners");
        }
        return {};
    }

    /**
     * @brief 校验秘密引用并按选项检查解析结果。
     * @param Reference 同步借用的秘密引用名。
     * @param Path 同步借用的配置路径。
     * @param Check 同步借用的校验选项和凭据策略。
     * @return 引用有效且按选项完成检查时成功；缺失或无法解析时返回配置错误。
     * @note 解析回调异常按未解析处理；临时拥有的秘密在离开作用域时擦除。
     */
    [[nodiscard]] inline auto ValidateSecretReference(const std::string& Reference, const std::string& Path,
        const CredentialCheck& Check)
        -> Result
    {
        if (const auto ResultValue = RequireText(Reference, Path, "SecretRef is required"); !ResultValue)
        {
            return ResultValue;
        }
        const auto& Options = Check.Options;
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
                return Failure(ConfigurationErrorCode::UnresolvedSecret, Path,
                    "SecretRef cannot be resolved");
            }
            return ValidateCredentialValue(
                {reinterpret_cast<const char*>(Secret.data()), Secret.size()}, Path, Check);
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
            return Failure(ConfigurationErrorCode::UnresolvedSecret, Path, "SecretRef cannot be resolved");
        }
        Detail::SensitiveStringWiper Wiper(*Secret);
        if (Secret->empty())
        {
            return Failure(ConfigurationErrorCode::UnresolvedSecret, Path, "SecretRef cannot be resolved");
        }
        return ValidateCredentialValue(*Secret, Path, Check);
    }

} // namespace Prism::Application::Configuration::Validation
