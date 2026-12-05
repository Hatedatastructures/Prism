/**
 * @file Secret.hpp
 * @brief SecretRef 字段和解析结果校验。
 */
#pragma once

#include <Prism/Application/Configuration/PrepConfig.hpp>
#include <Prism/Application/Configuration/Detail/Secrets.hpp>
#include <Prism/Application/Configuration/Validation/Detail/Common.hpp>

#include <optional>
#include <string>
#include <string_view>

namespace Prism::Application::Configuration::Validation
{

    /**
     * @brief 校验秘密引用并按选项检查解析结果。
     * @param Reference 同步借用的秘密引用名。
     * @param Path 同步借用的配置路径。
     * @param Options 同步借用的校验选项和可选解析回调。
     * @return 引用有效且按选项完成检查时成功；缺失或无法解析时返回配置错误。
     * @note 解析回调异常按未解析处理；临时拥有的秘密在离开作用域时擦除。
     */
    [[nodiscard]] inline auto ValidateSecretReference(const std::string& Reference, const std::string& Path,
                                                      const ValidationOptions& Options)
        -> Result
    {
        if (const auto ResultValue = RequireText(Reference, Path, "SecretRef is required"); !ResultValue)
        {
            return ResultValue;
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
                return Failure(ConfigurationErrorCode::UnresolvedSecret, Path,
                               "SecretRef cannot be resolved");
            }
            return {};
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
        return {};
    }

} // namespace Prism::Application::Configuration::Validation
