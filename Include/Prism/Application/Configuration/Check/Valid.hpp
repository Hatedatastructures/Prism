/**
 * @file Valid.hpp
 * @brief Prism 配置校验的稳定公共接口。
 */
#pragma once

#include <Prism/Application/Configuration/Check/ValidationTypes.hpp>

#include <optional>
#include <string_view>

namespace Prism::Application::Configuration
{

    /** @brief 校验 Prism 配置及其引用和能力。 */
    class ConfigValidator final
    {
    public:
        /** @brief 配置校验结果。 */
        using Result = ValidationResult;

        /**
         * @brief 使用默认选项校验配置。
         * @param Configuration 同步校验期间借用的配置。
         * @return 校验通过时为空结果，否则返回首个配置错误。
         */
        [[nodiscard]] static auto Validate(const PrismConfig& Configuration)
            -> Result;

        /**
         * @brief 按指定选项校验配置。
         * @param Request 借用的配置和本次校验选项。
         * @return 校验通过时为空结果，否则返回首个配置错误。
         */
        [[nodiscard]] static auto Validate(ValidationRequest Request)
            -> Result;

        /**
         * @brief 将配置中的能力名称转换为枚举值。
         * @param Name 要查找的能力名称。
         * @return 识别的能力；名称未知时返回空值。
         */
        [[nodiscard]] static auto CapabilityFromName(std::string_view Name)
            -> std::optional<Prism::Composition::Builtin::Capability>;
    };

} // namespace Prism::Application::Configuration
