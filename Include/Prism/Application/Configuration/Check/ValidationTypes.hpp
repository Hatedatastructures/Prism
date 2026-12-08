/**
 * @file ValidationTypes.hpp
 * @brief 配置校验请求的公共值类型。
 */
#pragma once

#include <Prism/Application/Composition/Builtin/Snapshot.hpp>
#include <Prism/Application/Configuration/Check/Error.hpp>
#include <Prism/Application/Configuration/Check/SecretFind.hpp>
#include <Prism/Application/Configuration/Check/SecretSet.hpp>
#include <Prism/Application/Configuration/Model/Document.hpp>

#include <expected>
#include <functional>
#include <memory>
#include <string_view>

namespace Prism::Application::Configuration
{

    /** @brief 配置校验的成功结果或配置错误。 */
    using ValidationResult = std::expected<void, ConfigError>;

    /** @brief 配置校验阶段需要的外部能力和密钥解析输入。 */
    struct ValidationOptions final
    {
        /** @brief 没有 SecretLookup 时使用的秘密解析器。 */
        SecretFind Secrets{};
        /**
         * @brief 优先使用的秘密视图查找回调。
         * @note 返回视图借用的字节须保持有效至本次引用检查结束。
         * @note 回调抛异常或返回空视图时，引用检查报告未解析。
         */
        std::function<SecretSet::View(std::string_view)> SecretLookup{};
        /** @brief 除内建快照外可用的能力。 */
        Prism::Composition::Builtin::CapabilitySet AvailableCapabilities{};
        /** @brief 用于校验内建组件及其能力的快照。 */
        std::shared_ptr<const Prism::Composition::Builtin::BuiltSnap> Builtins{};
        /** @brief 是否校验秘密引用能否解析。 */
        bool CheckSecrets{true};
        /** @brief 是否检查已声明能力均可用。 */
        bool CheckCapabilities{true};
        /** @brief 校验内建组件时是否要求提供快照。 */
        bool RequireBuiltinSnapshot{false};
    };

    /** @brief 校验请求借用配置对象并拥有本次校验所需选项。 */
    struct ValidationRequest final
    {
        /** @brief 校验期间借用的配置。 */
        const PrismConfig& Configuration;
        /** @brief 本次校验使用的选项。 */
        ValidationOptions Options{};
    };

} // namespace Prism::Application::Configuration
