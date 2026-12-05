/** @file Capability.hpp @brief Prism 应用能力声明与配置要求装配接口。 */
#pragma once

#include <Prism/Application/Configuration/Config.hpp>
#include <Prism/Application/App.hpp>
#include <Prism/Composition/Builtin/CapSet.hpp>

#include <expected>

namespace Prism::Application::Assembly
{

    /**
     * @brief 获取应用提供的内建能力。
     * @return 协议内建能力及状态观测能力的集合。
     */
    [[nodiscard]] auto ApplicationCapabilities()
        -> Prism::Composition::Builtin::CapSet;

    /**
     * @brief 将配置中的能力名称转换为能力集合。
     * @param ConfigurationValue 同步借用的应用配置。
     * @return 成功返回所需能力集合；存在未知名称时返回配置启动错误。
     */
    [[nodiscard]] auto
    RequiredCapabilities(const Prism::Application::Configuration::PrismCfg& ConfigurationValue)
        -> std::expected<Prism::Composition::Builtin::CapSet, Prism::Application::StartupError>;

} // namespace Prism::Application::Assembly
