/**
 * @file CommandOutcome.hpp
 * @brief 配置首因转换为安全公开校验结果的接口。
 */
#pragma once

#include <Prism/Application/Admin/Models.hpp>
#include <Prism/Application/Configuration/Check/Error.hpp>

#include <string_view>

namespace Prism::Application::ConfigurationCommandOutcome
{

    /**
     * @brief 将配置错误类别映射为稳定名称。
     * @param Code 待映射的配置错误类别。
     * @return 指向静态名称的视图；未知值返回 invalid_configuration。
     */
    [[nodiscard]] auto CodeName(Configuration::ConfigurationErrorCode Code) noexcept
        -> std::string_view;

    /**
     * @brief 构造配置校验失败的管理命令结果。
     * @param Correlation 请求关联标识。
     * @param Error 同步借用的配置错误，使用其类别和路径，不输出原始说明。
     * @return 含关联标识、错误类别、路径和固定说明的失败结果。
     */
    [[nodiscard]] auto Invalid(Prism::RequestId Correlation, const Configuration::ConfigError& Error)
        -> Prism::Operations::CommandResult;

} // namespace Prism::Application::ConfigurationCommandOutcome
