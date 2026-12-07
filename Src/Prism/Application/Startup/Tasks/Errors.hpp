/**
 * @file Errors.hpp
 * @brief Prism 应用内部启动错误构造接口。
 */
#pragma once

#include <Prism/Application/App.hpp>

#include <exception>
#include <string>

namespace Prism::Application::Startup
{

    /**
     * @brief 构造包含配置路径和说明的启动错误。
     * @param Code 启动错误类别。
     * @param Path 按值接管的错误路径。
     * @param Message 按值接管的错误说明。
     * @return 包含输入信息的启动错误。
     */
    [[nodiscard]] auto MakeStartupError(StartupErrorCode Code, std::string Path, std::string Message)
        -> StartupError;

    /**
     * @brief 提取异常说明。
     * @param Failure 同步借用的异常指针。
     * @return 空指针返回空字符串；标准异常返回 what()，其他异常返回通用说明。
     */
    [[nodiscard]] auto DescribeException(const std::exception_ptr& Failure)
        -> std::string;

} // namespace Prism::Application::Startup
