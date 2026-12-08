/**
 * @file Publish.hpp
 * @brief Prism 公共设置的纯配置错误校验合同。
 */
#pragma once

#include <Prism/Application/Configuration/Check/Error.hpp>
#include <Prism/Application/Configuration/Model/Document.hpp>

#include <cstdint>
#include <expected>
#include <string_view>

namespace Prism::Application::Configuration
{

    /** @brief 校验日志、管理端点和公共超时设置。 */
    class PublishCheck final
    {
    public:
        /** @brief 公共设置的校验结果。 */
        using Result = std::expected<void, ConfigError>;

        /**
         * @brief 校验日志设置。
         * @param Configuration 待校验的日志配置。
         * @return 校验通过时为空结果，否则返回配置错误。
         */
        [[nodiscard]] static auto ValidateLogging(const LoggingConfiguration& Configuration)
            -> Result;

        /**
         * @brief 校验管理端点的回环地址和端口。
         * @param Endpoint 同步借用的地址及端口；地址为 127.0.0.1、localhost 或 ::1，
         *        IPv6 须带方括号，端口为 0 至 65535。
         * @return 校验通过时为空结果，否则返回配置错误。
         */
        [[nodiscard]] static auto ValidateOperationsEndpoint(std::string_view Endpoint)
            -> Result;

        /**
         * @brief 校验公共超时范围。
         * @param Timeout 超时毫秒数，有效范围为 1 至 600000。
         * @param Path 同步借用的字段路径；失败结果会复制该路径。
         * @return 校验通过时为空结果，否则返回配置错误。
         */
        [[nodiscard]] static auto ValidateTimeout(std::uint32_t Timeout, std::string_view Path)
            -> Result;
    };
} // namespace Prism::Application::Configuration
