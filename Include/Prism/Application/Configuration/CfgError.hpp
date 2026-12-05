/**
 * @file CfgError.hpp
 * @brief Prism 配置错误类型。
 */
#pragma once

#include <cstdint>
#include <string>
#include <utility>

namespace Prism::Application::Configuration
{

    /** @brief 配置解析、校验和发布错误分类。 */
    enum class ConfigurationErrorCode : std::uint8_t
    {
        /** @brief 配置文本解析失败。 */
        Parse = 0,
        /** @brief 配置包含未知字段。 */
        UnknownField,
        /** @brief 缺少必需字段。 */
        MissingField,
        /** @brief 字段类型无效。 */
        InvalidType,
        /** @brief 无法打开配置文件。 */
        FileOpen,
        /** @brief 配置模式版本不受支持。 */
        UnsupportedSchemaVersion,
        /** @brief 配置字段的值无效。 */
        InvalidValue,
        /** @brief 无效端口，与 InvalidValue 共用错误值。 */
        InvalidPort = InvalidValue,
        /** @brief 无效超时，与 InvalidValue 共用错误值。 */
        InvalidTimeout = InvalidValue,
        /** @brief 配置标识重复。 */
        DuplicateId,
        /** @brief 引用的配置对象不存在。 */
        MissingReference,
        /** @brief 多路复用模式名称未知。 */
        UnknownMuxMode,
        /** @brief 承载配置选项无效。 */
        InvalidCarrierOptions,
        /** @brief 秘密引用未能解析，或此入口不接受内联秘密。 */
        UnresolvedSecret,
        /** @brief 所需能力不可用。 */
        MissingCapability,
        /** @brief 配置整体无效或无法序列化。 */
        InvalidConfiguration,
        /** @brief 配置代次无效。 */
        InvalidGeneration,
        /** @brief 当前配置未启用热重载。 */
        HotReloadDisabled,
        /** @brief 缺少所需确认。 */
        MissingAcknowledgement,
        /** @brief 工作线程拒绝请求。 */
        WorkerRejected,
        /** @brief 配置发布发生冲突。 */
        PublishConflict,
    };

    /** @brief 带字段路径的配置错误。 */
    struct CfgError
    {
        /** @brief 错误分类。 */
        ConfigurationErrorCode Code{ConfigurationErrorCode::InvalidConfiguration};
        /** @brief 相关配置字段或文件的路径。 */
        std::string Path;
        /** @brief 错误说明。 */
        std::string Message;
    };

    /** @brief 配置错误的简写类型。 */
    using ConfigError = CfgError;

    /**
     * @brief 使用错误分类、路径和说明构造配置错误。
     * @param Code 错误分类。
     * @param Path 按值接收的配置字段或文件路径。
     * @param Message 按值接收的错误说明。
     * @return 包含分类及自有路径、说明的配置错误。
     */
    [[nodiscard]] inline auto MakeConfigurationError(const ConfigurationErrorCode Code, std::string Path,
                                                     std::string Message)
        -> CfgError
    {
        return {Code, std::move(Path), std::move(Message)};
    }

} // namespace Prism::Application::Configuration
