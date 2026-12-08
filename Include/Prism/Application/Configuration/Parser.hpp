/**
 * @file Parser.hpp
 * @brief Prism 配置的严格 glaze 解析入口。
 */
#pragma once

#include <Prism/Application/Configuration/Check/Error.hpp>
#include <Prism/Application/Configuration/Check/ValidationTypes.hpp>
#include <Prism/Application/Configuration/Model/Document.hpp>
#include <Prism/Application/Configuration/Prepare.hpp>

#include <expected>
#include <filesystem>
#include <string>
#include <string_view>

namespace Prism::Application::Configuration
{

    /** @brief 严格解析请求。 */
    struct ParseRequest
    {
        /** @brief 同步解析期间借用的 JSON 文本。 */
        std::string_view Json;
        /** @brief 校验时使用的秘密解析器和能力选项。 */
        ValidationOptions Options{};
    };

    /** @brief 文件解析请求。 */
    struct LoadRequest
    {
        /** @brief 要读取的配置文件路径。 */
        std::filesystem::path Path;
        /** @brief 校验时使用的秘密解析器和能力选项。 */
        ValidationOptions Options{};
    };

    /**
     * @brief 解析、校验和序列化 Prism 配置。
     * @note 内存分配等异常可能向外传播，不一定转换为配置错误。
     */
    class ConfigParser final
    {
    public:
        /** @brief 配置解析结果或配置错误。 */
        using Result = std::expected<PrismConfig, ConfigError>;
        /** @brief 已准备配置或配置错误。 */
        using PreparedResult = std::expected<PrepConfig, ConfigError>;
        /** @brief JSON 文本或序列化错误。 */
        using SerializationResult = std::expected<std::string, ConfigError>;

        /**
         * @brief 使用默认选项解析并校验 JSON 配置。
         * @param Json 同步解析期间借用的 JSON 文本。
         * @return 成功返回配置，解析或校验失败时返回配置错误。
         */
        [[nodiscard]] static auto ParseJson(std::string_view Json)
            -> Result;

        /**
         * @brief 将完整配置值序列化为独立拥有的 JSON 文本。
         * @param Configuration 同步序列化期间借用的配置。
         * @return 成功返回 JSON 文本，序列化失败时返回配置错误。
         * @details 调用方负责校验及保护可能含秘密的文本。
         */
        [[nodiscard]] static auto SerializeJson(const PrismConfig& Configuration)
            -> SerializationResult;

        /**
         * @brief 解析并校验借用的 JSON 配置。
         * @param Request JSON 文本和校验选项，调用方负责清理文本缓冲。
         * @return 成功返回配置，解析或校验失败时返回配置错误。
         */
        [[nodiscard]] static auto Parse(ParseRequest Request)
            -> Result;

        /**
         * @brief 解析管理端重载配置并拒绝内联秘密。
         * @param Json 同步解析期间借用的 JSON 文本。
         * @return 成功返回配置，解析失败或含内联秘密时返回配置错误。
         * @details 完整校验由后续准备阶段执行。
         */
        [[nodiscard]] static auto ParseForOperationsReload(std::string_view Json)
            -> Result;

        /**
         * @brief 读取配置文件并准备已解析的秘密。
         * @param Request 文件路径及校验选项；此操作始终检查秘密引用。
         * @return 成功返回准备结果；文件无法打开、解析或校验失败时返回配置错误。
         * @note 文件读取中断未被单独检查，可能由后续解析发现。
         */
        [[nodiscard]] static auto PrepareFile(LoadRequest Request)
            -> PreparedResult;

        /**
         * @brief 读取并校验配置文件。
         * @param Request 文件路径及校验选项。
         * @return 成功返回配置；文件无法打开、解析或校验失败时返回配置错误。
         * @note 文件读取中断未被单独检查，可能由后续解析发现。
         */
        [[nodiscard]] static auto LoadFile(LoadRequest Request)
            -> Result;
    };

} // namespace Prism::Application::Configuration
