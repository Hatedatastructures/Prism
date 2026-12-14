/**
 * @file Reload.hpp
 * @brief 受限 Reload JSON envelope 的值类型与解析接口。
 */
#pragma once

#include <Prism/Application/Admin/Models.hpp>

#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>

namespace Prism::Operations
{
    /** @brief 重新加载请求的解析结果。 */
    struct ReloadDocument final
    {
        /** @brief 重新加载模式。 */
        ReloadMode Mode{ReloadMode::ValidateOnly};
        /** @brief 请求所依据的代次标识。 */
        Prism::GenerationId BaseGeneration{};
        /** @brief 从请求复制的配置对象文本，尚未验证内部 JSON 语法。 */
        std::string ConfigurationJson;
    };

    /** @brief 重新加载请求的解析失败类别。 */
    enum class ReloadDocumentError : std::uint8_t
    {
        /** @brief 请求格式或字段不符合约定。 */
        Malformed,
        /** @brief 请求正文超过允许的字节上限。 */
        Oversized,
    };

    /**
     * @brief 解析重新加载请求；重复或未知顶层键一律拒绝。
     * @param Json 同步借用的请求正文。
     * @return 成功返回拥有型解析结果；外层格式错误或超限时返回相应错误。
     * @note 配置对象只检查边界，不验证其内部完整 JSON 语法或配置合法性。
     */
    [[nodiscard]] auto ParseReloadDocument(const std::string_view Json)
        -> std::expected<ReloadDocument, ReloadDocumentError>;

    /**
     * @brief 解析且仅接受完整的额度调整 JSON 字段集。
     * @param Json 本次请求正文。
     * @param RequestKey 请求头携带的幂等标识。
     * @return 返回拥有所有文本的命令，键重复、未知、缺失或越界时为空。
     */
    [[nodiscard]] auto ParseAdjustment(std::string_view Json, std::string_view RequestKey)
        -> std::optional<AdjustCommand>;
} // namespace Prism::Operations
