/**
 * @file RequestFields.hpp
 * @brief HTTP/1.1 请求头字段视图与 framing 元数据
 */

#pragma once

#include <Prism/Infra/Text/Ascii.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

namespace Prism::Http11::HeaderFields
{
    /** @brief 请求头字段文本允许的最大字节数。 */
    inline constexpr std::size_t MaxHeaderBlockBytes = 65536;

    /** @brief 借用的请求头字段名及其原始值。 */
    struct Field final
    {
        /** @brief 冒号前的字段名。 */
        std::string_view Name;
        /** @brief 冒号后的原始字段值，未裁剪空白。 */
        std::string_view RawValue;
    };

    /**
     * @brief 请求头字段及已解析的消息定界信息。
     * @details 字符串视图借用输入文本。
     */
    struct Parsed final
    {
        /** @brief 按输入顺序保存的原始字段。 */
        std::vector<Field> Fields;
        /** @brief 从 Connection 字段提取的选项。 */
        std::vector<std::string_view> ConnectionOptions;
        /** @brief 裁剪空白后的 Host 值；未提供时为空。 */
        std::string_view Host;
        /** @brief 裁剪空白后的 Proxy-Authorization 值；未提供时为空。 */
        std::string_view ProxyAuthorization;
        /** @brief 是否存在有效的 Content-Length 字段。 */
        bool HasContentLength{false};
        /** @brief 已解析的请求体长度，单位为字节。 */
        std::uint64_t ContentLength{0};
        /** @brief 是否存在 Transfer-Encoding 字段。 */
        bool HasTransferEncoding{false};
        /** @brief 最后的传输构建是否为 chunked。 */
        bool FinalTransferCodingChunked{false};
        /** @brief 是否存在有效的 Upgrade 字段。 */
        bool HasUpgrade{false};
        /** @brief 裁剪空白后的 Content-Type 值；未提供时为空。 */
        std::string_view ContentType;

        /**
         * @brief 检查 Connection 选项。
         * @param Name 同步借用的选项名，按 ASCII 大小写不敏感比较。
         * @return 找到时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ConnectionContains(std::string_view Name) const noexcept
            -> bool;
    };

    /**
     * @brief 解析请求头字段和消息定界信息。
     * @param HeaderBlock 不含请求行的字段文本；使用结果视图时保持有效且不变。
     * @return 解析成功时返回字段与元数据；长度超限、字段无效或消息定界冲突时返回空值。
     * @note 保存字段时的内存分配异常可向外传播。
     */
    [[nodiscard]] auto Parse(std::string_view HeaderBlock)
        -> std::optional<Parsed>;

    /**
     * @brief 在 CRLF 分隔的 HTTP 首部块中按字段名查找首个匹配值。
     * @param Header 调用期间借用的完整首部块，可包含首行。
     * @param Name 要匹配的字段名，按 ASCII 忽略大小写比较。
     * @return 找到时返回指向 Header 内部存储的裁剪值视图，否则返回空值。
     */
    [[nodiscard]] inline auto FindHeaderValue(const std::string_view Header,
        const std::string_view Name) noexcept
        -> std::optional<std::string_view>
    {
        std::size_t Begin = 0U;
        while (Begin < Header.size())
        {
            const auto End = Header.find("\r\n", Begin);
            if (End == std::string_view::npos)
            {
                return std::nullopt;
            }
            const auto Line = Header.substr(Begin, End - Begin);
            if (Line.empty())
            {
                return std::nullopt;
            }
            const auto Colon = Line.find(':');
            if (Colon != std::string_view::npos &&
                Prism::Text::EqualsInsensitive(Prism::Text::TrimAscii(Line.substr(0U, Colon)), Name))
            {
                return Prism::Text::TrimAscii(Line.substr(Colon + 1U));
            }
            Begin = End + 2U;
        }
        return std::nullopt;
    }
} // namespace Prism::Http11::HeaderFields
