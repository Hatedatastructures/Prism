/**
 * @file ResponseFields.hpp
 * @brief HTTP/1.1 响应字段与 trailer 语法及定界元数据。
 */

#pragma once

#include <Prism/Infra/Error.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <string_view>

namespace Prism::Http11
{

    /**
     * @brief 响应字段块、chunk 行和 trailer 单块上限
     */
    inline constexpr std::size_t MaxResponseHeaderBlockBytes = 65536U;

    /**
     * @struct ResponseFields
     * @brief 已验证的响应 framing 元数据
     */
    struct ResponseFields final
    {
        /** @brief 是否出现 Content-Length。 */
        bool HasContentLength{false};
        /** @brief 最后解析到的 Content-Length 字节数。 */
        std::uint64_t ContentLength{0};
        /** @brief Content-Length 字段出现次数。 */
        std::size_t ContentLengthFieldCount{0};
        /** @brief 是否出现 Transfer-Encoding。 */
        bool HasTransferEncoding{false};
        /** @brief 最后一个传输构建是否为 chunked。 */
        bool FinalTransferCodingChunked{false};
        /** @brief 解析到的传输构建数量。 */
        std::size_t TransferCodingCount{0};
        /** @brief Content-Type 字段出现次数。 */
        std::size_t ContentTypeFieldCount{0};
        /** @brief 第一个 Content-Type 的值，借用解析输入。 */
        std::string_view ContentType;

        /**
         * @brief 按大小写不敏感方式比较媒体类型，忽略 Content-Type 参数。
         * @param Expected 调用期间借用的预期媒体类型。
         * @return 首个 Content-Type 的值非空且媒体类型匹配时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ContentTypeIs(std::string_view Expected) const noexcept
            -> bool;
    };

    /**
     * @brief 解析响应头字段
     * @param Block 不含最终空行的字段块；使用返回的 ContentType 时须保持此存储有效且不变。
     * @param IgnoreBodyFraming 为 true 时允许不一致的 Content-Length 及其与 Transfer-Encoding 共存。
     * @return 成功返回字段元数据；超限返回 BadLength，字段非法或分帧冲突返回 BadMessage。
     */
    [[nodiscard]] auto ParseResponseHeaders(std::string_view Block, bool IgnoreBodyFraming)
        -> std::expected<ResponseFields, Error>;

    /**
     * @brief 验证 chunked trailer 字段块
     * @param Block 不含最终空行的 trailer 字段块
     * @return 成功返回 Error::None；超限返回 BadLength，字段非法或禁止时返回 BadMessage。
     */
    [[nodiscard]] auto ValidateResponseTrailers(std::string_view Block) noexcept
        -> Error;

} // namespace Prism::Http11
