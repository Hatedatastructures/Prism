/**
 * @file RequestParser.hpp
 * @brief 解析 Operations HTTP/1.1 请求头；结果借用调用方缓冲区。
 */

#pragma once

#include <Prism/Application/Admin/Http/Request.hpp>

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <system_error>

namespace Prism::Operations::RequestParserDetail
{

    /** @brief 请求解析的阶段结果。 */
    enum class ParseStatus : std::uint8_t
    {
        /** @brief 当前解析步骤已完成。 */
        Complete,
        /** @brief 需要更多请求字节。 */
        Incomplete,
        /** @brief 请求格式不符合约束。 */
        Malformed,
        /** @brief 请求超出大小限制。 */
        Oversized,
    };

    /**
     * @brief 按当前 C 区域设置转换单个字符的小写形式。
     * @param Value 待转换的字符。
     * @return 转换后的字符。
     */
    [[nodiscard]] auto ToLower(const char Value) noexcept
        -> char;

    /**
     * @brief 忽略大小写比较两个文本。
     * @param Left 左侧文本。
     * @param Right 右侧文本。
     * @return 长度和各字符均匹配时返回 true，否则返回 false。
     */
    [[nodiscard]] auto EqualsInsensitive(const std::string_view Left, const std::string_view Right) noexcept
        -> bool;

    /**
     * @brief 检查字符能否用于 HTTP 字段名。
     * @param Value 待检查的字符。
     * @return 字母、数字或允许的标点返回 true，否则返回 false。
     */
    [[nodiscard]] auto IsTokenCharacter(const char Value) noexcept
        -> bool;

    /**
     * @brief 检查字符能否用于 HTTP 字段值。
     * @param Value 待检查的字符。
     * @return 是制表符或允许的字段值字节时返回 true，否则返回 false。
     */
    [[nodiscard]] auto IsFieldValueCharacter(const char Value) noexcept
        -> bool;

    /**
     * @brief 去除文本两端的空格和制表符。
     * @param Value 待处理的借用文本。
     * @return 指向原文本的子视图；原文本失效时该视图失效。
     */
    [[nodiscard]] auto Trim(const std::string_view Value) noexcept
        -> std::string_view;

    /**
     * @brief 将完整文本解析为十进制整数。
     * @tparam Value 接收解析结果的整数类型。
     * @param Text 待解析的文本。
     * @param[out] Result 接收解析值；失败时不变。
     * @return 解析成功时返回 true，空值、格式错误或溢出时返回 false。
     */
    template <typename Value>
    [[nodiscard]] inline auto ParseUnsigned(const std::string_view Text, Value& Result)
        -> bool
    {
        if (Text.empty())
        {
            return false;
        }
        Value Parsed{};
        const auto* First = Text.data();
        const auto* Last = First + Text.size();
        const auto [End, Error] = std::from_chars(First, Last, Parsed, 10);
        if (Error != std::errc{} || End != Last)
        {
            return false;
        }
        Result = Parsed;
        return true;
    }

    /**
     * @brief 解析 HTTP/1.1 请求行。
     * @param RequestLine 原始请求行，输出视图使用期间须保持有效且不变。
     * @param[out] Request 接收方法和目标；失败时可能保留部分字段。
     * @return 解析成功返回 Complete，格式无效返回 Malformed。
     */
    [[nodiscard]] auto ReadRequestLine(std::string_view RequestLine, HttpReq& Request)
        -> ParseStatus;

    /** @brief 持有单个请求头块的字段唯一性与输出借用视图。 */
    struct RequestParser final
    {
        /** @brief 接收字段视图的借用请求。 */
        HttpReq& Request;
        /** @brief 是否已读取 Host。 */
        bool HostSeen{false};
        /** @brief 是否已读取 Origin。 */
        bool OriginSeen{false};
        /** @brief 是否已读取 Authorization。 */
        bool AuthorizationSeen{false};
        /** @brief 是否已读取 Content-Length。 */
        bool ContentLengthSeen{false};
        /** @brief 是否已读取 Content-Type。 */
        bool ContentTypeSeen{false};
        /** @brief 是否已读取 Transfer-Encoding。 */
        bool TransferEncodingSeen{false};
        /** @brief 是否已读取请求关联标识。 */
        bool CorrelationSeen{false};
        /** @brief 已处理的字段行数。 */
        std::size_t HeaderCount{0};

        /**
         * @brief 校验并读取一行请求头字段。
         * @param Line 字段行，输出视图使用期间须保持有效且不变。
         * @return 成功返回 Complete，字段无效或超限时返回对应状态。
         */
        [[nodiscard]] auto ReadLine(const std::string_view Line)
            -> ParseStatus;

        /**
         * @brief 检查必需的 Host 和不支持的传输构建。
         * @return 存在 Host 且没有 Transfer-Encoding 时返回 Complete，否则返回 Malformed。
         */
        [[nodiscard]] auto Finish() const noexcept
            -> ParseStatus;
    };

    /**
     * @brief 读取并校验请求头字段块。
     * @param HeaderBlock 字段块，输出视图使用期间须保持有效且不变。
     * @param[out] Request 接收已解析字段；失败时可能保留部分字段。
     * @return 成功返回 Complete，字段无效或超限时返回对应状态。
     */
    [[nodiscard]] auto ReadHeaderBlock(std::string_view HeaderBlock, HttpReq& Request)
        -> ParseStatus;

} // namespace Prism::Operations::RequestParserDetail

namespace Prism::Operations::RequestParserDetail
{

    /**
     * @brief 解析请求行和请求头。
     * @param Raw 请求字节，输出视图使用期间须保持有效且不变。
     * @param[out] Request 接收请求头；失败时可能保留部分字段。
     * @return 请求头完整时返回 Complete，否则返回不完整、无效或超限状态。
     */
    [[nodiscard]] auto ParseRequestHeaders(const std::string_view Raw, HttpReq& Request)
        -> ParseStatus;

    /**
     * @brief 解析完整请求及允许的请求体。
     * @param Raw 请求字节，输出视图使用期间须保持有效且不变。
     * @param[out] Request 接收解析结果；失败时可能保留原字段或部分结果。
     * @return 请求完整时返回 Complete，否则返回不完整、无效或超限状态。
     */
    [[nodiscard]] auto ParseRequest(const std::string_view Raw, HttpReq& Request)
        -> ParseStatus;

} // namespace Prism::Operations::RequestParserDetail
