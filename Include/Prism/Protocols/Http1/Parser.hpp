/**
 * @file Parser.hpp
 * @brief HTTP/1.1 请求解析、目标提取及 CONNECT 请求构造。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Utility/Http/ReqFields.hpp>

namespace Prism::Http11
{

    /** @brief HTTP 请求头允许的最大字节数。 */
    inline constexpr std::size_t MaxHdrSize = HeaderFields::MaxHeaderBlockBytes;

    /**
     * @brief 解析后的 HTTP 请求和头字段元数据。
     * @details 字段视图借用原始请求缓冲。
     */
    struct HttpRequest
    {
        /** @brief 请求方法。 */
        std::string_view Method;
        /** @brief authority、absolute-form 或 origin-form 目标。 */
        std::string_view Target;
        /** @brief HTTP 版本。 */
        std::string_view version;
        /** @brief Host 头值。 */
        std::string_view host;
        /** @brief Proxy-Authorization 头值。 */
        std::string_view authorization;
        /** @brief 头字段视图及逐跳和消息定界元数据。 */
        HeaderFields::Parsed Headers;
        /** @brief 请求行 CRLF 之后的字节偏移。 */
        std::size_t LineEnd{0};
        /** @brief 头块结束符之后的字节偏移。 */
        std::size_t HdrEnd{0};
    };

    /** @brief HTTP 代理请求目标的形态。 */
    enum class RequestForm : std::uint8_t
    {
        /** @brief CONNECT authority 目标。 */
        Connect,
        /** @brief 带绝对 URI 的目标。 */
        Absolute,
        /** @brief 相对源站的请求目标。 */
        Origin,
    };

    /**
     * @brief HTTP 入站代理解析后的拨号目标。
     */
    struct ProxyTarget
    {
        /** @brief 目标主机。 */
        std::string Host;
        /** @brief 目标端口。 */
        std::uint16_t Port{0};
        /** @brief 请求目标的形态。 */
        RequestForm Form{RequestForm::Origin};
    };

    /**
     * @brief 解析 HTTP 请求行和头字段。
     * @param Raw 原始请求数据；结果视图使用期间须保持有效且不变。
     * @param[out] Request 解析结果；失败时可能已部分更新。
     * @return 成功时为 Success，数据无效或超限时为 ParseError。
     */
    [[nodiscard]] auto ParseRequest(
        std::string_view Raw,
        HttpRequest& Request)
        -> Fault::Code;

    /**
     * @brief 无分配检查完整请求头的 wire 结构。
     * @param Raw 待检查的请求字节。
     * @return 结构完整且基本语法有效时为 true，否则为 false。
     * @details 目标语义、认证和消息定界由后续接入判断。
     */
    [[nodiscard]] auto IsRequestHead(std::string_view Raw) noexcept
        -> bool;

    /**
     * @brief 解析 HTTP 入站代理请求的拨号目标。
     * @param Request 已解析的请求。
     * @return 目标和请求形态；格式不支持或无效时为空。
     */
    [[nodiscard]] auto ResolveTarget(const HttpRequest& Request)
        -> std::optional<ProxyTarget>;

    /**
     * @brief 构造 CONNECT 请求。
     * @param Host 目标主机。
     * @param Port 目标端口。
     * @param Authorization 代理认证头值；为空时不含该头。
     * @return 完整请求字节串。
     */
    [[nodiscard]] auto MakeConnectRequest(
        std::string_view Host,
        const std::uint16_t Port,
        const std::string_view Authorization = {})
        -> std::string;

    /**
     * @brief 提取响应行状态码。
     * @param Raw 响应头数据。
     * @return 状态行首个空格后的连续数字；结构不符或无数字时为零。
     * @note 不限制数字位数；调用方须保证累计值可由 int 表示。
     */
    [[nodiscard]] auto ParseStatusCode(std::string_view Raw)
        -> int;

} // namespace Prism::Http11
