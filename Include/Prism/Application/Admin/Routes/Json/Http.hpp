/**
 * @file Http.hpp
 * @brief 生成有界 JSON 文本和 Operations HTTP/1.1 响应。
 */
#pragma once

#include <Prism/Application/Admin/Models.hpp>

#include <optional>
#include <string>
#include <string_view>

namespace Prism::Operations::HttpDetail
{
    /**
     * @brief 获取查询结果状态的 JSON 名称。
     * @param Value 要转换的查询状态。
     * @return 对应的静态名称；未知状态返回 invalid。
     */
    [[nodiscard]] auto QueryStatusName(QueryStatus Value)
        -> std::string_view;

    /**
     * @brief 将查询状态映射为 HTTP 状态码。
     * @param Status 要转换的查询状态。
     * @return Ok、Unavailable、NotFound、Failed、Invalid 分别对应 200、503、404、500、400；未知值为 500。
     */
    [[nodiscard]] auto StatusFor(QueryStatus Status) noexcept
        -> int;

    /**
     * @brief 将命令状态映射为 HTTP 状态码。
     * @param Status 要转换的命令状态。
     * @return 受理为 202、完成为 200、无效或拒绝为 400、不可用为 503、超时为 504；冲突类为 409，失败或未知值为 500。
     */
    [[nodiscard]] auto StatusFor(CommandStatus Status) noexcept
        -> int;

    /**
     * @brief 序列化查询结果及其负载。
     * @param Result 同步借用的查询结果。
     * @param IncludeDetails 是否在事件负载中输出详情。
     * @return 成功返回 JSON 文本；有界写入失败时返回空值。
     */
    [[nodiscard]] auto SerializeQuery(const QueryRes& Result, bool IncludeDetails)
        -> std::optional<std::string>;

    /**
     * @brief 序列化命令结果及配置校验信息。
     * @param Result 同步借用的命令结果。
     * @return 成功返回 JSON 文本；写入失败或配置问题数量超过上限时返回空值。
     */
    [[nodiscard]] auto SerializeCommand(const CommandResult& Result)
        -> std::optional<std::string>;

    /**
     * @brief 生成带 JSON 内容类型和关闭连接标志的 HTTP 响应。
     * @param Status 要写入的 HTTP 状态码。
     * @param Body 按值接收的响应体。
     * @return 包含状态行、头和原响应体的自有文本。
     */
    [[nodiscard]] auto MakeResponse(int Status, std::string Body)
        -> std::string;

    /**
     * @brief 生成携带错误说明和关联标识的 HTTP 响应。
     * @param Status 要写入的 HTTP 状态码。
     * @param Message 同步借用的错误说明。
     * @param Correlation 关联标识，可为空。
     * @return 自有 HTTP 响应；错误体写入失败时使用内部错误回退体。
     */
    [[nodiscard]] auto MakeErrorResponse(int Status, std::string_view Message,
        Prism::RequestId Correlation = {})
        -> std::string;

    /**
     * @brief 生成附带 WWW-Authenticate 头的 401 未认证响应。
     * @return 含严格安全头的 401 HTTP 响应文本。
     */
    [[nodiscard]] auto MakeUnauthorizedResponse()
        -> std::string;

    /**
     * @brief 生成附带 Retry-After 头的 429 限流或锁定响应。
     * @param RetryAfterSeconds 建议客户端等待的最短秒数。
     * @return 含严格安全头与 Retry-After 的 429 HTTP 响应文本。
     */
    [[nodiscard]] auto MakeRateLimitedResponse(std::uint64_t RetryAfterSeconds)
        -> std::string;

    /**
     * @brief 生成附带 Retry-After 头的 503 繁忙响应。
     * @param Message 同步借用的错误码文本。
     * @param RetryAfterSeconds 建议客户端等待的最短秒数。
     * @return 含严格安全头与 Retry-After 的 503 HTTP 响应文本。
     */
    [[nodiscard]] auto MakeRetryableErrorResponse(int Status, std::string_view Message,
        std::uint64_t RetryAfterSeconds)
        -> std::string;
} // namespace Prism::Operations::HttpDetail
