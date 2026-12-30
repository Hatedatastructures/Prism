/**
 * @file RequestAuth.hpp
 * @brief Operations HTTP 请求 Host/Origin、Bearer 令牌与代次校验契约。
 */
#pragma once

#include <Prism/Application/Admin/Http/Request.hpp>
#include <Prism/Application/Admin/Models.hpp>

#include <boost/asio/ip/tcp.hpp>

#include <cstdint>
#include <optional>
#include <string_view>

namespace Prism::Operations::HttpDetail::RequestSecurity
{
    /** @brief 管理 HTTP 请求的回环 Host 与 Origin 校验结果。 */
    enum class AuthorizationStatus : std::uint8_t
    {
        /** @brief Host 与可选 Origin 均已匹配当前回环监听端点。 */
        Authorized,
        /** @brief Host 或 Origin 未匹配当前回环监听端点。 */
        InvalidHostOrOrigin,
    };

    /**
     * @brief 校验管理请求的 Host 与可选 Origin 是否严格匹配回环端点。
     * @param Request 调用期间借用的已解析请求。
     * @param LocalEndpoint 调用期间借用的实际监听端点，地址须为 loopback。
     * @return 通过返回 Authorized，失配或非回环返回 InvalidHostOrOrigin。
     */
    [[nodiscard]] auto AuthorizeHostAndOrigin(const HttpReq& Request,
        const boost::asio::ip::tcp::endpoint& LocalEndpoint)
        -> AuthorizationStatus;

    /**
     * @brief 从 Authorization 头部提取严格格式的 64 位小写十六进制 Bearer 会话令牌。
     * @param Authorization 同步借用的 Authorization 头部文本。
     * @return 格式合法时返回令牌视图，否则返回空值。
     */
    [[nodiscard]] auto ExtractBearerToken(std::string_view Authorization) noexcept
        -> std::optional<std::string_view>;

    /**
     * @brief 使用恒定时间比较校验 X-Prism-Incarnation 是否匹配当前进程启动身份。
     * @param Header 同步借用的 X-Prism-Incarnation 头部文本。
     * @param Expected 同步借用的当前 16 字节进程启动身份。
     * @return 格式合法且逐字节匹配时返回 true，否则返回 false。
     */
    [[nodiscard]] auto MatchesIncarnation(std::string_view Header,
        const BootstrapIdentity::Incarnation& Expected) noexcept
        -> bool;

} // namespace Prism::Operations::HttpDetail::RequestSecurity
