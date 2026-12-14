/** @file RequestAuth.hpp @brief Operations HTTP 请求授权判定契约。 */
#pragma once

#include <Prism/Application/Admin/Http/Request.hpp>
#include <Prism/Application/Admin/Models.hpp>

#include <boost/asio/ip/tcp.hpp>

#include <cstdint>

namespace Prism::Operations::HttpDetail::RequestSecurity
{
    /** @brief 管理 HTTP 请求的本地地址、来源与命令令牌校验结果。 */
    enum class AuthorizationStatus : std::uint8_t
    {
        /** @brief 本地地址、来源与可选命令令牌均已通过校验。 */
        Authorized,
        /** @brief Host 或 Origin 未匹配当前回环监听端点。 */
        InvalidHostOrOrigin,
        /** @brief POST 命令请求缺少或提供了错误的命令令牌。 */
        InvalidCommandToken,
    };

    /**
     * @brief 判定管理请求的本地地址、来源和命令令牌状态。
     * @param Request 调用期间借用的请求；其文本视图须保持有效且不变。
     * @param LocalEndpoint 调用期间借用的实际监听端点，地址须为 loopback。
     * @param Identity 调用期间借用的启动身份，包含命令令牌。
     * @return 区分通过、Host/Origin 失配和命令令牌失败的校验状态。
     * @note 其他方法不检查命令令牌；路由和后续处理仍由调用方负责。
     */
    [[nodiscard]] auto Authorize(const HttpReq& Request,
        const boost::asio::ip::tcp::endpoint& LocalEndpoint, const BootstrapIdentity& Identity)
        -> AuthorizationStatus;

    /**
     * @brief 校验管理请求的本地地址、来源和命令令牌。
     * @param Request 调用期间借用的请求；其文本视图须保持有效且不变。
     * @param LocalEndpoint 调用期间借用的实际监听端点，地址须为 loopback。
     * @param Identity 调用期间借用的启动身份，包含命令令牌。
     * @return 回环端点的 Host 精确匹配、Origin 为空或等于其 http 来源，且 POST 令牌有效时为 true；否则为 false。
     * @note 其他方法不检查命令令牌；路由和后续处理仍由调用方负责。
     */
    [[nodiscard]] auto IsAuthorized(const HttpReq& Request,
        const boost::asio::ip::tcp::endpoint& LocalEndpoint, const BootstrapIdentity& Identity)
        -> bool;
} // namespace Prism::Operations::HttpDetail::RequestSecurity
