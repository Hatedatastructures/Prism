/** @file ReqAuth.hpp @brief Operations HTTP 请求授权判定契约。 */
#pragma once

#include <Prism/Operations/HttpReq.hpp>
#include <Prism/Operations/Models.hpp>

#include <boost/asio/ip/tcp.hpp>

namespace Prism::Operations::HttpDetail::RequestSecurity
{
    /**
     * @brief 校验管理请求的本地地址、来源和命令令牌。
     * @param Request 调用期间借用的请求；其文本视图须保持有效且不变。
     * @param LocalEndpoint 调用期间借用的实际监听端点，地址须为 loopback。
     * @param Identity 调用期间借用的启动身份，包含命令令牌。
     * @return 回环端点的 Host 精确匹配、Origin 为空或等于其 http 来源，且 POST 令牌有效时为 true；否则为 false。
     * @note 其他方法不检查命令令牌；路由和后续处理仍由调用方负责。
     */
    [[nodiscard]] auto IsAuthorized(const HttpReq& Request,
                                    const boost::asio::ip::tcp::endpoint& LocalEndpoint,
                                    const BootstrapIdentity& Identity)
        -> bool;
} // namespace Prism::Operations::HttpDetail::RequestSecurity
