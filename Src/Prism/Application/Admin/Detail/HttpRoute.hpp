/** @file HttpRoute.hpp @brief HTTP 连接 owner 使用的强认证与路由响应异步分派实现。 */
#pragma once

#include <Prism/Application/Admin/Http/ReplyDone.hpp>
#include <Prism/Application/Admin/Http/Request.hpp>
#include <Prism/Application/Admin/Model/Admin.hpp>
#include <Prism/Application/Admin/Models.hpp>
#include <Prism/Application/Admin/RequestAuth.hpp>
#include <Prism/Application/Admin/Routes/Dispatch.hpp>
#include <Prism/Application/Admin/Routes/Json/Boot.hpp>
#include <Prism/Application/Admin/Routes/Json/Http.hpp>
#include <Prism/Application/Admin/SessionStore.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/address.hpp>
#include <openssl/mem.h>

#include <memory>
#include <optional>
#include <string>
#include <type_traits>
#include <utility>
#include <variant>

namespace Prism::Operations::Detail::RouteHttpDispatch
{
    /**
     * @brief 确定查询结果序列化是否包含事件详情。
     * @tparam Value 查询变体的当前值类型。
     * @param QueryValue 同步借用的查询值。
     * @return 事件读取按其开关决定，其余查询返回 true。
     */
    template <typename Value>
    [[nodiscard]] auto IncludesEventDetails(const Value& QueryValue)
        -> bool
    {
        if constexpr (std::is_same_v<std::remove_cvref_t<Value>, ManagementQuery>)
        {
            const auto* Events = std::get_if<EventsRead>(&QueryValue.Value);
            return Events == nullptr || Events->IncludeDetails;
        }
        else
        {
            return true;
        }
    }

    /** @brief 包装路由响应写入回执及可选客户端源地址。 */
    struct DispatchTarget final
    {
        /** @brief 异步响应写入回执。 */
        ReplyDone Delivery;
        /** @brief 可选对端源地址，用于会话绑定和防暴破计数。 */
        std::optional<boost::asio::ip::address> RemoteAddress{};
    };

    /**
     * @brief 处理管理员登录请求，执行防暴破、KDF 并发门控并签发一次性会话令牌。
     * @tparam StateValue 持有引导身份、会话存储与准入守卫的服务状态类型。
     * @param State 借用的非空状态句柄。
     * @param Request 借用的登录请求。
     * @param Peer 已验证的客户端源地址。
     * @return 完整 HTTP 响应文本。
     */
    template <typename StateValue>
    [[nodiscard]] inline auto HandleLogin(const std::shared_ptr<StateValue>& State, const HttpReq& Request,
        const boost::asio::ip::address& Peer)
        -> std::string
    {
        auto Password = HttpDetail::ParseLoginPassword(Request.Body);
        if (!Password)
        {
            if (State->Ingress)
            {
                (void)State->Ingress->RecordFailure(Peer);
            }
            return HttpDetail::MakeErrorResponse(400, "invalid_login_payload");
        }
        auto Outcome = State->Sessions->Login(*Password, Peer);
        OPENSSL_cleanse(Password->data(), Password->size());
        Password->clear();
        if (Outcome.Status == LoginStatus::Busy)
        {
            return HttpDetail::MakeRetryableErrorResponse(503, "auth_busy", Outcome.RetryAfterSeconds);
        }
        if (Outcome.Status == LoginStatus::RateLimited)
        {
            return HttpDetail::MakeRateLimitedResponse(Outcome.RetryAfterSeconds);
        }
        if (Outcome.Status != LoginStatus::Ok)
        {
            if (State->Ingress)
            {
                (void)State->Ingress->RecordFailure(Peer);
            }
            return HttpDetail::MakeUnauthorizedResponse();
        }
        if (State->Ingress)
        {
            State->Ingress->RecordSuccess(Peer);
        }
        auto Body = HttpDetail::SerializeLoginResponse(*State->Bootstrap, Outcome);
        OPENSSL_cleanse(Outcome.SessionToken.data(), Outcome.SessionToken.size());
        Outcome.SessionToken.clear();
        if (!Body)
        {
            return HttpDetail::MakeErrorResponse(500, "auth_response_failed");
        }
        auto Response = HttpDetail::MakeResponse(200, std::move(*Body));
        return Response;
    }

    /** @brief 已通过令牌校验的请求上下文，仅同步借用。 */
    struct AuthContext final
    {
        /** @brief 有效 Bearer 会话令牌视图。 */
        std::string_view Token;
        /** @brief 活跃会话只读视图。 */
        AuthSessionView Session;
        /** @brief 已验证的客户端源地址。 */
        boost::asio::ip::address Peer;
    };

    /**
     * @brief 处理已认证状态下的会话查询与注销路由。
     * @tparam StateValue 持有引导身份和会话存储的服务状态类型。
     * @param State 借用的非空状态句柄。
     * @param Request 借用的已认证请求。
     * @param Context 借用的已认证会话上下文。
     * @return 命中认证或元数据路由时返回响应文本，否则返回空值继续常规路由。
     */
    template <typename StateValue>
    [[nodiscard]] inline auto HandleAuthenticatedBuiltin(const std::shared_ptr<StateValue>& State,
        const HttpReq& Request, const AuthContext& Context)
        -> std::optional<std::string>
    {
        if (Request.Method == "POST" && Request.Target == "/Operations/Auth/Logout")
        {
            (void)State->Sessions->Logout(Context.Token, Context.Peer);
            return HttpDetail::MakeResponse(200, "{\"status\":\"logged_out\"}");
        }
        if (Request.Method == "POST" && Request.Target == "/Operations/Auth/RevokeAll")
        {
            const auto Count = State->Sessions->RevokeAll(Context.Peer);
            auto Body = HttpDetail::SerializeRevokeAllResponse(Count);
            if (!Body)
            {
                return HttpDetail::MakeErrorResponse(500, "revoke_response_failed");
            }
            return HttpDetail::MakeResponse(200, std::move(*Body));
        }
        if (Request.Method == "GET" && Request.Target == "/Operations/Auth/Session")
        {
            auto Body = HttpDetail::SerializeSessionResponse(*State->Bootstrap, Context.Session);
            if (!Body)
            {
                return HttpDetail::MakeErrorResponse(500, "session_response_failed");
            }
            return HttpDetail::MakeResponse(200, std::move(*Body));
        }
        if (Request.Method == "GET" && Request.Target == "/Operations/Metadata")
        {
            auto Body = HttpDetail::SerializeMetadata(*State->Bootstrap);
            if (!Body)
            {
                return HttpDetail::MakeErrorResponse(500, "metadata_unavailable");
            }
            return HttpDetail::MakeResponse(200, std::move(*Body));
        }
        return std::nullopt;
    }

    /**
     * @brief 验证 Host/Origin、管理员会话令牌并生成管理路由的 HTTP 响应。
     * @tparam StateValue 持有身份、会话存储、路由器和监听端点的服务状态类型。
     * @param State 借用的非空状态句柄，须保持有效至协程结束。
     * @param Request 借用的已解析请求，须保持有效至协程结束。
     * @param Target 按值接收的交付句柄及源地址。
     * @return 等待结束后返回完整响应文本；鉴权和路由错误包含在响应中。
     * @note 本函数生成响应，不负责向 socket 写入；异常向调用方传播。
     */
    template <typename StateValue>
    [[nodiscard]] inline auto Dispatch(const std::shared_ptr<StateValue>& State, const HttpReq& Request,
        DispatchTarget Target)
        -> boost::asio::awaitable<std::string>
    {
        auto& Delivery = Target.Delivery;
        const auto& RemoteAddress = Target.RemoteAddress;
        const bool ServiceReady = State->Bootstrap && State->Sessions && State->Sessions->IsConfigured();
        if (!ServiceReady)
        {
            co_return HttpDetail::MakeErrorResponse(503, "auth_unavailable");
        }
        if (!RemoteAddress)
        {
            co_return HttpDetail::MakeErrorResponse(403, "forbidden");
        }
        const auto HostStatus =
            HttpDetail::RequestSecurity::AuthorizeHostAndOrigin(Request, State->LocalEndpoint);
        if (HostStatus != HttpDetail::RequestSecurity::AuthorizationStatus::Authorized)
        {
            co_return HttpDetail::MakeErrorResponse(403, "forbidden");
        }
        if (Request.Method == "POST" && Request.Target == "/Operations/Auth/Login")
        {
            co_return HandleLogin(State, Request, *RemoteAddress);
        }
        const auto Token = HttpDetail::RequestSecurity::ExtractBearerToken(Request.Authorization);
        std::optional<AuthSessionView> Session;
        if (Token)
        {
            Session = State->Sessions->Authenticate(*Token, *RemoteAddress);
        }
        if (!Session)
        {
            State->Sessions->NotifyTokenRejected(*RemoteAddress);
            if (State->Ingress)
            {
                (void)State->Ingress->RecordFailure(*RemoteAddress);
            }
            co_return HttpDetail::MakeUnauthorizedResponse();
        }
        if (State->Ingress)
        {
            State->Ingress->RecordSuccess(*RemoteAddress);
        }
        if (auto Builtin = HandleAuthenticatedBuiltin(State, Request,
                AuthContext{*Token, *Session, *RemoteAddress}))
        {
            co_return std::move(*Builtin);
        }
        const bool IsOperationalPost = Request.Method == "POST";
        if (IsOperationalPost &&
            !HttpDetail::RequestSecurity::MatchesIncarnation(Request.Incarnation,
                State->Bootstrap->ProcessIncarnation()))
        {
            co_return HttpDetail::MakeErrorResponse(409, "incarnation_mismatch");
        }
        const auto Route = RouteDispatch::BuildRoute(Request, State->NextCorrelation);
        if (!Route)
        {
            co_return HttpDetail::MakeErrorResponse(Route.error().Status, Route.error().Message);
        }
        if (const auto* QueryValue = std::get_if<Query>(&*Route))
        {
            const auto Result = co_await State->OperationsRouter.QueryAsync(*QueryValue);
            const auto IncludeDetails =
                std::visit([](const auto& Value) { return IncludesEventDetails(Value); }, QueryValue->Value);
            const auto Body = HttpDetail::SerializeQuery(Result, IncludeDetails);
            if (!Body)
            {
                co_return HttpDetail::MakeErrorResponse(500, "response_too_large", Result.Correlation);
            }
            co_return HttpDetail::MakeResponse(HttpDetail::StatusFor(Result.Status), std::move(*Body));
        }
        if (const auto* StatusValue = std::get_if<RouteDispatch::OperationStatusRoute>(&*Route))
        {
            const auto Result = co_await State->OperationsRouter.StatusAsync(StatusValue->Operation,
                StatusValue->Correlation);
            const auto Body = HttpDetail::SerializeCommand(Result);
            if (!Body)
            {
                co_return HttpDetail::MakeErrorResponse(500, "response_too_large", Result.Correlation);
            }
            co_return HttpDetail::MakeResponse(HttpDetail::StatusFor(Result.Status), std::move(*Body));
        }
        const auto Result =
            co_await State->OperationsRouter.ExecuteAsync(std::get<Command>(*Route), std::move(Delivery));
        const auto Body = HttpDetail::SerializeCommand(Result);
        if (!Body)
        {
            co_return HttpDetail::MakeErrorResponse(500, "response_too_large", Result.Correlation);
        }
        co_return HttpDetail::MakeResponse(HttpDetail::StatusFor(Result.Status), std::move(*Body));
    }
} // namespace Prism::Operations::Detail::RouteHttpDispatch
