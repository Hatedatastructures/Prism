/** @file HttpRoute.hpp @brief HTTP 连接 owner 使用的路由响应异步分派实现。 */
#pragma once

#include <Prism/Application/Admin/Http/ReplyDone.hpp>
#include <Prism/Application/Admin/Http/Request.hpp>
#include <Prism/Application/Admin/Model/Admin.hpp>
#include <Prism/Application/Admin/Models.hpp>
#include <Prism/Application/Admin/RequestAuth.hpp>
#include <Prism/Application/Admin/Routes/Dispatch.hpp>
#include <Prism/Application/Admin/Routes/Json/Boot.hpp>
#include <Prism/Application/Admin/Routes/Json/Http.hpp>
#include <Prism/Application/Admin/Web/Response.hpp>

#include <boost/asio/awaitable.hpp>

#include <memory>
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

    /**
     * @brief 验证请求并生成资源或管理路由的 HTTP 响应。
     * @tparam StateValue 持有身份、路由器和监听端点的服务状态类型。
     * @param State 借用的非空状态句柄，须保持有效至协程结束。
     * @param Request 借用的已解析请求，须保持有效至协程结束。
     * @param Delivery 按值接收的交付句柄，命令路径将其交给路由器。
     * @return 等待结束后返回完整响应文本；授权和路由错误包含在响应中。
     * @note 本函数生成响应，不负责向 socket 写入；异常向调用方传播。
     */
    template <typename StateValue>
    [[nodiscard]] inline auto Dispatch(const std::shared_ptr<StateValue>& State, const HttpReq& Request,
        ReplyDone Delivery)
        -> boost::asio::awaitable<std::string>
    {
        if (!State->Bootstrap)
        {
            co_return HttpDetail::MakeErrorResponse(503, "bootstrap_unavailable");
        }
        if (!HttpDetail::RequestSecurity::IsAuthorized(Request, State->LocalEndpoint, *State->Bootstrap))
        {
            co_return HttpDetail::MakeErrorResponse(403, "forbidden");
        }
        if (Request.Method == "GET" && State->WebResources)
        {
            if (auto Resource = Web::MakeResourceResponse(*State->WebResources, Request.Target))
            {
                co_return std::move(*Resource);
            }
        }
        if (Request.Method == "GET" && Request.Target == "/Operations/Bootstrap")
        {
            const auto Body = HttpDetail::SerializeBootstrap(*State->Bootstrap);
            if (!Body)
            {
                co_return HttpDetail::MakeErrorResponse(500, "bootstrap_unavailable");
            }
            co_return HttpDetail::MakeNoStoreResponse(200, std::move(*Body));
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
