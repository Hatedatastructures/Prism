/**
 * @file Fallback.hpp
 * @brief DNS 上游结果封装、Fastest 选择和 Fallback 顺序策略。
 */

#pragma once

#include <boost/asio/awaitable.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include <Prism/Net/Dns/Detail/ResFault.hpp>
#include <Prism/Net/Dns/Answer.hpp>
#include <Prism/Net/Dns/UpTypes.hpp>

namespace Prism::Network::Dns::Detail
{

    /**
     * @brief 构造已校验的 DNS 查询结果
     * @param Scan 按值接管的校验应答；地址与摘要共用同一实际结果
     * @param Address 上游地址。
     * @param Start 查询开始时间。
     * @return RCODE 为 0 或 3 时持有应答；其他 RCODE 返回 ProtocolError。
     */
    [[nodiscard]] inline auto BuildCheckedResult(AnswerSet Scan, const std::string& Address,
                                                 std::chrono::steady_clock::time_point Start)
        -> QueryResult
    {
        QueryResult Result;
        Result.ServerAddr = Address;
        Result.RttMs = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - Start)
                .count());
        if (Scan.Rcode != 0 && Scan.Rcode != 3)
        {
            Result.Error = Prism::Fault::Failure{Prism::Fault::Code::ProtocolError, {}};
            return Result;
        }
        Result.Response = std::move(Scan);
        return Result;
    }

    /**
     * @brief 构造失败结果
     * @param Address 上游地址。
     * @param ErrorCode 失败错误码。
     * @return 带来源地址的失败结果
     */
    [[nodiscard]] inline auto FailResult(const std::string& Address, boost::system::error_code ErrorCode)
        -> QueryResult
    {
        QueryResult Result;
        Result.ServerAddr = Address;
        Result.Error = ResolverFailureFromBoost(ErrorCode);
        return Result;
    }

    /**
     * @brief 一次顺序 Fallback 查询的值请求。
     * @tparam QueryMessage 查询消息值类型。
     * @tparam QueryFn 单服务器查询回调类型。
     * @details 服务器、查询和回调均按值持有。
     */
    template <typename QueryMessage, typename QueryFn>
    struct FallbackRequest final
    {
        /** @brief 按顺序尝试的上游服务器副本。 */
        std::vector<Server> Servers;
        /** @brief 按值持有的查询消息。 */
        QueryMessage Query;
        /** @brief 按值持有的单服务器查询回调。 */
        QueryFn QueryFunction;
    };

    /**
     * @brief 顺序尝试全部上游。
     * @tparam QueryMessage 查询消息值类型。
     * @tparam QueryFn 单服务器查询回调。
     * @param Request 按值拥有的上游快照、查询消息与查询回调。
     * @return 等待后返回首个含地址或 NXDOMAIN 的成功结果；其余情况返回最后结果，
     *         最后结果无地址且未失败时映射为 DnsFailed。
     * @note 回调捕获的外部资源须由调用方保活至协程结束；回调异常向调用方传播。
     */
    template <typename QueryMessage, typename QueryFn>
    [[nodiscard]] inline auto ResolveFallback(FallbackRequest<QueryMessage, QueryFn> Request)
        -> boost::asio::awaitable<QueryResult>
    {
        QueryResult Last;
        for (const auto& ServerConfig : Request.Servers)
        {
            Last = co_await Request.QueryFunction(ServerConfig, Request.Query);
            if (Last.Error.Succeeded() && (!Last.Response.Ips.Empty() || Last.Response.Rcode == 3))
            {
                co_return Last;
            }
        }
        if (Last.Error.Succeeded())
        {
            Last.Error = Prism::Fault::Failure{Prism::Fault::Code::DnsFailed, {}};
        }
        co_return Last;
    }

    /**
     * @brief 从全部结果中选择最低 RTT 的成功项
     * @param[in,out] Results 查询结果；选中的元素会被移出。
     * @return 含地址且 RTT 最低的成功结果；没有候选时返回首项，空列表返回 DnsFailed。
     */
    [[nodiscard]] inline auto SelectBest(std::vector<QueryResult>& Results)
        -> QueryResult
    {
        QueryResult* Best = nullptr;
        for (auto& Result : Results)
        {
            if (Result.Error.Succeeded() && !Result.Response.Ips.Empty() &&
                (!Best || Result.RttMs < Best->RttMs))
            {
                Best = &Result;
            }
        }
        if (Best)
        {
            return std::move(*Best);
        }
        if (!Results.empty())
        {
            return std::move(Results.front());
        }
        QueryResult FailedResult;
        FailedResult.Error = Prism::Fault::Failure{Prism::Fault::Code::DnsFailed, {}};
        return FailedResult;
    }

} // namespace Prism::Network::Dns::Detail
