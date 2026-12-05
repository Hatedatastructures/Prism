/**
 * @file Dispatch.hpp
 * @brief 将 Operations HTTP 请求映射为路由值。
 */

#pragma once

#include <Prism/Foundation/Identifier/Id.hpp>
#include <Prism/Operations/HttpReq.hpp>
#include <Prism/Operations/Models.hpp>
#include <Prism/Operations/Routes/Target.hpp>

#include <atomic>
#include <cstdint>
#include <expected>
#include <optional>
#include <string_view>

namespace Prism::Operations::RouteDispatch
{

    /**
     * @brief 从目标查询参数读取必需的无符号整数。
     * @param Parts 已解析的目标路径和查询参数。
     * @param Name 要读取的参数名。
     * @param[out] Result 解析成功时接收数值。
     * @return 参数存在且解析成功为 true，否则为 false。
     */
    [[nodiscard]] auto ReadRequiredUnsigned(const TargetParts& Parts, const std::string_view Name,
                                            std::uint64_t& Result)
        -> bool;

    /**
     * @brief 从请求、查询参数或计数器取得非零关联标识。
     * @param Request 优先提供关联文本的 HTTP 请求。
     * @param Parts 在请求未提供关联标识时使用的查询参数。
     * @param[in,out] NextCorrelation 两处均未提供时使用的原子计数器。
     * @return 成功返回关联标识；文本无效、为零或计数器无法提供非零值时返回空值。
     */
    [[nodiscard]] auto ReadCorrelation(const HttpReq& Request, const TargetParts& Parts,
                                       std::atomic<std::uint64_t>& NextCorrelation)
        -> std::optional<Prism::RequestId>;

    /**
     * @brief 构造指定进程和代次的查询路由。
     * @param Parts 已解析的路径和查询参数；调用方须先确认对应路径形状。
     * @param Correlation 关联本次请求的标识。
     * @return 成功返回类型化路由；路径、参数无效或未匹配时返回 HTTP 路由错误。
     */
    [[nodiscard]] auto MakeProcessGenerationRoute(const TargetParts& Parts,
                                                  const Prism::RequestId Correlation)
        -> std::expected<RouteValue, RouteFailure>;

    /**
     * @brief 解析分页并构造指定会话下单条流的查询路由。
     * @param Parts 已解析的路径和查询参数；调用方须先确认对应路径形状。
     * @param Correlation 关联本次请求的标识。
     * @return 成功返回类型化路由；路径、参数无效或未匹配时返回 HTTP 路由错误。
     */
    [[nodiscard]] auto MakeStreamQueryRoute(const TargetParts& Parts, const Prism::RequestId Correlation)
        -> std::expected<RouteValue, RouteFailure>;

    /**
     * @brief 解析分页并构造指定会话下的流集合查询路由。
     * @param Parts 已解析的路径和查询参数；调用方须先确认对应路径形状。
     * @param Correlation 关联本次请求的标识。
     * @return 成功返回类型化路由；路径、参数无效或未匹配时返回 HTTP 路由错误。
     */
    [[nodiscard]] auto MakeStreamListQueryRoute(const TargetParts& Parts, const Prism::RequestId Correlation)
        -> std::expected<RouteValue, RouteFailure>;

    /**
     * @brief 解析分页并构造指定 worker 和会话下单条任务的查询路由。
     * @param Parts 已解析的路径和查询参数；调用方须先确认对应路径形状。
     * @param Correlation 关联本次请求的标识。
     * @return 成功返回类型化路由；路径、参数无效或未匹配时返回 HTTP 路由错误。
     */
    [[nodiscard]] auto MakeTaskQueryRoute(const TargetParts& Parts, const Prism::RequestId Correlation)
        -> std::expected<RouteValue, RouteFailure>;

    /**
     * @brief 解析分页并构造指定 worker 和会话下的任务集合查询路由。
     * @param Parts 已解析的路径和查询参数；调用方须先确认对应路径形状。
     * @param Correlation 关联本次请求的标识。
     * @return 成功返回类型化路由；路径、参数无效或未匹配时返回 HTTP 路由错误。
     */
    [[nodiscard]] auto MakeTaskListQueryRoute(const TargetParts& Parts, const Prism::RequestId Correlation)
        -> std::expected<RouteValue, RouteFailure>;

    /**
     * @brief 构造指定操作的状态查询路由。
     * @param Parts 已解析的路径和查询参数；调用方须先确认对应路径形状。
     * @param Correlation 关联本次请求的标识。
     * @return 成功返回类型化路由；路径、参数无效或未匹配时返回 HTTP 路由错误。
     */
    [[nodiscard]] auto MakeOperationStatusRoute(const TargetParts& Parts, const Prism::RequestId Correlation)
        -> std::expected<RouteValue, RouteFailure>;

    /**
     * @brief 按 GET 路径分发管理查询或集合查询。
     * @param Parts 已解析的路径和查询参数；调用方须先确认对应路径形状。
     * @param Correlation 关联本次请求的标识。
     * @return 成功返回类型化路由；路径、参数无效或未匹配时返回 HTTP 路由错误。
     */
    [[nodiscard]] auto MakeGetRoute(const TargetParts& Parts, const Prism::RequestId Correlation)
        -> std::expected<RouteValue, RouteFailure>;

    /**
     * @brief 根据 worker 参数构造进程或 worker 排空命令。
     * @param Parts 已解析的路径和查询参数；调用方须先确认对应路径形状。
     * @param Correlation 关联本次请求的标识。
     * @return 成功返回类型化路由；路径、参数无效或未匹配时返回 HTTP 路由错误。
     */
    [[nodiscard]] auto MakeDrainRoute(const TargetParts& Parts, const Prism::RequestId Correlation)
        -> std::expected<RouteValue, RouteFailure>;

    /**
     * @brief 解析重载文档并构造配置重载命令。
     * @param Parts 已解析的路径和查询参数；重载不接受额外参数。
     * @param Correlation 关联本次请求的标识。
     * @param Body 同步借用的重载 JSON。
     * @return 成功返回命令；参数或文档无效返回 400，文档超限返回 413。
     */
    [[nodiscard]] auto MakeReloadRoute(const TargetParts& Parts, const Prism::RequestId Correlation,
                                       const std::string_view Body)
        -> std::expected<RouteValue, RouteFailure>;

    /**
     * @brief 根据账户标识和参数构造撤销命令。
     * @param Parts 已解析的路径和查询参数；调用方须先确认对应路径形状。
     * @param Correlation 关联本次请求的标识。
     * @return 成功返回类型化路由；路径、参数无效或未匹配时返回 HTTP 路由错误。
     */
    [[nodiscard]] auto MakeRevokeRoute(const TargetParts& Parts, const Prism::RequestId Correlation)
        -> std::expected<RouteValue, RouteFailure>;

    /**
     * @brief 根据进程和会话标识构造取消命令。
     * @param Parts 已解析的路径和查询参数；调用方须先确认对应路径形状。
     * @param Correlation 关联本次请求的标识。
     * @return 成功返回类型化路由；路径、参数无效或未匹配时返回 HTTP 路由错误。
     */
    [[nodiscard]] auto MakeSessionCancelRoute(const TargetParts& Parts, const Prism::RequestId Correlation)
        -> std::expected<RouteValue, RouteFailure>;

    /**
     * @brief 根据完整流身份构造重置命令。
     * @param Parts 已解析的路径和查询参数；调用方须先确认对应路径形状。
     * @param Correlation 关联本次请求的标识。
     * @return 成功返回类型化路由；路径、参数无效或未匹配时返回 HTTP 路由错误。
     */
    [[nodiscard]] auto MakeStreamResetRoute(const TargetParts& Parts, const Prism::RequestId Correlation)
        -> std::expected<RouteValue, RouteFailure>;

    /**
     * @brief 根据进程、worker、会话和任务身份构造取消命令。
     * @param Parts 已解析的路径和查询参数；调用方须先确认对应路径形状。
     * @param Correlation 关联本次请求的标识。
     * @return 成功返回类型化路由；路径、参数无效或未匹配时返回 HTTP 路由错误。
     */
    [[nodiscard]] auto MakeTaskCancelRoute(const TargetParts& Parts, const Prism::RequestId Correlation)
        -> std::expected<RouteValue, RouteFailure>;

    /**
     * @brief 按 POST 路径分发排空、重载、撤销或取消等命令。
     * @param Parts 已解析的路径和查询参数。
     * @param Correlation 关联本次请求的标识。
     * @param Body 同步借用的请求体，重载路由会解析它。
     * @return 成功返回类型化命令；未匹配或输入无效时返回 HTTP 路由错误。
     */
    [[nodiscard]] auto MakePostRoute(const TargetParts& Parts, const Prism::RequestId Correlation,
                                     const std::string_view Body)
        -> std::expected<RouteValue, RouteFailure>;

    /**
     * @brief 解析目标和关联标识，再分发 GET 或 POST 请求。
     * @param Request 同步借用的 HTTP 请求。
     * @param[in,out] NextCorrelation 请求未提供关联标识时使用的原子计数器。
     * @return 成功返回类型化路由；目标、关联标识、方法或路由无效时返回 HTTP 路由错误。
     */
    [[nodiscard]] auto BuildRoute(const HttpReq& Request, std::atomic<std::uint64_t>& NextCorrelation)
        -> std::expected<RouteValue, RouteFailure>;

} // namespace Prism::Operations::RouteDispatch
