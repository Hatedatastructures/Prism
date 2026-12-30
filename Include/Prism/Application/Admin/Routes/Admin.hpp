/**
 * @file Admin.hpp
 * @brief 新增管理查询的 typed HTTP target 解析。
 */
#pragma once

#include <Prism/Application/Admin/Model/Admin.hpp>
#include <Prism/Application/Admin/Routes/Target.hpp>
#include <Prism/Telemetry/Statistics/Types.hpp>

#include <expected>
#include <optional>
#include <string_view>
#include <vector>

namespace Prism::Operations::RouteDispatch
{
    /**
     * @brief 解析资源历史、额度和搜索参数。
     * @param Parts 借用当前请求的路径和参数。
     * @param Correlation 请求关联标识。
     * @return 返回拥有查询参数的路由，参数非法时返回 400。
     */
    [[nodiscard]] auto MakeReadingRoute(const TargetParts& Parts, Prism::RequestId Correlation)
        -> std::expected<RouteValue, RouteFailure>;

    /**
     * @brief 检查管理查询是否只含允许的参数。
     * @param Parts 同步借用的目标路径和参数。
     * @param Name 同步借用的附加参数名；event_filters 启用事件过滤参数集合。
     * @return 所有参数均允许时为 true，否则为 false。
     */
    [[nodiscard]] auto IsAllowedManagementParameter(const TargetParts& Parts, const std::string_view Name)
        -> bool;

    /**
     * @brief 从查询参数读取管理页面大小。
     * @param Parts 同步借用的目标参数。
     * @param[in,out] Page 成功时写入 Limit，未指定时使用 50。
     * @return 限制值可解析且可表示时为 true，否则为 false。
     */
    [[nodiscard]] auto MakeManagementLimit(const TargetParts& Parts, PageRequest& Page)
        -> bool;

    /**
     * @brief 普通集合消费位置游标；Trace 的多 worker 游标由专属解析器消费。
     * @param Parts 同步借用的目标参数。
     * @param[in,out] Page 接收页面大小和普通位置游标。
     * @return 两项均有效时为 true，否则为 false；失败前可能已写入页面大小。
     */
    [[nodiscard]] auto MakeManagementPage(const TargetParts& Parts, PageRequest& Page)
        -> bool;

    /**
     * @brief 解析以 worker:sequence 为单位的 trace 游标列表。
     * @param Parts 同步借用的目标参数；缺省或零游标不追加条目。
     * @param[in,out] Cursors 接收解析结果；失败前可能已追加部分条目。
     * @return 缺省或零游标返回 true；解析失败或重复返回 false；其余情况按结果列表是否为空返回。
     */
    [[nodiscard]] auto ReadTraceCursors(const TargetParts& Parts, std::vector<TraceCursorSnapshot>& Cursors)
        -> bool;

    /**
     * @brief 解析事件严重程度名称。
     * @param Text 同步借用的名称，区分大小写。
     * @return debug、info、warning、error 对应枚举；其他文本返回空值。
     */
    [[nodiscard]] auto ParseEventSeverity(const std::string_view Text)
        -> std::optional<Prism::Statistics::EventSeverity>;

    /**
     * @brief 解析事件页、详情和身份及严重程度过滤条件。
     * @param Parts 同步借用的目标参数。
     * @param Correlation 关联本次请求的标识。
     * @return 成功返回事件查询路由；参数无效返回 400 路由错误。
     */
    [[nodiscard]] auto MakeEventsRead(const TargetParts& Parts, const Prism::RequestId Correlation)
        -> std::expected<RouteValue, RouteFailure>;

    /**
     * @brief 构造指定进程与会话的 trace 查询。
     * @param Parts 同步借用的路径和参数；调用方须先确认 trace 路径形状。
     * @param Correlation 关联本次请求的标识。
     * @return 成功返回 trace 查询路由；身份、分页或游标无效返回 400。
     */
    [[nodiscard]] auto MakeTraceRead(const TargetParts& Parts, const Prism::RequestId Correlation)
        -> std::expected<RouteValue, RouteFailure>;

    /**
     * @brief 构造概览、入口、账户组、协议或操作集合查询。
     * @param Parts 同步借用的路径和分页参数；调用方须先确认路径段数量。
     * @param Correlation 关联本次请求的标识。
     * @return 成功返回管理查询；参数无效返回 400，集合不存在返回 404。
     */
    [[nodiscard]] auto MakeManagementCollectionRoute(const TargetParts& Parts,
        const Prism::RequestId Correlation)
        -> std::expected<RouteValue, RouteFailure>;

    /**
     * @brief 尝试识别事件、管理集合或会话 trace 的 GET 路由。
     * @param Parts 同步借用的路径和参数。
     * @param Correlation 关联本次请求的标识。
     * @return 未匹配时为空；匹配时返回路由或对应的 HTTP 路由错误。
     */
    [[nodiscard]] auto MakeManagementGetRoute(const TargetParts& Parts, const Prism::RequestId Correlation)
        -> std::optional<std::expected<RouteValue, RouteFailure>>;
} // namespace Prism::Operations::RouteDispatch

namespace Prism::Operations::RouteDispatch
{
    /**
     * @brief 解析顶层指标、健康和实体集合的 GET 查询。
     * @param Parts 同步借用的目标；须有两段且首段为 Operations，所借文本在调用期间有效。
     * @param Correlation 关联本次请求的标识。
     * @return 成功返回查询路由；参数无效或缺少父身份返回 400，集合未匹配返回 404。
     */
    [[nodiscard]] auto MakeGetCollectionRoute(const TargetParts& Parts, const Prism::RequestId Correlation)
        -> std::expected<RouteValue, RouteFailure>;

} // namespace Prism::Operations::RouteDispatch
