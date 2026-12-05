/** @file ListRoute.hpp @brief Operations 顶层 GET 集合的 typed 路由解析。 */
#pragma once

#include <Prism/Operations/Routes/Target.hpp>

#include <expected>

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
