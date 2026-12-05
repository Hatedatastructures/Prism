/** @file Query.hpp @brief 管理面 Mux stream 快照的精确身份查询。 */
#pragma once

#include <Prism/Application/Startup/Detail/AppState.hpp>
#include <Prism/Contract/Ingress/StreamCat.hpp>
#include <Prism/Operations/Models.hpp>

#include <memory>
#include <optional>
#include <utility>

namespace Prism::Application::OperationsStartup
{
    /**
     * @brief 将 stream catalog 能力缺失映射为 Unavailable。
     * @param Correlation 查询关联标识。
     * @return 携带能力缺失消息的不可用结果；HTTP 路由将其映射为 503。
     */
    [[nodiscard]] auto MakeStreamCatalogUnavailable(const Prism::RequestId Correlation)
        -> Prism::Operations::QueryRes;

    /**
     * @brief 将 catalog 描述转换为管理面 stream 快照。
     * @param State 同步借用的应用状态句柄及进程，均须非空。
     * @param Value 同步借用的 stream 描述。
     * @return 支持该协议时返回快照，否则返回空值。
     * @note 有统计服务时填入当前流量值。
     */
    [[nodiscard]] auto MakeStreamSnapshot(const std::shared_ptr<App::AppState>& State,
                                          const Prism::Contract::Ingress::StreamDescriptor& Value)
        -> std::optional<Prism::Operations::StreamSnapshot>;

    /**
     * @brief 按完整父身份查询 Mux stream catalog。
     * @param State 同步借用的应用状态句柄，可为空。
     * @param QueryValue 同步借用的完整身份和关联标识。
     * @return 成功返回单条快照；状态不可用、身份缺失、未找到或能力不可用时返回相应结果。
     * @note 已退休的流返回 NotFound。
     */
    [[nodiscard]] auto MakeOperationsStreamQuery(const std::shared_ptr<App::AppState>& State,
                                                 const Prism::Operations::StreamQuery& QueryValue)
        -> Prism::Operations::QueryRes;

    /**
     * @brief 按完整 session 父身份查询有界 stream 列表。
     * @param State 同步借用的应用状态句柄，可为空。
     * @param QueryValue 同步借用的父身份、分页参数及关联标识。
     * @return 成功返回分页快照；状态不可用、身份缺失、未找到或能力不可用时返回相应结果。
     */
    [[nodiscard]] auto MakeOperationsStreamListQuery(const std::shared_ptr<App::AppState>& State,
                                                     const Prism::Operations::StreamListQuery& QueryValue)
        -> Prism::Operations::QueryRes;
}
