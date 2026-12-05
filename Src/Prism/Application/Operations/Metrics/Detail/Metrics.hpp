/** @file Metrics.hpp @brief Application 进程统计查询的内部接口。 */
#pragma once

#include <Prism/Application/Startup/Detail/AppState.hpp>
#include <Prism/Operations/Metrics.hpp>
#include <Prism/Operations/Models.hpp>

#include <cstdint>
#include <memory>
#include <optional>

namespace Prism::Application::OperationsMetrics
{

    /** @brief 保存受支持指标查询的采样周期。 */
    struct MetricsSupport final
    {
        /** @brief 已启动的统计刷新周期，单位为毫秒。 */
        std::uint64_t SampleIntervalMilliseconds{0};
    };

    /**
     * @brief 判断当前代次是否支持进程指标查询。
     * @param State 同步借用的应用状态句柄，可为空。
     * @param Snapshot 同步借用的代次快照句柄，可为空。
     * @return 指标可用时返回已启动的采样周期，否则返回空值。
     * @note 缺少进程、统计、代次或有效周期，以及关闭统计时均不可用。
     */
    [[nodiscard]] auto IsSupported(const std::shared_ptr<App::AppState>& State,
                                   const SharedRuntimeGenerationSnapshot& Snapshot)
        -> std::optional<MetricsSupport>;

    /**
     * @brief 读取当前进程和代次的指标值快照。
     * @param State 同步借用的应用状态句柄，可为空。
     * @param Request 同步借用的查询及关联标识。
     * @return 指标可用时返回快照，否则返回 Unavailable。
     */
    [[nodiscard]] auto Query(const std::shared_ptr<App::AppState>& State,
                             const Prism::Operations::MetricsQuery& Request)
        -> Prism::Operations::QueryRes;

} // namespace Prism::Application::OperationsMetrics
