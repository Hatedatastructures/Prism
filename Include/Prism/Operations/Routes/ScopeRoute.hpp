/** @file ScopeRoute.hpp @brief Streams/Tasks 完整父作用域 collection route。 */
#pragma once

#include <Prism/Operations/QueryPage.hpp>
#include <Prism/Operations/Routes/Target.hpp>

#include <cstdint>
#include <expected>
#include <optional>
#include <string_view>
#include <utility>

namespace Prism::Operations::ScopedCollectionRoutes
{
    namespace Route = Prism::Operations::RouteDispatch;
    namespace Operations = Prism::Operations;

    /** @brief 流查询使用的进程和会话身份。 */
    struct ProcessSessionScope final
    {
        /** @brief 父进程标识。 */
        Prism::ProcessId Process{};
        /** @brief 父会话标识。 */
        Prism::SessionId Session{};
    };

    /** @brief 任务查询使用的进程、worker 和会话身份。 */
    struct ProcessWorkerSessionScope final
    {
        /** @brief 父进程标识。 */
        Prism::ProcessId Process{};
        /** @brief 父 worker 标识。 */
        Prism::WorkerId Worker{};
        /** @brief 父会话标识。 */
        Prism::SessionId Session{};
    };

    /**
     * @brief 从查询参数读取必需的无符号整数。
     * @param Parts 同步借用的请求目标。
     * @param Name 同步借用的参数名称。
     * @param[out] Value 接收解析出的整数。
     * @return 参数存在且解析成功时为 true，否则为 false。
     */
    [[nodiscard]] auto ReadRequired(const Route::TargetParts& Parts, const std::string_view Name,
                                    std::uint64_t& Value)
        -> bool;

    /**
     * @brief 从路径读取进程和会话身份。
     * @param Parts 同步借用的请求目标；调用方须先确认路径至少有五段。
     * @return 两个身份均为有效非零整数时返回作用域，否则为空。
     */
    [[nodiscard]] auto ParseProcessSession(const Route::TargetParts& Parts)
        -> std::optional<ProcessSessionScope>;

    /**
     * @brief 从路径读取进程、worker 和会话身份。
     * @param Parts 同步借用的请求目标；调用方须先确认路径至少有七段。
     * @return 三个身份均为有效非零整数时返回作用域，否则为空。
     */
    [[nodiscard]] auto ParseProcessWorkerSession(const Route::TargetParts& Parts)
        -> std::optional<ProcessWorkerSessionScope>;

    /**
     * @brief 构造单流查询路由。
     * @param Parts 同步借用的请求目标；调用方须先确认路径至少有七段。
     * @param Correlation 关联请求标识。
     * @param Page 分页参数。
     * @return 成功返回查询路由，身份或参数无效时返回路由错误。
     */
    [[nodiscard]] auto MakeStreamQueryRoute(const Route::TargetParts& Parts,
                                            const Prism::RequestId Correlation,
                                            const Operations::PageRequest Page)
        -> std::expected<Route::RouteValue, Route::RouteFailure>;

    /**
     * @brief 构造流列表查询路由。
     * @param Parts 同步借用的请求目标；调用方须先确认路径至少有五段。
     * @param Correlation 关联请求标识。
     * @param Page 分页参数。
     * @return 成功返回查询路由，身份或参数无效时返回路由错误。
     */
    [[nodiscard]] auto MakeStreamListQueryRoute(const Route::TargetParts& Parts,
                                                const Prism::RequestId Correlation,
                                                const Operations::PageRequest Page)
        -> std::expected<Route::RouteValue, Route::RouteFailure>;

    /**
     * @brief 构造单任务查询路由。
     * @param Parts 同步借用的请求目标；调用方须先确认路径至少有九段。
     * @param Correlation 关联请求标识。
     * @param Page 分页参数。
     * @return 成功返回查询路由，身份或参数无效时返回路由错误。
     */
    [[nodiscard]] auto MakeTaskQueryRoute(const Route::TargetParts& Parts, const Prism::RequestId Correlation,
                                          const Operations::PageRequest Page)
        -> std::expected<Route::RouteValue, Route::RouteFailure>;

    /**
     * @brief 构造任务列表查询路由。
     * @param Parts 同步借用的请求目标；调用方须先确认路径至少有七段。
     * @param Correlation 关联请求标识。
     * @param Page 分页参数。
     * @return 成功返回查询路由，身份或参数无效时返回路由错误。
     */
    [[nodiscard]] auto MakeTaskListQueryRoute(const Route::TargetParts& Parts,
                                              const Prism::RequestId Correlation,
                                              const Operations::PageRequest Page)
        -> std::expected<Route::RouteValue, Route::RouteFailure>;
}
