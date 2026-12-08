/**
 * @file Snapshot.hpp
 * @brief Application 所有的 Operations 健康与资源快照查询。
 */

#pragma once

#include <Prism/Account/Account.hpp>
#include <Prism/Application/Admin/Models.hpp>
#include <Prism/Application/Startup/State.hpp>
#include <Prism/Contracts/Services/AdmissionAuth.hpp>
#include <Prism/Telemetry/Statistics/Analysis/Snapshots.hpp>
#include <Prism/Telemetry/Statistics/EventRing.hpp>
#include <Prism/Telemetry/Statistics/FlowDelta.hpp>
#include <Prism/Telemetry/Statistics/FlowHistogram.hpp>
#include <Prism/Telemetry/Statistics/SparseCounter.hpp>
#include <Prism/Telemetry/Statistics/Types.hpp>

#include <memory>
#include <variant>

namespace Prism::Application::OperationsStartup
{
    /**
     * @brief 为不支持的查询类型生成无效结果。
     * @param Correlation 请求关联标识。
     * @return 带原关联标识的无效查询结果。
     */
    [[nodiscard]] inline auto InvalidOperationsQuery(const Prism::RequestId Correlation)
        -> Prism::Operations::QueryRes
    {
        return Prism::Operations::QueryRes{Correlation, Prism::Operations::QueryStatus::Invalid,
            std::monostate{}, "query_invalid"};
    }

    /**
     * @brief 读取应用和监听入口的健康状态。
     * @param State 同步借用的运行时句柄，不能为空。
     * @param QueryValue 提供关联标识的查询。
     * @return 包含当前健康值的查询结果。
     */
    [[nodiscard]] auto MakeOperationsHealth(const std::shared_ptr<App::AppState>& State,
        const Prism::Operations::HealthQuery& QueryValue)
        -> Prism::Operations::QueryRes;

    /**
     * @brief 按请求条件分页读取 worker 值快照。
     * @param State 同步借用的运行时句柄，不能为空。
     * @param QueryValue 提供筛选条件、游标和关联标识的查询。
     * @return worker 分页结果；进程不存在时返回空页。
     */
    [[nodiscard]] auto MakeOperationsWorkers(const std::shared_ptr<App::AppState>& State,
        const Prism::Operations::WorkerQuery& QueryValue)
        -> Prism::Operations::QueryRes;

    /** @brief 一次账户查询固定运行状态、generation 与同一发布记录的 admission。 */
    struct OperationsAccountQuerySnapshot final
    {
        /** @brief 保活应用状态，供读取流量等账户运行数据。 */
        std::shared_ptr<App::AppState> State;
        /** @brief 同一发布记录中的运行代次快照。 */
        std::shared_ptr<const RunGenSnap> Generation;
        /** @brief 同一发布记录中的账户准入快照。 */
        Prism::Contract::AdmissionAuth::SnapshotPin Admission;
    };

    /**
     * @brief 从账户绑定和同一发布记录派生账户值。
     * @param Snapshot 同步借用的运行时、代次和准入快照，所需句柄须有效。
     * @param Binding 同步借用的账户绑定，不能为空且运行态与材料须有效。
     * @return 账户值快照，不按配置位置重新推断账户标识。
     */
    [[nodiscard]] auto MakeOperationsAccount(const OperationsAccountQuerySnapshot& Snapshot,
        const std::shared_ptr<const Prism::Account::AccountBinding>& Binding)
        -> Prism::Operations::AccountSnapshot;

    /**
     * @brief 从同一发布记录的代次和准入快照分页读取账户。
     * @param State 同步借用的运行时句柄；为空时返回不可用。
     * @param QueryValue 提供筛选条件、游标和关联标识的查询。
     * @return 账户分页结果；发布记录或所需账户状态不可用时返回不可用。
     */
    [[nodiscard]] auto MakeOperationsAccounts(const std::shared_ptr<App::AppState>& State,
        const Prism::Operations::AccountQuery& QueryValue)
        -> Prism::Operations::QueryRes;

    /**
     * @brief 从首个监听器的注册表分页读取会话值快照。
     * @param State 同步借用的运行时句柄，不能为空。
     * @param QueryValue 提供筛选条件、游标和关联标识的查询。
     * @return 会话分页结果；监听器或进程不存在时返回空页。
     */
    [[nodiscard]] auto MakeOperationsSessions(const std::shared_ptr<App::AppState>& State,
        const Prism::Operations::SessionQuery& QueryValue)
        -> Prism::Operations::QueryRes;

    /**
     * @brief 查询当前进程的活动代次值快照。
     * @param State 同步借用的运行时句柄，不能为空。
     * @param QueryValue 提供可选进程、代次和关联标识的查询。
     * @return 匹配时返回代次快照；进程或代次不可用、不匹配时返回不可用。
     */
    [[nodiscard]] auto MakeOperationsGeneration(const std::shared_ptr<App::AppState>& State,
        const Prism::Operations::GenerationQuery& QueryValue)
        -> Prism::Operations::QueryRes;

} // namespace Prism::Application::OperationsStartup
