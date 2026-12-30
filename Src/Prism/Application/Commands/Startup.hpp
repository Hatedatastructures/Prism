/**
 * @file Startup.hpp
 * @brief Prism operations HTTP 启动、查询、命令和信号入口。
 */

#pragma once

#include <Prism/Application/Admin/Controller.hpp>
#include <Prism/Application/Admin/Models.hpp>
#include <Prism/Application/Commands/Control/Drain.hpp>
#include <Prism/Application/Commands/Control/Reload.hpp>
#include <Prism/Application/Commands/Query/Admin.hpp>
#include <Prism/Application/Commands/Query/Config.hpp>
#include <Prism/Application/Commands/Query/Snapshot.hpp>
#include <Prism/Application/Commands/Task.hpp>
#include <Prism/Application/Commands/Telemetry/Metrics.hpp>
#include <Prism/Application/Commands/Telemetry/StreamQuery.hpp>
#include <Prism/Application/OperationsConfig.hpp>
#include <Prism/Application/Shutdown/Shutdown.hpp>
#include <Prism/Application/Startup/State.hpp>
#include <Prism/Application/Startup/Tasks/Errors.hpp>
#include <Prism/Contracts/Plane/StreamCatalog.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/signal_set.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <type_traits>
#include <utility>
#include <variant>

namespace Prism::Application::OperationsStartup
{
    namespace Net = boost::asio;

    /**
     * @brief 在 App::Start 冷路径同步启动独立管理控制器。
     * @param ControllerOwner 同步借用的管理控制器。
     * @return 启动成功时无值，绑定或启动失败时返回启动错误。
     */
    [[nodiscard]] inline auto StartOperations(Prism::Operations::Controller& ControllerOwner)
        -> std::expected<void, StartupError>
    {
        try
        {
            const auto Started = ControllerOwner.Start();
            if (!Started)
            {
                return std::unexpected(
                    Startup::MakeStartupError(StartupErrorCode::Bind, "Operations.Endpoint",
                        "operations listener bind/listen failed: " + Started.error().message()));
            }
        }
        catch (...)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Bind, "Operations.Endpoint",
                "operations listener startup threw: " +
                    Startup::DescribeException(std::current_exception())));
        }
        return {};
    }

    /**
     * @brief 按查询类型选择快照 owner，任务查询在所属 worker 完成。
     * @tparam ValueObject 查询值类型。
     * @param State 按值持有的运行时句柄，不能为空。
     * @param Value 按值接收的查询。
     * @return 等待所选查询结束，返回其值结果或失败状态。
     */
    template <typename ValueObject>
    [[nodiscard]] auto DispatchOperationsQuery(std::shared_ptr<App::AppState> State, ValueObject Value)
        -> Net::awaitable<Prism::Operations::QueryRes>
    {
        using ValueType = std::remove_cvref_t<decltype(Value)>;
        if constexpr (std::is_same_v<ValueType, Prism::Operations::HealthQuery>)
        {
            co_return MakeOperationsHealth(State, Value);
        }
        else if constexpr (std::is_same_v<ValueType, Prism::Operations::MetricsQuery>)
        {
            co_return Prism::Application::OperationsMetrics::Query(State, Value);
        }
        else if constexpr (std::is_same_v<ValueType, Prism::Operations::WorkerQuery>)
        {
            co_return MakeOperationsWorkers(State, Value);
        }
        else if constexpr (std::is_same_v<ValueType, Prism::Operations::AccountQuery>)
        {
            co_return MakeOperationsAccounts(State, Value);
        }
        else if constexpr (std::is_same_v<ValueType, Prism::Operations::SessionQuery>)
        {
            co_return MakeOperationsSessions(State, Value);
        }
        else if constexpr (std::is_same_v<ValueType, Prism::Operations::GenerationQuery>)
        {
            co_return MakeOperationsGeneration(State, Value);
        }
        else if constexpr (std::is_same_v<ValueType, Prism::Operations::ConfigurationQuery>)
        {
            co_return Prism::Application::OperationsConfiguration::MakeQuery(State, Value);
        }
        else if constexpr (std::is_same_v<ValueType, Prism::Operations::StreamQuery>)
        {
            co_return MakeOperationsStreamQuery(State, Value);
        }
        else if constexpr (std::is_same_v<ValueType, Prism::Operations::StreamListQuery>)
        {
            co_return MakeOperationsStreamListQuery(State, Value);
        }
        else if constexpr (std::is_same_v<ValueType, Prism::Operations::TaskQuery>)
        {
            co_return co_await Prism::Application::OperationsTask::Query(State, Value);
        }
        else if constexpr (std::is_same_v<ValueType, Prism::Operations::TaskListQuery>)
        {
            co_return co_await Prism::Application::OperationsTask::List(State, Value);
        }
        else if constexpr (std::is_same_v<ValueType, Prism::Operations::ManagementQuery>)
        {
            if (const auto* Read = std::get_if<Prism::Operations::HistoryRead>(&Value.Value))
            {
                co_return OperationsManagementQueries::MakeHistory(*State, *Read, Value.Correlation);
            }
            if (auto* Read = std::get_if<Prism::Operations::UsageRead>(&Value.Value))
            {
                co_return co_await OperationsManagementQueries::ReadUsage(State, std::move(*Read),
                    Value.Correlation);
            }
            if (const auto* Read = std::get_if<Prism::Operations::SearchRead>(&Value.Value))
            {
                co_return OperationsManagementQueries::Search(*State, *Read, Value.Correlation);
            }
            const auto HealthResult =
                MakeOperationsHealth(State, Prism::Operations::HealthQuery{Value.Correlation});
            const auto* Health = std::get_if<Prism::Operations::HealthSnapshot>(&HealthResult.Value);
            if (Health)
            {
                co_return OperationsManagementQueries::Dispatch(State, Value, *Health);
            }
            co_return Prism::Operations::QueryRes::Unavailable(Value.Correlation);
        }
        else
        {
            co_return InvalidOperationsQuery(Value.Correlation);
        }
    }

    /**
     * @brief 按命令类型选择重载、撤销、取消或排空 owner。
     * @tparam ValueObject 命令值类型。
     * @param State 按值持有的运行时句柄，不能为空。
     * @param Value 按值接收的命令。
     * @param Completion 按值接收的操作完成回执。
     * @return 等待命令提交结果；已受理操作的最终结果由回执交付。
     */
    template <typename ValueObject>
    [[nodiscard]] auto DispatchOperationsCommand(std::shared_ptr<App::AppState> State, ValueObject Value,
        Prism::Operations::OperationCompletion Completion)
        -> Net::awaitable<Prism::Operations::CommandResult>
    {
        using ValueType = std::remove_cvref_t<decltype(Value)>;
        if (State->Phase.load(std::memory_order_acquire) != RuntimePhase::Ready)
        {
            auto Rejected = Prism::Operations::CommandResult::Rejected(Value.Correlation);
            Rejected.Message = "application_not_ready";
            co_return Rejected;
        }
        if constexpr (!std::is_same_v<ValueType, Prism::Operations::ProcessDrainCommand>)
        {
            if (State->ShutdownScheduled.load(std::memory_order_acquire))
            {
                auto Rejected = Prism::Operations::CommandResult::Rejected(Value.Correlation);
                Rejected.Message = "shutdown_in_progress";
                co_return Rejected;
            }
        }
        auto Result = Prism::Operations::CommandResult::Completed(Value.Correlation);
        if constexpr (std::is_same_v<ValueType, Prism::Operations::ReloadCommand>)
        {
            co_return Prism::Application::OperationsReload::StartReload(State, Value, Completion);
        }
        else if constexpr (std::is_same_v<ValueType, Prism::Operations::AdjustCommand>)
        {
            co_return co_await OperationsManagementQueries::AdjustUsage(State, std::move(Value));
        }
        else if constexpr (std::is_same_v<ValueType, Prism::Operations::RevokeCommand>)
        {
            co_return Prism::Application::OperationsDrain::StartAccountRevoke(State, Value, Completion);
        }
        else if constexpr (std::is_same_v<ValueType, Prism::Operations::StreamResetCommand>)
        {
            co_return Prism::Application::OperationsDrain::StartStreamReset(State, Value, Completion);
        }
        else if constexpr (std::is_same_v<ValueType, Prism::Operations::CancelCommand>)
        {
            if (Value.Task)
            {
                co_return Prism::Application::OperationsTask::StartTaskCancel(State, Value, Completion);
            }
            co_return Prism::Application::OperationsDrain::StartSessionCancel(State, Value, Completion);
        }
        else if constexpr (std::is_same_v<ValueType, Prism::Operations::ProcessDrainCommand>)
        {
            co_return Prism::Application::OperationsDrain::StartProcessDrain(State, Value, Completion);
        }
        else if constexpr (std::is_same_v<ValueType, Prism::Operations::WorkerDrainCommand>)
        {
            co_return Prism::Application::OperationsDrain::StartWorkerDrain(State, Value, Completion);
        }
        else
        {
            Result.Status = Prism::Operations::CommandStatus::Invalid;
            Result.Message = "command_invalid";
        }
        co_return Result;
    }

    /**
     * @brief 在应用 control executor 消费拥有型查询值并产生值结果。
     * @param WeakState 按值持有的应用弱引用。
     * @param QueryValue 按值接收的拥有型查询。
     * @return 等待查询 owner 结束后返回值结果；运行时已退出时返回 Unavailable。
     */
    [[nodiscard]] inline auto OperationsQueryOnControl(std::weak_ptr<App::AppState> WeakState,
        Prism::Operations::Query QueryValue)
        -> Net::awaitable<Prism::Operations::QueryRes>
    {
        const auto Correlation = Prism::Operations::CorrelationOf(QueryValue);
        const auto State = WeakState.lock();
        if (!State)
        {
            co_return Prism::Operations::QueryRes::Unavailable(Correlation);
        }
        co_return co_await std::visit([&State](const auto& Value)
            { return DispatchOperationsQuery(State, Value); }, QueryValue.Value);
    }

    /**
     * @brief 在应用 control executor 校验并提交 typed 命令到真实 owner。
     * @param WeakState 按值持有的应用弱引用。
     * @param CommandValue 按值接收的拥有型命令。
     * @param Completion 按值接收的操作完成回执。
     * @return 等待命令提交结束；异步终态由 Completion 交付。
     */
    [[nodiscard]] inline auto OperationsCommandOnControl(std::weak_ptr<App::AppState> WeakState,
        Prism::Operations::Command CommandValue, Prism::Operations::OperationCompletion Completion)
        -> Net::awaitable<Prism::Operations::CommandResult>
    {
        const auto Correlation = Prism::Operations::CorrelationOf(CommandValue);
        const auto State = WeakState.lock();
        if (!State)
        {
            co_return Prism::Operations::CommandResult::Unavailable(Correlation);
        }
        co_return co_await std::visit([&State, &Completion](const auto& Value)
            { return DispatchOperationsCommand(State, Value, Completion); }, CommandValue.Value);
    }

    /**
     * @brief 冷路径只捕获 typed owner executor 与弱生命周期；不在管理线程读取运行态。
     * @param State 同步借用的运行时；不能为空。
     * @return 使用应用的弱引用与 control executor 构造的路由 handler。
     */
    [[nodiscard]] inline auto MakeOperationsHandlers(const std::shared_ptr<App::AppState>& State)
        -> Prism::Operations::RouterHandlers
    {
        const std::weak_ptr<App::AppState> WeakState = State;
        const auto ApplicationExecutor = State->Io.get_executor();
        auto QueryHandler =
            [WeakState, ApplicationExecutor](
                Prism::Operations::Query QueryValue) -> Net::awaitable<Prism::Operations::QueryRes>
        {
            return Net::co_spawn(ApplicationExecutor,
                OperationsQueryOnControl(WeakState, std::move(QueryValue)), Net::use_awaitable);
        };
        auto CommandHandler = [WeakState, ApplicationExecutor](Prism::Operations::Command CommandValue,
                                  Prism::Operations::OperationCompletion Completion)
            -> Net::awaitable<Prism::Operations::CommandResult>
        {
            return Net::co_spawn(ApplicationExecutor,
                OperationsCommandOnControl(WeakState, std::move(CommandValue), std::move(Completion)),
                Net::use_awaitable);
        };
        return Prism::Operations::RouterHandlers{std::move(QueryHandler), std::move(CommandHandler)};
    }

    /**
     * @brief 注册进程信号并在收到信号后安排停机。
     * @param State 同步借用的运行时句柄，不能为空。
     * @return 注册标志已设置或本次注册成功时无值，添加信号失败时返回启动错误。
     * @note 即使只完成部分注册，启动回滚或停机也会取消等待并清除本应用的注册。
     */
    [[nodiscard]] inline auto ArmSignals(const std::shared_ptr<App::AppState>& State)
        -> std::expected<void, StartupError>
    {
        if (State->SignalsArmed.exchange(true, std::memory_order_acq_rel))
        {
            return {};
        }

        boost::system::error_code Error;
        State->Signals.add(SIGINT, Error);
        if (Error)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Signal, {},
                "cannot register SIGINT: " + Error.message()));
        }
        State->Signals.add(SIGTERM, Error);
        if (Error)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Signal, {},
                "cannot register SIGTERM: " + Error.message()));
        }

        const std::weak_ptr<App::AppState> WeakState = State;
        State->Signals.async_wait(
            [WeakState](const boost::system::error_code& SignalError, const int)
            {
                if (!SignalError)
                {
                    if (const auto StateValue = WeakState.lock())
                    {
                        Shutdown::ScheduleShutdown(StateValue);
                    }
                }
            });
        return {};
    }

} // namespace Prism::Application::OperationsStartup
