/**
 * @file Task.hpp
 * @brief worker task 的按值观察、精确查询与真实取消回执 owner。
 */
#pragma once

#include <Prism/Application/Operations/Detail/CmdOwner.hpp>
#include <Prism/Application/Startup/Detail/AppState.hpp>
#include <Prism/Operations/Models.hpp>
#include <Prism/Runtime/Process.hpp>
#include <Prism/Runtime/Session/SessReg.hpp>
#include <Prism/Runtime/Worker.hpp>
#include <Prism/Runtime/WorkGroup.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <chrono>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>
#include <variant>

namespace Prism::Application::OperationsTask
{

    /** @brief Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;
    /** @brief 应用运行状态的共享 owner 类型。 */
    using RuntimeState = Prism::Application::App::AppState;
    /** @brief task 的完整 generation 身份类型。 */
    using TaskIdentity = Prism::Lifecycle::TaskIdentity;
    /** @brief 持有单个 task 状态的共享句柄。 */
    using TaskHandle = Prism::Lifecycle::TaskHandle;
    /** @brief 单 task 查询返回句柄或 failure 的期望值。 */
    using TaskLookupResult = std::expected<std::optional<TaskHandle>, Prism::Fault::Failure>;
    /** @brief task 注册表分页查询返回页或 failure 的期望值。 */
    using TaskListLookupResult = std::expected<Prism::Lifecycle::TaskRegistryListPage, Prism::Fault::Failure>;
    /** @brief task 停机操作的 typed 结果。 */
    using ShutdownOutcome = Prism::Application::Shutdown::ShutdownOutcome;
    /** @brief 应用停机使用的绝对期限。 */
    using ShutdownDeadline = Prism::Application::Shutdown::ShutdownDeadline;

    /** @brief 标识任务所属进程及完整任务身份。 */
    struct TaskOwnerScope final
    {
        /** @brief task 所属的应用进程。 */
        Prism::ProcessId Process{};
        /** @brief task 的完整 generation 身份。 */
        TaskIdentity Identity{};
    };

    /** @brief 标识进程、代次、worker 和会话范围。 */
    struct TaskSessionScope final
    {
        /** @brief 会话所属的应用进程。 */
        Prism::ProcessId Process{};
        /** @brief 会话所属的运行 generation。 */
        Prism::GenerationId Generation{};
        /** @brief 会话所属的 worker。 */
        Prism::WorkerId Worker{};
        /** @brief 被查询的会话身份。 */
        Prism::SessionId Session{};
    };

    /** @brief 同一 worker task page 的完整父身份、游标和绝对截止时间。 */
    struct TaskListDeadlineRequest final
    {
        /** @brief 分页查询的完整会话范围。 */
        TaskSessionScope Scope{};
        /** @brief 分页大小和游标。 */
        Prism::Operations::PageRequest Page{};
        /** @brief 查询使用的绝对截止时间。 */
        ShutdownDeadline Deadline{};
    };

    /**
     * @brief 从任务查询复制完整 owner 身份。
     * @param QueryValue 借用的任务查询。
     * @return 包含进程和完整 task generation 身份的 owner 范围。
     */
    [[nodiscard]] inline auto TaskScopeFromQuery(const Prism::Operations::TaskQuery& QueryValue) noexcept
        -> TaskOwnerScope
    {
        return {QueryValue.Process,
                {QueryValue.Id, QueryValue.Session, QueryValue.Stream, QueryValue.Worker,
                 QueryValue.Generation, QueryValue.ParentTask}};
    }

    /**
     * @brief 从取消命令复制完整 owner 身份。
     * @param Command 借用的任务取消命令。
     * @return 包含进程和完整 task generation 身份的 owner 范围。
     */
    [[nodiscard]] inline auto TaskScopeFromCommand(const Prism::Operations::CancelCommand& Command) noexcept
        -> TaskOwnerScope
    {
        return {Command.Process,
                {Command.Task, Command.Session, Command.Stream, Command.Worker, Command.Generation,
                 Command.ParentTask}};
    }

    /**
     * @brief 验证当前进程、父会话和 task 所属 worker。
     * @param State 借用的应用运行状态。
     * @param Scope 借用的完整 task owner 范围。
     * @return 身份、会话、worker 和 generation 均有效时返回 worker；否则返回空指针。
     */
    [[nodiscard]] inline auto ResolveWorker(const std::shared_ptr<RuntimeState>& State,
                                            const TaskOwnerScope& Scope) noexcept
        -> Prism::Runtime::Worker*
    {
        const auto& Identity = Scope.Identity;
        if (!State || !State->Process || State->Listeners.empty() || Scope.Process != State->Process->Id() ||
            !Identity.TaskId || !Identity.Generation || !Identity.WorkerId || !Identity.SessionId)
        {
            return nullptr;
        }
        Prism::Runtime::SessInfo Parent;
        if (!State->Listeners.front()->Registry().Find(Identity.SessionId.Value(), Parent) ||
            Parent.Worker != Identity.WorkerId || Parent.Generation != Identity.Generation)
        {
            return nullptr;
        }
        auto* Worker = State->Process->Workers().Find(Identity.WorkerId);
        if (!Worker || !State->GenerationPublisher ||
            !State->GenerationPublisher->Contains(Identity.Generation))
        {
            return nullptr;
        }
        return Worker;
    }

    /**
     * @brief 验证已登记父会话和会话所属 worker。
     * @param State 借用的应用运行状态。
     * @param Scope 借用的完整会话范围。
     * @return 会话和 worker generation 均有效时返回 worker；否则返回空指针。
     */
    [[nodiscard]] inline auto ResolveSessionWorker(const std::shared_ptr<RuntimeState>& State,
                                                   const TaskSessionScope& Scope) noexcept
        -> Prism::Runtime::Worker*
    {
        if (!State || !State->Process || State->Listeners.empty() || Scope.Process != State->Process->Id() ||
            !Scope.Generation || !Scope.Worker || !Scope.Session)
        {
            return nullptr;
        }
        Prism::Runtime::SessInfo Parent;
        if (!State->Listeners.front()->Registry().Find(Scope.Session.Value(), Parent) ||
            Parent.Worker != Scope.Worker || Parent.Generation != Scope.Generation)
        {
            return nullptr;
        }
        auto* Worker = State->Process->Workers().Find(Scope.Worker);
        if (!Worker || Worker->Generation() != Scope.Generation)
        {
            return nullptr;
        }
        return Worker;
    }

    /**
     * @brief 在真实 worker root registry 中查询完整 task 身份。
     * @param State 由协程按值保活的应用运行状态。
     * @param Scope 按值接收的完整 task owner 范围。
     * @return 等待查询结束并返回可选 task handle 或 failure。
     */
    [[nodiscard]] inline auto FindTaskOnWorker(std::shared_ptr<RuntimeState> State, TaskOwnerScope Scope)
        -> Net::awaitable<TaskLookupResult>
    {
        auto* Worker = ResolveWorker(State, Scope);
        if (!Worker)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        try
        {
            co_return co_await Worker->TaskRegistry().FindTask(Scope.Identity);
        }
        catch (...)
        {
            co_return std::unexpected(
                Prism::Application::CommandOperationOwner::FailureFromException(std::current_exception()));
        }
    }

    /**
     * @brief 在调用方控制执行器等待绝对查询期限。
     * @param Deadline 要等待的绝对期限。
     * @return 到期时返回成功；timer 错误返回对应 failure。
     */
    [[nodiscard]] inline auto WaitForTaskQueryDeadline(const ShutdownDeadline Deadline)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const auto Executor = co_await Net::this_coro::executor;
        Net::steady_timer Timer(Executor);
        Timer.expires_at(Deadline);
        boost::system::error_code Error;
        co_await Timer.async_wait(Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    /**
     * @brief 让单 task 查询与同一绝对期限竞争。
     * @param State 按值移入查询协程的应用运行状态。
     * @param Scope 按值接收的完整 task owner 范围。
     * @param Deadline 停止接受查询结果的绝对期限。
     * @return 期限内返回查询结果；到期返回 Timeout，timer 错误保留原 cause。
     * @details 达到期限的迟到结果不返回。
     */
    [[nodiscard]] inline auto FindTaskBeforeDeadline(std::shared_ptr<RuntimeState> State,
                                                     TaskOwnerScope Scope, const ShutdownDeadline Deadline)
        -> Net::awaitable<TaskLookupResult>
    {
        using Net::experimental::awaitable_operators::operator||;
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        auto Winner =
            co_await (FindTaskOnWorker(std::move(State), Scope) || WaitForTaskQueryDeadline(Deadline));
        if (auto* Lookup = std::get_if<TaskLookupResult>(&Winner))
        {
            if (std::chrono::steady_clock::now() >= Deadline)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Timeout,
                                                                std::make_error_code(std::errc::timed_out)});
            }
            co_return std::move(*Lookup);
        }
        const auto& Timer = std::get<std::expected<void, Prism::Fault::Failure>>(Winner);
        if (!Timer)
        {
            co_return std::unexpected(Timer.error());
        }
        co_return std::unexpected(
            Prism::Fault::Failure{Prism::Fault::Code::Timeout, std::make_error_code(std::errc::timed_out)});
    }

    /**
     * @brief 在会话所属 worker 的任务注册表中分页查询。
     * @param State 借用的运行时句柄，须保持有效至协程完成。
     * @param Scope 借用的完整会话身份，须保持有效至协程完成。
     * @param Page 借用的分页请求，须保持有效至协程完成。
     * @return 等待查询结束；成功返回分页值，身份不匹配时返回错误。
     * @note 底层查询异常向调用方传播。
     */
    [[nodiscard]] inline auto FindTasksOnWorker(const std::shared_ptr<RuntimeState>& State,
                                                const TaskSessionScope& Scope,
                                                const Prism::Operations::PageRequest& Page)
        -> Net::awaitable<TaskListLookupResult>
    {
        auto* Worker = ResolveSessionWorker(State, Scope);
        if (!Worker)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        co_return co_await Worker->TaskRegistry().ListTasks(Prism::Lifecycle::TaskRegistryListRequest{
            Scope.Session, Scope.Worker, Scope.Generation, Page.Cursor, Page.BoundedLimit()});
    }

    /**
     * @brief 让 task page 查询与同一绝对期限竞争。
     * @param State 按值移入查询协程的应用运行状态。
     * @param Request 按值接收的会话范围、分页和期限。
     * @return 期限内返回分页结果；到期返回 Timeout，timer 错误保留原 cause。
     * @details 达到期限的迟到结果不返回。
     */
    [[nodiscard]] inline auto FindTasksBeforeDeadline(std::shared_ptr<RuntimeState> State,
                                                      TaskListDeadlineRequest Request)
        -> Net::awaitable<TaskListLookupResult>
    {
        using Net::experimental::awaitable_operators::operator||;
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        auto Winner = co_await (FindTasksOnWorker(State, Request.Scope, Request.Page) ||
                                WaitForTaskQueryDeadline(Request.Deadline));
        if (auto* Lookup = std::get_if<TaskListLookupResult>(&Winner))
        {
            if (std::chrono::steady_clock::now() >= Request.Deadline)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Timeout,
                                                                std::make_error_code(std::errc::timed_out)});
            }
            co_return std::move(*Lookup);
        }
        const auto& Timer = std::get<std::expected<void, Prism::Fault::Failure>>(Winner);
        if (!Timer)
            co_return std::unexpected(Timer.error());
        co_return std::unexpected(
            Prism::Fault::Failure{Prism::Fault::Code::Timeout, std::make_error_code(std::errc::timed_out)});
    }

    /**
     * @brief 将稳定任务观察转换为公共值快照。
     * @param Process 快照所属的应用进程。
     * @param Observation 借用的稳定任务观察值。
     * @return 仅含公共身份、状态和失败的值快照。
     */
    [[nodiscard]] inline auto MakeTaskSnapshot(const Prism::ProcessId Process,
                                               const Prism::Lifecycle::TaskObservation& Observation) noexcept
        -> Prism::Operations::TaskSnapshot
    {
        Prism::Operations::TaskSnapshot Snapshot;
        Snapshot.Id = Observation.Identity.TaskId;
        Snapshot.Process = Process;
        Snapshot.Worker = Observation.Identity.WorkerId;
        Snapshot.Session = Observation.Identity.SessionId;
        Snapshot.Stream = Observation.Identity.StreamId;
        Snapshot.Generation = Observation.Identity.Generation;
        Snapshot.ParentTask = Observation.Identity.ParentTaskId;
        Snapshot.StartedAt = Observation.StartedAt;
        Snapshot.CompletedAt = Observation.CompletedAt;
        Snapshot.CancelRequested = Observation.CancelRequested;
        Snapshot.Cancellable = Observation.Cancellable;
        Snapshot.DrainBlocked = Observation.DrainBlocked;
        Snapshot.Failure = Observation.Result.Failure;
        Snapshot.DrainFailure = Observation.DrainFailure;
        switch (Observation.Result.Outcome)
        {
        case Prism::Lifecycle::TaskOutcome::Pending:
            if (Observation.Started)
            {
                Snapshot.Status = Prism::Operations::TaskStatus::Running;
            }
            else
            {
                Snapshot.Status = Prism::Operations::TaskStatus::Pending;
            }
            break;
        case Prism::Lifecycle::TaskOutcome::Succeeded:
            Snapshot.Status = Prism::Operations::TaskStatus::Succeeded;
            break;
        case Prism::Lifecycle::TaskOutcome::Cancelled:
            Snapshot.Status = Prism::Operations::TaskStatus::Canceled;
            break;
        case Prism::Lifecycle::TaskOutcome::Failed:
            Snapshot.Status = Prism::Operations::TaskStatus::Failed;
            break;
        case Prism::Lifecycle::TaskOutcome::Quarantined:
            Snapshot.Status = Prism::Operations::TaskStatus::Quarantined;
            break;
        }
        return Snapshot;
    }

    /**
     * @brief 精确查询所属 worker registry 中的活动任务。
     * @param State 按值移入查询的运行时 owner。
     * @param QueryValue 按值接收的完整 task 查询。
     * @return 等待查询结束并返回任务分页结果或带消息的失败结果。
     */
    [[nodiscard]] inline auto Query(std::shared_ptr<RuntimeState> State,
                                    Prism::Operations::TaskQuery QueryValue)
        -> Net::awaitable<Prism::Operations::QueryRes>
    {
        const auto Scope = TaskScopeFromQuery(QueryValue);
        if (!ResolveWorker(State, Scope))
        {
            auto Result = Prism::Operations::QueryRes::Failed(
                QueryValue.Correlation, Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            Result.Message = "task_scope_mismatch";
            co_return Result;
        }
        const auto Deadline = std::chrono::steady_clock::now() + State->ShutdownTimeout;
        auto Found = co_await FindTaskBeforeDeadline(State, Scope, Deadline);
        if (!Found)
        {
            auto Result = Prism::Operations::QueryRes::Failed(QueryValue.Correlation, Found.error());
            if (Found.error().Code == Prism::Fault::Code::Timeout)
            {
                Result.Message = "task_query_timeout";
            }
            else
            {
                Result.Message = "task_owner_lookup_failed";
            }
            co_return Result;
        }
        Prism::Operations::Page<Prism::Operations::TaskSnapshot> Page;
        if (Found->has_value() && QueryValue.Id.Value() > QueryValue.Page.Cursor)
        {
            if (QueryValue.Page.BoundedLimit() == 0U)
            {
                Page.HasMore = true;
                Page.NextCursor = QueryValue.Page.Cursor;
            }
            else
            {
                Page.Items.push_back(MakeTaskSnapshot(State->Process->Id(), Found->value().Observation()));
                Page.NextCursor = QueryValue.Id.Value();
            }
        }
        else
        {
            Page.NextCursor = QueryValue.Page.Cursor;
        }
        co_return Prism::Operations::QueryRes::Tasks(QueryValue.Correlation, std::move(Page));
    }

    /**
     * @brief 按完整会话身份分页列出活动任务。
     * @param State 按值移入查询的运行时 owner。
     * @param QueryValue 按值接收的会话分页查询。
     * @return 等待查询结束并返回任务分页结果或带消息的失败结果。
     */
    [[nodiscard]] inline auto List(std::shared_ptr<RuntimeState> State,
                                   Prism::Operations::TaskListQuery QueryValue)
        -> Net::awaitable<Prism::Operations::QueryRes>
    {
        const TaskSessionScope Scope{QueryValue.Process, QueryValue.Generation, QueryValue.Worker,
                                     QueryValue.Session};
        if (!ResolveSessionWorker(State, Scope))
        {
            auto Result = Prism::Operations::QueryRes::Failed(
                QueryValue.Correlation, Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            Result.Message = "task_scope_mismatch";
            co_return Result;
        }
        const auto Deadline = std::chrono::steady_clock::now() + State->ShutdownTimeout;
        auto Found = co_await FindTasksBeforeDeadline(
            State, TaskListDeadlineRequest{Scope, QueryValue.Page, Deadline});
        if (!Found)
        {
            auto Result = Prism::Operations::QueryRes::Failed(QueryValue.Correlation, Found.error());
            if (Found.error().Code == Prism::Fault::Code::Timeout)
            {
                Result.Message = "task_query_timeout";
            }
            else
            {
                Result.Message = "task_owner_lookup_failed";
            }
            co_return Result;
        }
        Prism::Operations::Page<Prism::Operations::TaskSnapshot> Page;
        Page.NextCursor = Found->NextCursor;
        Page.HasMore = Found->HasMore;
        Page.Items.reserve(Found->Items.size());
        for (const auto& Observation : Found->Items)
        {
            Page.Items.push_back(MakeTaskSnapshot(State->Process->Id(), Observation));
        }
        co_return Prism::Operations::QueryRes::Tasks(QueryValue.Correlation, std::move(Page));
    }

    /** @brief 持有取消任务所需的运行状态和任务身份。 */
    struct TaskCancellationRequest final
    {
        /** @brief 取消和等待退休期间保活的运行时 owner。 */
        std::shared_ptr<RuntimeState> State;
        /** @brief 要精确取消的完整 task owner 范围。 */
        TaskOwnerScope Scope{};
    };

    /**
     * @brief 取消精确任务并等待其真实退栈。
     * @param Request 按值接收的运行时 owner 和完整 task 范围。
     * @return 成功或已取消时返回成功；隔离、阻塞、失败和回执错误保留首个 cause。
     * @details 返回成功表示等待完成，不保证流资源关闭。
     */
    [[nodiscard]] inline auto CancelAndWaitForRetirement(TaskCancellationRequest Request)
        -> Net::awaitable<ShutdownOutcome>
    {
        auto* Worker = ResolveWorker(Request.State, Request.Scope);
        if (!Worker)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        auto Found = co_await Worker->TaskRegistry().FindTask(Request.Scope.Identity);
        if (!Found)
        {
            co_return std::unexpected(Found.error());
        }
        if (!Found->has_value())
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        auto Target = std::move(Found->value());
        if (!Target.Observation().Cancellable)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
        }
        (void)Target.RequestCancel();
        const auto Retired = co_await Target.WaitForRetirementAsync();
        if (!Retired)
        {
            co_return std::unexpected(Retired.error());
        }
        const auto Observation = Target.Observation();
        if (Observation.DrainBlocked ||
            Observation.Result.Outcome == Prism::Lifecycle::TaskOutcome::Quarantined)
        {
            co_return std::unexpected(
                [&]() -> Prism::Fault::Failure
                {
                    if (Observation.DrainFailure.Failed())
                    {
                        return Observation.DrainFailure;
                    }
                    return Prism::Fault::Failure{Prism::Fault::Code::Blocked};
                }());
        }
        if (Observation.Result.Outcome == Prism::Lifecycle::TaskOutcome::Pending)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        if (Observation.Result.Outcome == Prism::Lifecycle::TaskOutcome::Failed)
        {
            co_return std::unexpected(Observation.Result.Failure);
        }
        co_return ShutdownOutcome{};
    }

    /**
     * @brief 校验精确 task scope 并提交异步取消操作。
     * @param State 按值移入 scoped 命令的运行时 owner。
     * @param Command 按值接收的任务取消命令。
     * @param Completion 接收终态并通知等待者的完成端。
     * @return 提交成功返回 Accepted；scope 不匹配返回 Rejected，提交失败保留 cause。
     * @details Accepted 不代表 task 已取消或退栈。
     */
    [[nodiscard]] inline auto StartTaskCancel(std::shared_ptr<RuntimeState> State,
                                              Prism::Operations::CancelCommand Command,
                                              Prism::Operations::OperationCompletion Completion)
        -> Prism::Operations::CommandResult
    {
        const auto Scope = TaskScopeFromCommand(Command);
        auto* Worker = ResolveWorker(State, Scope);
        if (!Worker)
        {
            auto Rejected = Prism::Operations::CommandResult::Rejected(Command.Correlation);
            Rejected.Message = "task_scope_mismatch";
            return Rejected;
        }
        const ShutdownDeadline Deadline = std::chrono::steady_clock::now() + State->ShutdownTimeout;
        auto Result = Prism::Application::CommandOperationOwner::StartScopedCommand(
            Prism::Application::CommandOperationOwner::ScopedCommandRequest{
                State, Completion, Command.Correlation, Deadline,
                Prism::Operations::CommandTargetScope{Prism::Operations::TaskTargetScope{
                    Scope.Process, Scope.Identity.Generation, Scope.Identity.WorkerId,
                    Scope.Identity.SessionId, Scope.Identity.StreamId, Scope.Identity.ParentTaskId,
                    Scope.Identity.TaskId}},
                CancelAndWaitForRetirement(TaskCancellationRequest{State, Scope})});
        return Result;
    }

} // namespace Prism::Application::OperationsTask
