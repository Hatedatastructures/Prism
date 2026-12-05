/**
 * @file Drain.hpp
 * @brief 管理面账户、会话和进程排空命令的异步装配 owner。
 */
#pragma once

#include <Prism/Application/Operations/Drain/Detail/AcctDrain.hpp>

#include <Prism/Application/Operations/Detail/CmdOwner.hpp>
#include <Prism/Application/Operations/Events/Detail/Producer.hpp>
#include <Prism/Application/Startup/Detail/AppState.hpp>
#include <Prism/Application/Shutdown/Detail/Shutdown.hpp>
#include <Prism/Application/Shutdown/Detail/BoundOp.hpp>
#include <Prism/Contract/Ingress/StreamCat.hpp>
#include <Prism/Operations/Models.hpp>
#include <Prism/Operations/Router.hpp>
#include <Prism/Runtime/Session/SessReg.hpp>
#include <Prism/Runtime/WorkGroup.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <chrono>
#include <exception>
#include <memory>
#include <utility>

namespace Prism::Application::OperationsDrain
{

    /** @brief 将命令执行中的异常转成故障。 */
    using Prism::Application::CommandOperationOwner::FailureFromException;
    /** @brief 已登记的范围命令请求。 */
    using Prism::Application::CommandOperationOwner::ScopedCommandRequest;
    /** @brief 提交范围命令及其完成回执。 */
    using Prism::Application::CommandOperationOwner::StartScopedCommand;

    /** @brief 一次 worker drain 固定的 typed identity 与绝对 deadline。 */
    struct WorkerDrainRequest final
    {
        /** @brief 要排空的 worker 标识。 */
        Prism::WorkerId Worker{};
        /** @brief worker 所属的配置代次。 */
        Prism::GenerationId Generation{};
        /** @brief 排空必须完成的绝对期限。 */
        ShutdownDeadline Deadline;
    };

    /** @brief 已接受进程排空的终态回执与目标身份。 */
    struct ProcessDrainOperation final
    {
        /** @brief 已接受进程排空命令的终态回执。 */
        Prism::Operations::OperationCompletion Completion;
        /** @brief 管理面命令的关联标识。 */
        Prism::RequestId Correlation{};
        /** @brief 终态结果携带的进程目标作用域。 */
        Prism::Operations::CommandTargetScope Target;
    };

    /**
     * @brief 保留顺序中首个失败；后续关闭阶段仍继续执行。
     * @param[in,out] Current 已记录的结果，成功时写入 Cause。
     * @param Cause 当前阶段的失败原因。
     */
    inline auto KeepFirstFailure(ShutdownOutcome& Current, const Prism::Fault::Failure Cause) noexcept
        -> void
    {
        if (Current)
        {
            Current = std::unexpected(Cause);
        }
    }

    /**
     * @brief 提交账户撤销及可选会话排空。
     * @param State 非空运行时句柄，调用期间保持有效。
     * @param Command 调用期间借用的账户撤销命令。
     * @param Completion 已登记操作的完成句柄，提交时按值保留。
     * @return 提交成功返回 Accepted；账户不可用、提交失败等情况返回相应结果。
     */
    [[nodiscard]] inline auto StartAccountRevoke(const std::shared_ptr<RuntimeState>& State,
                                                 const Prism::Operations::RevokeCommand& Command,
                                                 const Prism::Operations::OperationCompletion& Completion)
        -> Prism::Operations::CommandResult
    {
        const auto Generation = State->ActiveGenerationSnapshot();
        if (!Generation || !Generation->Accounts.Store)
        {
            return Prism::Operations::CommandResult::Unavailable(Command.Correlation);
        }
        const auto Binding = Generation->Accounts.Store->FindById(Command.Account);
        if (!Binding)
        {
            auto Rejected = Prism::Operations::CommandResult::Rejected(Command.Correlation);
            Rejected.Message = "account_unavailable";
            return Rejected;
        }
        const auto Deadline = std::chrono::steady_clock::now() + State->ShutdownTimeout;
        auto Result = StartScopedCommand(ScopedCommandRequest{
            State, Completion, Command.Correlation, Deadline,
            Prism::Operations::CommandTargetScope{
                Prism::Operations::AccountTargetScope{Generation->Id(), Command.Account}},
            RevokeAndDrainAccount(State, AccountRevokeRequest{Binding, Command, Deadline})});
        return Result;
    }

    /**
     * @brief 校验会话作用域并提交取消和排空。
     * @param State 非空运行时句柄，调用期间保持有效。
     * @param Command 调用期间借用的会话取消命令。
     * @param Completion 已登记操作的完成句柄，提交时按值保留。
     * @return 提交成功返回 Accepted；作用域不匹配、会话不可用或提交失败时返回相应结果。
     */
    [[nodiscard]] inline auto StartSessionCancel(const std::shared_ptr<RuntimeState>& State,
                                                 const Prism::Operations::CancelCommand& Command,
                                                 const Prism::Operations::OperationCompletion& Completion)
        -> Prism::Operations::CommandResult
    {
        if (!State->Process || State->Listeners.empty() || !Command.Session ||
            (Command.Process && Command.Process != State->Process->Id()))
        {
            auto Rejected = Prism::Operations::CommandResult::Rejected(Command.Correlation);
            Rejected.Message = "session_scope_mismatch";
            return Rejected;
        }
        Prism::Runtime::SessInfo Session;
        if (!State->Listeners.front()->Registry().Find(Command.Session.Value(), Session))
        {
            auto Rejected = Prism::Operations::CommandResult::Rejected(Command.Correlation);
            Rejected.Message = "session_unavailable";
            return Rejected;
        }
        if ((Command.Worker && Command.Worker != Session.Worker) ||
            (Command.Generation && Command.Generation != Session.Generation))
        {
            auto Rejected = Prism::Operations::CommandResult::Rejected(Command.Correlation);
            Rejected.Message = "session_scope_mismatch";
            return Rejected;
        }
        if (Command.Stream || Command.ParentTask || Command.Task)
        {
            auto Rejected = Prism::Operations::CommandResult::Rejected(Command.Correlation);
            Rejected.Message = "scoped_child_owner_unavailable";
            return Rejected;
        }
        const auto Deadline = std::chrono::steady_clock::now() + State->ShutdownTimeout;
        auto Result = StartScopedCommand(ScopedCommandRequest{
            State, Completion, Command.Correlation, Deadline,
            Prism::Operations::CommandTargetScope{Prism::Operations::SessionTargetScope{
                State->Process->Id(), Session.Generation, Session.Worker, Command.Session}},
            State->Listeners.front()->Registry().CancelAndDrain(Command.Session.Value())});
        return Result;
    }

    /**
     * @brief 校验完整父作用域并提交流重置及排空。
     * @param State 非空运行时句柄，调用期间保持有效。
     * @param Command 调用期间借用的流重置命令。
     * @param Completion 已登记操作的完成句柄，提交时按值保留。
     * @return 提交成功返回 Accepted；作用域无效、会话不可用或提交失败时返回相应结果。
     */
    [[nodiscard]] inline auto StartStreamReset(const std::shared_ptr<RuntimeState>& State,
                                               const Prism::Operations::StreamResetCommand& Command,
                                               const Prism::Operations::OperationCompletion& Completion)
        -> Prism::Operations::CommandResult
    {
        if (!State->Process || State->Listeners.empty() || !Command.Process ||
            Command.Process != State->Process->Id() || !Command.Session || !Command.Worker ||
            !Command.Generation || !Command.Stream || !Command.ParentTask || !Command.Task)
        {
            auto Rejected = Prism::Operations::CommandResult::Rejected(Command.Correlation);
            Rejected.Message = "bad_stream_scope";
            return Rejected;
        }
        Prism::Runtime::SessInfo Session;
        if (!State->Listeners.front()->Registry().Find(Command.Session.Value(), Session))
        {
            auto Rejected = Prism::Operations::CommandResult::Rejected(Command.Correlation);
            Rejected.Message = "session_unavailable";
            return Rejected;
        }
        if (Session.Worker != Command.Worker || Session.Generation != Command.Generation)
        {
            auto Rejected = Prism::Operations::CommandResult::Rejected(Command.Correlation);
            Rejected.Message = "session_scope_mismatch";
            return Rejected;
        }
        const Prism::Contract::Ingress::StreamResetRequest Request{
            .Identity = {Command.Session, Command.Worker, Command.Generation, Command.Stream},
            .Task = Command.Task,
            .ParentTask = Command.ParentTask};
        const auto Deadline = std::chrono::steady_clock::now() + State->ShutdownTimeout;
        auto Result = StartScopedCommand(
            ScopedCommandRequest{State, Completion, Command.Correlation, Deadline,
                                 Prism::Operations::CommandTargetScope{Prism::Operations::StreamTargetScope{
                                     Command.Process, Command.Generation, Command.Worker, Command.Session,
                                     Command.Stream, Command.ParentTask, Command.Task}},
                                 State->Listeners.front()->Registry().ResetStreamAndDrain(Request)});
        return Result;
    }

    /**
     * @brief 排空指定 worker，并核对其任务和会话状态。
     * @param State 按值保活的应用运行时。
     * @param Request 要排空的 worker、代次及等待期限。
     * @return 等待排空和状态核验结束；条件不满足或排空失败时返回故障。
     */
    [[nodiscard]] inline auto DrainWorkerOwner(std::shared_ptr<RuntimeState> State,
                                               WorkerDrainRequest Request)
        -> Net::awaitable<ShutdownOutcome>
    {
        if (!State || !State->Process)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        if (const auto* Worker = State->Process->Workers().Find(Request.Worker);
            !Worker || !State->GenerationPublisher->Contains(Request.Generation))
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        auto Drain = State->Process->Workers().DrainWorker(Request.Worker, Request.Generation);
        const auto Result = co_await Shutdown::ShutdownOperation::Await(
            Shutdown::ShutdownOperation::Request{State, Request.Deadline, std::move(Drain)});
        if (!Result.Completed || !Result.Outcome)
        {
            co_return std::unexpected(Shutdown::ShutdownOperation::FailureFromReceipt(Result));
        }
        if (!State->Listeners.empty())
        {
            const auto Sessions = State->Listeners.front()->Registry().Snapshot();
            for (const auto& [Id, Session] : *Sessions)
            {
                (void)Id;
                if (Session.Worker == Request.Worker)
                {
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                }
            }
        }
        auto* RetiredWorker = State->Process->Workers().Find(Request.Worker);
        if (!RetiredWorker)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        const auto Snapshot = RetiredWorker->Snapshot();
        if (Snapshot.Accepting || Snapshot.ActiveTasks != 0 || Snapshot.MailboxSize != 0)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        co_return ShutdownOutcome{};
    }

    /**
     * @brief 提交指定 worker 的排空命令。
     * @param State 运行时句柄；为空时拒绝请求。
     * @param Command 调用期间借用的命令；不支持强制排空。
     * @param Completion 已登记操作的完成句柄，提交时按值保留。
     * @return 提交成功返回 Accepted；范围无效、强制排空或提交失败时返回相应结果。
     */
    [[nodiscard]] inline auto StartWorkerDrain(const std::shared_ptr<RuntimeState>& State,
                                               const Prism::Operations::WorkerDrainCommand& Command,
                                               const Prism::Operations::OperationCompletion& Completion)
        -> Prism::Operations::CommandResult
    {
        if (Command.Force)
        {
            auto Rejected = Prism::Operations::CommandResult::Rejected(Command.Correlation);
            Rejected.Message = "force_worker_drain_unsupported";
            Rejected.Worker = Command.Worker;
            return Rejected;
        }
        if (!State || !State->Process || !Command.Worker)
        {
            auto Rejected = Prism::Operations::CommandResult::Rejected(Command.Correlation);
            Rejected.Message = "worker_scope_mismatch";
            Rejected.Worker = Command.Worker;
            return Rejected;
        }
        const auto Generation = State->Process->Workers().Generation();
        const auto* Worker = State->Process->Workers().Find(Command.Worker);
        if (!Worker || Worker->Generation() != Generation)
        {
            auto Rejected = Prism::Operations::CommandResult::Rejected(Command.Correlation);
            Rejected.Message = "worker_scope_mismatch";
            Rejected.Worker = Command.Worker;
            return Rejected;
        }
        const auto Deadline = std::chrono::steady_clock::now() + State->ShutdownTimeout;
        auto Result = StartScopedCommand(ScopedCommandRequest{
            State, Completion, Command.Correlation, Deadline,
            Prism::Operations::CommandTargetScope{
                Prism::Operations::WorkerTargetScope{State->Process->Id(), Generation, Command.Worker}},
            DrainWorkerOwner(State, WorkerDrainRequest{Command.Worker, Generation, Deadline})});
        return Result;
    }

    /**
     * @brief 执行 ProcessDrain 的真实阶段并发布唯一进程关闭结果。
     * @param State 持有应用阶段、管理 server 和关闭协调器的运行时。
     * @param Operation 已接受命令的终态回执、correlation 与目标作用域。
     * @return 等待先前命令和数据面，再尝试发布终态、等待 HTTP 回执并排空管理入口，最后尝试发布进程结果；
     *         阶段失败后仍继续后续清理，Operation 终态不包含其后的 HTTP 回执和管理入口结果。
     */
    [[nodiscard]] inline auto RunProcessDrain(std::shared_ptr<RuntimeState> State,
                                              ProcessDrainOperation Operation)
        -> Net::awaitable<void>
    {
        const auto EventIdentity = Prism::Application::OperationsEventProducer::MakeProcessDrainIdentity(
            State,
            Prism::Application::OperationsEventProducer::ProcessDrainIdentityInput{
                Operation.Completion.Id(), Operation.Correlation, Operation.Target});
        Prism::Application::OperationsEventProducer::AppendAccepted(State, EventIdentity);
        const ShutdownDeadline Deadline = std::chrono::steady_clock::now() + State->ShutdownTimeout;
        ShutdownOutcome FinalOutcome;
        try
        {
            const auto PriorOperations = co_await Operation.Completion.WaitForPriorOperationsAsync(Deadline);
            if (!PriorOperations)
            {
                KeepFirstFailure(FinalOutcome, PriorOperations.error());
            }
        }
        catch (...)
        {
            KeepFirstFailure(FinalOutcome, FailureFromException(std::current_exception()));
        }

        try
        {
            const auto DataPlane =
                co_await Prism::Application::Shutdown::DrainApplicationDataPlane(State, Deadline);
            if (!DataPlane)
            {
                KeepFirstFailure(FinalOutcome, DataPlane.error());
            }
        }
        catch (...)
        {
            KeepFirstFailure(FinalOutcome, FailureFromException(std::current_exception()));
        }

        Prism::Operations::CommandResult Terminal;
        if (FinalOutcome)
        {
            Terminal = Prism::Operations::CommandResult::Completed(Operation.Correlation);
        }
        else
        {
            Terminal =
                Prism::Operations::CommandResult::FromFailure(Operation.Correlation, FinalOutcome.error());
        }
        Prism::Operations::ApplyCommandTarget(Terminal, Operation.Target);

        std::expected<Prism::Operations::OperationPublicationReceipt, Prism::Fault::Failure>
            CompletionPublished{std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked})};
        const auto TerminalSucceeded = static_cast<bool>(FinalOutcome);
        bool TerminalPublished = false;
        try
        {
            CompletionPublished = co_await Operation.Completion.CompleteAsync(std::move(Terminal));
            TerminalPublished = static_cast<bool>(CompletionPublished);
        }
        catch (...)
        {
            KeepFirstFailure(FinalOutcome, FailureFromException(std::current_exception()));
        }
        if (!CompletionPublished)
        {
            KeepFirstFailure(FinalOutcome, CompletionPublished.error());
        }
        if (TerminalPublished)
        {
            Prism::Application::OperationsEventProducer::AppendTerminal(State, EventIdentity,
                                                                        TerminalSucceeded);
            if (CompletionPublished->WaiterSignalFailure.Failed())
            {
                KeepFirstFailure(FinalOutcome, CompletionPublished->WaiterSignalFailure);
                State->ObservationFailures.fetch_add(1U, std::memory_order_relaxed);
            }
        }

        Prism::Operations::ReplyDone::Outcome Delivery;
        try
        {
            Delivery = co_await Operation.Completion.WaitForResponseDeliveryAsync(Deadline);
        }
        catch (...)
        {
            Delivery = std::unexpected(FailureFromException(std::current_exception()));
        }
        if (!Delivery)
        {
            KeepFirstFailure(FinalOutcome, Delivery.error());
        }

        ShutdownOutcome Operations;
        try
        {
            Operations = co_await Prism::Application::Shutdown::DrainOperationsServer(State, Deadline);
        }
        catch (...)
        {
            Operations = std::unexpected(FailureFromException(std::current_exception()));
        }
        if (!Operations)
        {
            KeepFirstFailure(FinalOutcome, Operations.error());
        }

        const auto Published =
            co_await Prism::Application::Shutdown::PublishShutdownResult(State, std::move(FinalOutcome));
        if (!Published)
        {
            (void)State->RecordShutdownFailure(Published.error());
        }
        co_return;
    }

    /**
     * @brief 取得关闭门控并提交后台进程排空。
     * @param State 运行时句柄；提交后由后台协程保活。
     * @param Command 调用期间借用的命令；不支持强制排空。
     * @param Completion 已登记操作的完成句柄，提交时按值保留。
     * @return 提交成功返回 Accepted；门控已占用、命令无效或提交失败时返回相应结果。
     */
    [[nodiscard]] inline auto StartProcessDrain(const std::shared_ptr<RuntimeState>& State,
                                                const Prism::Operations::ProcessDrainCommand& Command,
                                                const Prism::Operations::OperationCompletion& Completion)
        -> Prism::Operations::CommandResult
    {
        if (!State || !State->Process)
        {
            return Prism::Operations::CommandResult::Unavailable(Command.Correlation);
        }
        if (Command.Force)
        {
            auto Result = Prism::Operations::CommandResult::Rejected(Command.Correlation);
            Result.Message = "force_drain_unsupported";
            return Result;
        }
        if (!Prism::Application::Shutdown::TryClaimShutdown(State))
        {
            auto Result = Prism::Operations::CommandResult::Rejected(Command.Correlation);
            Result.Message = "shutdown_already_scheduled";
            return Result;
        }
        const Prism::Operations::CommandTargetScope Target{
            Prism::Operations::ProcessTargetScope{State->Process->Id()}};

        try
        {
            Net::co_spawn(
                State->ShutdownCoordinator,
                RunProcessDrain(State, ProcessDrainOperation{Completion, Command.Correlation, Target}),
                [State](std::exception_ptr Exception) noexcept
                { Prism::Application::Shutdown::OnShutdownDriverComplete(State, std::move(Exception)); });
        }
        catch (...)
        {
            const auto Exception = std::current_exception();
            const auto Cause = FailureFromException(Exception);
            (void)State->RecordShutdownFailure(Cause);
            Prism::Application::Shutdown::OnShutdownDriverComplete(State, Exception);
            auto Result = Prism::Operations::CommandResult::FromFailure(Command.Correlation, Cause);
            Prism::Operations::ApplyCommandTarget(Result, Target);
            return Result;
        }
        auto Result = Prism::Operations::CommandResult::Accepted(Command.Correlation, Completion.Id());
        Prism::Operations::ApplyCommandTarget(Result, Target);
        return Result;
    }

} // namespace Prism::Application::OperationsDrain
