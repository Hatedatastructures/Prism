/**
 * @file StopRun.hpp
 * @brief 应用停机、回滚和最终资源释放。
 */
#pragma once

#include <Prism/Application/Shutdown/Coordinator/Controller.hpp>
#include <Prism/Application/Shutdown/Coordinator/RunResource.hpp>
#include <Prism/Application/Shutdown/Drain/Admin.hpp>
#include <Prism/Application/Shutdown/Drain/BoundOperation.hpp>
#include <Prism/Application/Shutdown/Drain/GenerationRetirement.hpp>
#include <Prism/Application/Shutdown/Drain/Stage.hpp>
#include <Prism/Application/Shutdown/Failure.hpp>
#include <Prism/Application/Shutdown/Types.hpp>
#include <Prism/Application/Startup/Plan/WorkerFail.hpp>
#include <Prism/Application/Startup/State.hpp>
#include <Prism/Application/Startup/Tasks/Errors.hpp>
#include <Prism/Application/Storage/Lifecycle.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Runtime/WorkGroup.hpp>

#include <boost/asio/bind_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>

namespace Prism::Application::Shutdown
{
    namespace Net = boost::asio;

    /**
     * @brief 控制事件循环退出后补做信号清理，等待线程退出并释放进程资源。
     * @param State 已完成异步停机的应用状态。
     * @details 只能由应用控制线程调用。
     */
    inline auto FinalizeRuntimeResources(const std::shared_ptr<App::AppState>& State) noexcept
        -> void
    {
        try
        {
            if (State->ResourcesFinalized.load(std::memory_order_acquire))
                return;
            // 致命错误可能先停掉事件循环，使关闭协程没有机会注销进程信号。
            if (const auto Signals = Detail::DisarmSignals(*State); !Signals)
            {
                (void)State->RecordShutdownFailure(Signals.error());
                State->FinalizeFailedShutdown();
                return;
            }
            const auto OperationsDrained =
                State->OperationsShutdown.load(std::memory_order_acquire) == ShutdownStage::Completed;
            if (State->ManagementController && OperationsDrained)
            {
                const auto ManagementJoined = Detail::JoinManagementController(State);
                if (!ManagementJoined)
                {
                    MarkShutdownDrainFailed(State, ManagementJoined.error());
                    State->FinalizeFailedShutdown();
                    return;
                }
            }
            const auto WorkerDrainMissing = State->Process && State->WorkersStarted &&
                !State->WorkerShutdownSucceeded.load(std::memory_order_acquire);
            const auto OperationsDrainMissing = State->ManagementController && !OperationsDrained;
            const auto DataPlaneDrained =
                State->DataPlaneShutdown.load(std::memory_order_acquire) == ShutdownStage::Completed;
            if (!DataPlaneDrained || WorkerDrainMissing || OperationsDrainMissing ||
                State->ClosingResources->IsSealed() ||
                State->ClosingResources->HasPendingExcept(State->FailedOwner.get()))
            {
                MarkShutdownDrainFailed(State);
                State->FinalizeFailedShutdown();
                return;
            }
            State->ManagementController.reset();
            if (State->Process)
            {
                State->StopWorkers();
            }
            if (State->Diagnose)
            {
                State->Diagnose->BeginShutdown();
            }
            State->Services.reset();
            State->Traffic.reset();
            State->DnsResolver.reset();
            State->Generation.reset();
            State->Accounts = {};
            StorageLifecycle::Join(State);
            State->StorageOwner.reset();
            if (State->Diagnose)
            {
                const auto Receipt = State->Diagnose->FinalizeShutdown();
                if (Receipt.Status == Prism::Diagnose::SubmissionStatus::Failed)
                {
                    State->ObservationFailures.fetch_add(1, std::memory_order_relaxed);
                }
            }
            State->Diagnose.reset();
            State->WorkerContexts.clear();
            State->RootContext = Prism::Diagnose::LogContext::Empty();
            State->ClosingResources->Collect();
            if (State->ClosingResources->IsSealed() ||
                State->ClosingResources->HasPendingExcept(State->FailedOwner.get()))
            {
                MarkShutdownDrainFailed(State);
                State->FinalizeFailedShutdown();
                return;
            }
            State->Process.reset();
            State->ClosingResources->Collect();
            if (State->ClosingResources->IsSealed() ||
                State->ClosingResources->HasPendingExcept(State->FailedOwner.get()))
            {
                MarkShutdownDrainFailed(State);
                State->FinalizeFailedShutdown();
                return;
            }
            State->ResourcesFinalized.store(true, std::memory_order_release);
            if (State->FailedOwnerRetained.load(std::memory_order_acquire))
            {
                State->FinalizeFailedShutdown();
                State->ClosingResources->Collect();
            }
        }
        catch (...)
        {
            MarkShutdownDrainFailed(State, ShutdownOperation::FailureFromException(std::current_exception()));
            State->FinalizeFailedShutdown();
        }
    }

    /**
     * @brief 在原关闭期限内重试未完成的数据面；历史失败与物理回执分开保存。
     * @param State 借用至等待结束的运行时；不能为空。
     * @param Deadline 原始关闭流程的绝对期限。
     * @param Last 最近一次数据面排空结果。
     * @return 等待期限内最后一次重试结束，返回物理数据面结果。
     */
    [[nodiscard]] inline auto RetryDataPlaneWithinDeadline(const std::shared_ptr<App::AppState>& State,
        const ShutdownDeadline Deadline, ShutdownOutcome Last)
        -> Net::awaitable<ShutdownOutcome>
    {
        auto Executor = co_await Net::this_coro::executor;
        Net::steady_timer RetryTimer(Executor);
        while (State->DataPlaneShutdown.load(std::memory_order_acquire) != ShutdownStage::Completed)
        {
            if (State->WorkerFatal.load(std::memory_order_acquire) ||
                State->ControlContext->Fatal->HasFailure() || State->ClosingResources->IsSealed())
                break;
            const auto Now = std::chrono::steady_clock::now();
            if (Now >= Deadline)
                break;
            RetryTimer.expires_at((std::min)(Deadline, Now + std::chrono::milliseconds{10}));
            boost::system::error_code Error;
            co_await RetryTimer.async_wait(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                const auto Cause = MarkShutdownDrainFailed(State,
                    Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                co_return std::unexpected(Cause);
            }
            if (std::chrono::steady_clock::now() >= Deadline)
                break;
            Last = co_await DrainApplicationDataPlane(State, Deadline);
        }
        co_return Last;
    }

    /**
     * @brief 从 worker 或控制执行域的致命状态提取关闭首因。
     * @param State 调用期间借用的运行时；为空时不返回故障。
     * @return 发现致命状态时返回故障，否则返回空值。
     */
    [[nodiscard]] inline auto FindShutdownFatalCause(const std::shared_ptr<App::AppState>& State) noexcept
        -> std::optional<Prism::Fault::Failure>
    {
        if (!State ||
            (!State->WorkerFatal.load(std::memory_order_acquire) &&
                !State->ControlContext->Fatal->HasFailure()))
            return {};
        if (const auto Recorded = State->LoadShutdownFailure())
            return Recorded;
        auto ExceptionValue = State->ControlContext->Fatal->Error();
        if (!ExceptionValue && State->WorkerFatal.load(std::memory_order_acquire))
            ExceptionValue = Startup::Detail::FindWorkerFailure(State);
        if (ExceptionValue)
            return ShutdownOperation::FailureFromException(ExceptionValue);
        return Prism::Fault::Failure{Prism::Fault::Code::Blocked};
    }

    /**
     * @brief 封止新 scoped command，取消并等待在途命令退出后再排空数据面。
     * @param State 按值保活的应用运行状态。
     * @param Deadline 本次停机共享的绝对截止时刻。
     * @return 在途命令在期限内全部退出返回成功，超时返回 Timeout。
     */
    [[nodiscard]] inline auto DrainScopedCommands(const std::shared_ptr<App::AppState>& State,
        const ShutdownDeadline Deadline)
        -> Net::awaitable<ShutdownOutcome>
    {
        auto Executor = co_await Net::this_coro::executor;
        auto Signal =
            std::make_shared<Net::experimental::concurrent_channel<void(boost::system::error_code)>>(
                Executor, 1U);
        std::vector<std::shared_ptr<Net::cancellation_signal>> Cancels;
        bool Pending = false;
        {
            std::lock_guard Lock(State->ScopedCommandsMutex);
            State->ScopedCommandsSealed = true;
            Pending = State->ActiveScopedCommands > 0U;
            if (Pending)
            {
                State->ScopedCommandDrainSignal = Signal;
                Cancels = State->ScopedCommandCancels;
            }
        }
        for (const auto& Cancel : Cancels)
        {
            if (Cancel)
            {
                Cancel->emit(Net::cancellation_type::all);
            }
        }
        if (!Pending)
        {
            co_return ShutdownOutcome{};
        }
        Net::steady_timer Timer(Executor);
        while (true)
        {
            {
                std::lock_guard Lock(State->ScopedCommandsMutex);
                if (State->ActiveScopedCommands == 0U)
                {
                    State->ScopedCommandDrainSignal.reset();
                    co_return ShutdownOutcome{};
                }
            }
            const auto Now = std::chrono::steady_clock::now();
            if (Now >= Deadline)
            {
                std::lock_guard Lock(State->ScopedCommandsMutex);
                State->ScopedCommandDrainSignal.reset();
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Timeout,
                    std::make_error_code(std::errc::timed_out)});
            }
            Timer.expires_at((std::min)(Deadline, Now + std::chrono::milliseconds{10}));
            boost::system::error_code TimerError;
            co_await Timer.async_wait(Net::redirect_error(Net::use_awaitable, TimerError));
        }
    }

    /**
     * @brief 排空应用数据面及管理服务。
     * @param State 按值保活的运行时；为空时返回阻断故障。
     * @return 等待排空和必要重试结束；成功无值，失败返回记录的首因。
     */
    [[nodiscard]] inline auto ShutdownRuntime(std::shared_ptr<App::AppState> State)
        -> Net::awaitable<ShutdownOutcome>
    {
        if (!State)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        std::optional<Prism::Fault::Failure> FatalCause;
        if (const auto Cause = FindShutdownFatalCause(State))
        {
            FatalCause = MarkShutdownDrainFailed(State, *Cause);
        }
        const ShutdownDeadline Deadline = std::chrono::steady_clock::now() + State->ShutdownTimeout;
        const auto ScopedCommands = co_await DrainScopedCommands(State, Deadline);
        auto DataPlane = co_await DrainApplicationDataPlane(State, Deadline);
        const auto Operations = co_await DrainOperationsServer(State, Deadline);
        if (!DataPlane)
        {
            DataPlane = co_await RetryDataPlaneWithinDeadline(State, Deadline, std::move(DataPlane));
        }
        if (FatalCause)
        {
            co_return std::unexpected(*FatalCause);
        }
        if (!ScopedCommands)
        {
            co_return std::unexpected(State->LoadShutdownFailure().value_or(ScopedCommands.error()));
        }
        if (!DataPlane)
        {
            co_return std::unexpected(State->LoadShutdownFailure().value_or(DataPlane.error()));
        }
        if (!Operations)
        {
            co_return std::unexpected(State->LoadShutdownFailure().value_or(Operations.error()));
        }
        co_return ShutdownOutcome{};
    }

    /**
     * @brief 执行应用停机，撤销信号等待和注册后尝试发布唯一终态。
     * @param State 按值保活的非空运行时。
     * @return 等待停机与终态发布尝试结束；发布失败记录在运行时。
     */
    [[nodiscard]] inline auto RunShutdownAndPublish(std::shared_ptr<App::AppState> State)
        -> Net::awaitable<void>
    {
        auto Outcome = ShutdownOutcome{};
        try
        {
            Outcome = co_await ShutdownRuntime(State);
        }
        catch (...)
        {
            const auto ExceptionValue = std::current_exception();
            const auto Cause = ShutdownOperation::FailureFromException(ExceptionValue);
            Outcome = std::unexpected(State->RecordShutdownFailure(Cause));
            State->ControlContext->Fatal->Publish(ExceptionValue);
        }
        const auto Signals = Detail::DisarmSignals(*State);
        if (!Signals)
        {
            if (Outcome)
            {
                Outcome = std::unexpected(Signals.error());
            }
        }
        const auto Published = co_await PublishShutdownResult(State, std::move(Outcome));
        if (!Published)
        {
            (void)State->RecordShutdownFailure(Published.error());
        }
        co_return;
    }

    /**
     * @brief 启动已取得关闭责任的唯一 driver。
     * @param State 非空运行时；完成回调按值保活该状态。
     */
    inline auto StartShutdownDriver(const std::shared_ptr<App::AppState>& State)
        -> void
    {
        Net::co_spawn(State->ShutdownCoordinator, RunShutdownAndPublish(State),
            Net::bind_executor(State->ShutdownCoordinator,
                [State](std::exception_ptr Error) noexcept { OnShutdownDriverComplete(State, Error); }));
    }

    /**
     * @brief 驱动启动失败后的停机并尝试释放运行时资源。
     * @param State 调用期间借用的运行时；为空时不操作。
     */
    inline auto RunStartupRollback(const std::shared_ptr<App::AppState>& State) noexcept
        -> void
    {
        if (!State)
        {
            return;
        }
        try
        {
            if (State->Io.stopped() && State->StopCompleted.load(std::memory_order_acquire))
            {
                FinalizeRuntimeResources(State);
                return;
            }
            State->Io.restart();
            // 未发布的 worker 仍拥有构造期任务；封止准入后驱动原 executor 才能真实 Drain。
            if (State->Process && !State->WorkersStarted)
            {
                const auto Count = State->Process->Workers().Size();
                for (std::size_t Index = 0; Index < Count; ++Index)
                {
                    auto* Worker = State->Process->Workers().Find(
                        Prism::WorkerId{static_cast<std::uint64_t>(Index + 1U)});
                    if (Worker)
                    {
                        Worker->CloseAdmission();
                    }
                }
                State->StartWorkers(Count);
            }
            if (TryClaimShutdown(State))
            {
                StartShutdownDriver(State);
            }
            while (!State->Io.stopped())
            {
                if (State->Io.run_one() == 0U)
                {
                    break;
                }
            }
            if (!State->StopCompleted.load(std::memory_order_acquire))
            {
                auto Cause = Prism::Fault::Failure{Prism::Fault::Code::Blocked};
                if (const auto ExceptionValue = State->ControlContext->Fatal->Error())
                {
                    Cause = ShutdownOperation::FailureFromException(ExceptionValue);
                }
                (void)State->RecordShutdownFailure(Cause);
                State->StopCompleted.store(true, std::memory_order_release);
            }
            FinalizeRuntimeResources(State);
        }
        catch (...)
        {
            const auto ExceptionValue = std::current_exception();
            (void)State->RecordShutdownFailure(ShutdownOperation::FailureFromException(ExceptionValue));
            State->StopCompleted.store(true, std::memory_order_release);
            State->ControlContext->Fatal->Publish(ExceptionValue);
            State->Io.stop();
            FinalizeRuntimeResources(State);
        }
    }

    /**
     * @brief 尝试取得关闭责任并启动停机 driver。
     * @param State 调用期间借用的运行时；为空或关闭责任已取得时不操作。
     */
    inline auto ScheduleShutdown(const std::shared_ptr<App::AppState>& State) noexcept
        -> void
    {
        if (!State)
        {
            return;
        }
        try
        {
            if (!TryClaimShutdown(State))
            {
                return;
            }
            StartShutdownDriver(State);
        }
        catch (...)
        {
            const auto ExceptionValue = std::current_exception();
            (void)State->RecordShutdownFailure(ShutdownOperation::FailureFromException(ExceptionValue));
            State->StopCompleted.store(true, std::memory_order_release);
            State->ControlContext->Fatal->Publish(ExceptionValue);
        }
    }
} // namespace Prism::Application::Shutdown
