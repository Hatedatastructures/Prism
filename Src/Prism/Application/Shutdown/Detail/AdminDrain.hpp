/** @file AdminDrain.hpp @brief Operations 回复交付后的入口退休。 */
#pragma once

#include <Prism/Application/Shutdown/Detail/BoundOp.hpp>
#include <Prism/Application/Shutdown/Detail/Failure.hpp>
#include <Prism/Application/Shutdown/Detail/Types.hpp>
#include <Prism/Application/Startup/Detail/AppState.hpp>
#include <Prism/Operations/Controller.hpp>

#include <atomic>
#include <exception>
#include <expected>
#include <memory>
#include <utility>

namespace Prism::Application::Shutdown
{
    namespace Net = boost::asio;

    /**
     * @brief 等待独立管理 controller 的 graceful drain。
     * @param Owner 借用的管理 controller，须保持有效至协程结束。
     * @param Deadline 排空使用的绝对截止时间。
     * @return 等待结束后成功表示管理排空完成；失败返回 controller 的错误。
     */
    [[nodiscard]] inline auto DrainManagementController(Prism::Operations::Controller& Owner,
                                                        const ShutdownDeadline Deadline)
        -> Net::awaitable<ShutdownOutcome>
    {
        const auto Result = co_await Owner.Drain(Deadline);
        if (!Result.Failure.Succeeded())
        {
            co_return std::unexpected(Result.Failure);
        }
        co_return ShutdownOutcome{};
    }

    /**
     * @brief 在数据面 receipt 与管理 response delivery 后关闭 Operations 入口。
     * @param State 按值持有的应用运行时与管理入口 owner；空值返回 Blocked。
     * @param Deadline 与数据面 drain 共用的绝对截止时间。
     * @return 无管理入口、已完成或排空成功时返回 success；否则返回失败原因。
     * @note 调用方负责在管理回复交付后调用；超时取消不保证子操作已退栈。
     */
    [[nodiscard]] inline auto DrainOperationsServer(std::shared_ptr<App::AppState> State,
                                                    const ShutdownDeadline Deadline)
        -> Net::awaitable<ShutdownOutcome>
    {
        if (!State)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        const auto DataPlaneState = State->DataPlaneShutdown.load(std::memory_order_acquire);
        if (DataPlaneState == ShutdownStage::NotStarted || DataPlaneState == ShutdownStage::Running)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        auto Expected = ShutdownStage::NotStarted;
        if (!State->OperationsShutdown.compare_exchange_strong(Expected, ShutdownStage::Running,
                                                               std::memory_order_acq_rel))
        {
            if (Expected == ShutdownStage::Completed)
            {
                co_return ShutdownOutcome{};
            }
            if (Expected == ShutdownStage::Failed)
            {
                co_return std::unexpected(
                    State->ShutdownFailure.value_or(Prism::Fault::Failure{Prism::Fault::Code::Blocked}));
            }
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        if (!State->ManagementController)
        {
            State->OperationsShutdown.store(ShutdownStage::Completed, std::memory_order_release);
            if (DataPlaneState == ShutdownStage::Completed &&
                State->Phase.load(std::memory_order_acquire) != RuntimePhase::Failed)
            {
                State->Phase.store(RuntimePhase::Stopped, std::memory_order_release);
            }
            co_return ShutdownOutcome{};
        }
        auto Operation = DrainManagementController(*State->ManagementController, Deadline);
        try
        {
            const auto Result = co_await ShutdownOperation::Await(
                ShutdownOperation::Request{State, Deadline, std::move(Operation)});
            if (!Result.Completed || !Result.Outcome)
            {
                const auto Cause =
                    MarkShutdownDrainFailed(State, ShutdownOperation::FailureFromReceipt(Result));
                State->OperationsShutdown.store(ShutdownStage::Failed, std::memory_order_release);
                co_return std::unexpected(Cause);
            }
        }
        catch (...)
        {
            const auto ExceptionValue = std::current_exception();
            const auto Cause =
                MarkShutdownDrainFailed(State, ShutdownOperation::FailureFromException(ExceptionValue));
            State->OperationsShutdown.store(ShutdownStage::Failed, std::memory_order_release);
            State->ControlContext->Fatal->Publish(ExceptionValue);
            co_return std::unexpected(Cause);
        }
        State->OperationsShutdown.store(ShutdownStage::Completed, std::memory_order_release);
        if (DataPlaneState == ShutdownStage::Completed &&
            State->Phase.load(std::memory_order_acquire) != RuntimePhase::Failed)
        {
            State->Phase.store(RuntimePhase::Stopped, std::memory_order_release);
        }
        co_return ShutdownOutcome{};
    }

} // namespace Prism::Application::Shutdown
