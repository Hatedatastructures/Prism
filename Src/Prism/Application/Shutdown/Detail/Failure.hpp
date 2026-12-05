/**
 * @file Failure.hpp
 * @brief 应用 shutdown 首因、事件与完整失败运行时保留。
 */
#pragma once

#include <Prism/Application/Startup/Detail/AppState.hpp>
#include <Prism/Application/Shutdown/Detail/BoundOp.hpp>
#include <Prism/Application/Shutdown/Detail/Types.hpp>
#include <Prism/Statistics/EventRing.hpp>

#include <boost/asio/post.hpp>

#include <chrono>
#include <cstdint>
#include <memory>
#include <utility>

namespace Prism::Application::Shutdown
{
    namespace Net = boost::asio;

    /**
     * @brief 在事件环唯一协调 strand 上追加失败事实。
     * @param State 调用期间借用的运行时；空值或无事件环时不操作。
     * @note 观察失败只增加计数，不向关闭路径传播异常。
     */
    inline auto AppendShutdownFailedEvent(const std::shared_ptr<App::AppState>& State) noexcept
        -> void
    {
        if (!State || !State->Events)
        {
            return;
        }
        try
        {
            Prism::Statistics::DetailedEvent Event;
            Event.Timestamp =
                static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                               std::chrono::system_clock::now().time_since_epoch())
                                               .count());
            if (State->Generation)
            {
                Event.Generation = State->Generation->Id();
            }
            else
            {
                Event.Generation = Prism::GenerationId{};
            }
            if (State->Process)
            {
                Event.Process = State->Process->Id();
            }
            else
            {
                Event.Process = Prism::ProcessId{};
            }
            Event.Kind = Prism::Statistics::EventKind::Failed;
            Event.Severity = Prism::Statistics::EventSeverity::Error;
            Event.Terminal = true;
            Event.Detail = "application shutdown failed";
            if (!State->Events->Append(std::move(Event)))
            {
                State->ObservationFailures.fetch_add(1U, std::memory_order_relaxed);
            }
        }
        catch (...)
        {
            State->ObservationFailures.fetch_add(1U, std::memory_order_relaxed);
        }
    }

    /**
     * @brief 标记失败并记录 shutdown 终态事件；不创建新的失败事实。
     * @param State 调用期间借用的非空运行时；投递事件时回调共享持有它。
     * @note 不在协调 strand 时只投递事件，不等待追加完成。
     */
    inline auto MarkShutdownFailed(const std::shared_ptr<App::AppState>& State) noexcept
        -> void
    {
        State->ExitCode = 1;
        State->Phase.store(RuntimePhase::Failed, std::memory_order_release);
        if (!State->Events)
        {
            return;
        }
        if (State->ShutdownCoordinator.running_in_this_thread())
        {
            AppendShutdownFailedEvent(State);
            return;
        }
        try
        {
            Net::post(State->ShutdownCoordinator, [State] { AppendShutdownFailedEvent(State); });
        }
        catch (...)
        {
            State->ObservationFailures.fetch_add(1U, std::memory_order_relaxed);
        }
    }

    /**
     * @brief 记录首个关闭失败并尝试保留失败运行时。
     * @param State 调用期间借用的非空运行时。
     * @param Cause 本次失败原因；已有首因时不覆盖。
     * @return 已保存的首个失败原因。
     */
    inline auto MarkShutdownDrainFailed(const std::shared_ptr<App::AppState>& State,
                                        const Prism::Fault::Failure Cause = Prism::Fault::Failure{
                                            Prism::Fault::Code::Blocked}) noexcept
        -> Prism::Fault::Failure
    {
        const auto StoredCause = State->RecordShutdownFailure(Cause);
        MarkShutdownFailed(State);
        return StoredCause;
    }

    /**
     * @brief 校验所有 owner 阶段与最终关闭存储，并返回首个 typed shutdown 结果。
     * @param State 已结束数据面和管理入口 drain 的运行时。
     * @param Outcome 当前流程的首个 typed 结果。
     * @return 阶段完整且没有残留关闭实物时返回 success；否则返回已有或新记录的失败原因。
     */
    [[nodiscard]] inline auto FinalizeShutdownOutcome(const std::shared_ptr<App::AppState>& State,
                                                      ShutdownOutcome Outcome) noexcept
        -> ShutdownOutcome
    {
        if (!Outcome)
        {
            return std::unexpected(MarkShutdownDrainFailed(State, Outcome.error()));
        }
        if (State->ShutdownFailure)
        {
            return std::unexpected(*State->ShutdownFailure);
        }
        if (State->ShutdownDrainFailed.load(std::memory_order_acquire) ||
            State->ProtocolDrainFailed.load(std::memory_order_acquire))
        {
            return std::unexpected(
                MarkShutdownDrainFailed(State, Prism::Fault::Failure{Prism::Fault::Code::Blocked}));
        }
        if (const auto ExceptionValue = State->ControlContext->Fatal->Error())
        {
            return std::unexpected(
                MarkShutdownDrainFailed(State, ShutdownOperation::FailureFromException(ExceptionValue)));
        }
        if (State->DataPlaneShutdown.load(std::memory_order_acquire) != ShutdownStage::Completed ||
            State->OperationsShutdown.load(std::memory_order_acquire) != ShutdownStage::Completed)
        {
            return std::unexpected(
                MarkShutdownDrainFailed(State, Prism::Fault::Failure{Prism::Fault::Code::Blocked}));
        }
        State->ClosingResources->Collect();
        if (State->ClosingResources->IsSealed() || State->ClosingResources->Pending() != 0)
        {
            return std::unexpected(
                MarkShutdownDrainFailed(State, Prism::Fault::Failure{Prism::Fault::Code::Blocked}));
        }
        if (State->Phase.load(std::memory_order_acquire) != RuntimePhase::Failed)
        {
            State->Phase.store(RuntimePhase::Stopped, std::memory_order_release);
        }
        return {};
    }

} // namespace Prism::Application::Shutdown
