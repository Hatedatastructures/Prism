/**
 * @file RunResource.hpp
 * @brief 应用停机时撤销信号、取消定时器并释放已完成的资源。
 */
#pragma once

#include <Prism/Application/Shutdown/Drain/BoundOperation.hpp>
#include <Prism/Application/Startup/State.hpp>
#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/signal_set.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/system/error_code.hpp>

#include <atomic>
#include <exception>
#include <expected>
#include <memory>
#include <system_error>
#include <utility>

namespace Prism::Application::Shutdown::Detail
{

    namespace Net = boost::asio;
    /** @brief 资源释放或线程等待的成功状态与失败原因。 */
    using ReleaseOutcome = std::expected<void, Prism::Fault::Failure>;

    /**
     * @brief 取消进程信号等待并移除本应用登记的信号。
     * @param Runtime 由控制线程独占操作信号集的应用状态。
     * @return 两步均成功或未注册时成功，否则返回首个原生错误并保留待清理标志。
     * @note 取消回调由控制事件循环交付；已经到达的信号仍经过同一停机门控。
     */
    [[nodiscard]] inline auto DisarmSignals(App::AppState& Runtime) noexcept
        -> ReleaseOutcome
    {
        if (!Runtime.SignalsArmed.load(std::memory_order_acquire))
        {
            return {};
        }
        boost::system::error_code CancelError;
        boost::system::error_code ClearError;
        Runtime.Signals.cancel(CancelError);
        Runtime.Signals.clear(ClearError);
        if (CancelError)
        {
            return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(CancelError)));
        }
        if (ClearError)
        {
            return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(ClearError)));
        }
        Runtime.SignalsArmed.store(false, std::memory_order_release);
        return {};
    }

    /**
     * @brief 取消应用周期 timer 并保留原生取消失败。
     * @param Runtime 拥有控制 IoContextOwner 与关闭 cause 的运行时。
     * @param Timer 由该 control executor 创建的应用周期 timer。
     * @return 取消成功返回 success；失败返回 Native cause 并发布 Fatal。
     */
    [[nodiscard]] inline auto CancelApplicationTimer(
        const std::shared_ptr<Prism::Application::App::AppState>& Runtime, Net::steady_timer& Timer) noexcept
        -> ReleaseOutcome
    {
        try
        {
            Timer.cancel();
            return {};
        }
        catch (...)
        {
            const auto ExceptionValue = std::current_exception();
            const auto Cause = ShutdownOperation::FailureFromException(ExceptionValue);
            const auto StoredCause = Runtime->RecordShutdownFailure(Cause);
            Runtime->ControlContext->Fatal->Publish(ExceptionValue);
            return std::unexpected(StoredCause);
        }
    }

    /**
     * @brief 在全部 producer drain 后取消周期 timer 并释放已完成的应用入口。
     * @param Runtime 正在停机且所有异步 owner 已完成 drain 的运行时。
     * @return 全部 timer 取消并释放入口后返回 success；失败返回保存的关闭原因。
     * @note 失败前的 timer 可能已取消；不会释放后续入口。
     */
    [[nodiscard]] inline auto ReleaseRuntimeResources(
        const std::shared_ptr<Prism::Application::App::AppState>& Runtime) noexcept
        -> ReleaseOutcome
    {
        const auto DiagnoseCanceled = CancelApplicationTimer(Runtime, Runtime->DiagnoseFlushTimer);
        if (!DiagnoseCanceled)
        {
            return std::unexpected(DiagnoseCanceled.error());
        }
        const auto StatisticsCanceled = CancelApplicationTimer(Runtime, Runtime->StatisticsFlushTimer);
        if (!StatisticsCanceled)
        {
            return std::unexpected(StatisticsCanceled.error());
        }
        const auto StatisticsDrainCanceled = CancelApplicationTimer(Runtime, Runtime->StatisticsDrainTimer);
        if (!StatisticsDrainCanceled)
        {
            return std::unexpected(StatisticsDrainCanceled.error());
        }
        const auto MemoryCanceled = CancelApplicationTimer(Runtime, Runtime->MemoryMaintenanceTimer);
        if (!MemoryCanceled)
        {
            return std::unexpected(MemoryCanceled.error());
        }
        if (Runtime->Traffic)
        {
            Runtime->Traffic->Finish();
        }
        Runtime->ProviderBindings.reset();
        Runtime->QuicConnectionRegistry.reset();
        Runtime->DatagramListener.reset();
        Runtime->BoundaryDispatcher.reset();
        Runtime->QuicPacketGateway.reset();
        Runtime->DatagramClassifier.reset();
        Runtime->Listeners.clear();
        Runtime->TcpResources.reset();
        Runtime->Tasks.reset();
        return {};
    }

    /**
     * @brief 在 root I/O 已退栈的应用控制线程 join 独立 Operations controller。
     * @param Runtime 持有管理 controller 与完整失败运行时的应用状态。
     * @return 无 controller 或 thread join 成功时返回 success；失败保留 controller 与首因。
     * @note 只等待线程，不提前释放 controller；调用者通过所有关闭前置检查后才可 reset。
     */
    [[nodiscard]] inline auto JoinManagementController(
        const std::shared_ptr<Prism::Application::App::AppState>& Runtime) noexcept
        -> ReleaseOutcome
    {
        if (!Runtime->ManagementController)
        {
            return {};
        }
        try
        {
            const auto Joined = Runtime->ManagementController->Join();
            if (!Joined)
            {
                return std::unexpected(Runtime->RecordShutdownFailure(Joined.error()));
            }
            return {};
        }
        catch (...)
        {
            const auto ExceptionValue = std::current_exception();
            const auto Cause = ShutdownOperation::FailureFromException(ExceptionValue);
            const auto StoredCause = Runtime->RecordShutdownFailure(Cause);
            Runtime->ControlContext->Fatal->Publish(ExceptionValue);
            return std::unexpected(StoredCause);
        }
    }

} // namespace Prism::Application::Shutdown::Detail
