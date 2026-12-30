/**
 * @file Shutdown.hpp
 * @brief Prism 应用优雅停机、回滚和最终资源释放。
 */

#pragma once

#include <Prism/Application/Shutdown/Coordinator/Controller.hpp>
#include <Prism/Application/Shutdown/Coordinator/StopRun.hpp>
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
#include <Prism/Infra/Memory/ThreadCache.hpp>
#include <Prism/Network/Boundary/QuicRegistry.hpp>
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
     * @brief 安排下一次非阻塞诊断刷新。
     * @param State 持有定时器和诊断运行时的非空应用状态。
     */
    inline auto ArmDiagnoseFlush(const std::shared_ptr<App::AppState>& State)
        -> void;
    /**
     * @brief 在应用控制执行域安排下一次统计采样。
     * @param State 持有定时器和统计服务的非空应用状态。
     */
    inline auto ArmStatisticsFlush(const std::shared_ptr<App::AppState>& State)
        -> void;
    /**
     * @brief 安排下一次统计观察队列消费。
     * @param State 持有定时器和统计服务的非空应用状态。
     */
    inline auto ArmStatisticsDrain(const std::shared_ptr<App::AppState>& State)
        -> void;
    /**
     * @brief 安排下一次空闲内存回收。
     * @param State 持有定时器的非空应用状态。
     */
    inline auto ArmMemoryMaintenance(const std::shared_ptr<App::AppState>& State)
        -> void;
    /**
     * @brief 在控制执行域尝试启动旧代快照回收。
     * @param State 持有旧代快照与回收状态的非空应用状态。
     */
    inline auto ScheduleGenerationReaper(const std::shared_ptr<App::AppState>& State) noexcept
        -> void;

    /**
     * @brief 回收空闲内存并安排下一次维护。
     * @param Weak 应用状态的弱引用，不延长其生命周期。
     * @param Error 定时器结果；出错时不再安排维护。
     */
    inline auto OnMemoryMaintenance(const std::weak_ptr<App::AppState>& Weak,
        const boost::system::error_code Error) noexcept
        -> void
    {
        if (Error)
            return;
        const auto State = Weak.lock();
        if (!State)
            return;
        if (State->StopRequested.load(std::memory_order_acquire))
            return;
        if (State->WorkerFatal.load(std::memory_order_acquire))
        {
            MarkShutdownFailed(State);
            ScheduleShutdown(State);
            return;
        }
        ScheduleGenerationReaper(State);
        const auto HasBytePool = State->Services && State->Services->Bytes;
        if (HasBytePool)
            State->Services->Bytes->ReclaimIdle();
        if (State->ClosingResources)
            State->ClosingResources->Collect();
        if (const auto ProcessClosing = Prism::Executor::CloseStore::ProcessStorage())
            ProcessClosing->Collect();
        Prism::Memory::ReclaimThreadCache();
        Prism::Memory::ReclaimOrphanedThreadCaches();
        try
        {
            if (State->Process)
                State->Process->Workers().RequestReclaimIdle();
            ArmMemoryMaintenance(State);
            if (State->QuicConfigured && State->QuicConnectionRegistry && State->DatagramListener)
            {
                const auto Registry = std::weak_ptr(State->QuicConnectionRegistry);
                Net::post(State->DatagramListener->SharedSocket()->get_executor(),
                    [Registry]() noexcept
                    {
                        if (const auto Owner = Registry.lock())
                            Owner->ReclaimIdle(std::chrono::steady_clock::now());
                    });
            }
            ++State->MaintenanceTickCount;
            if (State->StorageOwner && (State->MaintenanceTickCount % 120U) == 0U)
            {
                constexpr std::int64_t RetentionSeconds{7LL * 24LL * 3600LL};
                const auto NowSec = std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch())
                                        .count();
                const auto Cutoff = NowSec - RetentionSeconds;
                const auto Owner = State->StorageOwner;
                Net::co_spawn(
                    State->Io.get_executor(),
                    [Owner, Cutoff]() -> Net::awaitable<void>
                    {
                        (void)co_await Owner->Maintain(Cutoff, 256U);
                    },
                    [Weak](const std::exception_ptr Error) noexcept
                    {
                        if (Error)
                        {
                            if (const auto Locked = Weak.lock())
                            {
                                Locked->ObservationFailures.fetch_add(1, std::memory_order_relaxed);
                            }
                        }
                    });
            }
        }
        catch (...)
        {
            State->ObservationFailures.fetch_add(1, std::memory_order_relaxed);
        }
    }

    /**
     * @brief 安排一次内存维护观察。
     * @param State 非空的运行状态；借用其定时器和执行器。
     */
    inline auto ArmMemoryMaintenance(const std::shared_ptr<App::AppState>& State)
        -> void
    {
        State->MemoryMaintenanceTimer.expires_after(std::chrono::milliseconds{500});
        const auto Weak = std::weak_ptr<App::AppState>(State);
        State->MemoryMaintenanceTimer.async_wait(
            [Weak](const boost::system::error_code Error) { OnMemoryMaintenance(Weak, Error); });
    }

    /**
     * @brief 记录旧代回收结果并唤醒等待者。
     * @param Weak 应用状态的弱引用；过期时不操作。
     * @param ExceptionValue 回收协程异常，可为空。
     * @param Result 回收结果；异常或失败增加观察失败计数。
     */
    inline auto CompleteGenerationReaper(const std::weak_ptr<App::AppState>& Weak,
        const std::exception_ptr ExceptionValue, const ShutdownOutcome Result) noexcept
        -> void
    {
        const auto Owner = Weak.lock();
        if (!Owner)
        {
            return;
        }
        if (ExceptionValue || !Result)
        {
            Owner->ObservationFailures.fetch_add(1, std::memory_order_relaxed);
        }
        Owner->GenerationReaperRunning.store(false, std::memory_order_release);
        try
        {
            (void)Owner->GenerationReaperSignal.cancel();
        }
        catch (const boost::system::system_error&)
        {
            Owner->ObservationFailures.fetch_add(1, std::memory_order_relaxed);
        }
    }

    /**
     * @brief 将旧代回收完成结果交给收尾处理。
     * @param Weak 应用状态的弱引用；过期时不操作。
     * @param ExceptionValue 回收协程异常，可为空。
     * @param Result 回收结果。
     */
    inline auto GenerationReaperCompleted(const std::weak_ptr<App::AppState>& Weak,
        const std::exception_ptr ExceptionValue, const ShutdownOutcome Result) noexcept
        -> void
    {
        CompleteGenerationReaper(Weak, ExceptionValue, Result);
    }

    /**
     * @brief 在就绪阶段安排一次旧代退休清理。
     * @param State 非空的运行状态；仅在其仍有退休快照时启动清理。
     */
    inline auto ScheduleGenerationReaper(const std::shared_ptr<App::AppState>& State) noexcept
        -> void
    {
        if (State->Phase.load(std::memory_order_acquire) != RuntimePhase::Ready ||
            State->RetiredGenerationSnapshots.empty())
            return;
        auto Expected = false;
        if (!State->GenerationReaperRunning.compare_exchange_strong(Expected, true,
                std::memory_order_acq_rel))
            return;
        const auto Weak = std::weak_ptr<App::AppState>(State);
        try
        {
            Net::co_spawn(State->Io.get_executor(),
                GenerationRetirement::ReapRetiredGenerationSnapshots(State),
                [Weak](std::exception_ptr ExceptionValue, ShutdownOutcome Result) noexcept
                { GenerationReaperCompleted(Weak, ExceptionValue, Result); });
        }
        catch (...)
        {
            State->GenerationReaperRunning.store(false, std::memory_order_release);
            State->ObservationFailures.fetch_add(1, std::memory_order_relaxed);
            try
            {
                (void)State->GenerationReaperSignal.cancel();
            }
            catch (const boost::system::system_error&)
            {
                State->ObservationFailures.fetch_add(1, std::memory_order_relaxed);
            }
        }
    }

    /**
     * @brief 消费统计观察并按实际活动调整下一次间隔。
     * @param Weak 应用状态的弱引用；过期时不操作。
     * @param Error 定时器结果；出错时停止本轮消费。
     */
    inline auto OnStatisticsDrain(const std::weak_ptr<App::AppState>& Weak,
        const boost::system::error_code Error)
        -> void
    {
        const auto State = Weak.lock();
        if (Error || !State || State->StopRequested.load(std::memory_order_acquire) || !State->Traffic ||
            State->Traffic->IsSealed())
            return;
        try
        {
            const auto Before = State->Traffic->ConsumedObservations();
            State->Traffic->Flush();
            if (State->Traffic->ConsumedObservations() != Before)
                State->StatisticsDrainInterval = std::chrono::milliseconds{5};
            else
                State->StatisticsDrainInterval =
                    (std::min)(State->StatisticsDrainInterval * 2, std::chrono::milliseconds{100});
            ArmStatisticsDrain(State);
        }
        catch (...)
        {
            State->ObservationFailures.fetch_add(1, std::memory_order_relaxed);
            try
            {
                ArmStatisticsDrain(State);
            }
            catch (...)
            {
            }
        }
    }

    /**
     * @brief 安排下一次统计观察消费。
     * @param State 非空的运行状态；流量封止或停止请求后不再安排。
     */
    inline auto ArmStatisticsDrain(const std::shared_ptr<App::AppState>& State)
        -> void
    {
        if (State->StopRequested.load(std::memory_order_acquire) || !State->Traffic ||
            State->Traffic->IsSealed())
            return;
        State->StatisticsDrainTimer.expires_after(State->StatisticsDrainInterval);
        const auto Weak = std::weak_ptr<App::AppState>(State);
        State->StatisticsDrainTimer.async_wait(
            [Weak](boost::system::error_code Error) { OnStatisticsDrain(Weak, Error); });
    }

    /**
     * @brief 消费统计观察，并按当前配置采样和安排下一轮。
     * @param Weak 应用状态的弱引用；过期时不操作。
     * @param Error 定时器结果；出错时停止本轮采样。
     */
    inline auto OnStatisticsFlush(const std::weak_ptr<App::AppState>& Weak,
        const boost::system::error_code Error)
        -> void
    {
        const auto State = Weak.lock();
        if (!State)
            return;
        State->StatisticsFlushArmedIntervalMilliseconds.store(0, std::memory_order_release);
        if (Error)
            return;
        if (!State->Traffic || State->Traffic->IsSealed())
            return;
        try
        {
            State->Traffic->Flush();
            const auto Generation = State->ActiveGenerationSnapshot();
            if (Generation && Generation->Generation &&
                Generation->Generation->Configuration().Statistics.Enabled)
            {
                if (!State->WorkerCpu.empty())
                {
                    State->SampleWorkerCpu();
                }
                State->Traffic->Sample(
                    static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::system_clock::now().time_since_epoch())
                            .count()));
            }
            ArmStatisticsFlush(State);
        }
        catch (...)
        {
            State->ObservationFailures.fetch_add(1, std::memory_order_relaxed);
            try
            {
                ArmStatisticsFlush(State);
            }
            catch (...)
            {
            }
        }
    }

    /**
     * @brief 按当前代统计间隔安排下一次采样。
     * @param State 非空的运行状态；无流量、已封止或间隔为零时不安排。
     */
    inline auto ArmStatisticsFlush(const std::shared_ptr<App::AppState>& State)
        -> void
    {
        if (!State->Traffic || State->Traffic->IsSealed())
        {
            State->StatisticsFlushArmedIntervalMilliseconds.store(0, std::memory_order_release);
            return;
        }
        auto Interval = State->StatisticsFlushInterval;
        const auto Generation = State->ActiveGenerationSnapshot();
        if (Generation && Generation->Generation)
        {
            Interval = std::chrono::milliseconds{Generation->Generation->Configuration().Statistics.Interval};
        }
        if (Interval.count() <= 0)
        {
            State->StatisticsFlushArmedIntervalMilliseconds.store(0, std::memory_order_release);
            return;
        }
        State->StatisticsFlushTimer.expires_after(Interval);
        const auto Weak = std::weak_ptr<App::AppState>(State);
        State->StatisticsFlushTimer.async_wait(
            [Weak](boost::system::error_code Error) { OnStatisticsFlush(Weak, Error); });
        State->StatisticsFlushArmedIntervalMilliseconds.store(Interval.count(), std::memory_order_release);
    }

    /**
     * @brief 处理周期 flush timer 完成并安排下一次请求。
     * @param WeakState 应用状态的弱引用，避免 timer handler 延长运行时生命周期。
     * @param Error timer 完成状态；取消时直接返回。
     */
    inline auto OnDiagnoseFlush(const std::weak_ptr<App::AppState>& WeakState,
        const boost::system::error_code& Error) noexcept
        -> void
    {
        if (Error)
        {
            return;
        }
        if (const auto State = WeakState.lock(); State && State->Diagnose && State->Diagnose->IsInstalled())
        {
            State->Diagnose->Flush();
            try
            {
                ArmDiagnoseFlush(State);
            }
            catch (...)
            {
                MarkShutdownFailed(State);
                ScheduleShutdown(State);
            }
        }
    }

    /**
     * @brief 安排下一次诊断刷新。
     * @param State 非空的运行状态；诊断后端未安装时不安排。
     */
    inline auto ArmDiagnoseFlush(const std::shared_ptr<App::AppState>& State)
        -> void
    {
        if (!State->Diagnose || !State->Diagnose->IsInstalled())
        {
            return;
        }
        State->DiagnoseFlushTimer.expires_after(State->DiagnoseFlushInterval);
        const auto WeakState = std::weak_ptr<App::AppState>(State);
        State->DiagnoseFlushTimer.async_wait([WeakState](const boost::system::error_code& Error) noexcept
            { OnDiagnoseFlush(WeakState, Error); });
    }

} // namespace Prism::Application::Shutdown
