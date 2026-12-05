/**
 * @file RootStats.hpp
 * @brief 真实 Mux root 测量窗口的进程指标 owner。
 * @details 采样线程记录窗口内的内存峰值。
 */
#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <psapi.h>
#endif

namespace Prism::Testing::MuxRealRoot
{
    /** @brief 当前进程的 CPU 时间与内存观察值。 */
    struct RealProcessMetrics final
    {
        /** @brief 用户态 CPU 时间，单位为 100 纳秒。 */
        std::uint64_t UserTime100ns{0};
        /** @brief 内核态 CPU 时间，单位为 100 纳秒。 */
        std::uint64_t KernelTime100ns{0};
        /** @brief 当前工作集字节数。 */
        std::uint64_t WorkingSetBytes{0};
        /** @brief 当前进程私有提交字节数。 */
        std::uint64_t CommitBytes{0};
    };

    /**
     * @brief 读取当前进程 CPU 与内存观测值。
     * @return Windows 查询成功时返回指标，平台不支持或查询失败时返回空值。
     */
    inline auto CurrentRealProcessMetrics()
        -> std::optional<RealProcessMetrics>
    {
#if defined(_WIN32)
        FILETIME Creation{};
        FILETIME Exit{};
        FILETIME Kernel{};
        FILETIME User{};
        PROCESS_MEMORY_COUNTERS_EX Counters{};
        /** @brief 动态加载的进程内存查询函数类型。 */
        using GetProcessMemoryInfoFunction = BOOL(WINAPI *)(HANDLE, PPROCESS_MEMORY_COUNTERS, DWORD);
        static const auto Module = LoadLibraryW(L"psapi.dll");
        static const auto ReadMemoryInfo = [ModuleValue = Module]() -> GetProcessMemoryInfoFunction
        {
            if (ModuleValue == nullptr) return nullptr;
            return reinterpret_cast<GetProcessMemoryInfoFunction>(
                GetProcAddress(ModuleValue, "GetProcessMemoryInfo"));
        }();
        if (GetProcessTimes(GetCurrentProcess(), &Creation, &Exit, &Kernel, &User) == 0 ||
            ReadMemoryInfo == nullptr ||
            ReadMemoryInfo(GetCurrentProcess(),
                           reinterpret_cast<PROCESS_MEMORY_COUNTERS *>(&Counters),
                           sizeof(Counters)) == 0)
        {
            return std::nullopt;
        }
        const auto ToValue = [](const FILETIME Value) -> std::uint64_t
        {
            return (static_cast<std::uint64_t>(Value.dwHighDateTime) << 32U) |
                   static_cast<std::uint64_t>(Value.dwLowDateTime);
        };
        return RealProcessMetrics{ToValue(User), ToValue(Kernel),
                                  static_cast<std::uint64_t>(Counters.WorkingSetSize),
                                  static_cast<std::uint64_t>(Counters.PrivateUsage)};
#else
        return std::nullopt;
#endif
    }

    /**
     * @brief 以原子比较更新并发采样峰值。
     * @param Peak 借用的峰值原子值；须活到调用返回。
     * @param Value 候选的新观测值，仅在更大时写入。
     */
    inline auto UpdateRealPeak(std::atomic<std::uint64_t> &Peak, const std::uint64_t Value)
        -> void
    {
        auto Previous = Peak.load(std::memory_order_relaxed);
        while (Value > Previous &&
               !Peak.compare_exchange_weak(Previous, Value, std::memory_order_relaxed))
        {
        }
    }

    /** @brief 负责协调多个真实 Mux 测量 lane 与进程采样线程。 */
    struct RealMeasureWindow final
    {
        /**
         * @brief 创建指定 lane 数量的共享测量窗口。
         * @param LaneCount 参与本窗口的 lane 数。
         */
        explicit RealMeasureWindow(const std::size_t LaneCount) : Lanes(LaneCount) {}

        /** @brief 参与本测量窗口的 lane 总数。 */
        const std::size_t Lanes;
        /** @brief 已就绪或已失败的 lane 数。 */
        std::atomic<std::size_t> ReadyOrFailed{0};
        /** @brief 已就绪的 lane 数。 */
        std::atomic<std::size_t> Ready{0};
        /** @brief 已完成测量的 lane 数。 */
        std::atomic<std::size_t> MeasureCompleted{0};
        /** @brief 测量失败的 lane 数。 */
        std::atomic<std::size_t> MeasureFailed{0};
        /** @brief 已退出测量流程的 lane 数。 */
        std::atomic<std::size_t> ExitedLanes{0};
        /** @brief 当前是否处于有效采样窗口。 */
        std::atomic<bool> Active{false};
        /** @brief 是否请求采样线程在下一轮退出。 */
        std::atomic<bool> StopSampler{false};
        /** @brief 采样线程是否已完成首次指标读取。 */
        std::atomic<bool> SamplerReady{false};
        /** @brief 采样线程是否捕获到异常。 */
        std::atomic<bool> SamplerFailed{false};
        /** @brief 采样线程是否已经退出。 */
        std::atomic<bool> SamplerExited{false};
        /** @brief 测量窗口起点的 steady_clock 时间计数。 */
        std::atomic<std::int64_t> BeginNanoseconds{0};
        /** @brief 测量窗口终点的 steady_clock 时间计数。 */
        std::atomic<std::int64_t> EndNanoseconds{0};
        /** @brief 有效窗口内观察到的最大工作集字节数。 */
        std::atomic<std::uint64_t> PeakWorkingSet{0};
        /** @brief 有效窗口内观察到的最大私有提交字节数。 */
        std::atomic<std::uint64_t> PeakCommit{0};
        /** @brief 落入有效窗口的指标采样次数。 */
        std::atomic<std::uint64_t> Samples{0};
        /** @brief 与等待谓词完成交接的窗口通知互斥量。 */
        std::mutex GateMutex;
        /** @brief 唤醒 lane 和采样线程等待者的条件变量。 */
        std::condition_variable GateChanged;
        /** @brief 有效窗口开始前读取的进程指标。 */
        std::optional<RealProcessMetrics> Before;
        /** @brief 有效窗口结束后读取的进程指标。 */
        std::optional<RealProcessMetrics> After;
    };

    /** @brief 指定从测量窗口读取的计数器。 */
    enum class RealWindowCounter
    {
        /** @brief 已准备或失败的 lane 数。 */
        ReadyOrFailed,
        /** @brief 已完成测量的 lane 数。 */
        MeasureCompleted,
        /** @brief 测量失败的 lane 数。 */
        MeasureFailed
    };

    /**
     * @brief 从可选测量窗口读取指定计数器。
     * @param Window 借用的可选测量窗口。
     * @param Counter 要读取的计数器。
     * @return 窗口存在时返回指定计数值，否则返回零。
     */
    [[nodiscard]] inline auto ReadRealWindowCounter(
        const std::shared_ptr<RealMeasureWindow> &Window,
        const RealWindowCounter Counter)
        -> std::size_t
    {
        if (!Window)
        {
            return 0U;
        }
        switch (Counter)
        {
        case RealWindowCounter::ReadyOrFailed:
            return Window->ReadyOrFailed.load(std::memory_order_acquire);
        case RealWindowCounter::MeasureCompleted:
            return Window->MeasureCompleted.load(std::memory_order_acquire);
        case RealWindowCounter::MeasureFailed:
            return Window->MeasureFailed.load(std::memory_order_acquire);
        }
        return 0U;
    }

    /**
     * @brief 与等待方完成互斥交接后广播状态变化。
     * @param Window 借用的非空共享测量窗口，须活到调用返回。
     */
    inline auto NotifyRealMeasureWindow(const std::shared_ptr<RealMeasureWindow> &Window)
        -> void
    {
        std::lock_guard Lock(Window->GateMutex);
        Window->GateChanged.notify_all();
    }

    /**
     * @brief 在采样线程中记录有效窗口内的进程峰值。
     * @param Window 借用的非空共享测量窗口，须活到线程退出。
     * @note 每轮休眠一毫秒，并发布就绪、失败与退出状态。
     */
    inline auto RunRealMetricSampler(const std::shared_ptr<RealMeasureWindow> &Window)
        -> void
    {
        try
        {
            (void)CurrentRealProcessMetrics();
            Window->SamplerReady.store(true, std::memory_order_release);
            NotifyRealMeasureWindow(Window);
            while (!Window->StopSampler.load(std::memory_order_acquire))
            {
                if (Window->Active.load(std::memory_order_acquire))
                {
                    const auto SampleBegin = std::chrono::steady_clock::now()
                                                 .time_since_epoch()
                                                 .count();
                    const auto Begin = Window->BeginNanoseconds.load(std::memory_order_acquire);
                    if (const auto Metrics = CurrentRealProcessMetrics())
                    {
                        const auto SampleEnd = std::chrono::steady_clock::now()
                                                   .time_since_epoch()
                                                   .count();
                        const auto End = Window->EndNanoseconds.load(std::memory_order_acquire);
                        if (Begin != 0 && SampleBegin >= Begin &&
                            (End == 0 || SampleEnd <= End))
                        {
                            UpdateRealPeak(Window->PeakWorkingSet, Metrics->WorkingSetBytes);
                            UpdateRealPeak(Window->PeakCommit, Metrics->CommitBytes);
                            Window->Samples.fetch_add(1, std::memory_order_relaxed);
                        }
                    }
                }
                std::this_thread::sleep_for(std::chrono::milliseconds{1});
            }
            Window->SamplerExited.store(true, std::memory_order_release);
            NotifyRealMeasureWindow(Window);
        }
        catch (...)
        {
            Window->SamplerFailed.store(true, std::memory_order_release);
            Window->SamplerReady.store(true, std::memory_order_release);
            Window->SamplerExited.store(true, std::memory_order_release);
            NotifyRealMeasureWindow(Window);
        }
    }

}
