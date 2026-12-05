/**
 * @file OwnMeasure.hpp
 * @brief owner compare 的真实并发测量与报告共享 helper。
 */

#pragma once

#include "RecogPerf.hpp"

#if defined(_WIN32)
#    if !defined(NOMINMAX)
#        define NOMINMAX
#    endif
#    include <windows.h>
#    include <psapi.h>
#endif

#include <condition_variable>
#include <exception>
#include <functional>
#include <mutex>
#include <thread>

namespace Prism::Recognition::Perf
{
#ifdef _WIN32
    /** @brief 查询 Windows 进程内存计数的函数类型。 */
    using ReadMemoryFn = BOOL(WINAPI *)(HANDLE, PPROCESS_MEMORY_COUNTERS, DWORD);

    /**
     * @brief 解析进程内存计数函数。
     * @param Module 已加载的 psapi 模块；为空时不查询。
     * @return 找到时返回函数指针，否则返回空指针。
     */
    [[nodiscard]] inline auto FindReadMemory(HMODULE Module) noexcept
        -> ReadMemoryFn
    {
        if (Module == nullptr)
        {
            return nullptr;
        }
        return reinterpret_cast<ReadMemoryFn>(GetProcAddress(Module, "GetProcessMemoryInfo"));
    }
#endif

    /**
     * @brief 采集当前进程的平台时间和内存数据。
     * @return Windows 返回成功采集到的字段；其他平台返回空样本。
     */
    [[nodiscard]] inline auto ReadPlatformSample()
        -> PlatformSample
    {
#ifdef _WIN32
        FILETIME Creation{}, Exit{}, Kernel{}, User{};
        PlatformSample Result;
        if (GetProcessTimes(GetCurrentProcess(), &Creation, &Exit, &Kernel, &User) != 0)
        {
            ULARGE_INTEGER Cpu{};
            Cpu.LowPart = Kernel.dwLowDateTime;
            Cpu.HighPart = Kernel.dwHighDateTime;
            const auto KernelValue = Cpu.QuadPart;
            Cpu.LowPart = User.dwLowDateTime;
            Cpu.HighPart = User.dwHighDateTime;
            Result.Cpu100ns = KernelValue + Cpu.QuadPart;
        }
        static const auto Module = LoadLibraryW(L"psapi.dll");
        static const auto ReadMemory = FindReadMemory(Module);
        PROCESS_MEMORY_COUNTERS_EX Counters{};
        if (ReadMemory != nullptr && ReadMemory(GetCurrentProcess(),
            reinterpret_cast<PPROCESS_MEMORY_COUNTERS>(&Counters), sizeof(Counters)) != 0)
        {
            Result.CurrentRssBytes = Counters.WorkingSetSize;
            Result.CurrentCommitBytes = Counters.PrivateUsage;
            Result.LifetimePeakRssBytes = Counters.PeakWorkingSetSize;
        }
        return Result;
#else
        return {};
#endif
    }
    /**
     * @brief 用原子比较交换更新最大值。
     * @param Target 保存最大值的原子对象。
     * @param Value 待比较的值。
     */
    inline auto UpdateMaximum(
        std::atomic<std::uint64_t> &Target,
        const std::uint64_t Value) noexcept
        -> void
    {
        auto Current = Target.load(std::memory_order_relaxed);
        while (Current < Value &&
               !Target.compare_exchange_weak(Current, Value, std::memory_order_relaxed,
                                             std::memory_order_relaxed))
        {
        }
    }

    /** @brief 借用 owner 测量结果和报告上下文，借用对象须在报告期间有效。 */
    struct OwnerMeasurementReport final
    {
        /** @brief 待报告的 owner 名称视图。 */
        std::string_view Owner;
        /** @brief 对照方案名称视图。 */
        std::string_view Variant;
        /** @brief 测量轮次。 */
        std::size_t Round;
        /** @brief 工作线程并发数。 */
        std::size_t Concurrency;
        /** @brief 本轮方案执行顺序视图。 */
        std::string_view Order;
        /** @brief 同步借用的输入轨迹。 */
        const OwnerTrace &Trace;
        /** @brief 执行约定名称视图。 */
        std::string_view Contract;
        /** @brief 语义模型名称视图。 */
        std::string_view SemanticModel;
        /** @brief 用于校验的预期总操作数。 */
        std::size_t ExpectedOperations;
        /** @brief 同步借用的测量结果。 */
        const OwnerMeasurement &Measurement;
    };

    /**
     * @brief 输出一个 owner 测量记录。
     * @param Report 已冻结的 owner、trace、窗口和指标快照；所有引用由调用方持有至返回。
     * @return preflight、操作和测量均有效时返回 true。
     */
    [[nodiscard]] auto PrintOwnerMeasurement(const OwnerMeasurementReport &Report)
        -> bool;

    /**
     * @brief 将布尔值表示为 JSON 字面量。
     * @param Value 待表示的布尔值。
     * @return 指向静态的 true 或 false 字面量。
     */
    [[nodiscard]] inline auto JsonBoolean(const bool Value) noexcept
        -> const char*
    {
        if (Value)
        {
            return "true";
        }
        return "false";
    }

    /**
     * @brief 获取 owner 对照方案的标签。
     * @param Baseline 是否运行基线方案。
     * @return 指向静态的 A 或 B 标签。
     */
    [[nodiscard]] inline auto OwnerVariantLabel(const bool Baseline) noexcept
        -> const char*
    {
        if (Baseline)
        {
            return "A";
        }
        return "B";
    }

    /**
     * @brief 获取 owner 对照方案的语义模型名称。
     * @param Baseline 是否运行基线方案。
     * @return 借用对应的静态模型名称。
     */
    [[nodiscard]] inline auto OwnerSemanticModel(const bool Baseline) noexcept
        -> std::string_view
    {
        if (Baseline)
        {
            return OwnerVariantA;
        }
        return OwnerVariantB;
    }

    /**
     * @brief 获取指定 owner 的执行约定名称。
     * @param Owner 同步借用的 owner 名称。
     * @return 指向静态的执行约定文本。
     */
    [[nodiscard]] inline auto OwnerExecutorContract(const std::string_view& Owner) noexcept
        -> const char*
    {
        if (Owner == "sni")
        {
            return "shared_const_profile_thread_local_candidate";
        }
        return "per_owner_instance_serial";
    }

    /**
     * @brief 获取 owner 对照轮次的顺序标签。
     * @param Round 同步借用的从零开始轮次。
     * @return 偶数轮借用 AB，奇数轮借用 BA。
     */
    [[nodiscard]] inline auto OwnerRoundOrder(const std::size_t& Round) noexcept
        -> std::string_view
    {
        if (Round % 2U == 0U)
        {
            return std::string_view{"AB"};
        }
        return std::string_view{"BA"};
    }

    /**
     * @brief 获取 owner 对照的状态文本。
     * @param Passed 对照是否通过。
     * @return 指向静态的 pass 或 fail 文本。
     */
    [[nodiscard]] inline auto OwnerStatusText(const bool Passed) noexcept
        -> const char*
    {
        if (Passed)
        {
            return "pass";
        }
        return "fail";
    }

    /**
     * @brief 转义报告中支持的 JSON 字符串字符。
     * @param Value 同步借用的原始文本。
     * @return 转义双引号、反斜线、换行、回车和制表符后的文本，不包含外围引号。
     */
    [[nodiscard]] auto JsonString(std::string_view Value)
        -> std::string;

    /** @brief 指定 owner 测量的并发度、操作种类和重复次数。 */
    struct OwnerMeasurementOptions final
    {
        /** @brief 启动的工作线程数。 */
        std::size_t Concurrency;
        /** @brief 工作项轮流执行的操作种类数。 */
        std::size_t OperationKinds;
        /** @brief 每种操作在各工作线程中的重复轮数。 */
        std::size_t RepeatCycles;
    };

    /**
     * @brief 持有一轮 owner 测量的工作线程、采样状态和结果。
     * @tparam Factory 创建对照工作项的工厂类型。
     * @note 工厂及工作项借用的对象须覆盖工作线程运行。
     */
    template <typename Factory>
    struct OwnerMeasurementRun final
    {
        /** @brief 本轮工作线程数。 */
        std::size_t Concurrency;
        /** @brief 工作项轮流执行的操作种类数。 */
        std::size_t OperationKinds;
        /** @brief 每个工作线程应执行的操作数。 */
        std::size_t Operations;
        /** @brief 创建每个工作项的工厂。 */
        Factory FactoryValue;
        /** @brief 本轮最终测量结果。 */
        OwnerMeasurement Result;
        /** @brief 各工作线程记录的每次操作耗时，单位纳秒。 */
        std::vector<std::vector<std::uint64_t>> Timings;
        /** @brief 各工作线程记录的操作及清理失败数。 */
        std::vector<std::size_t> Errors;
        /** @brief 本轮工作线程句柄。 */
        std::vector<std::thread> Threads;
        /** @brief 保护线程阶段计数及开始、结束标志的互斥锁。 */
        std::mutex GateMutex;
        /** @brief 通知工作线程阶段变化。 */
        std::condition_variable Gate;
        /** @brief 完成工作项初始化或初始化失败的线程数。 */
        std::size_t Ready{0};
        /** @brief 完成工作或初始化失败的线程数。 */
        std::size_t Done{0};
        /** @brief 退出测量阶段或初始化失败的线程数。 */
        std::size_t Exited{0};
        /** @brief 是否已放行工作线程。 */
        bool Begin{false};
        /** @brief 测量结束时间是否已记录。 */
        bool EndRecorded{false};
        /** @brief 首个工作项初始化异常。 */
        std::exception_ptr SetupFailure;
        /** @brief 采样线程是否继续采样。 */
        std::atomic<bool> Sampling{true};
        /** @brief 是否允许采样线程开始循环采样。 */
        std::atomic<bool> SampleBegin{false};
        /** @brief 当前采样是否计入测量窗口。 */
        std::atomic<bool> HeapWindowOpen{false};
        /** @brief 采样线程是否已就绪。 */
        std::atomic<bool> SamplerReady{false};
        /** @brief 窗口内采样到的工作集最大值，单位字节。 */
        std::atomic<std::uint64_t> MaxRss{0};
        /** @brief 窗口内采样到的私有提交量最大值，单位字节。 */
        std::atomic<std::uint64_t> MaxCommit{0};
        /** @brief 采样到的进程生命周期工作集峰值，单位字节。 */
        std::atomic<std::uint64_t> MaxLifetimeRss{0};
        /** @brief 测量窗口内的平台采样次数。 */
        std::atomic<std::size_t> PlatformSamples{0};
        /** @brief 本轮采样线程句柄。 */
        std::thread Sampler;
    };

    /** @brief 借用采样线程共享的标志和计数，借用对象须保持至采样线程退出。 */
    struct OwnerSamplerState final
    {
        /** @brief 借用的采样继续标志。 */
        std::atomic<bool> *Sampling;
        /** @brief 借用的采样开始标志。 */
        std::atomic<bool> *SampleBegin;
        /** @brief 借用的测量窗口标志。 */
        std::atomic<bool> *HeapWindowOpen;
        /** @brief 借用的采样线程就绪标志。 */
        std::atomic<bool> *SamplerReady;
        /** @brief 借用的工作集最大值，单位字节。 */
        std::atomic<std::uint64_t> *MaxRss;
        /** @brief 借用的私有提交量最大值，单位字节。 */
        std::atomic<std::uint64_t> *MaxCommit;
        /** @brief 借用的生命周期工作集峰值，单位字节。 */
        std::atomic<std::uint64_t> *MaxLifetimeRss;
        /** @brief 借用的平台采样次数。 */
        std::atomic<std::size_t> *PlatformSamples;
    };

    /**
     * @brief 等待开始信号并采集窗口内的进程内存峰值。
     * @param State 按值接收的借用指针集合，指向的对象须保持至线程退出。
     * @note 调用方须放行 SampleBegin，再以 Sampling 停止采样。
     */
    inline auto RunOwnerSampler(const OwnerSamplerState State)
        -> void
    {
        State.SamplerReady->store(true, std::memory_order_release);
        while (!State.SampleBegin->load(std::memory_order_acquire))
        {
            std::this_thread::yield();
        }
        while (State.Sampling->load(std::memory_order_acquire))
        {
            const auto Sample = ReadPlatformSample();
            if (State.HeapWindowOpen->load(std::memory_order_acquire))
            {
                State.PlatformSamples->fetch_add(1U, std::memory_order_relaxed);
                if (Sample.CurrentRssBytes)
                {
                    UpdateMaximum(*State.MaxRss, *Sample.CurrentRssBytes);
                }
                if (Sample.CurrentCommitBytes)
                {
                    UpdateMaximum(*State.MaxCommit, *Sample.CurrentCommitBytes);
                }
                if (Sample.LifetimePeakRssBytes)
                {
                    UpdateMaximum(*State.MaxLifetimeRss, *Sample.LifetimePeakRssBytes);
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }

    /**
     * @brief 初始化并执行一个测量工作项，记录耗时和失败。
     * @tparam Factory 创建工作项的工厂类型。
     * @param Run 借用的共享测量状态，须保持至线程退出。
     * @param Index 本工作线程在结果数组中的有效下标。
     * @note 工作结束后等待结束时间记录，初始化异常保存到 Run。
     */
    template <typename Factory>
    auto RunOwnerWorker(OwnerMeasurementRun<Factory> &Run, const std::size_t Index)
        -> void
    {
        auto &Local = Run.Timings[Index];
        using WorkerType = decltype(Run.FactoryValue());
        std::optional<WorkerType> Worker;
        try
        {
            Local.reserve(Run.Operations);
            Worker.emplace(Run.FactoryValue());
        }
        catch (...)
        {
            std::lock_guard Lock(Run.GateMutex);
            if (!Run.SetupFailure)
            {
                Run.SetupFailure = std::current_exception();
            }
            ++Run.Ready;
            ++Run.Done;
            ++Run.Exited;
            Run.Gate.notify_all();
            return;
        }
        {
            std::lock_guard Lock(Run.GateMutex);
            ++Run.Ready;
        }
        Run.Gate.notify_all();
        {
            std::unique_lock Lock(Run.GateMutex);
            Run.Gate.wait(Lock, [&Run] { return Run.Begin; });
            if (Run.SetupFailure)
            {
                ++Run.Done;
                ++Run.Exited;
                Run.Gate.notify_all();
                return;
            }
        }
        for (std::size_t Operation = 0; Operation < Run.Operations; ++Operation)
        {
            const auto Started = std::chrono::steady_clock::now();
            bool Correct = false;
            try
            {
                Correct = (*Worker)(Operation % Run.OperationKinds);
            }
            catch (...)
            {
                Correct = false;
            }
            const auto Finished = std::chrono::steady_clock::now();
            Local.push_back(static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(Finished - Started).count()));
            if (!Correct)
            {
                ++Run.Errors[Index];
            }
        }
        bool Clean = false;
        try
        {
            Clean = (*Worker).Cleanup();
        }
        catch (...)
        {
            Clean = false;
        }
        if (!Clean)
        {
            ++Run.Errors[Index];
        }
        {
            std::lock_guard Lock(Run.GateMutex);
            ++Run.Done;
        }
        Run.Gate.notify_all();
        {
            std::unique_lock Lock(Run.GateMutex);
            Run.Gate.wait(Lock, [&Run] { return Run.EndRecorded; });
        }
        {
            std::lock_guard ExitLock(Run.GateMutex);
            ++Run.Exited;
        }
        Run.Gate.notify_all();
    }

    /**
     * @brief 按并发度启动测量工作线程。
     * @tparam Factory 创建工作项的工厂类型。
     * @param Run 借用的测量状态，须保持至所有线程退出。
     */
    template <typename Factory>
    auto LaunchOwnerWorkers(OwnerMeasurementRun<Factory> &Run)
        -> void
    {
        Run.Threads.reserve(Run.Concurrency);
        for (std::size_t Index = 0; Index < Run.Concurrency; ++Index)
        {
            Run.Threads.emplace_back(RunOwnerWorker<Factory>, std::ref(Run), Index);
        }
    }

    /**
     * @brief 等待所有工作线程报告初始化结果。
     * @tparam Factory 创建工作项的工厂类型。
     * @param Run 借用的共享测量状态。
     */
    template <typename Factory>
    auto WaitForOwnerReady(OwnerMeasurementRun<Factory> &Run)
        -> void
    {
        std::unique_lock Lock(Run.GateMutex);
        Run.Gate.wait(Lock, [&Run] { return Run.Ready == Run.Concurrency; });
    }

    /**
     * @brief 等待所有工作线程报告工作结束或初始化失败。
     * @tparam Factory 创建工作项的工厂类型。
     * @param Run 借用的共享测量状态。
     */
    template <typename Factory>
    auto WaitForOwnerDone(OwnerMeasurementRun<Factory> &Run)
        -> void
    {
        std::unique_lock Lock(Run.GateMutex);
        Run.Gate.wait(Lock, [&Run] { return Run.Done == Run.Concurrency; });
    }

    /**
     * @brief 等待所有工作线程退出测量阶段。
     * @tparam Factory 创建工作项的工厂类型。
     * @param Run 借用的共享测量状态。
     */
    template <typename Factory>
    auto WaitForOwnerExited(OwnerMeasurementRun<Factory> &Run)
        -> void
    {
        std::unique_lock Lock(Run.GateMutex);
        Run.Gate.wait(Lock, [&Run] { return Run.Exited == Run.Concurrency; });
    }

    /**
     * @brief 等待并连接本轮所有工作线程。
     * @tparam Factory 创建工作项的工厂类型。
     * @param Run 持有待连接线程的测量状态。
     */
    template <typename Factory>
    auto JoinOwnerWorkers(OwnerMeasurementRun<Factory> &Run)
        -> void
    {
        for (auto &Thread : Run.Threads)
        {
            Thread.join();
        }
    }

    /**
     * @brief 记录初始化异常并等待全部工作线程退出。
     * @tparam Factory 创建工作项的工厂类型。
     * @param Run 包含非空初始化异常的测量状态。
     * @return 标记预检失败的测量结果。
     */
    template <typename Factory>
    auto CompleteOwnerSetupFailure(OwnerMeasurementRun<Factory> &Run)
        -> OwnerMeasurement
    {
        Run.Result.PreflightOk = false;
        try
        {
            std::rethrow_exception(Run.SetupFailure);
        }
        catch (const std::exception &Error)
        {
            Run.Result.PreflightError = Error.what();
        }
        catch (...)
        {
            Run.Result.PreflightError = "unknown setup exception";
        }
        {
            std::lock_guard Lock(Run.GateMutex);
            Run.Begin = true;
        }
        Run.Gate.notify_all();
        WaitForOwnerDone(Run);
        WaitForOwnerExited(Run);
        JoinOwnerWorkers(Run);
        return std::move(Run.Result);
    }

    /**
     * @brief 开始已就绪 worker 的测量窗口。
     * @tparam Factory 创建工作器的工厂类型。
     * @param Run 借用的测量状态，工作线程和采样线程须已启动。
     * @return 放行 worker 前记录的单调时钟起点。
     * @note 预采样和分配计数清零发生在计时起点之前。
     */
    template <typename Factory>
    auto StartOwnerMeasurement(OwnerMeasurementRun<Factory> &Run)
        -> std::chrono::steady_clock::time_point
    {
        while (!Run.SamplerReady.load(std::memory_order_acquire))
        {
            std::this_thread::yield();
        }
        AllocationMeasurementEnabled.store(false, std::memory_order_release);
        (void)ReadPlatformSample();
        Run.Result.Before = ReadPlatformSample();
        ResetAllocationCounters();
        AllocationMeasurementEnabled.store(true, std::memory_order_release);
        if (Run.Result.Before.CurrentRssBytes)
        {
            Run.MaxRss.store(*Run.Result.Before.CurrentRssBytes);
        }
        if (Run.Result.Before.CurrentCommitBytes)
        {
            Run.MaxCommit.store(*Run.Result.Before.CurrentCommitBytes);
        }
        if (Run.Result.Before.LifetimePeakRssBytes)
        {
            Run.MaxLifetimeRss.store(*Run.Result.Before.LifetimePeakRssBytes);
        }
        const auto Started = std::chrono::steady_clock::now();
        {
            std::lock_guard Lock(Run.GateMutex);
            Run.Begin = true;
        }
        Run.HeapWindowOpen.store(true, std::memory_order_release);
        Run.SampleBegin.store(true, std::memory_order_release);
        Run.Gate.notify_all();
        return Started;
    }

    /**
     * @brief 结束测量窗口并等待工作线程与采样线程退出。
     * @tparam Factory 创建工作器的工厂类型。
     * @param Run 借用的测量状态，工作器须已报告完成。
     * @param Started 测量窗口的单调时钟起点。
     * @return 汇总后的窗口、样本、分配和正确性结果。
     * @note 结束时钟在采样线程停止和工作线程退出之前读取。
     */
    template <typename Factory>
    auto CompleteOwnerMeasurement(
        OwnerMeasurementRun<Factory> &Run,
        const std::chrono::steady_clock::time_point Started)
        -> OwnerMeasurement
    {
        AllocationMeasurementEnabled.store(false, std::memory_order_release);
        Run.HeapWindowOpen.store(false, std::memory_order_release);
        const auto Finished = std::chrono::steady_clock::now();
        Run.Result.After = ReadPlatformSample();
        Run.Result.WallNanoseconds = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(Finished - Started).count());
        if (Run.Result.After.CurrentRssBytes)
        {
            UpdateMaximum(Run.MaxRss, *Run.Result.After.CurrentRssBytes);
        }
        if (Run.Result.After.CurrentCommitBytes)
        {
            UpdateMaximum(Run.MaxCommit, *Run.Result.After.CurrentCommitBytes);
        }
        if (Run.Result.After.LifetimePeakRssBytes)
        {
            UpdateMaximum(Run.MaxLifetimeRss, *Run.Result.After.LifetimePeakRssBytes);
        }
        if (Run.Result.Before.CurrentRssBytes || Run.Result.After.CurrentRssBytes)
        {
            Run.Result.RoundPeakRssBytes = Run.MaxRss.load(std::memory_order_relaxed);
        }
        if (Run.Result.Before.CurrentCommitBytes || Run.Result.After.CurrentCommitBytes)
        {
            Run.Result.RoundPeakCommitBytes = Run.MaxCommit.load(std::memory_order_relaxed);
        }
        if (Run.Result.Before.LifetimePeakRssBytes || Run.Result.After.LifetimePeakRssBytes)
        {
            Run.Result.LifetimePeakRssBytes = Run.MaxLifetimeRss.load(std::memory_order_relaxed);
        }
        Run.Sampling.store(false, std::memory_order_release);
        {
            std::lock_guard Lock(Run.GateMutex);
            Run.EndRecorded = true;
        }
        Run.Gate.notify_all();
        WaitForOwnerExited(Run);
        Run.Sampler.join();
        Run.Result.PlatformSamples = Run.PlatformSamples.load(std::memory_order_relaxed);
        JoinOwnerWorkers(Run);
#ifdef _WIN32
        if (Run.Result.PlatformSamples == 0U)
        {
            Run.Result.PreflightOk = false;
            Run.Result.PreflightError = "no 1ms platform sample captured";
        }
#endif
        if (!Run.Result.PreflightOk)
        {
            AllocationMeasurementEnabled.store(true, std::memory_order_release);
            return std::move(Run.Result);
        }
        for (auto &Local : Run.Timings)
        {
            Run.Result.Operations += Local.size();
            Run.Result.Timings.insert(Run.Result.Timings.end(), Local.begin(), Local.end());
        }
        for (const auto Error : Run.Errors)
        {
            Run.Result.Errors += Error;
        }
        Run.Result.Allocations = ReadAllocationCounters();
        AllocationMeasurementEnabled.store(true, std::memory_order_release);
        return std::move(Run.Result);
    }

    /**
     * @brief 启动工作线程和采样线程完成一轮测量。
     * @tparam Factory 创建工作项的工厂类型。
     * @param Options 同步借用的并发度及工作量配置。
     * @param FactoryValue 按值接收的工作项工厂。
     * @return 成功时返回汇总结果；工作项初始化失败时返回预检失败结果。
     * @note 工厂及工作项借用的对象须保持至线程退出。
     */
    template <typename Factory>
    [[nodiscard]] auto MeasureOwner(const OwnerMeasurementOptions &Options,
                                    Factory FactoryValue)
        -> OwnerMeasurement
    {
        OwnerMeasurementRun<Factory> Run{
            Options.Concurrency,
            Options.OperationKinds,
            Options.OperationKinds * Options.RepeatCycles,
            std::move(FactoryValue)};
        Run.Timings.resize(Options.Concurrency);
        Run.Result.Timings.reserve(Options.Concurrency * Run.Operations);
        Run.Errors.assign(Options.Concurrency, 0);
        LaunchOwnerWorkers(Run);
        WaitForOwnerReady(Run);
        if (Run.SetupFailure)
        {
            return CompleteOwnerSetupFailure(Run);
        }
        const OwnerSamplerState SamplerState{
            &Run.Sampling,
            &Run.SampleBegin,
            &Run.HeapWindowOpen,
            &Run.SamplerReady,
            &Run.MaxRss,
            &Run.MaxCommit,
            &Run.MaxLifetimeRss,
            &Run.PlatformSamples};
        Run.Sampler = std::thread(RunOwnerSampler, SamplerState);
        const auto Started = StartOwnerMeasurement(Run);
        WaitForOwnerDone(Run);
        return CompleteOwnerMeasurement(Run, Started);
    }
}
