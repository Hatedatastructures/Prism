/**
 * @file CoalMetric.cpp
 * @brief DNS coalescer 的平台进程采样与计时窗口指标所有者。
 */

#include "Coalesce.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cctype>
#include <future>
#include <functional>
#include <memory>
#include <thread>

#ifdef _WIN32
#    if !defined(NOMINMAX)
#        define NOMINMAX
#    endif
#    include <windows.h>
#    include <psapi.h>
#endif

namespace DnsPerf
{
    /**
     * @brief 按最近等级计算实际样本分位数。
     * @param Values 按值接收的纳秒样本，函数会排序其副本。
     * @param Percent 分位百分数；大于 100 时按 100 处理。
     * @return 空样本返回零，零百分位返回最小值，其他返回相应排序位置的值。
     */
    [[nodiscard]] auto PercentileNs(std::vector<std::uint64_t> Values, std::size_t Percent)
        -> std::uint64_t
    {
        if (Values.empty()) return 0;
        std::sort(Values.begin(), Values.end());
        Percent = std::min(Percent, std::size_t{100});
        const auto Rank = (Values.size() * Percent + 99U) / 100U;
        if (Rank == 0U)
        {
            return Values[0U];
        }
        return Values[Rank - 1U];
    }

    /**
     * @brief 将错误文本中的空白替换为下划线。
     * @param Value 按值接收的错误文本。
     * @return 替换后的文本；输入为空时返回 none。
     */
    [[nodiscard]] auto ErrorToken(std::string Value)
        -> std::string
    {
        if (Value.empty()) return "none";
        for (auto &Character : Value)
        {
            if (std::isspace(static_cast<unsigned char>(Character))) Character = '_';
        }
        return Value;
    }

    /** @brief 保存进程采样协程的同步信号、计时器和采样峰值。 */
    struct DnsProcessSamplerState final
    {
        /** @brief 通知采样协程进入测量窗口的通道。 */
        std::shared_ptr<GateChannel> Begin;
        /** @brief 报告采样协程是否已准备等待启动的信号。 */
        std::shared_ptr<ReadySignal> Ready;
        /** @brief 报告采样循环结果的信号；不单独证明线程已退出。 */
        std::shared_ptr<ReadySignal> Done;
        /** @brief 在采样执行器上使用的周期计时器。 */
        std::shared_ptr<Net::steady_timer> Timer;
        /** @brief 跨线程发布的采样结束请求。 */
        std::atomic<bool> End{false};
        /** @brief 跨线程发布的采样截止时间，单位为单调时钟纳秒；零表示未设截止。 */
        std::atomic<std::uint64_t> EndNs{0};
        /** @brief 采样循环记录的样本数。 */
        std::size_t Samples{0};
        /** @brief 有效样本中的最大工作集字节数。 */
        std::size_t PeakWorkingSet{0};
        /** @brief 有效样本中的最大私有内存字节数。 */
        std::size_t PeakPrivateUsage{0};
        /** @brief 采样循环是否保持有效；读取时须先等待采样线程退出。 */
        bool Valid{true};
    };

    /** @brief 持有进程采样的事件循环、状态、线程和退出结果。 */
    struct DnsSamplerRuntime final
    {
        /** @brief 采样协程使用的独立事件循环。 */
        Net::io_context IoContext;
        /** @brief 采样协程和停止路径共享的状态。 */
        std::shared_ptr<DnsProcessSamplerState> State;
        /** @brief 驱动采样事件循环的线程。 */
        std::thread Thread;
        /** @brief 采样循环发布的完成结果。 */
        std::future<bool> Done;
    };

    /**
     * @brief 处理采样协程完成时未捕获的异常。
     * @param State 共享的采样状态。
     * @param Failure 协程异常；非空时向准备和完成信号发布失败。
     */
    auto CompleteSamplerStart(const std::shared_ptr<DnsProcessSamplerState> &State,
                              std::exception_ptr Failure)
        -> void
    {
        if (Failure)
        {
            State->Ready->Publish(false);
            State->Done->Publish(false);
        }
    }

#ifdef _WIN32
    /**
     * @brief 在 Windows 读取本进程的 CPU 时间和内存。
     * @return 用户态与内核态时间及内存采样；两项系统查询均成功时标记可用。
     */
    [[nodiscard]] auto SampleDnsProcess() -> DnsProcessSample
    {
        DnsProcessSample Result;
        FILETIME CreateTime{}, ExitTime{}, KernelTime{}, UserTime{};
        const auto TimesAvailable = GetProcessTimes(
            GetCurrentProcess(), &CreateTime, &ExitTime, &KernelTime, &UserTime) != FALSE;
        if (TimesAvailable)
        {
            ULARGE_INTEGER User{}, Kernel{};
            User.LowPart = UserTime.dwLowDateTime;
            User.HighPart = UserTime.dwHighDateTime;
            Kernel.LowPart = KernelTime.dwLowDateTime;
            Kernel.HighPart = KernelTime.dwHighDateTime;
            Result.User100ns = User.QuadPart;
            Result.Kernel100ns = Kernel.QuadPart;
        }
        PROCESS_MEMORY_COUNTERS_EX Counters{};
        Counters.cb = sizeof(Counters);
        const auto MemoryAvailable = K32GetProcessMemoryInfo(
            GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS *>(&Counters),
            sizeof(Counters)) != FALSE;
        if (MemoryAvailable)
        {
            Result.WorkingSet = Counters.WorkingSetSize;
            Result.PrivateUsage = Counters.PrivateUsage;
        }
        Result.Available = TimesAvailable && MemoryAvailable;
        return Result;
    }
#endif

    namespace
    {
        /**
         * @brief 在采样事件循环中唤醒启动等待并取消计时器。
         * @param State 同步借用的共享状态句柄。
         */
        auto WakeSamplerOnIo(const std::shared_ptr<DnsProcessSamplerState> &State)
            -> void
        {
            if (State->Begin)
            {
                (void)State->Begin->try_send(boost::system::error_code{});
            }
            if (State->Timer)
            {
                (void)State->Timer->cancel();
            }
        }

        /**
         * @brief 等待开始信号并周期采样，直到请求结束或发生错误。
         * @param State 借用的共享指针对象，调用方须保活该对象至协程结束。
         * @return 等待采样循环退出并发布完成信号；异常或等待失败会标记采样无效。
         * @note 完成信号在协程返回前发布；采样线程退出需另行等待。
         */
        auto RunDnsProcessSampler(
            const std::shared_ptr<DnsProcessSamplerState> &State)
            -> Net::awaitable<void>
        {
            try
            {
                const auto Executor = co_await Net::this_coro::executor;
                State->Timer = std::make_shared<Net::steady_timer>(Executor);
                State->Ready->Publish(true);
                boost::system::error_code BeginError;
                co_await State->Begin->async_receive(
                    Net::redirect_error(Net::use_awaitable, BeginError));
                if (BeginError)
                {
                    State->Valid = false;
                    State->Done->Publish(false);
                    co_return;
                }
#ifdef _WIN32
                while (!State->End.load(std::memory_order_acquire))
                {
                    const auto SampleStart = NowNs();
                    const auto Limit = State->EndNs.load(std::memory_order_acquire);
                    if (Limit != 0U && SampleStart >= Limit)
                    {
                        break;
                    }
                    const auto Sample = SampleDnsProcess();
                    const auto SampleEnd = NowNs();
                    if (Limit != 0U && SampleEnd > Limit)
                    {
                        break;
                    }
                    ++State->Samples;
                    if (!Sample.Available)
                    {
                        State->Valid = false;
                    }
                    else
                    {
                        State->PeakWorkingSet =
                            (std::max)(State->PeakWorkingSet, Sample.WorkingSet);
                        State->PeakPrivateUsage =
                            (std::max)(State->PeakPrivateUsage, Sample.PrivateUsage);
                    }
                    State->Timer->expires_after(std::chrono::milliseconds(1));
                    boost::system::error_code TimerError;
                    co_await State->Timer->async_wait(
                        Net::redirect_error(Net::use_awaitable, TimerError));
                    if (TimerError && !State->End.load(std::memory_order_acquire))
                    {
                        State->Valid = false;
                        break;
                    }
                }
#else
                while (!State->End.load(std::memory_order_acquire))
                {
                    State->Timer->expires_after(std::chrono::milliseconds(1));
                    boost::system::error_code TimerError;
                    co_await State->Timer->async_wait(
                        Net::redirect_error(Net::use_awaitable, TimerError));
                    if (TimerError && !State->End.load(std::memory_order_acquire))
                    {
                        State->Valid = false;
                        break;
                    }
                }
#endif
            }
            catch (...)
            {
                State->Valid = false;
                State->Ready->Publish(false);
            }
            State->Done->Publish(State->Valid);
            co_return;
        }

        /**
         * @brief 请求结束采样并等待采样线程退出。
         * @param Sampler 同步借用的采样器句柄；为空时返回默认指标。
         * @param EndNs 单调时钟截止时刻，单位纳秒；零不设置采样截止。
         * @return 线程退出后的采样次数、峰值和有效状态。
         * @note 完成信号最多等待五秒，随后仍会 join，线程退出没有此时限保证。
         * @note 采样仅使用采样开始时观察到的截止值；不能据此保证严格窗口截断。
         */
        auto StopDnsProcessSampler(const DnsSamplerHandle &Sampler,
                                   const std::uint64_t EndNs)
            -> DnsSamplerMetrics
        {
            if (!Sampler || !Sampler->State)
            {
                return {};
            }
            const auto State = Sampler->State;
            State->EndNs.store(EndNs, std::memory_order_release);
            State->End.store(true, std::memory_order_release);
            Net::post(Sampler->IoContext, std::bind_front(WakeSamplerOnIo, State));
            if (Sampler->Done.valid())
            {
                (void)Sampler->Done.wait_for(std::chrono::seconds(5));
            }
            if (Sampler->Thread.joinable())
            {
                Sampler->Thread.join();
            }
            return DnsSamplerMetrics{
                State->Samples, State->PeakWorkingSet, State->PeakPrivateUsage, State->Valid};
        }
    } // namespace

    /**
     * @brief 创建采样事件循环并等待协程准备。
     * @return 准备成功时返回采样器；未及时准备或准备失败时停止采样并返回空句柄。
     * @note 初始化或启动线程时的异常向调用方传播。
     */
    auto StartDnsProcessSampler()
        -> DnsSamplerHandle
    {
        const auto Sampler = std::make_shared<DnsSamplerRuntime>();
        Sampler->State = std::make_shared<DnsProcessSamplerState>();
        Sampler->State->Begin = std::make_shared<GateChannel>(Sampler->IoContext.get_executor(), 1);
        Sampler->State->Ready = std::make_shared<ReadySignal>();
        Sampler->State->Done = std::make_shared<ReadySignal>();
        auto ReadyFuture = Sampler->State->Ready->Promise.get_future();
        Sampler->Done = Sampler->State->Done->Promise.get_future();
        Net::co_spawn(
            Sampler->IoContext,
            RunDnsProcessSampler(Sampler->State),
            std::bind_front(CompleteSamplerStart, Sampler->State));
        Sampler->Thread = std::thread([Sampler] { Sampler->IoContext.run(); });
        if (ReadyFuture.wait_for(std::chrono::seconds(2)) != std::future_status::ready ||
            !ReadyFuture.get())
        {
            (void)StopDnsProcessSampler(Sampler, NowNs());
            return {};
        }
        return Sampler;
    }

    /**
     * @brief 向采样器事件循环投递开始信号。
     * @param Sampler 同步借用的采样器句柄；为空时不操作。
     */
    auto BeginDnsProcessSampler(const DnsSamplerHandle &Sampler)
        -> void
    {
        if (!Sampler || !Sampler->State)
        {
            return;
        }
        Net::post(Sampler->IoContext, [State = Sampler->State]
        { (void)State->Begin->try_send(boost::system::error_code{}); });
    }

    /**
     * @brief 请求结束并收取进程采样结果。
     * @param Sampler 同步借用的采样器句柄；为空时返回默认指标。
     * @param EndNs 单调时钟截止时刻，单位纳秒；零不设置采样截止。
     * @return 采样线程退出后的指标；完成信号超时后仍需等待线程 join。
     */
    auto FinishDnsProcessSampler(
        const DnsSamplerHandle &Sampler, const std::uint64_t EndNs)
        -> DnsSamplerMetrics
    {
        return StopDnsProcessSampler(Sampler, EndNs);
    }

} // namespace DnsPerf
