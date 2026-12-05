/**
 * @file H3Bench.hpp
 * @brief 为 HTTP/3 基准提供 CPU 计时边界和测量标记。
 */

#pragma once

#include <Prism/Foundation/Fault/Code.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#else
#include <time.h>
#include <unistd.h>
#endif

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace
{
    /** @brief 保存一次 HTTP/3 基准进程 CPU 与计时器采样。 */
    struct ProcessCpuSample final
    {
        /** @brief 进程创建时间，单位为 100 纳秒。 */
        std::uint64_t Creation100ns{0U};
        /** @brief 进程累计 CPU 周期数。 */
        std::uint64_t ProcessCycles{0U};
        /** @brief 进程累计内核 CPU 时间，单位为 100 纳秒。 */
        std::uint64_t Kernel100ns{0U};
        /** @brief 进程累计用户 CPU 时间，单位为 100 纳秒。 */
        std::uint64_t User100ns{0U};
        /** @brief 采样时性能计数器值。 */
        std::int64_t QueryPerfCounter{0};
        /** @brief 性能计数器频率。 */
        std::int64_t QueryPerfFrequency{0};
        /** @brief 采样进程标识。 */
        std::uint32_t ProcessId{0U};
        /** @brief 周期与性能计数器查询是否成功。 */
        bool CycleTimerAvailable{false};
    };

    /** @brief 保存一次请求 CPU 采样区间的起止快照。 */
    struct ProcessCpuInterval final
    {
        /** @brief 请求开始时的进程采样。 */
        ProcessCpuSample Start;
        /** @brief 请求结束时的进程采样。 */
        ProcessCpuSample End;
    };

    /** @brief 汇总 HTTP/3 请求、连接、CPU 和正确性结果。 */
    struct Http3RequestResult final
    {
        /** @brief 工作负载的整体正确性结果。 */
        bool Success{false};
        /** @brief 会话模式是否完成预期数量的最终响应。 */
        bool FinalDone{false};
        /** @brief 会话模式创建的连接数。 */
        std::size_t Connections{0U};
        /** @brief 成功完成的请求数。 */
        std::size_t Requests{0U};
        /** @brief 会话模式记录的失败请求下标。 */
        std::size_t FailureIndex{0U};
        /** @brief 成功请求累计的请求头字节数。 */
        std::size_t RequestHeaderBytes{0U};
        /** @brief 成功请求累计的响应头字节数。 */
        std::size_t ResponseHeaderBytes{0U};
        /** @brief 累计请求头与响应头的总字节数。 */
        std::size_t Bytes{0U};
        /** @brief 服务端记录的请求数。 */
        std::size_t ServerRequests{0U};
        /** @brief 服务端记录的格式错误请求数。 */
        std::size_t MalformedRequests{0U};
        /** @brief 已检查连接是否均清理成功。 */
        bool CleanConnections{true};
        /** @brief 大头部用例累计请求墙钟；A/B 模式包含建连和退休。 */
        double WallSeconds{0.0};
        /** @brief 进程 CPU 耗时，单位秒；测量范围由工作负载决定。 */
        double CpuSeconds{0.0};
        /** @brief A/B 模式各次 SendRequestOnce 期间的进程 CPU 时间之和。 */
        double RequestCpuSeconds{0.0};
        /** @brief 按墙钟时间计算的每秒请求数。 */
        double RequestsPerSecond{0.0};
        /** @brief 按头部总字节和墙钟时间计算的 MiB 每秒。 */
        double ThroughputMiBPerSecond{0.0};
        /** @brief 每 GiB 头部数据对应的进程 CPU 秒数。 */
        double CpuSecondsPerGiB{0.0};
        /** @brief 每 GiB 头部数据对应的请求区间 CPU 秒数。 */
        double RequestCpuSecondsPerGiB{0.0};
        /** @brief 生命周期区间累计的进程 CPU 周期数。 */
        std::uint64_t ProcessCpuCycles{0U};
        /** @brief 各请求区间累计的进程 CPU 周期数。 */
        std::uint64_t RequestCpuCycles{0U};
        /** @brief 生命周期区间的内核 CPU 时间，单位为 100 纳秒。 */
        std::uint64_t Kernel100ns{0U};
        /** @brief 生命周期区间的用户 CPU 时间，单位为 100 纳秒。 */
        std::uint64_t User100ns{0U};
        /** @brief 每 GiB 头部数据对应的生命周期 CPU 周期数。 */
        double CpuCyclesPerGiB{0.0};
        /** @brief 每 GiB 头部数据对应的请求区间 CPU 周期数。 */
        double RequestCpuCyclesPerGiB{0.0};
        /** @brief 生命周期区间开始时的进程采样。 */
        ProcessCpuSample LifecycleCpuStarted;
        /** @brief 生命周期区间结束时的进程采样。 */
        ProcessCpuSample LifecycleCpuEnded;
        /** @brief 按请求顺序保存的 CPU 采样区间。 */
        std::vector<ProcessCpuInterval> RequestCpuIntervals;
        /** @brief 会话模式记录的请求或响应失败码。 */
        Prism::Fault::Code Failure{Prism::Fault::Code::Success};
    };

    /**
     * @brief 计算单调计数器的增量。
     * @param Start 起始计数。
     * @param End 结束计数。
     * @param Name 借用的非空计数器名称，用于异常消息。
     * @return 结束值减去起始值；计数倒退时抛出异常。
     */
    inline auto RequireCounterDelta(const std::uint64_t Start, const std::uint64_t End,
        const char* const Name)
        -> std::uint64_t
    {
        if (End < Start)
        {
            throw std::runtime_error(std::string(Name) + " counter regressed");
        }
        return End - Start;
    }

    /**
     * @brief 计算同一进程采样区间的 CPU 秒数。
     * @param Start 同步借用的起始采样。
     * @param End 同步借用的结束采样。
     * @return 内核和用户 CPU 时间差之和，单位秒；身份不匹配或计数倒退时抛出异常。
     */
    inline auto CpuSeconds(const ProcessCpuSample& Start, const ProcessCpuSample& End)
        -> double
    {
        if (!Start.CycleTimerAvailable || !End.CycleTimerAvailable || Start.ProcessId == 0U ||
            Start.Creation100ns == 0U || Start.ProcessId != End.ProcessId ||
            Start.Creation100ns != End.Creation100ns || Start.QueryPerfFrequency <= 0 ||
            Start.QueryPerfFrequency != End.QueryPerfFrequency ||
            End.QueryPerfCounter < Start.QueryPerfCounter)
        {
            throw std::runtime_error("CPU boundary identity mismatch");
        }
        const auto Kernel = RequireCounterDelta(Start.Kernel100ns, End.Kernel100ns, "kernel CPU");
        const auto User = RequireCounterDelta(Start.User100ns, End.User100ns, "user CPU");
        return static_cast<double>(Kernel + User) / 10000000.0;
    }

    /**
     * @brief 累计一个请求区间的 CPU 数据。
     * @param Result 接收周期、秒数和区间的结果。
     * @param Start 同步借用的起始采样。
     * @param End 同步借用的结束采样。
     * @note 采样身份无效或计数倒退时抛出异常，结果可能已部分更新。
     */
    inline auto AccumulateRequestCpu(Http3RequestResult& Result, const ProcessCpuSample& Start,
        const ProcessCpuSample& End)
        -> void
    {
        Result.RequestCpuCycles +=
            RequireCounterDelta(Start.ProcessCycles, End.ProcessCycles, "process cycles");
        Result.RequestCpuSeconds += CpuSeconds(Start, End);
        Result.RequestCpuIntervals.push_back(ProcessCpuInterval{Start, End});
    }

    /**
     * @brief 计算生命周期区间的 CPU 数据。
     * @param Result 接收边界和 CPU 指标的结果。
     * @param Start 同步借用的起始采样。
     * @param End 同步借用的结束采样。
     * @note 采样身份无效或计数倒退时抛出异常，结果可能已部分更新。
     */
    inline auto FinalizeLifecycleCpu(Http3RequestResult& Result, const ProcessCpuSample& Start,
        const ProcessCpuSample& End)
        -> void
    {
        Result.LifecycleCpuStarted = Start;
        Result.LifecycleCpuEnded = End;
        Result.ProcessCpuCycles =
            RequireCounterDelta(Start.ProcessCycles, End.ProcessCycles, "process cycles");
        Result.Kernel100ns = RequireCounterDelta(Start.Kernel100ns, End.Kernel100ns, "kernel CPU");
        Result.User100ns = RequireCounterDelta(Start.User100ns, End.User100ns, "user CPU");
        Result.CpuSeconds = CpuSeconds(Start, End);
    }

    /**
     * @brief 根据已记录的字节数和计时归一化会话指标。
     * @param[in,out] Result 提供原始计数与时间，并接收吞吐及 CPU 指标。
     */
    inline auto FinalizeSessionMetrics(Http3RequestResult& Result)
        -> void
    {
        const auto GiB = static_cast<double>(Result.Bytes) / (1024.0 * 1024.0 * 1024.0);
        if (Result.WallSeconds > 0.0)
        {
            Result.RequestsPerSecond = static_cast<double>(Result.Requests) / Result.WallSeconds;
        }
        else
        {
            Result.RequestsPerSecond = 0.0;
        }
        if (Result.WallSeconds > 0.0)
        {
            Result.ThroughputMiBPerSecond =
                static_cast<double>(Result.Bytes) / (1024.0 * 1024.0) / Result.WallSeconds;
        }
        else
        {
            Result.ThroughputMiBPerSecond = 0.0;
        }
        if (GiB > 0.0)
        {
            Result.CpuSecondsPerGiB = Result.CpuSeconds / GiB;
        }
        else
        {
            Result.CpuSecondsPerGiB = 0.0;
        }
        if (GiB > 0.0)
        {
            Result.RequestCpuSecondsPerGiB = Result.RequestCpuSeconds / GiB;
        }
        else
        {
            Result.RequestCpuSecondsPerGiB = 0.0;
        }
        if (GiB > 0.0)
        {
            Result.CpuCyclesPerGiB = static_cast<double>(Result.ProcessCpuCycles) / GiB;
        }
        else
        {
            Result.CpuCyclesPerGiB = 0.0;
        }
        if (GiB > 0.0)
        {
            Result.RequestCpuCyclesPerGiB = static_cast<double>(Result.RequestCpuCycles) / GiB;
        }
        else
        {
            Result.RequestCpuCyclesPerGiB = 0.0;
        }
    }

    /**
     * @brief 覆盖写入生命周期、请求区间和汇总 CPU 轨迹。
     * @param Path 同步借用的输出路径。
     * @param Arm 同步借用的对照方案名称。
     * @param Result 同步借用的已采集结果。
     * @note 无法打开或写入时抛出异常。
     */
    inline auto AppendHttp3CpuTrace(const std::string_view Path, const std::string_view Arm,
        const Http3RequestResult& Result)
        -> void
    {
        std::ofstream Output(std::string(Path), std::ios::out | std::ios::trunc);
        if (!Output)
        {
            throw std::runtime_error("failed to open T200 CPU trace");
        }
        const auto WriteSample = [&Output](const std::string_view Record, const std::string_view Boundary,
                                     const std::size_t Index, const ProcessCpuSample& Sample)
        {
            Output << "{\"record\":\"" << Record << "\",\"boundary\":\"" << Boundary
                   << "\",\"index\":" << Index << ",\"pid\":" << Sample.ProcessId
                   << ",\"creation_100ns\":" << Sample.Creation100ns << ",\"cycles\":" << Sample.ProcessCycles
                   << ",\"kernel_100ns\":" << Sample.Kernel100ns << ",\"user_100ns\":" << Sample.User100ns
                   << ",\"qpc\":" << Sample.QueryPerfCounter << ",\"qpf\":" << Sample.QueryPerfFrequency
                   << "}\n";
        };
        WriteSample("lifecycle", "start", 0U, Result.LifecycleCpuStarted);
        WriteSample("lifecycle", "end", 0U, Result.LifecycleCpuEnded);
        for (std::size_t Index = 0U; Index < Result.RequestCpuIntervals.size(); ++Index)
        {
            WriteSample("request", "start", Index, Result.RequestCpuIntervals[Index].Start);
            WriteSample("request", "end", Index, Result.RequestCpuIntervals[Index].End);
        }
        Output << std::setprecision(17);
        Output << "{\"record\":\"summary\",\"arm\":\"" << Arm << "\",\"bytes\":" << Result.Bytes
               << ",\"requests\":" << Result.Requests << ",\"connections\":" << Result.Connections
               << ",\"pid\":" << Result.LifecycleCpuStarted.ProcessId
               << ",\"creation_100ns\":" << Result.LifecycleCpuStarted.Creation100ns
               << ",\"qpf\":" << Result.LifecycleCpuStarted.QueryPerfFrequency
               << ",\"process_cycles\":" << Result.ProcessCpuCycles
               << ",\"request_cycles\":" << Result.RequestCpuCycles << ",\"cpu_s\":" << Result.CpuSeconds
               << ",\"request_cpu_s\":" << Result.RequestCpuSeconds << "}\n";
        if (!Output)
        {
            throw std::runtime_error("failed to write T200 CPU trace");
        }
    }

    /**
     * @brief 采样当前进程身份、累计 CPU 时间和计时器。
     * @return Windows 返回进程采样，查询失败时抛出异常；其他平台返回零值。
     */
    [[nodiscard]] inline auto ReadProcessCpuSample()
        -> ProcessCpuSample
    {
        ProcessCpuSample Sample;
#if defined(_WIN32)
        FILETIME Creation{};
        FILETIME Exit{};
        FILETIME Kernel{};
        FILETIME User{};
        if (::GetProcessTimes(::GetCurrentProcess(), &Creation, &Exit, &Kernel, &User) == 0)
        {
            throw std::runtime_error("GetProcessTimes failed");
        }
        const auto ToTicks = [](const FILETIME Value) -> std::uint64_t
        { return (static_cast<std::uint64_t>(Value.dwHighDateTime) << 32U) | Value.dwLowDateTime; };
        Sample.Creation100ns = ToTicks(Creation);
        Sample.Kernel100ns = ToTicks(Kernel);
        Sample.User100ns = ToTicks(User);
        Sample.ProcessId = ::GetCurrentProcessId();
        LARGE_INTEGER Counter{};
        LARGE_INTEGER Frequency{};
        if (::QueryProcessCycleTime(::GetCurrentProcess(), &Sample.ProcessCycles) == 0 ||
            ::QueryPerformanceCounter(&Counter) == 0 || ::QueryPerformanceFrequency(&Frequency) == 0)
        {
            throw std::runtime_error("process/cycle timer query failed");
        }
        Sample.QueryPerfCounter = Counter.QuadPart;
        Sample.QueryPerfFrequency = Frequency.QuadPart;
        if (Sample.Creation100ns == 0U || Sample.ProcessId == 0U || Sample.QueryPerfFrequency <= 0)
        {
            throw std::runtime_error("invalid process/cycle timer identity");
        }
        Sample.CycleTimerAvailable = true;
#endif
        return Sample;
    }

    /**
     * @brief 读取当前进程累计 CPU 秒数。
     * @return 进程 CPU 秒数；Windows 或 Linux 查询失败时抛出异常。
     */
    [[nodiscard]] inline auto ProcessCpuSeconds()
        -> double
    {
        const auto Sample = ReadProcessCpuSample();
#if defined(_WIN32)
        return static_cast<double>(Sample.Kernel100ns + Sample.User100ns) / 10000000.0;
#elif defined(__linux__)
        timespec Value{};
        if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &Value) != 0)
        {
            throw std::runtime_error("clock_gettime(CLOCK_PROCESS_CPUTIME_ID) failed");
        }
        return static_cast<double>(Value.tv_sec) + static_cast<double>(Value.tv_nsec) / 1000000000.0;
#else
        return static_cast<double>(std::clock()) / static_cast<double>(CLOCKS_PER_SEC);
#endif
    }

    /** @brief HTTP/3 基准按序发出的阶段标记。 */
    enum class BenchmarkMarkerStep : std::uint8_t
    {
        /** @brief 准备就绪。 */
        Ready,
        /** @brief 预热开始。 */
        WarmupStart,
        /** @brief 预热结束。 */
        WarmupEnd,
        /** @brief 测量开始。 */
        MeasurementStart,
        /** @brief 测量结束。 */
        MeasurementEnd,
        /** @brief 基准流程完成。 */
        Completed,
    };

    /** @brief 按顺序输出 HTTP/3 基准阶段标记并等待运行器屏障。 */
    class BenchmarkMarkerSequence final
    {
    public:
        /**
         * @brief 按环境配置初始化阶段标记与屏障路径。
         * @param Arm 同步复制的对照方案名称。
         * @note 未配置标记路径时不启用；路径缺失、冲突或初始化失败时抛出异常。
         */
        explicit BenchmarkMarkerSequence(const std::string_view Arm)
        {
            const char* MarkerValue = std::getenv("PRISM_HTTP3_MARKER_PATH");
            if (!MarkerValue || *MarkerValue == '\0')
            {
                return;
            }
            const char* GoValue = std::getenv("PRISM_HTTP3_GO_PATH");
            if (!GoValue || *GoValue == '\0')
            {
                throw std::runtime_error("PRISM_HTTP3_GO_PATH is required with PRISM_HTTP3_MARKER_PATH");
            }
            const char* StartAckValue = std::getenv("PRISM_HTTP3_START_ACK_PATH");
            const char* EndAckValue = std::getenv("PRISM_HTTP3_END_ACK_PATH");
            if (!StartAckValue || *StartAckValue == '\0' || !EndAckValue || *EndAckValue == '\0')
            {
                throw std::runtime_error(
                    "PRISM_HTTP3_START_ACK_PATH and PRISM_HTTP3_END_ACK_PATH are required with markers");
            }
            MarkerPath_ = MarkerValue;
            GoPath_ = GoValue;
            StartAckPath_ = StartAckValue;
            EndAckPath_ = EndAckValue;
            Arm_ = Arm;
            if (MarkerPath_ == GoPath_ || MarkerPath_ == StartAckPath_ || MarkerPath_ == EndAckPath_ ||
                GoPath_ == StartAckPath_ || GoPath_ == EndAckPath_ || StartAckPath_ == EndAckPath_ ||
                std::filesystem::exists(GoPath_) || std::filesystem::exists(StartAckPath_) ||
                std::filesystem::exists(EndAckPath_))
            {
                throw std::runtime_error("HTTP/3 benchmark barrier path is stale or aliases another path");
            }
            std::ofstream Clear(MarkerPath_, std::ios::out | std::ios::trunc);
            if (!Clear)
            {
                throw std::runtime_error("failed to initialize HTTP/3 benchmark marker");
            }
        }

        /**
         * @brief 查询阶段标记是否启用。
         * @return 配置了标记路径时为 true，否则为 false。
         */
        [[nodiscard]] auto Enabled() const noexcept
            -> bool
        {
            return !MarkerPath_.empty();
        }

        /**
         * @brief 按顺序追加阶段标记。
         * @param Step 本次应输出的阶段。
         * @param AdditionalFields 同步借用的附加 JSON 字段文本，可为空。
         * @note 未启用时不操作；顺序错误或写入失败时抛出异常。
         */
        auto Emit(const BenchmarkMarkerStep Step, const std::string_view AdditionalFields = {})
            -> void
        {
            if (!Enabled())
            {
                return;
            }
            if (static_cast<std::uint8_t>(Step) != static_cast<std::uint8_t>(NextStep_))
            {
                throw std::runtime_error("HTTP/3 benchmark marker sequence violation");
            }
            std::ofstream Output(MarkerPath_, std::ios::out | std::ios::app);
            const auto Timestamp = std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::system_clock::now().time_since_epoch())
                                       .count();
            Output << "{\"event\":\"" << StepName(Step) << "\",\"arm\":\"" << Arm_
                   << "\",\"timestamp_ns\":" << Timestamp;
#if defined(_WIN32)
            Output << ",\"pid\":" << ::GetCurrentProcessId();
#else
            Output << ",\"pid\":" << ::getpid();
#endif
            if (!AdditionalFields.empty())
            {
                Output << ',' << AdditionalFields;
            }
            Output << "}\n";
            Output.flush();
            if (!Output)
            {
                throw std::runtime_error("failed to write HTTP/3 benchmark marker");
            }
            NextStep_ = static_cast<BenchmarkMarkerStep>(static_cast<std::uint8_t>(Step) + 1U);
        }

        /**
         * @brief 等待运行器创建放行文件。
         * @param Io 驱动计时器的事件循环，须保持有效至协程结束。
         * @param Timeout 最长等待时间。
         * @return 等待文件出现；未启用标记时立即结束，超时或计时器失败时抛出异常。
         * @note 本对象须保持有效至协程结束。
         */
        auto WaitForGo(boost::asio::io_context& Io, const std::chrono::seconds Timeout) const
            -> boost::asio::awaitable<void>
        {
            if (!Enabled())
            {
                co_return;
            }
            const auto Deadline = std::chrono::steady_clock::now() + Timeout;
            auto Timer = boost::asio::steady_timer(Io);
            while (!std::filesystem::exists(GoPath_))
            {
                if (std::chrono::steady_clock::now() >= Deadline)
                {
                    throw std::runtime_error("HTTP/3 benchmark GO barrier timed out");
                }
                Timer.expires_after(std::chrono::milliseconds(10));
                boost::system::error_code ErrorCode;
                co_await Timer.async_wait(boost::asio::redirect_error(boost::asio::use_awaitable, ErrorCode));
                if (ErrorCode)
                {
                    throw boost::system::system_error(ErrorCode);
                }
            }
        }

        /**
         * @brief 等待测量起点或终点的确认文件。
         * @param Io 驱动计时器的事件循环，须保持有效至协程结束。
         * @param Step 测量起点或终点标记。
         * @param Timeout 最长等待时间。
         * @return 等待对应文件出现；未启用标记时立即结束，无效标记或等待失败时抛出异常。
         * @note 本对象须保持有效至协程结束。
         */
        auto WaitForAck(boost::asio::io_context& Io, const BenchmarkMarkerStep Step,
            const std::chrono::seconds Timeout) const
            -> boost::asio::awaitable<void>
        {
            if (!Enabled())
            {
                co_return;
            }
            const std::string* AckPath = nullptr;
            if (Step == BenchmarkMarkerStep::MeasurementStart)
            {
                AckPath = &StartAckPath_;
            }
            else if (Step == BenchmarkMarkerStep::MeasurementEnd)
            {
                AckPath = &EndAckPath_;
            }
            else
            {
                throw std::runtime_error("HTTP/3 benchmark ACK requested for a non-measurement marker");
            }
            const auto Deadline = std::chrono::steady_clock::now() + Timeout;
            auto Timer = boost::asio::steady_timer(Io);
            while (!std::filesystem::exists(*AckPath))
            {
                if (std::chrono::steady_clock::now() >= Deadline)
                {
                    throw std::runtime_error("HTTP/3 benchmark ACK barrier timed out");
                }
                Timer.expires_after(std::chrono::milliseconds(10));
                boost::system::error_code ErrorCode;
                co_await Timer.async_wait(boost::asio::redirect_error(boost::asio::use_awaitable, ErrorCode));
                if (ErrorCode)
                {
                    throw boost::system::system_error(ErrorCode);
                }
            }
        }

    private:
        /**
         * @brief 获取阶段对应的静态名称。
         * @param Step 有效的阶段枚举值。
         * @return 指向静态名称的视图。
         */
        [[nodiscard]] static auto StepName(const BenchmarkMarkerStep Step)
            -> std::string_view
        {
            static constexpr std::array Names{std::string_view("ready"), std::string_view("warmup_start"),
                std::string_view("warmup_end"), std::string_view("measurement_start"),
                std::string_view("measurement_end"), std::string_view("completed")};
            return Names[static_cast<std::size_t>(Step)];
        }

        /** @brief 阶段标记输出路径。 */
        std::string MarkerPath_;
        /** @brief 运行器放行文件路径。 */
        std::string GoPath_;
        /** @brief 测量开始确认文件路径。 */
        std::string StartAckPath_;
        /** @brief 测量结束确认文件路径。 */
        std::string EndAckPath_;
        /** @brief 对照方案名称。 */
        std::string Arm_;
        /** @brief 下一次允许输出的阶段。 */
        BenchmarkMarkerStep NextStep_{BenchmarkMarkerStep::Ready};
    };
} // namespace
