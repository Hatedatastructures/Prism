/**
 * @file Http3BenchmarkSupport.hpp
 * @brief HTTP/3 性能测试的 CPU 边界与测量 marker。
 * @details 仅服务性能夹具；不进入生产库，也不改变 HTTP/3 公共契约。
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
    struct ProcessCpuSample final
    {
        std::uint64_t Creation100ns{0U};
        std::uint64_t ProcessCycles{0U};
        std::uint64_t Kernel100ns{0U};
        std::uint64_t User100ns{0U};
        std::int64_t QueryPerfCounter{0};
        std::int64_t QueryPerfFrequency{0};
        std::uint32_t ProcessId{0U};
        bool CycleTimerAvailable{false};
    };

    struct ProcessCpuInterval final
    {
        ProcessCpuSample Start;
        ProcessCpuSample End;
    };

    struct Http3RequestResult final
    {
        bool Success{false};
        bool FinalDone{false};
        std::size_t Connections{0U};
        std::size_t Requests{0U};
        std::size_t FailureIndex{0U};
        std::size_t RequestHeaderBytes{0U};
        std::size_t ResponseHeaderBytes{0U};
        std::size_t Bytes{0U};
        std::size_t ServerRequests{0U};
        std::size_t MalformedRequests{0U};
        bool CleanConnections{true};
        double WallSeconds{0.0};
        double CpuSeconds{0.0};
        double RequestCpuSeconds{0.0};
        double RequestsPerSecond{0.0};
        double ThroughputMiBPerSecond{0.0};
        double CpuSecondsPerGiB{0.0};
        double RequestCpuSecondsPerGiB{0.0};
        std::uint64_t ProcessCpuCycles{0U};
        std::uint64_t RequestCpuCycles{0U};
        std::uint64_t Kernel100ns{0U};
        std::uint64_t User100ns{0U};
        double CpuCyclesPerGiB{0.0};
        double RequestCpuCyclesPerGiB{0.0};
        ProcessCpuSample LifecycleCpuStarted;
        ProcessCpuSample LifecycleCpuEnded;
        std::vector<ProcessCpuInterval> RequestCpuIntervals;
        Prism::Fault::Code Failure{Prism::Fault::Code::Success};
    };

    inline auto RequireCounterDelta(const std::uint64_t Start, const std::uint64_t End,
        const char* const Name) -> std::uint64_t
    {
        if (End < Start)
        {
            throw std::runtime_error(std::string(Name) + " counter regressed");
        }
        return End - Start;
    }

    inline auto CpuSeconds(const ProcessCpuSample& Start, const ProcessCpuSample& End) -> double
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

    inline auto AccumulateRequestCpu(Http3RequestResult& Result, const ProcessCpuSample& Start,
        const ProcessCpuSample& End) -> void
    {
        Result.RequestCpuCycles +=
            RequireCounterDelta(Start.ProcessCycles, End.ProcessCycles, "process cycles");
        Result.RequestCpuSeconds += CpuSeconds(Start, End);
        Result.RequestCpuIntervals.push_back(ProcessCpuInterval{Start, End});
    }

    inline auto FinalizeLifecycleCpu(Http3RequestResult& Result, const ProcessCpuSample& Start,
        const ProcessCpuSample& End) -> void
    {
        Result.LifecycleCpuStarted = Start;
        Result.LifecycleCpuEnded = End;
        Result.ProcessCpuCycles =
            RequireCounterDelta(Start.ProcessCycles, End.ProcessCycles, "process cycles");
        Result.Kernel100ns = RequireCounterDelta(Start.Kernel100ns, End.Kernel100ns, "kernel CPU");
        Result.User100ns = RequireCounterDelta(Start.User100ns, End.User100ns, "user CPU");
        Result.CpuSeconds = CpuSeconds(Start, End);
    }

    inline auto FinalizeSessionMetrics(Http3RequestResult& Result) -> void
    {
        const auto GiB = static_cast<double>(Result.Bytes) / (1024.0 * 1024.0 * 1024.0);
        Result.RequestsPerSecond =
            Result.WallSeconds > 0.0 ? static_cast<double>(Result.Requests) / Result.WallSeconds : 0.0;
        Result.ThroughputMiBPerSecond = Result.WallSeconds > 0.0
            ? static_cast<double>(Result.Bytes) / (1024.0 * 1024.0) / Result.WallSeconds
            : 0.0;
        Result.CpuSecondsPerGiB = GiB > 0.0 ? Result.CpuSeconds / GiB : 0.0;
        Result.RequestCpuSecondsPerGiB = GiB > 0.0 ? Result.RequestCpuSeconds / GiB : 0.0;
        Result.CpuCyclesPerGiB = GiB > 0.0 ? static_cast<double>(Result.ProcessCpuCycles) / GiB : 0.0;
        Result.RequestCpuCyclesPerGiB = GiB > 0.0 ? static_cast<double>(Result.RequestCpuCycles) / GiB : 0.0;
    }

    inline auto AppendHttp3CpuTrace(const std::string_view Path, const std::string_view Arm,
        const Http3RequestResult& Result) -> void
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

    [[nodiscard]] inline auto ReadProcessCpuSample() -> ProcessCpuSample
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

    [[nodiscard]] inline auto ProcessCpuSeconds() -> double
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

    enum class BenchmarkMarkerStep : std::uint8_t
    {
        Ready,
        WarmupStart,
        WarmupEnd,
        MeasurementStart,
        MeasurementEnd,
        Completed,
    };

    class BenchmarkMarkerSequence final
    {
    public:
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

        [[nodiscard]] auto Enabled() const noexcept -> bool
        {
            return !MarkerPath_.empty();
        }

        auto Emit(const BenchmarkMarkerStep Step, const std::string_view AdditionalFields = {}) -> void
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

        auto WaitForAck(boost::asio::io_context& Io, const BenchmarkMarkerStep Step,
            const std::chrono::seconds Timeout) const -> boost::asio::awaitable<void>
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
        [[nodiscard]] static auto StepName(const BenchmarkMarkerStep Step) -> std::string_view
        {
            static constexpr std::array Names{std::string_view("ready"), std::string_view("warmup_start"),
                std::string_view("warmup_end"), std::string_view("measurement_start"),
                std::string_view("measurement_end"), std::string_view("completed")};
            return Names[static_cast<std::size_t>(Step)];
        }

        std::string MarkerPath_;
        std::string GoPath_;
        std::string StartAckPath_;
        std::string EndAckPath_;
        std::string Arm_;
        BenchmarkMarkerStep NextStep_{BenchmarkMarkerStep::Ready};
    };
} // namespace
