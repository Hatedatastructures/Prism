/** @file T414SubmitBlockPerfSupport.hpp @brief T414 benchmark 进程身份与采样支持。 */
#pragma once

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <system_error>
#include <thread>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <psapi.h>
#include <windows.h>
#endif

namespace Prism::Testing::T414SubmitBlockPerf
{
    struct ProcessSample final
    {
        std::uint64_t User100ns{0};
        std::uint64_t Kernel100ns{0};
        bool Available{false};
    };

    [[nodiscard]] inline auto SampleProcess() noexcept -> ProcessSample
    {
        ProcessSample Result;
#ifdef _WIN32
        FILETIME CreateTime{};
        FILETIME ExitTime{};
        FILETIME KernelTime{};
        FILETIME UserTime{};
        if (GetProcessTimes(GetCurrentProcess(), &CreateTime, &ExitTime, &KernelTime, &UserTime) == FALSE)
            return Result;
        ULARGE_INTEGER User{};
        ULARGE_INTEGER Kernel{};
        User.LowPart = UserTime.dwLowDateTime;
        User.HighPart = UserTime.dwHighDateTime;
        Kernel.LowPart = KernelTime.dwLowDateTime;
        Kernel.HighPart = KernelTime.dwHighDateTime;
        Result.User100ns = User.QuadPart;
        Result.Kernel100ns = Kernel.QuadPart;
        Result.Available = true;
#endif
        return Result;
    }

    [[nodiscard]] inline auto ProcessPeakPrivateBytes() -> std::uint64_t
    {
#ifdef _WIN32
        PROCESS_MEMORY_COUNTERS_EX Counters{};
        Counters.cb = sizeof(Counters);
        if (::GetProcessMemoryInfo(::GetCurrentProcess(),
                reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&Counters), sizeof(Counters)) == 0)
            throw std::runtime_error("GetProcessMemoryInfo failed");
        return static_cast<std::uint64_t>(Counters.PeakPagefileUsage);
#else
        return 0U;
#endif
    }

    [[nodiscard]] inline auto WaitForRunnerGate() -> bool
    {
        const auto* ReadyPath = std::getenv("PRISM_T414_PERF_READY_FILE");
        const auto* GoPath = std::getenv("PRISM_T414_PERF_GO_FILE");
        if (!ReadyPath || !GoPath)
            return true;
        {
            std::ofstream Ready(ReadyPath);
            if (!Ready)
                return false;
        }
        const auto Deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (std::chrono::steady_clock::now() < Deadline)
        {
            std::error_code Error;
            if (std::filesystem::exists(GoPath, Error))
                return true;
            if (Error)
                return false;
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        return false;
    }
} // namespace Prism::Testing::T414SubmitBlockPerf
