/**
 * @file TrustT414Util.hpp
 * @brief T414 benchmark 进程身份与采样支持。
 */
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
// clang-format off
#include <psapi.h>
#include <windows.h>
// clang-format on
#endif

namespace Prism::Testing::T414SubmitBlockPerf
{
    /** @brief 保存进程 CPU 时间采样及采样是否可用。 */
    struct ProcessSample final
    {
        /** @brief 进程用户态时间，单位为 100 纳秒。 */
        std::uint64_t User100ns{0};
        /** @brief 进程内核态时间，单位为 100 纳秒。 */
        std::uint64_t Kernel100ns{0};
        /** @brief Windows 进程时间采样成功时为真。 */
        bool Available{false};
    };

    /**
     * @brief 采样当前进程的累计 CPU 时间。
     * @return Windows 采样成功时返回时间；失败或其他平台返回不可用的零值。
     */
    [[nodiscard]] inline auto SampleProcess() noexcept
        -> ProcessSample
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

    /**
     * @brief 查询当前进程的峰值提交量。
     * @return Windows 返回 PeakPagefileUsage，其他平台返回零；查询失败时抛出异常。
     */
    [[nodiscard]] inline auto ProcessPeakPrivateBytes()
        -> std::uint64_t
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

    /**
     * @brief 使用环境变量指定的文件与运行器同步。
     * @return 未同时配置两个路径或已观察到放行文件时为真；创建失败、查询失败或超时为假。
     * @note 同时配置时创建或截断就绪文件，并最多等待 30 秒。
     */
    [[nodiscard]] inline auto WaitForRunnerGate()
        -> bool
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
