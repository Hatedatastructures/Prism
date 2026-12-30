/**
 * @file CpuTime.hpp
 * @brief 多流基准的进程 CPU 计时与耗时样本统计。
 */
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace
{
    /** @brief 保存一次进程 CPU 时间采样；非 Windows 使用进程时钟。 */
    struct CpuSample final
    {
        /** @brief Windows 用户态时间的 100 纳秒单位数；其他平台为进程时钟刻度。 */
        std::uint64_t User{0U};
        /** @brief Windows 内核态时间的 100 纳秒单位数；其他平台为零。 */
        std::uint64_t Kernel{0U};
    };

    /**
     * @brief 采样当前进程的累计 CPU 时间。
     * @return Windows 查询失败时返回零值；其他平台将 std::clock 的结果转为无符号刻度。
     */
    [[nodiscard]] auto ReadProcessCpu()
        -> CpuSample
    {
#ifdef _WIN32
        FILETIME Creation{};
        FILETIME Exit{};
        FILETIME Kernel{};
        FILETIME User{};
        if (!GetProcessTimes(GetCurrentProcess(), &Creation, &Exit, &Kernel, &User))
            return {};
        const auto Convert = [](const FILETIME& Value) -> std::uint64_t
        {
            ULARGE_INTEGER Number{};
            Number.LowPart = Value.dwLowDateTime;
            Number.HighPart = Value.dwHighDateTime;
            return Number.QuadPart;
        };
        return {.User = Convert(User), .Kernel = Convert(Kernel)};
#else
        const auto Ticks = static_cast<std::uint64_t>(std::clock());
        return {.User = Ticks, .Kernel = 0U};
#endif
    }

    /**
     * @brief 将两次进程 CPU 采样之差换算成秒。
     * @param Before 测量起点的采样。
     * @param After 测量终点的采样。
     * @return Windows 用户与内核时间差之和或其他平台进程时钟差，单位为秒。
     * @note 采样值须按时间单调递增；无符号减法不处理倒退。
     */
    [[nodiscard]] auto CpuSeconds(const CpuSample Before, const CpuSample After)
        -> double
    {
#ifdef _WIN32
        return static_cast<double>(After.User - Before.User + After.Kernel - Before.Kernel) * 1e-7;
#else
        return static_cast<double>(After.User - Before.User) / static_cast<double>(CLOCKS_PER_SEC);
#endif
    }
} // namespace

namespace Prism::Testing::MuxPerformance
{
    /**
     * @brief 从耗时样本的排序副本中取分位数。
     * @param Values 按值接收的耗时样本。
     * @param Percentile 闭区间 [0, 1] 内的分位比例。
     * @return 空样本返回零，否则返回下标 floor(Percentile * (N - 1)) 处的样本，单位与输入相同。
     */
    [[nodiscard]] inline auto Quantile(std::vector<double> Values, const double Percentile)
        -> double
    {
        if (Values.empty())
        {
            return 0.0;
        }
        std::sort(Values.begin(), Values.end());
        const auto Index = static_cast<std::size_t>(Percentile * static_cast<double>(Values.size() - 1U));
        return Values[Index];
    }
} // namespace Prism::Testing::MuxPerformance
