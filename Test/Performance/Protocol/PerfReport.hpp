/**
 * @file PerfReport.hpp
 * @brief 性能报告中的布尔文本和统计值计算。
 */

#pragma once

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <ratio>
#include <vector>

namespace Prism::Testing::PerfReport
{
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
     * @brief 获取样本的最大值。
     * @tparam Values 可变或只读的 double 样本容器。
     * @param Samples 同步借用的样本。
     * @return 无样本时返回零，否则返回最大值。
     */
    template <typename Values>
    [[nodiscard]] inline auto MaximumOrZero(Values& Samples)
        -> double
    {
        if (Samples.empty())
        {
            return 0.0;
        }
        return *std::max_element(Samples.begin(), Samples.end());
    }

    /**
     * @brief 获取第一个 double 样本。
     * @param Samples 同步借用的样本。
     * @return 无样本时返回零，否则返回首个样本。
     */
    [[nodiscard]] inline auto FirstOrZero(const std::vector<double>& Samples)
        -> double
    {
        if (Samples.empty())
        {
            return 0.0;
        }
        return Samples.front();
    }

    /**
     * @brief 将时间点转换为相对起点的毫秒数。
     * @param At 同步借用的可选时间点。
     * @param Origin 同步借用的起点。
     * @return 时间点存在时返回相对毫秒数，否则返回零。
     */
    [[nodiscard]] inline auto RelativeMilliseconds(
        const std::optional<std::chrono::steady_clock::time_point>& At,
        const std::chrono::steady_clock::time_point& Origin)
        -> double
    {
        if (At)
        {
            return std::chrono::duration<double, std::milli>(*At - Origin).count();
        }
        return 0.0;
    }

    /**
     * @brief 计算报告中的传输吞吐量。
     * @param Seconds 同步借用的墙钟秒数。
     * @param Bytes 同步借用的传输字节数。
     * @return 秒数为正时返回 MiB/s，否则返回零。
     */
    [[nodiscard]] inline auto ThroughputMiB(const double& Seconds, const std::size_t& Bytes)
        -> double
    {
        if (Seconds > 0.0)
        {
            return static_cast<double>(Bytes) / (1024.0 * 1024.0) / Seconds;
        }
        return 0.0;
    }

    /**
     * @brief 计算每 GiB 传输对应的 CPU 秒数。
     * @param Bytes 同步借用的传输字节数。
     * @param Cpu 同步借用的 CPU 秒数。
     * @return 字节数为零时返回零，否则返回每 GiB 的 CPU 秒数。
     */
    [[nodiscard]] inline auto CpuPerGiB(const std::size_t& Bytes, const double& Cpu)
        -> double
    {
        if (Bytes == 0U)
        {
            return 0.0;
        }
        return Cpu / (static_cast<double>(Bytes) / (1024.0 * 1024.0 * 1024.0));
    }

    /**
     * @brief 将用户态与内核态计数换算为每 GiB 的 CPU 秒数。
     * @param Bytes 同步借用的传输字节数。
     * @param User100ns 同步借用的用户态 100 纳秒计数。
     * @param Kernel100ns 同步借用的内核态 100 纳秒计数。
     * @return 字节数为零时返回零，否则返回每 GiB 的 CPU 秒数。
     * @note 两个无符号计数先相加再转换为 double，相加溢出时按无符号规则回绕。
     */
    [[nodiscard]] inline auto CounterCpuPerGiB(const std::size_t& Bytes,
        const std::uint64_t& User100ns, const std::uint64_t& Kernel100ns)
        -> double
    {
        if (Bytes == 0U)
        {
            return 0.0;
        }
        return static_cast<double>(User100ns + Kernel100ns) * 1e-7 /
            (static_cast<double>(Bytes) / (1024.0 * 1024.0 * 1024.0));
    }

    /**
     * @brief 仅在分母为正时计算比值。
     * @param Denominator 同步借用的分母。
     * @param Numerator 同步借用的分子。
     * @return 分母为正时返回比值，否则返回零。
     */
    [[nodiscard]] inline auto DivideWhenPositive(const double& Denominator, const double& Numerator)
        -> double
    {
        if (Denominator > 0.0)
        {
            return Numerator / Denominator;
        }
        return 0.0;
    }

    /**
     * @brief 获取端口样本中的首个端口。
     * @param Ports 同步借用的端口样本。
     * @return 无样本时返回零，否则返回首个端口的整数提升值。
     */
    [[nodiscard]] inline auto FirstPortOrZero(std::vector<std::uint16_t>& Ports)
        -> decltype(0 + Ports.front())
    {
        if (Ports.empty())
        {
            return 0;
        }
        return Ports.front();
    }
} // namespace Prism::Testing::PerfReport
