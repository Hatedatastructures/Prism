/**
 * @file WorkCount.hpp
 * @brief 进程 worker 数量的统一解析规则。
 */
#pragma once

#include <algorithm>
#include <cstddef>
#include <thread>

namespace Prism::Foundation
{

    /** @brief 自动选择 worker 数量的上限，不限制显式非零配置。 */
    inline constexpr std::size_t MaxWorkerCount = 4096U;

    /**
     * @brief 将 worker 数量配置解析为运行时数量。
     * @param Requested 配置中的 worker 数量。
     * @return 非零配置原样返回；零使用硬件并发度，未知时为 1，且不超过 MaxWorkerCount。
     */
    [[nodiscard]] inline auto ResolveWorkerCount(const std::size_t Requested) noexcept
        -> std::size_t
    {
        if (Requested != 0U)
        {
            return Requested;
        }
        const auto Hardware = static_cast<std::size_t>(std::thread::hardware_concurrency());
        if (Hardware == 0U)
        {
            return std::min(std::size_t{1U}, MaxWorkerCount);
        }
        return std::min(Hardware, MaxWorkerCount);
    }

} // namespace Prism::Foundation
