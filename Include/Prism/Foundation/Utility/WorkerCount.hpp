/**
 * @file WorkerCount.hpp
 * @brief 进程 worker 数量的统一解析规则。
 */
#pragma once

#include <algorithm>
#include <cstddef>
#include <thread>

namespace Prism::Foundation
{

    inline constexpr std::size_t MaxWorkerCount = 4096U;

    /**
     * @brief 将 worker 数量配置解析为运行时数量。
     * @details 显式的非零值按原值保留；零表示使用硬件并发度，并限制在 1 到 4096。
     * @param Requested 配置中的 worker 数量。
     * @return 可用于构造 worker group、listener 和 account store 的数量。
     */
    [[nodiscard]] inline auto ResolveWorkerCount(const std::size_t Requested) noexcept -> std::size_t
    {
        if (Requested != 0U)
        {
            return Requested;
        }
        const auto Hardware = static_cast<std::size_t>(std::thread::hardware_concurrency());
        return std::min(Hardware == 0U ? std::size_t{1U} : Hardware, MaxWorkerCount);
    }

} // namespace Prism::Foundation
