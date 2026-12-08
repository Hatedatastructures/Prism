/** @file RequestSequence.hpp
 * @brief 为账户持久预约生成不回绕的进程内请求序号。
 */
#pragma once

#include <atomic>
#include <cstdint>
#include <limits>
#include <optional>

namespace Prism::Account::Detail
{
    /**
     * @brief 原子领取当前序号并递增，不发生回绕。
     * @param[in,out] Sequence 同步借用并更新的原子序号。
     * @return 成功返回递增前的值；已达最大值时返回空值。
     * @note 此操作不为其他状态提供同步。
     */
    [[nodiscard]] inline auto TryTakeRequestSequence(std::atomic<std::uint64_t>& Sequence) noexcept
        -> std::optional<std::uint64_t>
    {
        auto Candidate = Sequence.load(std::memory_order_relaxed);
        while (Candidate != std::numeric_limits<std::uint64_t>::max())
        {
            if (Sequence.compare_exchange_weak(Candidate, Candidate + 1U, std::memory_order_relaxed,
                    std::memory_order_relaxed))
            {
                return Candidate;
            }
        }
        return std::nullopt;
    }
} // namespace Prism::Account::Detail
