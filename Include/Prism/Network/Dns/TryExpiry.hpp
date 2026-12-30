/**
 * @file TryExpiry.hpp
 * @brief DNS 单次上游尝试的绝对 deadline 值。
 */
#pragma once

#include <chrono>

namespace Prism::Network::Dns::Detail
{
    /**
     * @brief 单次上游尝试共享的绝对截止时刻。
     * @details 各阶段共用此值，不重置预算。
     */
    class TryExpiry final
    {
    public:
        using Clock = std::chrono::steady_clock;

        /**
         * @brief 从相对预算创建绝对截止时刻。
         * @param Budget 相对当前单调时钟的预算；非正值立即到期。
         * @return 计算得到的绝对截止时刻。
         */
        [[nodiscard]] static auto FromBudget(std::chrono::milliseconds Budget)
            -> TryExpiry
        {
            return TryExpiry(Clock::now() + Budget);
        }

        /**
         * @brief 读取截止时刻。
         * @return 单调时钟上的绝对时刻。
         */
        [[nodiscard]] auto At() const noexcept
            -> Clock::time_point
        {
            return At_;
        }

        /**
         * @brief 检查预算是否已经耗尽。
         * @return 当前时间达到截止时刻时为 true，否则为 false。
         */
        [[nodiscard]] auto Expired() const noexcept
            -> bool
        {
            return Clock::now() >= At_;
        }

    private:
        /**
         * @brief 保存单调时钟上的绝对截止时刻。
         * @param At 要保存的绝对时刻。
         */
        explicit TryExpiry(const Clock::time_point At) noexcept : At_(At)
        {
        }

        /** @brief 本次尝试的绝对截止时刻。 */
        Clock::time_point At_;
    };
} // namespace Prism::Network::Dns::Detail
