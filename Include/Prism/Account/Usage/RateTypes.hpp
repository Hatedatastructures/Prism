/** @file RateTypes.hpp
 * @brief 冻结账户速率策略与真实消费输入。
 */
#pragma once

#include <cstdint>
#include <variant>

namespace Prism::Account
{
    /** @brief 不限制消费速率的策略。 */
    struct UnlimitedRatePolicy
    {
    };

    /** @brief 按全局窗口限制消费速率的策略。 */
    struct StrictGlobalRatePolicy
    {
        /** @brief 每个窗口允许消费的最大单位数。 */
        std::uint64_t LimitPerWindow{0};
        /** @brief 窗口时长，单位为毫秒；必须大于零。 */
        std::uint64_t WindowMilliseconds{1000};
    };

    /** @brief 将全局窗口额度向上取整后分给各工作线程的策略。 */
    struct WorkerShardedRatePolicy
    {
        /** @brief 支持的最大工作线程数。 */
        static constexpr std::uint32_t MaxWorkerCount{4096U};
        /** @brief 参与分片的工作线程数。 */
        std::uint32_t WorkerCount{1U};
        /** @brief 每个窗口的全局消费单位数上限。 */
        std::uint64_t GlobalLimitPerWindow{0U};
        /** @brief 窗口时长，单位为毫秒；必须大于零。 */
        std::uint64_t WindowMilliseconds{1000U};

        /**
         * @brief 计算每个工作线程的窗口额度。
         * @return 全局额度除以线程数后向上取整；线程数或全局额度为零时返回零。
         */
        [[nodiscard]] auto PerWorkerLimit() const noexcept
            -> std::uint64_t;

        /**
         * @brief 计算分片取整可能超出全局额度的单位数。
         * @return 额度差值；无法计算时为零，乘法溢出时为整数上限。
         */
        [[nodiscard]] auto MaxOvershoot() const noexcept
            -> std::uint64_t;
    };

    /** @brief 账户可使用的速率策略。 */
    using RatePolicy = std::variant<UnlimitedRatePolicy, StrictGlobalRatePolicy, WorkerShardedRatePolicy>;

    /** @brief 同步消费所需的线程、时间和单位数。 */
    struct RateRequest
    {
        /** @brief 从零开始的工作线程槽位。 */
        std::uint32_t WorkerId{0U};
        /** @brief 同一时钟的毫秒时间；限制值非零时不能为零，时间不能回退。 */
        std::uint64_t Now{0U};
        /** @brief 本次消费的单位数。 */
        std::uint32_t Units{1U};
        /** @brief 为 true 时在账本锁内读取单调时钟并钳位，消除多核时间戳倒挂。 */
        bool AutoNow{false};
    };
} // namespace Prism::Account
