/** @file RateLedger.hpp
 * @brief 唯一速率账本、最多八个冻结窗口视图和无等待消费预约。
 */
#pragma once
#include <Prism/Account/Failure.hpp>
#include <Prism/Account/Usage/RateGate.hpp>
#include <Prism/Infra/Fault/Failure.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <vector>

namespace Prism::Account::Detail
{
    /** @brief 全部可变窗口状态只在实际 rate transaction 内访问。 */
    struct alignas(64) RateBucket final
    {
        /** @brief 已记录的窗口编号。 */
        std::uint64_t Window{0U};
        /** @brief 该窗口已提交的消费单位数。 */
        std::uint64_t Used{0U};
    };

    /** @brief 保存一个速率策略及其全局和工作线程窗口。 */
    struct RateView final
    {
        /** @brief 该视图保存的速率策略。 */
        RatePolicy Policy;
        /** @brief 策略窗口长度，单位为毫秒。 */
        std::uint64_t WindowMilliseconds{1000U};
        /** @brief 当前策略的全局或单工作线程窗口额度。 */
        std::uint64_t Limit{0U};
        /** @brief 是否按工作线程窗口检查额度。 */
        bool WorkerSharded{false};
        /** @brief 分片策略允许使用的工作线程数。 */
        std::uint32_t WorkerCount{0U};
        /** @brief 全局窗口的消费状态。 */
        RateBucket Global;
        /** @brief 按工作线程槽位保存的窗口消费状态。 */
        std::vector<RateBucket> Workers;
        /**
         * @brief 保存策略并创建工作线程窗口槽。
         * @param Value 按值接收的速率策略。
         * @param Count 需要创建的工作线程窗口数量。
         */
        RateView(RatePolicy Value, const std::uint32_t Count);
    };

    /** @brief process/account runtime 拥有的 rate ledger；更新策略不创建第二份消费账本。 */
    class RateLedger final : public std::enable_shared_from_this<RateLedger>
    {
        using Failure = Prism::Fault::Failure;
        using Code = Prism::Fault::Code;

    public:
        /**
         * @brief 创建指定工作线程数量的速率账本。
         * @param WorkerCount 账本工作线程槽数；准备视图时校验其范围。
         */
        explicit RateLedger(const std::uint32_t WorkerCount);

        /**
         * @brief 准备新的速率窗口视图。
         * @param Policy 按值接收的新策略。
         * @param Previous 复制其未到期用量；为空时合并存活视图的最大用量。
         * @return 成功返回新视图；策略无效、竞争或视图额度耗尽时返回错误。
         */
        [[nodiscard]] auto Prepare(RatePolicy Policy, const std::shared_ptr<RateView>& Previous)
            -> std::expected<std::shared_ptr<RateView>, Failure>;

        /**
         * @brief 尝试预约一次速率消费。
         * @param View 当前使用的策略视图。
         * @param Request 按值接收的 worker、时间和消费量。
         * @return 成功返回未提交预约；竞争、参数无效或达到速率限制时返回错误。
         * @details 预约持有账本门至提交或析构。
         */
        [[nodiscard]] auto TryReserve(const std::shared_ptr<RateView>& View, RateRequest Request) noexcept
            -> std::expected<RateReservation, Failure>;

        /**
         * @brief 读取账本累计提交的消费量。
         * @return 已提交的消费单位数。
         */
        [[nodiscard]] auto TotalUnits() const noexcept
            -> std::uint64_t;

        /**
         * @brief 读取账本工作线程槽数。
         * @return 构造时保存的工作线程数量。
         */
        [[nodiscard]] auto WorkerCount() const noexcept
            -> std::uint32_t;

    private:
        /** @brief 允许预约提交或析构时释放账本门。 */
        friend class RateReservation;
        /**
         * @brief 窗口前进时重置该窗口的消费量。
         * @param Bucket 调用期间借用并更新的窗口。
         * @param Window 当前窗口编号；不大于已有编号时保持不变。
         */
        static auto Advance(RateBucket& Bucket, const std::uint64_t Window) noexcept
            -> void;

        /**
         * @brief 从策略配置视图的窗口长度和额度。
         * @param View 调用期间借用并更新的策略视图。
         * @return 配置有效返回成功值；线程数、窗口或额度无效返回 InvalidArgument。
         */
        [[nodiscard]] auto Configure(RateView& View) const noexcept
            -> Failure;

        /** @brief 释放速率账本门并通知等待者。 */
        auto Release() noexcept
            -> void;
        /** @brief 账本的工作线程槽数。 */
        const std::uint32_t WorkerCount_;
        /** @brief 保护策略视图与窗口状态的预约门。 */
        std::atomic_flag Gate_ = ATOMIC_FLAG_INIT;
        /** @brief 至多八个存活视图的弱引用槽。 */
        std::array<std::weak_ptr<RateView>, 8U> Views_;
        /** @brief 最后通过时间校验的请求所用毫秒值。 */
        std::uint64_t LastNow_{0U};
        /** @brief 已提交的累计消费单位数。 */
        std::atomic<std::uint64_t> TotalUnits_{0U};
        /** @brief 是否存在启用了限额的策略视图；为 false 时无限制策略走无锁快路径。 */
        std::atomic<bool> HasLimitedView_{false};
    };
} // namespace Prism::Account::Detail
