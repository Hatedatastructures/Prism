/** @file RateGate.hpp
 * @brief 冻结策略视图与唯一共享速率账本的正式前门。
 */
#pragma once
#include <Prism/Account/Failure.hpp>
#include <Prism/Account/Usage/RateTypes.hpp>

#include <array>
#include <cstdint>
#include <expected>
#include <memory>

namespace Prism::Account
{
    namespace Detail
    {
        class RateLedger;
        struct RateView;

        /** @brief 一次未提交消费预约；持有各活动视图并在 Commit 或析构时归还账本门。 */
        class RateReservation final
        {
        public:
            /** @brief 创建没有账本预约的空值。 */
            RateReservation() = default;

            /**
             * @brief 禁止复制速率预约。
             * @param 1 被禁止复制的预约。
             */
            RateReservation(const RateReservation&) = delete;

            /**
             * @brief 禁止复制赋值。
             * @param 1 被禁止复制的预约。
             * @return 此操作已禁用。
             */
            auto operator=(const RateReservation&) -> RateReservation& = delete;

            /**
             * @brief 移交速率预约。
             * @param Other 被移交的预约。
             */
            RateReservation(RateReservation&& Other) noexcept;

            /** @brief 释放尚未提交的账本预约。 */
            ~RateReservation();

            /** @brief 将预约数量记入活动策略视图并释放账本门。 */
            auto Commit() noexcept
                -> void;

        private:
            friend class RateLedger;
            /** @brief 持有预约期间独占访问权的账本。 */
            std::shared_ptr<RateLedger> Owner_;
            /** @brief 提交时需要同步记账的活动视图。 */
            std::array<std::shared_ptr<RateView>, 8U> Views_;
            /** @brief 本次预约的工作线程、时间和消费数量。 */
            RateRequest Request_;
            /** @brief 本次预约是否已经提交。 */
            bool Committed_{false};
            /** @brief 本次预约是否持有账本独占门（无限制策略免锁快路径为 false）。 */
            bool Locked_{false};
        };
    } // namespace Detail

    /** @brief 使用共享账本和冻结策略视图限制账户速率。 */
    class RateGate final
    {
    public:
        /** @brief 创建速率限制器所需的策略、账本和先前视图。 */
        struct CreateRequest final
        {
            /** @brief 本限制器使用的速率策略。 */
            RatePolicy Policy;
            /** @brief 可选的共享账本；为空时创建新账本。 */
            std::shared_ptr<Detail::RateLedger> Ledger;
            /** @brief 可选的先前限制器；提供时须使用相同账本。 */
            std::shared_ptr<const RateGate> Previous;
        };

        /**
         * @brief 创建速率限制器并准备策略视图。
         * @param Request 按值接收的策略、账本和先前限制器。
         * @note 已有账户须复用其唯一账本；账本不匹配或策略准备失败可通过 Failure 查询。
         * @note 内存分配异常不转换为 Failure。
         */
        explicit RateGate(CreateRequest Request);

        /**
         * @brief 禁止复制速率限制器。
         * @param 1 被禁止复制的限制器。
         */
        RateGate(const RateGate&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的限制器。
         * @return 此操作已禁用。
         */
        auto operator=(const RateGate&) -> RateGate& = delete;

        /**
         * @brief 取得尚未记账的速率预约。
         * @param Request 本次消费的工作线程、时间和数量。
         * @return 成功返回预约；策略、竞争或额度失败时返回原因。
         * @note 预约仅供同步使用，不得跨协程挂起点。
         */
        [[nodiscard]] auto TryReserve(RateRequest Request) const noexcept
            -> std::expected<Detail::RateReservation, Fault::Failure>;

        /**
         * @brief 预约并提交指定数量的速率消费。
         * @param Request 本次消费的工作线程、时间和数量。
         * @return 成功无值；账本竞争、达到上限或输入无效时返回原因。
         */
        [[nodiscard]] auto TryConsume(RateRequest Request) const noexcept
            -> std::expected<void, Fault::Failure>;

        /**
         * @brief 复用账本准备新的策略视图。
         * @param Policy 新的速率策略。
         * @return 成功返回新限制器；准备失败时返回原因。
         * @note 未到期使用量由账本转入新视图；内存分配异常不转换为 Failure。
         */
        [[nodiscard]] auto Reconfigure(RatePolicy Policy) const
            -> std::expected<std::shared_ptr<const RateGate>, Fault::Failure>;

        /**
         * @brief 查询构造或策略准备时保存的失败。
         * @return 失败值；成功时为无错误。
         */
        [[nodiscard]] auto Failure() const noexcept
            -> Fault::Failure;

        /**
         * @brief 查询共享账本已提交的累计消费。
         * @return 已提交的单位总数。
         */
        [[nodiscard]] auto TotalUnits() const noexcept
            -> std::uint64_t;

    private:
        /**
         * @brief 基于先前视图构造新的限制器。
         * @param Request 按值接收的新策略和共享账本。
         * @param Previous 用于继承使用量的先前视图。
         */
        RateGate(CreateRequest Request, const std::shared_ptr<Detail::RateView>& Previous);
        /** @brief 与同一账户其他视图共享的速率账本。 */
        std::shared_ptr<Detail::RateLedger> Ledger_;
        /** @brief 本限制器使用的冻结策略视图。 */
        std::shared_ptr<Detail::RateView> View_;
        /** @brief 创建策略视图时记录的失败。 */
        Fault::Failure Failure_{};
    };
} // namespace Prism::Account
