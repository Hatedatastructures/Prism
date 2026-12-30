/**
 * @file Action.hpp
 * @brief VMess 载体及其子载体的真实排空回执。
 */
#pragma once

#include <Prism/Contracts/Io/TransportAction.hpp>

#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/this_coro.hpp>

#include <atomic>
#include <expected>
#include <memory>
#include <utility>

namespace Prism::Vmess::detail
{
    namespace Net = boost::asio;

    /**
     * @brief 判断排空失败是否属于可重试状态。
     * @param Failure 待判断的失败。
     * @return 取消、暂不可用或阻塞时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto IsRetryableActivityFailure(const Prism::Fault::Failure Failure) noexcept
        -> bool
    {
        return Failure.Failed() &&
            (Failure.Code == Prism::Fault::Code::Canceled || Failure.Code == Prism::Fault::Code::WouldBlock ||
                Failure.Code == Prism::Fault::Code::Blocked);
    }

    /**
     * @brief 合并排空失败，保留已有的不可重试失败。
     * @param[in,out] Primary 当前结果；成功或可重试失败可被后续失败替换。
     * @param Secondary 后续结果；成功时不改变 Primary。
     */
    inline auto PreserveActivityDrainFailure(std::expected<void, Prism::Fault::Failure>& Primary,
        const Prism::Fault::Failure Secondary) noexcept
        -> void
    {
        if (Secondary.Succeeded())
            return;
        if (Primary || IsRetryableActivityFailure(Primary.error()))
            Primary = std::unexpected(Secondary);
    }

    /** @brief VMess wrapper 自身及已接管 传输 的真实关闭/排空回执。 */
    class ConnAct final : public Prism::Contract::TransportAction,
                          public std::enable_shared_from_this<ConnAct>
    {
    public:
        /**
         * @brief 创建活动 owner。
         * @param Parent 共享持有的父活动，不可为空。
         */
        explicit ConnAct(std::shared_ptr<Prism::Contract::TransportAction> Parent)
            : Parent_(std::move(Parent))
        {
        }

        /**
         * @brief 保存已接管载体的活动句柄。
         * @param Child 共享持有的子活动；允许为空。
         */
        auto AttachChild(std::shared_ptr<Prism::Contract::TransportAction> Child) noexcept
            -> void
        {
            Child_.store(std::move(Child), std::memory_order_release);
        }

        /** @brief 清除子活动及其排空要求。 */
        auto ClearChild() noexcept
            -> void
        {
            ChildDrainRequired_.store(false, std::memory_order_release);
            Child_.store({}, std::memory_order_release);
        }

        /** @brief 要求退休前排空已接管的子活动。 */
        auto RequireChildDrain() noexcept
            -> void
        {
            ChildDrainRequired_.store(true, std::memory_order_release);
        }

        /** @brief 封止父活动的新预约。 */
        auto Seal() noexcept
            -> void override
        {
            Parent_->Seal();
        }

        /**
         * @brief 获取父活动的执行器。
         * @return 父活动执行器。
         */
        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Parent_->Executor();
        }

        /**
         * @brief 查询父活动及所需子活动是否退休。
         * @return 父活动及所需子活动均退休时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            if (!Parent_->IsRetired())
                return false;
            if (!ChildDrainRequired_.load(std::memory_order_acquire))
                return true;
            const auto Child = Child_.load(std::memory_order_acquire);
            return Child && Child->IsRetired();
        }

        /**
         * @brief 排空父活动和所需的子活动。
         * @return 等待排空尝试结束；成功无值，失败返回保留的错误。
         * @note 物理退休须通过 IsRetired 单独确认。
         */
        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            return DrainOwned(shared_from_this());
        }

    private:
        /**
         * @brief 持有活动 owner 并排空父活动及所需子活动。
         * @param Owner 按值持有至协程完成的活动所有者。
         * @return 等待排空尝试；成功返回空值，失败返回保留的错误。
         */
        [[nodiscard]] static auto DrainOwned(std::shared_ptr<ConnAct> Owner)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            auto Result = co_await Owner->Parent_->Drain();
            if (Owner->ChildDrainRequired_.load(std::memory_order_acquire))
            {
                const auto Child = Owner->Child_.load(std::memory_order_acquire);
                if (!Child)
                {
                    if (Result)
                        Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                }
                else
                {
                    const auto ChildResult = co_await Child->Drain();
                    if (!ChildResult)
                        PreserveActivityDrainFailure(Result, ChildResult.error());
                }
            }
            co_return Result;
        }

        /** @brief 共享持有的父活动。 */
        std::shared_ptr<Prism::Contract::TransportAction> Parent_;
        /** @brief 已接管载体的共享活动句柄。 */
        std::atomic<std::shared_ptr<Prism::Contract::TransportAction>> Child_{};
        /** @brief 退休时是否必须排空子活动。 */
        std::atomic_bool ChildDrainRequired_{false};
    };
} // namespace Prism::Vmess::detail
