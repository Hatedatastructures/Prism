/**
 * @file Attempt.hpp
 * @brief 跟踪中继会话单次退休尝试及其等待者的私有声明。
 */
#pragma once

#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Network/Transport/Relay/Session.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>

#include <atomic>
#include <memory>

namespace Prism::Transport
{
    /** @brief 跟踪一次中继会话退休尝试及其等待者。 */
    class RelaySessionRetirementAttempt final
        : public std::enable_shared_from_this<RelaySessionRetirementAttempt>
    {
        /** @brief 用于等待退休完成的并发通道类型。 */
        using Signal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

        /** @brief 为退休尝试提供完成通知通道。 */
        class Notification final
        {
        public:
            /**
             * @brief 创建退休完成通知及其执行域可用状态。
             * @param Executor 等待通知使用的执行器。
             */
            explicit Notification(const Net::any_io_executor& Executor);

            /** @brief 在执行域可用时通知等待方；通知异常时尝试取消通道。 */
            auto Notify() noexcept
                -> void;

            /**
             * @brief 获取退休完成通知通道。
             * @return 本对象持有的通道引用，有效期不超过本对象。
             */
            [[nodiscard]] auto Channel() noexcept
                -> Signal&
            {
                return Signal_;
            }

        private:
            /** @brief 等待退休完成的通知通道。 */
            Signal Signal_;
            /** @brief 通知执行域是否仍可交付的共享状态。 */
            std::shared_ptr<const std::atomic<bool>> Available_;
        };

        /** @brief 保存退休尝试的等待通知与后继节点。 */
        struct Waiter final
        {
            /** @brief 等待方持有的通知对象的弱引用。 */
            std::weak_ptr<Notification> Value;
            /** @brief 等待方执行域所有者的弱引用。 */
            std::weak_ptr<Prism::Executor::IoContextOwner> Context;
            /** @brief 等待者链表的后继节点。 */
            std::atomic<std::shared_ptr<Waiter>> Next;
        };

        /** @brief 在等待结束时注销退休尝试的等待节点。 */
        struct WaitGuard final
        {
            /** @brief 等待期间保活的退休尝试。 */
            std::shared_ptr<RelaySessionRetirementAttempt> Owner;
            /** @brief 等待结束时需要注销的节点。 */
            std::shared_ptr<Waiter> Entry;

            /** @brief 从退休尝试中注销等待节点。 */
            ~WaitGuard();
        };

    public:
        /**
         * @brief 查询退休尝试是否已交付结果。
         * @return 结果已发布时为 true，否则为 false。
         */
        [[nodiscard]] auto IsCompleted() const noexcept
            -> bool
        {
            return Completed_.load(std::memory_order_acquire);
        }

        /** @brief 记录退休尝试已开始执行。 */
        auto MarkStarted() noexcept
            -> void
        {
            Started_.store(true, std::memory_order_release);
        }

        /**
         * @brief 尝试取得本次退休操作的执行权。
         * @return 首次取得执行权时为 true，已有执行者时为 false。
         * @note 原 worker 和已投递动作共用这一执行权。
         */
        [[nodiscard]] auto TryClaimExecution() noexcept
            -> bool
        {
            return !ExecutionClaimed_.exchange(true, std::memory_order_acq_rel);
        }

        /**
         * @brief 查询退休尝试是否已开始执行。
         * @return 已开始时为 true，否则为 false。
         */
        [[nodiscard]] auto HasStarted() const noexcept
            -> bool
        {
            return Started_.load(std::memory_order_acquire);
        }

        /** @brief 记录异步完成处理器被丢弃。 */
        auto MarkDropped() noexcept
            -> void
        {
            Dropped_.store(true);
        }

        /**
         * @brief 查询异步提交是否已受理。
         * @return 已标记受理时为 true，否则为 false。
         */
        [[nodiscard]] auto SubmissionAccepted() const noexcept
            -> bool
        {
            return Accepted_.load();
        }

        /**
         * @brief 标记异步提交已受理并检查处理器是否已丢弃。
         * @return 已观察到处理器丢弃时为 true，否则为 false。
         */
        [[nodiscard]] auto AcceptSubmission() noexcept
            -> bool
        {
            Accepted_.store(true);
            return Dropped_.load();
        }

        /**
         * @brief 尝试取得本次退休结果的发布权。
         * @return 首次取得发布权时为 true，已有发布者时为 false。
         */
        [[nodiscard]] auto TryClaim() noexcept
            -> bool
        {
            return !Claimed_.exchange(true, std::memory_order_acq_rel);
        }

        /**
         * @brief 发布已取得发布权的退休结果并通知等待者。
         * @param Result 本次尝试的失败及退休状态。
         */
        auto CompleteClaimed(RelaySessionRetirementResult Result) noexcept
            -> void;

        /**
         * @brief 等待本次退休尝试的结果。
         * @return 等待结束后交付失败和退休状态；取消或无法等待时交付相应失败。
         */
        [[nodiscard]] auto Wait()
            -> Net::awaitable<RelaySessionRetirementResult>;

    private:
        /**
         * @brief 从等待者链表移除指定节点。
         * @param Entry 等待结束后应注销的节点。
         */
        auto Forget(const std::shared_ptr<Waiter>& Entry) noexcept
            -> void;

        /** @brief 已登记的等待者链表。 */
        std::atomic<std::shared_ptr<Waiter>> Waiters_;
        /** @brief 是否已有结果发布者。 */
        std::atomic<bool> Claimed_{false};
        /** @brief 退休结果是否已经发布。 */
        std::atomic<bool> Completed_{false};
        /** @brief 是否已有退休操作执行者。 */
        std::atomic<bool> ExecutionClaimed_{false};
        /** @brief 退休操作是否已经开始。 */
        std::atomic<bool> Started_{false};
        /** @brief 异步提交是否已受理。 */
        std::atomic<bool> Accepted_{false};
        /** @brief 异步完成处理器是否被丢弃。 */
        std::atomic<bool> Dropped_{false};
        /** @brief 发布给等待者的退休尝试结果。 */
        RelaySessionRetirementResult Result_{};
    };
} // namespace Prism::Transport
