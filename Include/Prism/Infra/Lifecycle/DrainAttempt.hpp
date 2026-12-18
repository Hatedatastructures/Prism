/**
 * @file DrainAttempt.hpp
 * @brief 一次性多等待者排空尝试回执模板。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <atomic>
#include <memory>
#include <system_error>
#include <utility>

namespace Prism::Lifecycle
{
    namespace Net = boost::asio;

    /**
     * @brief 一次性多等待者排空回执，允许多方等待同一发布结果。
     * @tparam ResultType 排空尝试发布的结果类型。
     * @tparam Policy 提供未发布值与等待失败转换的策略类型。
     * @details 等待期间禁用协程取消。
     */
    template <typename ResultType, typename Policy>
    class DrainAttempt final : public std::enable_shared_from_this<DrainAttempt<ResultType, Policy>>
    {
        /** @brief 通知排空等待者的并发通道。 */
        using Signal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

        /** @brief 持有一个等待方的通知通道。 */
        struct Waiter final
        {
            /**
             * @brief 在指定执行器上创建单槽通知通道。
             * @param Executor 等待通知所用的执行器。
             */
            explicit Waiter(Net::any_io_executor Executor) : Events(std::move(Executor), 1U)
            {
            }

            /** @brief 唤醒此等待方的单槽通知通道。 */
            Signal Events;
        };

        /** @brief 在等待链中弱引用等待方并连接下一节点。 */
        struct WaiterNode final
        {
            /** @brief 对等待方的弱引用，等待方退出后不延长其寿命。 */
            std::weak_ptr<Waiter> Value;
            /** @brief 等待链中的下一个节点。 */
            std::shared_ptr<WaiterNode> Next;
        };

    public:
        /** @brief 本次排空尝试发布的结果类型。 */
        using Result = ResultType;

        /** @brief 创建未发布的排空回执及其封口哨兵。 */
        DrainAttempt() : ClosedSentinel_(std::make_shared<WaiterNode>())
        {
        }

        /**
         * @brief 查询结果是否已经发布。
         * @return 已发布时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsPublished() const noexcept
            -> bool
        {
            return Waiters_.load(std::memory_order_acquire) == ClosedSentinel_;
        }

        /**
         * @brief 等待本次排空尝试发布的结果。
         * @return 已发布的结果，或等待登记与接收失败时由策略构造的失败结果。
         * @note 等待期间持有本回执并禁用协程取消，不取消排空执行者。
         */
        [[nodiscard]] auto Wait()
            -> Net::awaitable<Result>
        {
            return WaitPinned(this->shared_from_this());
        }

        /**
         * @brief 发布首次结果并唤醒此前已登记的全部等待方。
         * @param Value 本次排空的结果；重复发布会被忽略。
         */
        auto Publish(Result Value) noexcept
            -> void
        {
            bool Idle = false;
            if (!Publishing_.compare_exchange_strong(Idle, true, std::memory_order_acq_rel,
                    std::memory_order_acquire))
            {
                return;
            }
            Result_ = std::move(Value);
            auto Current = Waiters_.exchange(ClosedSentinel_, std::memory_order_acq_rel);
            if (Current == ClosedSentinel_)
            {
                return;
            }
            while (Current)
            {
                if (const auto Pending = Current->Value.lock())
                {
                    Notify(Pending);
                }
                Current = std::move(Current->Next);
            }
        }

        /**
         * @brief 读取已发布的排空结果。
         * @return 已发布时返回发布结果；尚未发布时返回策略提供的未发布结果。
         */
        [[nodiscard]] auto PublishedResult() const
            -> Result
        {
            if (!IsPublished())
            {
                return Policy::MakeUnpublished();
            }
            return Result_;
        }

    private:
        /**
         * @brief 将等待方登记到尚未封口的回执链。
         * @param Value 要登记的等待方。
         * @return 登记成功返回 true；结果已发布返回 false。
         */
        auto RegisterWaiter(const std::shared_ptr<Waiter>& Value)
            -> bool
        {
            auto Current = Waiters_.load(std::memory_order_acquire);
            auto Node = std::make_shared<WaiterNode>();
            Node->Value = Value;
            while (Current != ClosedSentinel_)
            {
                Node->Next = Current;
                if (Waiters_.compare_exchange_weak(Current, Node, std::memory_order_acq_rel,
                        std::memory_order_acquire))
                {
                    return true;
                }
            }
            return false;
        }

        /**
         * @brief 保活回执并等待本轮结果发布。
         * @param Self 等待期间保活的回执。
         * @return 发布的结果，或等待失败时由策略转换的结果。
         */
        [[nodiscard]] static auto WaitPinned(std::shared_ptr<DrainAttempt> Self)
            -> Net::awaitable<Result>
        {
            try
            {
                co_await Net::this_coro::throw_if_cancelled(false);
                co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            }
            catch (...)
            {
                if (Self->IsPublished())
                {
                    co_return Self->PublishedResult();
                }
                co_return Policy::MakeWaitFailure(Prism::Fault::CurrentException(
                    Prism::Fault::Code::Blocked, Prism::Fault::Code::Blocked));
            }

            std::shared_ptr<Waiter> Waiting;
            try
            {
                const auto Executor = co_await Net::this_coro::executor;
                Waiting = std::make_shared<Waiter>(Executor);
                if (!Self->RegisterWaiter(Waiting))
                {
                    co_return Self->PublishedResult();
                }
            }
            catch (...)
            {
                if (Self->IsPublished())
                {
                    co_return Self->PublishedResult();
                }
                co_return Policy::MakeWaitFailure(
                    Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
            }

            boost::system::error_code Error;
            try
            {
                co_await Waiting->Events.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            }
            catch (...)
            {
                if (Self->IsPublished())
                {
                    co_return Self->PublishedResult();
                }
                co_return Policy::MakeWaitFailure(Prism::Fault::CurrentException(
                    Prism::Fault::Code::Blocked, Prism::Fault::Code::Blocked));
            }
            if (Error && !Self->IsPublished())
            {
                co_return Policy::MakeWaitFailure(
                    Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            }
            co_return Self->PublishedResult();
        }

        /**
         * @brief 尝试唤醒一名等待方；发送抛异常时尝试关闭通道。
         * @param Value 要通知的等待方。
         */
        static auto Notify(const std::shared_ptr<Waiter>& Value) noexcept
            -> void
        {
            try
            {
                (void)Value->Events.try_send(boost::system::error_code{});
            }
            catch (...)
            {
                try
                {
                    Value->Events.close();
                }
                catch (...)
                {
                }
            }
        }

        /** @brief 标记等待链已封口的唯一哨兵。 */
        std::shared_ptr<WaiterNode> ClosedSentinel_;
        /** @brief 待通知等待链头；发布后原子替换为封口哨兵。 */
        std::atomic<std::shared_ptr<WaiterNode>> Waiters_;
        /** @brief 发布给等待方的排空结果。 */
        Result Result_{Policy::MakeUnpublished()};
        /** @brief 标记是否已有发布者取得写入权。 */
        std::atomic<bool> Publishing_{false};
    };
} // namespace Prism::Lifecycle
