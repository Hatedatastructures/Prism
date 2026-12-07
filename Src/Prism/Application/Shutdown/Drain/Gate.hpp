/**
 * @file Gate.hpp
 * @brief 应用 shutdown 的 owner drain 槽位与 TCP 关闭重试门控。
 */
#pragma once

#include <Prism/Application/Shutdown/Drain/BoundOperation.hpp>
#include <Prism/Application/Shutdown/Types.hpp>
#include <Prism/Application/Startup/State.hpp>
#include <Prism/Infra/Fault/Failure.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <exception>
#include <memory>
#include <mutex>
#include <system_error>

namespace Prism::Application::Shutdown
{
    /** @brief 一个在途 drain 持有原运行时槽位，直到其协程真实退栈。 */
    class OwnerDrainAttempt final
    {
    public:
        /**
         * @brief 绑定 owner 运行标志并立即尝试取得唯一 drain 权。
         * @param Running 借用的原子运行标志，须保持有效至本对象销毁。
         */
        explicit OwnerDrainAttempt(std::atomic<bool>& Running) noexcept : Running_(Running)
        {
            (void)TryAcquire();
        }

        /**
         * @brief 禁止复制 owner drain 权。
         * @param 1 不可复制的尝试对象。
         */
        OwnerDrainAttempt(const OwnerDrainAttempt&) = delete;

        /**
         * @brief 禁止复制赋值 owner drain 权。
         * @param 1 不可复制的尝试对象。
         * @return 此赋值操作被禁用。
         */
        auto operator=(const OwnerDrainAttempt&) -> OwnerDrainAttempt& = delete;

        /** @brief 持权时清除运行标志，表示该 drain 协程即将退栈。 */
        ~OwnerDrainAttempt() noexcept
        {
            if (Acquired_)
                Running_.store(false, std::memory_order_release);
        }

        /**
         * @brief 查询本次尝试是否持有 drain 权。
         * @return 已取得 owner 槽位时返回 true，否则返回 false。
         */
        [[nodiscard]] explicit operator bool() const noexcept
        {
            return Acquired_;
        }

        /**
         * @brief 尝试取得或复用 owner drain 权。
         * @return 已持权或成功把 false 置为 true 时返回 true，其他 owner 持权时返回 false。
         */
        [[nodiscard]] auto TryAcquire() noexcept
            -> bool
        {
            if (Acquired_)
                return true;
            auto Expected = false;
            Acquired_ = Running_.compare_exchange_strong(Expected, true, std::memory_order_acq_rel);
            return Acquired_;
        }

    private:
        /** @brief 与原运行 owner 共享的原子运行标志。 */
        std::atomic<bool>& Running_;
        /** @brief 本对象是否已取得唯一 drain 权。 */
        bool Acquired_{false};
    };

    /** @brief 在 TCP 排空期间重试原关闭存储，不延长应用绝对截止时间。 */
    class TcpClosingRetry final : public std::enable_shared_from_this<TcpClosingRetry>
    {
    public:
        /**
         * @brief 绑定应用状态、控制执行域和共享绝对期限。
         * @param State 非空的应用状态，构造期间读取控制上下文并弱持有运行时。
         * @param Deadline 本次 shutdown 使用的绝对期限。
         */
        TcpClosingRetry(const std::shared_ptr<App::AppState>& State, const ShutdownDeadline Deadline)
            : Context_(State->ControlContext), Runtime_(State), Timer_(Context_->Io), Deadline_(Deadline)
        {
        }

        /** @brief 启动立即执行一次的关闭存储重试周期。 */
        auto Start() noexcept
            -> void
        {
            Tick({});
        }

        /** @brief 停止后续重试并取消当前 timer 等待。 */
        auto Stop() noexcept
            -> void
        {
            std::lock_guard Lock(Mutex_);
            if (!Active_)
                return;
            Active_ = false;
            try
            {
                Timer_.cancel();
            }
            catch (...)
            {
                Failure_.Record(ShutdownOperation::FailureFromException(std::current_exception()));
            }
        }

        /**
         * @brief 查询重试过程记录的失败。
         * @return 已记录的 typed failure；未记录失败时返回成功值。
         */
        [[nodiscard]] auto Failure() const noexcept
            -> Prism::Fault::Failure
        {
            return Failure_.Load();
        }

        /**
         * @brief 返回本次 shutdown 的共享绝对期限。
         * @return 构造时保存的 steady-clock 时间点。
         */
        [[nodiscard]] auto Deadline() const noexcept
            -> ShutdownDeadline
        {
            return Deadline_;
        }

    private:
        /**
         * @brief 处理一次 timer 回执并按需安排下一次重试。
         * @param Error timer 等待错误；operation_aborted 只终止等待。
         */
        auto Tick(const boost::system::error_code Error) noexcept
            -> void
        {
            std::lock_guard Lock(Mutex_);
            if (!Active_ || Error == boost::asio::error::operation_aborted)
                return;
            if (Error)
            {
                Failure_.Record(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                Active_ = false;
                return;
            }
            const auto Now = std::chrono::steady_clock::now();
            const auto State = Runtime_.lock();
            if (!State || Now >= Deadline_)
            {
                Active_ = false;
                return;
            }
            try
            {
                State->ClosingResources->Retry();
                Timer_.expires_at((std::min)(Deadline_, Now + std::chrono::milliseconds(10)));
                const auto Weak = weak_from_this();
                Timer_.async_wait(
                    [Weak](const boost::system::error_code NextError)
                    {
                        if (const auto Owner = Weak.lock())
                            Owner->Tick(NextError);
                    });
            }
            catch (...)
            {
                Failure_.Record(ShutdownOperation::FailureFromException(std::current_exception()));
                Active_ = false;
            }
        }

        /** @brief 保持控制执行域存活至重试对象销毁。 */
        std::shared_ptr<Prism::Executor::IoContextOwner> Context_;
        /** @brief 弱持有运行时，防止 retry 延长失败状态寿命。 */
        std::weak_ptr<App::AppState> Runtime_;
        /** @brief 在控制执行域串行驱动重试周期。 */
        boost::asio::steady_timer Timer_;
        /** @brief 本次 shutdown 的共享绝对期限。 */
        ShutdownDeadline Deadline_;
        /** @brief 串行化 Stop、timer 回执和活动状态。 */
        std::mutex Mutex_;
        /** @brief 是否仍需安排下一次关闭存储重试。 */
        bool Active_{true};
        /** @brief 保存重试周期的首个 typed failure。 */
        Prism::Fault::FailState Failure_;
    };

    /** @brief 在作用域退出时停止非空的 TCP 关闭重试。 */
    struct TcpClosingRetryGuard final
    {
        /** @brief 作用域退出时停止所持有的 TCP 关闭重试。 */
        ~TcpClosingRetryGuard() noexcept
        {
            Owner->Stop();
        }

        /** @brief 由作用域 guard 保活的 TCP 关闭重试对象。 */
        std::shared_ptr<TcpClosingRetry> Owner;
    };

    /**
     * @brief 旧 TCP drain 在途时轮询等待同一 owner 退栈。
     * @param Attempt 持续尝试取得原 owner 槽位；须保持有效至等待结束。
     * @param Retry 提供共享期限和失败记录；句柄须保持有效且不变至等待结束。
     * @return 取得 owner 槽位后等待成功；到期或等待失败时返回对应错误。
     */
    [[nodiscard]] inline auto WaitForTcpOwner(OwnerDrainAttempt& Attempt,
        const std::shared_ptr<TcpClosingRetry>& Retry)
        -> boost::asio::awaitable<ShutdownOutcome>
    {
        const auto Executor = co_await boost::asio::this_coro::executor;
        for (;;)
        {
            const auto Now = std::chrono::steady_clock::now();
            if (Now >= Retry->Deadline())
            {
                const auto Cause = Retry->Failure();
                if (Cause.Failed())
                {
                    co_return std::unexpected(Cause);
                }
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Timeout});
            }
            if (Attempt.TryAcquire())
                co_return ShutdownOutcome{};
            boost::asio::steady_timer Timer(Executor);
            Timer.expires_at((std::min)(Retry->Deadline(), Now + std::chrono::milliseconds(10)));
            boost::system::error_code Error;
            co_await Timer.async_wait(boost::asio::redirect_error(boost::asio::use_awaitable, Error));
            if (Error)
            {
                co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            }
        }
    }
} // namespace Prism::Application::Shutdown
