/**
 * @file Attempt.cpp
 * @brief 中继会话退休尝试的等待与结果广播实现。
 */
#include <Prism/Network/Transport/Relay/SessionRetire/Attempt.hpp>

#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <system_error>

namespace Prism::Transport
{
    RelaySessionRetirementAttempt::Notification::Notification(const Net::any_io_executor& Executor)
        : Signal_(Executor, 1U), Available_(Prism::Lifecycle::BindDrainNotification(Executor))
    {
    }

    auto RelaySessionRetirementAttempt::Notification::Notify() noexcept
        -> void
    {
        if (!Available_->load(std::memory_order_acquire))
            return;
        try
        {
            (void)Signal_.try_send(boost::system::error_code{});
        }
        catch (...)
        {
            try
            {
                Signal_.cancel();
            }
            catch (...)
            {
            }
        }
    }

    RelaySessionRetirementAttempt::WaitGuard::~WaitGuard()
    {
        Owner->Forget(Entry);
    }

    auto RelaySessionRetirementAttempt::CompleteClaimed(const RelaySessionRetirementResult Result) noexcept
        -> void
    {
        Result_ = Result;
        Completed_.store(true, std::memory_order_release);
        auto Current = Waiters_.exchange({}, std::memory_order_acq_rel);
        while (Current)
        {
            // 先取得执行域，再锁通知；若域已开始销毁，不保活其 channel。
            if (const auto Context = Current->Context.lock())
                if (const auto Value = Current->Value.lock())
                    Value->Notify();
            Current = Current->Next.load(std::memory_order_acquire);
        }
    }

    auto RelaySessionRetirementAttempt::Wait()
        -> Net::awaitable<RelaySessionRetirementResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (Cancellation.cancelled() != Net::cancellation_type::none)
            co_return RelaySessionRetirementResult{{Fault::Code::Canceled}, false};
        if (IsCompleted())
            co_return Result_;
        const auto Executor = co_await Net::this_coro::executor;
        auto Context = Prism::Executor::IoContextOwner::Find(Executor);
        if (!Context)
        {
            if (Cancellation.cancelled() != Net::cancellation_type::none)
                co_return RelaySessionRetirementResult{{Fault::Code::Canceled}, false};
            if (IsCompleted())
                co_return Result_;
            co_return RelaySessionRetirementResult{{Fault::Code::Blocked}, false};
        }
        auto Relay = std::make_shared<Notification>(Executor);
        auto Entry = std::make_shared<Waiter>();
        Entry->Value = Relay;
        Entry->Context = Context;
        auto Current = Waiters_.load(std::memory_order_acquire);
        do
        {
            Entry->Next.store(Current, std::memory_order_relaxed);
        }
        while (!Waiters_.compare_exchange_weak(Current, Entry, std::memory_order_acq_rel,
            std::memory_order_acquire));
        const WaitGuard Guard{shared_from_this(), Entry};
        Context.reset();
        if (Cancellation.cancelled() != Net::cancellation_type::none)
            co_return RelaySessionRetirementResult{{Fault::Code::Canceled}, false};
        if (!IsCompleted())
        {
            boost::system::error_code Error;
            co_await Relay->Channel().async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Cancellation.cancelled() != Net::cancellation_type::none)
                co_return RelaySessionRetirementResult{{Fault::Code::Canceled}, false};
            if (Error && !IsCompleted())
                co_return RelaySessionRetirementResult{
                    Fault::FromNative(static_cast<std::error_code>(Error)), false};
        }
        if (!IsCompleted())
            co_return RelaySessionRetirementResult{{Fault::Code::Blocked}, false};
        co_return Result_;
    }

    auto RelaySessionRetirementAttempt::Forget(const std::shared_ptr<Waiter>& Entry) noexcept
        -> void
    {
        for (;;)
        {
            std::shared_ptr<Waiter> Previous;
            auto Current = Waiters_.load(std::memory_order_acquire);
            while (Current && Current != Entry)
            {
                Previous = Current;
                Current = Current->Next.load(std::memory_order_acquire);
            }
            if (!Current)
                return;
            const auto Next = Current->Next.load(std::memory_order_acquire);
            if (Previous)
                (void)Previous->Next.compare_exchange_strong(Current, Next, std::memory_order_acq_rel);
            else
                (void)Waiters_.compare_exchange_strong(Current, Next, std::memory_order_acq_rel);
        }
    }
} // namespace Prism::Transport
