/**
 * @file PrepareAction.cpp
 * @brief 预建关闭动作与交付等待状态机实现。
 */
#include <Prism/Infra/Executor/PrepareAction.hpp>

#include <boost/asio/query.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <memory>
#include <mutex>
#include <system_error>
#include <utility>

namespace Prism::Executor
{
    PrepAction::NotificationLifetime::NotificationLifetime(boost::asio::execution_context& Context)
        : service(Context)
    {
    }

    auto PrepAction::NotificationLifetime::shutdown()
        -> void
    {
        Active->store(false);
    }

    PrepAction::Delivery::Delivery(std::shared_ptr<PrepAction> Value) : Owner(std::move(Value))
    {
    }

    PrepAction::Delivery::Delivery(Delivery&& Other) noexcept : Owner(std::move(Other.Owner))
    {
    }

    PrepAction::SignalState::SignalState(const boost::asio::any_io_executor& Executor)
        : Channel(Executor, 1),
          ContextActive(boost::asio::use_service<NotificationLifetime>(
              boost::asio::query(Executor, boost::asio::execution::context))
                  .Active)
    {
    }

    PrepAction::Delivery::~Delivery()
    {
        if (!Owner)
            return;
        Owner->Queued_.store(false, std::memory_order_release);
        if (!Executed)
        {
            Owner->Unavailable_.store(true, std::memory_order_seq_cst);
            Owner->EnsureStorage();
            Owner->Retained_.store(true, std::memory_order_release);
            if (Owner->Storage_)
                Owner->Storage_->Retain(Owner);
        }
        else
            Owner->Finished_.store(true, std::memory_order_seq_cst);
        Owner->Notify();
    }

    auto PrepAction::Delivery::operator()()
        -> void
    {
        Owner->Execute();
        Executed = true;
    }

    PrepAction::PrepAction(std::shared_ptr<ExecutorReaper> Reclaimer, Action Work)
        : Reclaimer_(std::move(Reclaimer)), Work_(std::move(Work))
    {
    }

    PrepAction::~PrepAction() noexcept
    {
        delete Signal_.load(std::memory_order_acquire);
    }

    auto PrepAction::EnsureStorage()
        -> void
    {
        std::lock_guard Lock(StorageMutex_);
        if (!Context_)
            Context_ = IoContextOwner::Find(Reclaimer_->Executor());
        if (!Storage_)
            Storage_ = IoContextOwner::Storage(Reclaimer_->Executor());
    }

    auto PrepAction::EnsureSignal()
        -> SignalState*
    {
        if (auto* Existing = Signal_.load(std::memory_order_seq_cst))
            return Existing;
        auto Candidate = std::make_unique<SignalState>(Reclaimer_->Executor());
        SignalState* Expected = nullptr;
        if (Signal_.compare_exchange_strong(Expected, Candidate.get(), std::memory_order_seq_cst,
                std::memory_order_seq_cst))
            return Candidate.release();
        return Expected;
    }

    auto PrepAction::Submit()
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (Done_.load(std::memory_order_acquire))
            return Result();
        // 同线程快速路径：无需 CloseStore::Retain/Collect 或 IOCP Post 往返，原地同步完成。
        if (Reclaimer_->CanDispatch() && RunningInThisThread(Reclaimer_->Executor()) &&
            !Queued_.exchange(true, std::memory_order_acq_rel))
        {
            if (!Done_.load(std::memory_order_acquire))
                Execute();
            Finished_.store(true, std::memory_order_seq_cst);
            Queued_.store(false, std::memory_order_release);
            Notify();
            return Result();
        }
        EnsureStorage();
        Retained_.store(true, std::memory_order_release);
        Storage_->Retain(shared_from_this());
        if (!Reclaimer_->CanDispatch())
        {
            Unavailable_.store(true, std::memory_order_seq_cst);
            Notify();
            Storage_->Retain(shared_from_this());
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        if (Queued_.exchange(true, std::memory_order_acq_rel))
            return {};
        if (!Reclaimer_->Post(Delivery(shared_from_this())))
        {
            Unavailable_.store(true, std::memory_order_seq_cst);
            Notify();
            Storage_->Retain(shared_from_this());
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        return {};
    }

    auto PrepAction::Result() const
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!Done_.load(std::memory_order_acquire))
        {
            if (Unavailable_.load(std::memory_order_acquire))
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
        }
        if (Failure_.Failed())
            return std::unexpected(Failure_);
        return {};
    }

    auto PrepAction::Notify() noexcept
        -> void
    {
        auto* State = Signal_.load(std::memory_order_seq_cst);
        if (State && State->ContextActive->load(std::memory_order_acquire))
            (void)State->Channel.try_send(boost::system::error_code{});
    }

    auto PrepAction::AwaitAction(std::shared_ptr<PrepAction> Owner)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await boost::asio::this_coro::throw_if_cancelled(false);
        co_await boost::asio::this_coro::reset_cancellation_state(boost::asio::disable_cancellation());
        if (Owner->Finished_.load(std::memory_order_acquire))
            co_return Owner->Result();
        if (Owner->Unavailable_.load(std::memory_order_acquire))
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        auto* State = Owner->EnsureSignal();
        while (!Owner->Finished_.load(std::memory_order_seq_cst) &&
            !Owner->Unavailable_.load(std::memory_order_seq_cst))
        {
            boost::system::error_code Error;
            co_await State->Channel.async_receive(
                boost::asio::redirect_error(boost::asio::use_awaitable, Error));
            if (Error)
                co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
        }
        Owner->Notify();
        if (!Owner->Finished_.load(std::memory_order_acquire))
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        co_return Owner->Result();
    }

    auto PrepAction::Execute()
        -> void
    {
        if (Retired_.load(std::memory_order_acquire))
            return;
        std::expected<void, Prism::Fault::Failure> Result;
        if (Work_)
            Result = Work_();
        if (!Result)
            Failure_ = Result.error();
        Done_.store(true, std::memory_order_release);
        if (!Result)
            return;
        Work_ = {};
        Retired_.store(true, std::memory_order_release);
        if (Retained_.load(std::memory_order_acquire) && Storage_)
            Storage_->Unretain(this);
    }
} // namespace Prism::Executor
