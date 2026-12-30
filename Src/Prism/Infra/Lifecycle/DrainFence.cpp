/**
 * @file DrainFence.cpp
 * @brief drain 屏障计数、通知与等待实现。
 */
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>

#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <atomic>
#include <cstddef>
#include <expected>
#include <memory>
#include <new>
#include <system_error>
#include <utility>

namespace Prism::Lifecycle
{
    /** @brief 持有排空屏障的活动计数、执行器和通知状态。 */
    struct DrainFence::State final
    {
        /** @brief 保存排空唤醒通道及关联的通知状态。 */
        struct SignalState final
        {
            explicit SignalState(const Net::any_io_executor& Executor)
                : Channel(Executor, 1), Notification(BindDrainNotification(Executor))
            {
            }

            Net::experimental::concurrent_channel<void(boost::system::error_code)> Channel;
            std::shared_ptr<const std::atomic<bool>> Notification;
        };

        explicit State(std::shared_ptr<Prism::Executor::ExecutorReaper> Value)
            : ContextPin(Prism::Executor::IoContextOwner::Find(Value->Executor())),
              Reclaimer(std::move(Value))
        {
        }

        ~State()
        {
            delete Signal.load();
        }

        /** @brief 独立覆盖 drain awaitable 生命周期；最后释放 context service owner。 */
        std::shared_ptr<Prism::Executor::IoContextOwner> ContextPin;
        std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer;
        std::atomic<SignalState*> Signal{nullptr};
        alignas(64) std::atomic<std::size_t> Active{0};
        alignas(64) std::atomic<bool> Sealed{false};
        std::atomic<bool> Blocked{false};

        /** @brief 首次有实际等待时建立通知通道；并发创建只发布一个 owner。 */
        [[nodiscard]] auto EnsureSignal() noexcept
            -> std::expected<SignalState*, Prism::Fault::Failure>
        {
            auto* Value = Signal.load();
            if (Value)
                return Value;
            Prism::Fault::Failure Failure{Prism::Fault::Code::ResourceUnavailable};
            try
            {
                auto Candidate = std::make_unique<SignalState>(Reclaimer->Executor());
                if (Signal.compare_exchange_strong(Value, Candidate.get()))
                    return Candidate.release();
                return Value;
            }
            catch (const std::bad_alloc&)
            {
            }
            catch (const boost::system::system_error& Error)
            {
                Failure = Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
            }
            catch (const std::system_error& Error)
            {
                Failure = Prism::Fault::FromNative(Error.code());
            }
            catch (...)
            {
                Failure = {Prism::Fault::Code::IoError};
            }
            if (auto* Installed = Signal.load())
                return Installed;
            return std::unexpected(Failure);
        }

        auto Notify()
            -> void
        {
            auto* Value = Signal.load();
            if (Value && Value->Notification->load(std::memory_order_acquire))
                (void)Value->Channel.try_send(boost::system::error_code{});
        }
    };

    DrainFence::DrainFence(std::shared_ptr<Prism::Executor::ExecutorReaper> Value)
        : State_(std::make_shared<State>(std::move(Value)))
    {
    }

    DrainFence::~DrainFence() = default;

    auto DrainFence::Enter() noexcept
        -> bool
    {
        if (State_->Sealed.load() || State_->Blocked.load())
            return false;
        State_->Active.fetch_add(1);
        if (State_->Sealed.load() || State_->Blocked.load())
        {
            Leave();
            return false;
        }
        return true;
    }

    auto DrainFence::Leave() noexcept
        -> void
    {
        auto Count = State_->Active.load();
        while (Count != 0)
        {
            if (!State_->Active.compare_exchange_weak(Count, Count - 1))
                continue;
            if (Count == 1)
                State_->Notify();
            return;
        }
    }

    auto DrainFence::Seal() noexcept
        -> void
    {
        State_->Sealed.store(true);
    }

    auto DrainFence::Block() noexcept
        -> void
    {
        State_->Blocked.store(true);
        State_->Notify();
    }

    auto DrainFence::IsSealed() const noexcept
        -> bool
    {
        return State_->Sealed.load();
    }

    auto DrainFence::Active() const noexcept
        -> std::size_t
    {
        return State_->Active.load();
    }

    auto DrainFence::IsBlocked() const noexcept
        -> bool
    {
        return State_->Blocked.load();
    }

    auto DrainFence::Drain()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return DrainState(State_);
    }

    auto DrainFence::DrainState(std::shared_ptr<State> Value)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        while (!Value->Blocked.load() && Value->Active.load() != 0)
        {
            if (!Value->Reclaimer->CanDispatch())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            auto Signal = Value->EnsureSignal();
            if (!Signal)
                co_return std::unexpected(Signal.error());
            // 发布通道后重新读取终态，避免最后一次 Leave/Block 发生在发布之前而丢失唤醒。
            if (Value->Blocked.load() || Value->Active.load() == 0)
                continue;
            boost::system::error_code Error;
            co_await (*Signal)->Channel.async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                if (Value->Blocked.load() || Value->Active.load() == 0)
                    Value->Notify();
                co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            }
        }
        Value->Notify();
        if (Value->Blocked.load())
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    DrainReservation::DrainReservation(DrainFence& Barrier) : Barrier_(&Barrier)
    {
    }

    DrainReservation::DrainReservation(DrainReservation&& Other) noexcept
        : Barrier_(std::exchange(Other.Barrier_, nullptr))
    {
    }

    DrainReservation::~DrainReservation()
    {
        if (Barrier_)
            Barrier_->Leave();
    }

    auto DrainReservation::Transfer() noexcept
        -> void
    {
        Barrier_ = nullptr;
    }
} // namespace Prism::Lifecycle
