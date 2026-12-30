/**
 * @file RetirementAck.cpp
 * @brief 真实任务退休回执及并发等待实现。
 */
#include <Prism/Infra/Lifecycle/RetirementAck.hpp>

#include <boost/asio/any_io_executor.hpp>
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
#include <system_error>
#include <utility>

namespace Prism::Lifecycle
{
    namespace
    {
        /** @brief 同一回执允许登记的最大活动等待者数。 */
        constexpr std::size_t MaxWaiters = 64U;
        /** @brief 唤醒一个退休回执等待者的通道。 */
        using Signal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;
    } // namespace

    /** @brief 持有单个等待协程的通知通道。 */
    struct RetirementAck::Waiter final
    {
        /**
         * @brief 为等待协程创建通知通道。
         * @param Executor 驱动通知的执行器。
         */
        explicit Waiter(Net::any_io_executor Executor) : Channel(std::move(Executor), 1U)
        {
        }

        /** @brief 容量为一的退休通知通道。 */
        Signal Channel;
    };

    RetirementAck::~RetirementAck() = default;

    auto RetirementAck::WaitAsync()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const auto Self = weak_from_this().lock();
        if (!Self)
            return Failed(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        return WaitAsyncPinned(Self);
    }

    auto RetirementAck::Publish() noexcept
        -> void
    {
        if (Retired_.exchange(true, std::memory_order_acq_rel))
            return;
        const auto Waiting = Waiters_.load(std::memory_order_acquire);
        if (!Waiting)
            return;
        for (const auto& Weak : *Waiting)
        {
            if (const auto Value = Weak.lock())
            {
                try
                {
                    if (!Value->Channel.try_send(boost::system::error_code{}))
                        Value->Channel.close();
                }
                catch (...)
                {
                    try
                    {
                        Value->Channel.close();
                    }
                    catch (...)
                    {
                    }
                }
            }
        }
    }

    auto RetirementAck::Failed(Prism::Fault::Failure Failure)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_return std::unexpected(std::move(Failure));
    }

    auto RetirementAck::WaitAsyncPinned(std::shared_ptr<RetirementAck> Self)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (Self->Retired_.load(std::memory_order_acquire))
            co_return std::expected<void, Prism::Fault::Failure>{};

        std::shared_ptr<Waiter> Waiting;
        try
        {
            const auto Executor = co_await Net::this_coro::executor;
            Waiting = std::make_shared<Waiter>(Executor);
        }
        catch (const boost::system::system_error& Error)
        {
            if (Self->Retired_.load(std::memory_order_acquire))
                co_return std::expected<void, Prism::Fault::Failure>{};
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (const std::system_error& Error)
        {
            if (Self->Retired_.load(std::memory_order_acquire))
                co_return std::expected<void, Prism::Fault::Failure>{};
            co_return std::unexpected(Prism::Fault::FromNative(Error.code()));
        }
        catch (...)
        {
            if (Self->Retired_.load(std::memory_order_acquire))
                co_return std::expected<void, Prism::Fault::Failure>{};
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        }

        const auto Registered = Self->RegisterWaiter(Waiting);
        if (!Registered)
        {
            if (Self->Retired_.load(std::memory_order_acquire))
                co_return std::expected<void, Prism::Fault::Failure>{};
            co_return std::unexpected(Registered.error());
        }
        if (Self->Retired_.load(std::memory_order_acquire))
            (void)Waiting->Channel.try_send(boost::system::error_code{});

        boost::system::error_code Error;
        try
        {
            co_await Waiting->Channel.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        }
        catch (const boost::system::system_error& Failure)
        {
            if (Self->Retired_.load(std::memory_order_acquire))
                co_return std::expected<void, Prism::Fault::Failure>{};
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Failure.code())));
        }
        catch (const std::system_error& Failure)
        {
            if (Self->Retired_.load(std::memory_order_acquire))
                co_return std::expected<void, Prism::Fault::Failure>{};
            co_return std::unexpected(Prism::Fault::FromNative(Failure.code()));
        }
        catch (...)
        {
            if (Self->Retired_.load(std::memory_order_acquire))
                co_return std::expected<void, Prism::Fault::Failure>{};
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        if (Error)
        {
            if (Self->Retired_.load(std::memory_order_acquire))
                co_return std::expected<void, Prism::Fault::Failure>{};
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
        }
        if (!Self->Retired_.load(std::memory_order_acquire))
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto RetirementAck::RegisterWaiter(const std::shared_ptr<Waiter>& Value)
        -> std::expected<void, Prism::Fault::Failure>
    {
        auto Current = Waiters_.load(std::memory_order_acquire);
        while (true)
        {
            try
            {
                auto Next = std::make_shared<WaiterList>();
                if (Current)
                {
                    Next->reserve(MaxWaiters);
                    for (const auto& Existing : *Current)
                        if (!Existing.expired())
                            Next->push_back(Existing);
                }
                if (Next->size() >= MaxWaiters)
                    return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
                Next->push_back(Value);
                std::shared_ptr<const WaiterList> Desired = std::move(Next);
                if (Waiters_.compare_exchange_weak(Current, Desired, std::memory_order_acq_rel,
                        std::memory_order_acquire))
                    return {};
            }
            catch (...)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
            }
        }
    }
} // namespace Prism::Lifecycle
