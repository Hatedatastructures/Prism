/** @file Activity.hpp @brief VMess 载体及其子载体的真实排空回执。 */
#pragma once

#include <Prism/Contract/Io/CarrierActivity.hpp>

#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/this_coro.hpp>

#include <atomic>
#include <expected>
#include <memory>
#include <utility>

namespace Prism::Vmess::detail
{
    namespace Net = boost::asio;

    [[nodiscard]] inline auto IsRetryableActivityFailure(const Prism::Fault::Failure Failure) noexcept -> bool
    {
        return Failure.Failed() &&
            (Failure.Code == Prism::Fault::Code::Canceled || Failure.Code == Prism::Fault::Code::WouldBlock ||
                Failure.Code == Prism::Fault::Code::Blocked);
    }

    inline auto PreserveActivityDrainFailure(std::expected<void, Prism::Fault::Failure>& Primary,
        const Prism::Fault::Failure Secondary) noexcept -> void
    {
        if (Secondary.Succeeded())
            return;
        if (Primary || IsRetryableActivityFailure(Primary.error()))
            Primary = std::unexpected(Secondary);
    }

    /** @brief VMess wrapper 自身及已接管 carrier 的真实关闭/排空回执。 */
    class ConnActivity final : public Prism::Contract::CarrierActivity,
                               public std::enable_shared_from_this<ConnActivity>
    {
    public:
        explicit ConnActivity(std::shared_ptr<Prism::Contract::CarrierActivity> Parent)
            : Parent_(std::move(Parent))
        {
        }

        auto AttachChild(std::shared_ptr<Prism::Contract::CarrierActivity> Child) noexcept -> void
        {
            Child_.store(std::move(Child), std::memory_order_release);
        }

        auto ClearChild() noexcept -> void
        {
            ChildDrainRequired_.store(false, std::memory_order_release);
            Child_.store({}, std::memory_order_release);
        }

        auto RequireChildDrain() noexcept -> void
        {
            ChildDrainRequired_.store(true, std::memory_order_release);
        }

        auto Seal() noexcept -> void override
        {
            Parent_->Seal();
        }

        [[nodiscard]] auto Executor() const -> Net::any_io_executor override
        {
            return Parent_->Executor();
        }

        [[nodiscard]] auto IsRetired() const noexcept -> bool override
        {
            if (!Parent_->IsRetired())
                return false;
            if (!ChildDrainRequired_.load(std::memory_order_acquire))
                return true;
            const auto Child = Child_.load(std::memory_order_acquire);
            return Child && Child->IsRetired();
        }

        [[nodiscard]] auto Drain() -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            return DrainOwned(shared_from_this());
        }

    private:
        [[nodiscard]] static auto DrainOwned(std::shared_ptr<ConnActivity> Owner)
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

        std::shared_ptr<Prism::Contract::CarrierActivity> Parent_;
        std::atomic<std::shared_ptr<Prism::Contract::CarrierActivity>> Child_{};
        std::atomic_bool ChildDrainRequired_{false};
    };
} // namespace Prism::Vmess::detail
