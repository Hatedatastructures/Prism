/**
 * @file Attempt.cpp
 * @brief Provider drain attempt 并发回执实现。
 */

#include <Prism/Protocols/Common/Provider/Attempt.hpp>

#include <boost/asio/this_coro.hpp>

#include <exception>
#include <memory>
#include <utility>

namespace Prism::Protocols::Detail
{
    [[nodiscard]] auto IsRetryableProviderDrainFailure(const Prism::Fault::Failure Failure) noexcept
        -> bool
    {
        return Failure.Failed() &&
            (Failure.Code == Prism::Fault::Code::Canceled || Failure.Code == Prism::Fault::Code::WouldBlock);
    }

    [[nodiscard]] auto ClassifyProviderDrainAttempt(const Prism::Fault::Failure AttemptFailure,
        const bool PhysicallyRetired, const bool DispatchUnavailable) noexcept
        -> ProviderDrainOutcome
    {
        if (AttemptFailure.Succeeded())
        {
            if (PhysicallyRetired)
                return ProviderDrainOutcome::Retired();
            return ProviderDrainOutcome::Retryable(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        const bool RetryableAttempt = IsRetryableProviderDrainFailure(AttemptFailure);
        if (PhysicallyRetired && RetryableAttempt)
            return ProviderDrainOutcome::Retired();
        if (PhysicallyRetired || DispatchUnavailable)
        {
            return ProviderDrainOutcome::Failed(AttemptFailure);
        }
        if (AttemptFailure.Code == Prism::Fault::Code::Blocked)
        {
            return ProviderDrainOutcome::Retryable(AttemptFailure);
        }
        if (RetryableAttempt)
        {
            return ProviderDrainOutcome::Retryable(AttemptFailure);
        }
        return ProviderDrainOutcome::Failed(AttemptFailure);
    }

    [[nodiscard]] auto ProviderRetirementResultOf(const ProviderDrainOutcome& Outcome) noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (Outcome.State == ProviderDrainState::Retired)
            return {};
        if (Outcome.Cause.Failed())
            return std::unexpected(Outcome.Cause);
        return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
    }

    auto PreserveProviderDrainFailure(Prism::Fault::Failure& Primary,
        const Prism::Fault::Failure& Secondary) noexcept
        -> void
    {
        if (Secondary.Succeeded())
            return;
        if (Primary.Succeeded() || IsRetryableProviderDrainFailure(Primary))
            Primary = Secondary;
    }

    [[nodiscard]] auto ProviderDrainAwaitFailure(const std::exception_ptr& Exception) noexcept
        -> Prism::Fault::Failure
    {
        return Prism::Fault::FromException(Exception, Prism::Fault::Code::Blocked, Prism::Fault::Code::Blocked);
    }

    ProviderSessionDrainCoordinator::DrainTurn::DrainTurn(std::shared_ptr<ProviderSessionDrainAttempt> Value,
        const bool Owner, ProviderSessionDrainAttempt::Result ResultValue) noexcept
        : Value_(std::move(Value)), Result_(std::move(ResultValue)), Owner_(Owner)
    {
    }

    ProviderSessionDrainCoordinator::DrainTurn::DrainTurn(DrainTurn&& Other) noexcept
        : Value_(std::move(Other.Value_)), Result_(std::move(Other.Result_)),
          Owner_(std::exchange(Other.Owner_, false))
    {
    }

    ProviderSessionDrainCoordinator::DrainTurn::~DrainTurn() noexcept
    {
        Publish();
    }

    auto ProviderSessionDrainCoordinator::DrainTurn::SetResult(
        ProviderSessionDrainAttempt::Result Value) noexcept
        -> void
    {
        Result_ = std::move(Value);
    }

    auto ProviderSessionDrainCoordinator::DrainTurn::Publish() noexcept
        -> void
    {
        if (Owner_)
        {
            Owner_ = false;
            Value_->Publish(std::move(Result_));
        }
    }

    auto ProviderSessionDrainCoordinator::SignalOwnerClose() noexcept
        -> bool
    {
        return Signal(OwnerCloseBit, AcceptAttemptCompleteBit);
    }

    auto ProviderSessionDrainCoordinator::SignalAcceptAttemptComplete() noexcept
        -> bool
    {
        return Signal(AcceptAttemptCompleteBit,
            static_cast<std::uint8_t>(OwnerCloseBit | MuxRootRetirementBit));
    }

    auto ProviderSessionDrainCoordinator::SignalMuxRootRetirement() noexcept
        -> bool
    {
        return Signal(MuxRootRetirementBit, AcceptAttemptCompleteBit);
    }

    [[nodiscard]] auto ProviderSessionDrainCoordinator::Acquire()
        -> Net::awaitable<std::expected<DrainTurn, Prism::Fault::Failure>>
    {
        try
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            while (true)
            {
                auto Current = Current_.load(std::memory_order_acquire);
                if (Current && !Current->IsPublished())
                {
                    const auto Waited = co_await Current->Wait();
                    co_return DrainTurn{std::move(Current), false, Waited};
                }
                std::shared_ptr<ProviderSessionDrainAttempt> Candidate;
                try
                {
                    Candidate = std::make_shared<ProviderSessionDrainAttempt>();
                }
                catch (...)
                {
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
                }
                if (Current_.compare_exchange_weak(Current, Candidate, std::memory_order_acq_rel,
                        std::memory_order_acquire))
                {
                    co_return DrainTurn{std::move(Candidate), true,
                        ProviderDrainOutcome::Retryable(Prism::Fault::Failure{Prism::Fault::Code::Blocked})};
                }
            }
        }
        catch (...)
        {
            co_return std::unexpected(ProviderDrainAwaitFailure(std::current_exception()));
        }
    }

    auto ProviderSessionDrainCoordinator::Signal(const std::uint8_t Bit,
        const std::uint8_t TriggerMask) noexcept
        -> bool
    {
        const auto Previous = RetirementSignals_.fetch_or(Bit, std::memory_order_acq_rel);
        return (Previous & TriggerMask) != 0U;
    }
} // namespace Prism::Protocols::Detail
