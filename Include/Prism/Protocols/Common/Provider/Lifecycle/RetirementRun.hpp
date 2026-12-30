/**
 * @file RetirementRun.hpp
 * @brief 协议会话退休排空操作定义。
 */
#pragma once

#include <Prism/Contracts/Ingress/InboundAdmission.hpp>
#include <Prism/Protocols/Common/Provider/Lifecycle/Retirement.hpp>

#include <boost/asio/co_spawn.hpp>

#include <atomic>
#include <cstdint>
#include <exception>

namespace Prism::Protocols
{
    template <class Material>
    auto ProviderRetire<Material>::FinishScheduledRetry() noexcept
        -> void
    {
        auto State = RetrySchedule_.load(std::memory_order_acquire);
        for (;;)
        {
            const bool Retry =
                !Retired_.load(std::memory_order_acquire) && (State & RetryRequestedFlag) != 0U;
            const auto Desired = [Retry]
            {
                if (Retry)
                {
                    return RetryScheduledFlag;
                }
                return std::uint8_t{0U};
            }();
            if (RetrySchedule_.compare_exchange_weak(State, Desired, std::memory_order_acq_rel,
                    std::memory_order_acquire))
            {
                if (Retry)
                    PostRetryCommand();
                return;
            }
        }
    }

    template <class Material>
    auto ProviderRetire<Material>::ReleaseResources() noexcept
        -> void
    {
        bool Expected = false;
        if (!Releasing_.compare_exchange_strong(Expected, true, std::memory_order_acq_rel))
        {
            return;
        }
        Root_.store({}, std::memory_order_release);
        RootGenerationUseLease_ = {};
        UseLease_ = {};
        Resources_.Release();
        RootSlot_.reset();
        Material_.store({}, std::memory_order_release);
        Retired_.store(true, std::memory_order_release);
    }

    template <class Material>
    auto ProviderRetire<Material>::StartRetry() noexcept
        -> void
    {
        if (Retired_.load(std::memory_order_acquire))
        {
            FinishScheduledRetry();
            return;
        }
        const auto Self = this->shared_from_this();
        try
        {
            Net::co_spawn(Executor_, Self->Drain(), RetryCompletion{Self});
        }
        catch (...)
        {
            ClearRetrySchedule();
            RecordDrainFailure(Prism::Contract::InboundAdmission::ExceptionFailure(std::current_exception()));
            Storage_->Retain(Self);
        }
    }
} // namespace Prism::Protocols
