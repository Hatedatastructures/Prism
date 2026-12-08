/**
 * @file Drain.hpp
 * @brief 提供者生命周期排空的模板实现。
 */
#pragma once

#include <Prism/Protocols/Common/Provider/Lifecycle/Owner.hpp>

namespace Prism::Protocols
{
    template <class BindingMaterial>
    [[nodiscard]] inline auto ProviderLife<BindingMaterial>::Drain()
        -> Net::awaitable<ProviderRetirementResult>
    {
        bool Idle = false;
        if (!Draining_.compare_exchange_strong(Idle, true, std::memory_order_acq_rel))
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        DrainGuard Guard{Draining_};
        Close();
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        auto First = ProviderRetirementResult{};
        auto Persistent = ProviderRetirementResult{};
        const auto Historical = DrainFailure_.Load();
        if (Historical.Failed())
        {
            First = std::unexpected(Historical);
            PreservePersistentFailure(Persistent, First);
        }
        co_await DrainAdmissionsAndRoutes(First, Persistent);
        const auto Tickets = Tickets_.load(std::memory_order_acquire);
        for (const auto& TicketValue : *Tickets)
        {
            const auto Result = co_await TicketValue->Drain();
            PreserveAttemptFailure(First, Result);
            PreservePersistentFailure(Persistent, Result);
            const auto Durable = TicketValue->DrainFailure();
            if (Durable.Failed())
            {
                const auto DurableResult = ProviderRetirementResult{std::unexpected(Durable)};
                PreserveAttemptFailure(First, DurableResult);
                PreservePersistentFailure(Persistent, DurableResult);
            }
        }
        const auto MuxSnapshot = Muxes_.load(std::memory_order_acquire);
        for (const auto& Mux : *MuxSnapshot)
        {
            const auto Result = co_await Mux->Drain();
            PreserveAttemptFailure(First, Result);
            PreservePersistentFailure(Persistent, Result);
            const auto Durable = Mux->DrainFailure();
            if (Durable.Failed())
            {
                const auto DurableResult = ProviderRetirementResult{std::unexpected(Durable)};
                PreserveAttemptFailure(First, DurableResult);
                PreservePersistentFailure(Persistent, DurableResult);
            }
        }
        const bool PhysicallyRetired = IsPhysicallyRetired();
        for (const auto& TicketValue : *Tickets)
        {
            const auto Durable = TicketValue->DrainFailure();
            if (Durable.Failed())
            {
                const auto DurableResult = ProviderRetirementResult{std::unexpected(Durable)};
                PreserveAttemptFailure(First, DurableResult);
                PreservePersistentFailure(Persistent, DurableResult);
            }
        }
        for (const auto& Mux : *MuxSnapshot)
        {
            const auto Durable = Mux->DrainFailure();
            if (Durable.Failed())
            {
                const auto DurableResult = ProviderRetirementResult{std::unexpected(Durable)};
                PreserveAttemptFailure(First, DurableResult);
                PreservePersistentFailure(Persistent, DurableResult);
            }
        }
        if (PhysicallyRetired)
        {
            First = Persistent;
            Material_.store({}, std::memory_order_release);
            Generation_.reset();
            UseState_.store(std::shared_ptr<Prism::Foundation::GenerationUseState>{},
                std::memory_order_release);
            Muxes_.store(std::make_shared<const MuxList>(), std::memory_order_release);
            Tickets_.store(std::make_shared<const TicketList>(), std::memory_order_release);
        }
        else
        {
            if (!First)
            {
                First = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
        }
        if (!Persistent)
        {
            (void)DrainFailure_.TrySet(Persistent.error());
            First = Persistent;
        }
        if (!First)
        {
            co_return std::unexpected(First.error());
        }
        co_return ProviderRetirementResult{};
    }
} // namespace Prism::Protocols
