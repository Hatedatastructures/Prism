/** @file CloseOwner.cpp @brief QUIC registry唯一owner与关闭回执实现。 */
#include <Prism/Boundary/Quic/Connection/Detail/CloseOwner.hpp>

#include <algorithm>
#include <memory>
#include <utility>

namespace Prism::Boundary
{
    QuicConnectionRegistryCloseOwner::QuicConnectionRegistryCloseOwner(
        std::shared_ptr<QuicBudget> Budget)
        : Budget_(std::move(Budget))
    {
    }

    auto QuicConnectionRegistryCloseOwner::TryReserve()
        -> std::shared_ptr<Reservation>
    {
        return Budget_->TryReserve();
    }

    auto QuicConnectionRegistryCloseOwner::Find(const OwnerIdentity Identity) const noexcept
        -> std::shared_ptr<Owner>
    {
        const auto It = Owners_.find(Identity);
        if (It == Owners_.end())
        {
            return {};
        }
        return It->second;
    }

    auto QuicConnectionRegistryCloseOwner::Find(const Reservation* Value) const noexcept
        -> std::shared_ptr<Owner>
    {
        const auto It = std::find_if(Owners_.begin(), Owners_.end(), [Value](const auto& Pair)
                                     { return Pair.second->Admission.get() == Value; });
        if (It == Owners_.end())
        {
            return {};
        }
        return It->second;
    }

    auto QuicConnectionRegistryCloseOwner::Retain(Admission Input)
        -> std::shared_ptr<Owner>
    {
        if (!Input.LeaseValue || !Input.ReservationValue || !Input.LeaseValue->Identity())
        {
            return {};
        }
        const auto Identity = Input.LeaseValue->Identity();
        const auto CidOwner = FindByConnectionId(Input.ConnectionId);
        if (CidOwner && CidOwner->LeaseValue->Identity() != Identity)
        {
            return {};
        }
        auto Value = std::make_shared<Owner>(Owner{std::move(Input.LeaseValue),
                                                   std::move(Input.ReservationValue),
                                                   {std::move(Input.ConnectionId)},
                                                   {},
                                                   false});
        const auto [It, Inserted] = Owners_.emplace(Identity, Value);
        if (Inserted)
        {
            return Value;
        }
        return It->second;
    }

    auto QuicConnectionRegistryCloseOwner::AddConnectionId(Owner& Value, QuicCid ConnectionId)
        -> void
    {
        if (std::find(Value.ConnectionIds.begin(), Value.ConnectionIds.end(), ConnectionId) ==
            Value.ConnectionIds.end())
        {
            Value.ConnectionIds.push_back(std::move(ConnectionId));
        }
    }

    auto
    QuicConnectionRegistryCloseOwner::FindByConnectionId(const std::span<const std::byte> ConnectionId) const
        -> std::shared_ptr<Owner>
    {
        std::shared_ptr<Owner> MatchOwner;
        for (const auto& Pair : Owners_)
        {
            const auto Match =
                std::find_if(Pair.second->ConnectionIds.begin(), Pair.second->ConnectionIds.end(),
                             [ConnectionId](const QuicCid& Candidate)
                             {
                                 return Candidate.size() == ConnectionId.size() &&
                                     std::equal(Candidate.begin(), Candidate.end(), ConnectionId.begin());
                             });
            if (Match != Pair.second->ConnectionIds.end())
            {
                if (MatchOwner)
                {
                    return {};
                }
                MatchOwner = Pair.second;
            }
        }
        return MatchOwner;
    }

    auto QuicConnectionRegistryCloseOwner::Retire(const OwnerIdentity Identity)
        -> void
    {
        Owners_.erase(Identity);
    }

    auto QuicConnectionRegistryCloseOwner::RequestClose(Owner& Value)
        -> std::expected<void, Prism::Fault::Failure>
    {
        // 即使此前已接受也要重新咨询租约：finalizer 可能已转为 Failed，
        // 此时 CloseAccepted 的陈旧快照会让显式关闭与重试接力跳过该 owner，
        // 重试状态也随之失真。租约自身保证重复请求幂等。
        const auto Result = Value.LeaseValue->RequestClose();
        if (Result)
        {
            Value.CloseFailure.reset();
            Value.CloseAccepted = true;
            return {};
        }
        if (!Value.CloseFailure)
        {
            Value.CloseFailure = Result.error();
        }
        Value.CloseAccepted = false;
        return std::unexpected(*Value.CloseFailure);
    }

    auto QuicConnectionRegistryCloseOwner::RequestCloseAll()
        -> std::expected<void, Prism::Fault::Failure>
    {
        const auto Snapshot = Owners_;
        auto FirstFailure = std::optional<Prism::Fault::Failure>{};
        for (const auto& Pair : Snapshot)
        {
            const auto Result = RequestClose(*Pair.second);
            if (!Result && !FirstFailure)
            {
                FirstFailure = Result.error();
            }
        }
        if (FirstFailure)
        {
            return std::unexpected(*FirstFailure);
        }
        return {};
    }

    auto QuicConnectionRegistryCloseOwner::Size() const noexcept
        -> std::size_t
    {
        return Owners_.size();
    }
} // namespace Prism::Boundary
