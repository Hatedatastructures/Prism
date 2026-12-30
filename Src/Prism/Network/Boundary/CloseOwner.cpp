/**
 * @file CloseOwner.cpp
 * @brief QUIC registry唯一owner与关闭回执实现。
 */
#include <Prism/Network/Boundary/CloseOwner.hpp>

#include <algorithm>
#include <memory>
#include <utility>

namespace Prism::Boundary
{
    QuicConnectionRegistryCloseOwner::QuicConnectionRegistryCloseOwner(std::shared_ptr<QuicBudget> Budget)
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
        const auto It = OwnersByReservation_.find(Value);
        if (It == OwnersByReservation_.end())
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
            std::move(Input.ReservationValue), {std::move(Input.ConnectionId)}, {}, false, false, {}, {},
            false, 0U, std::move(Input.IpLease), std::move(Input.BindingId)});
        const auto [It, Inserted] = Owners_.emplace(Identity, Value);
        if (Inserted)
        {
            const auto* ReservationKey = Value->Admission.get();
            auto ReservationInserted = false;
            auto CidIt = OwnersByCid_.end();
            try
            {
                ReservationInserted = OwnersByReservation_.emplace(ReservationKey, Value).second;
                CidIt = OwnersByCid_.emplace(Value->ConnectionIds.front(), Value);
                if (!Value->BindingId.empty())
                {
                    std::lock_guard Lock(BindingCountsMutex_);
                    ++ActiveByBinding_[Value->BindingId];
                }
            }
            catch (...)
            {
                if (CidIt != OwnersByCid_.end())
                {
                    OwnersByCid_.erase(CidIt);
                }
                if (ReservationInserted)
                {
                    OwnersByReservation_.erase(ReservationKey);
                }
                Owners_.erase(It);
                throw;
            }
            return Value;
        }
        return It->second;
    }

    auto QuicConnectionRegistryCloseOwner::AddConnectionId(Owner& Value, QuicCid ConnectionId)
        -> void
    {
        if (std::find(Value.ConnectionIds.begin(), Value.ConnectionIds.end(), ConnectionId) !=
            Value.ConnectionIds.end())
        {
            return;
        }
        Value.ConnectionIds.push_back(ConnectionId);
        try
        {
            if (Value.LeaseValue)
            {
                const auto OwnerIt = Owners_.find(Value.LeaseValue->Identity());
                if (OwnerIt != Owners_.end() && OwnerIt->second.get() == &Value)
                {
                    OwnersByCid_.emplace(std::move(ConnectionId), OwnerIt->second);
                }
            }
        }
        catch (...)
        {
            Value.ConnectionIds.pop_back();
            throw;
        }
    }

    auto QuicConnectionRegistryCloseOwner::FindByConnectionId(
        const std::span<const std::byte> ConnectionId) const
        -> std::shared_ptr<Owner>
    {
        const auto [First, Last] = OwnersByCid_.equal_range(ConnectionId);
        if (First == Last)
        {
            return {};
        }
        auto Next = First;
        ++Next;
        if (Next != Last)
        {
            return {};
        }
        return First->second;
    }

    auto QuicConnectionRegistryCloseOwner::Retire(const OwnerIdentity Identity)
        -> void
    {
        const auto It = Owners_.find(Identity);
        if (It == Owners_.end())
        {
            return;
        }
        const auto OwnerPtr = It->second;
        const auto BindingId = OwnerPtr->BindingId;
        if (OwnerPtr->Admission)
        {
            OwnersByReservation_.erase(OwnerPtr->Admission.get());
        }
        for (const auto& Cid : OwnerPtr->ConnectionIds)
        {
            const auto [First, Last] = OwnersByCid_.equal_range(Cid);
            for (auto CidIt = First; CidIt != Last; ++CidIt)
            {
                if (CidIt->second == OwnerPtr)
                {
                    OwnersByCid_.erase(CidIt);
                    break;
                }
            }
        }
        Owners_.erase(It);
        if (!BindingId.empty())
        {
            std::lock_guard Lock(BindingCountsMutex_);
            const auto CountIt = ActiveByBinding_.find(BindingId);
            if (CountIt != ActiveByBinding_.end())
            {
                if (CountIt->second <= 1U)
                {
                    ActiveByBinding_.erase(CountIt);
                }
                else
                {
                    --CountIt->second;
                }
            }
        }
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

    auto QuicConnectionRegistryCloseOwner::ActiveCountByBinding(const std::string_view BindingId) const noexcept
        -> std::size_t
    {
        if (BindingId.empty())
        {
            return 0U;
        }
        std::lock_guard Lock(BindingCountsMutex_);
        for (const auto& [Key, Count] : ActiveByBinding_)
        {
            if (Key == BindingId)
            {
                return Count;
            }
        }
        return 0U;
    }
} // namespace Prism::Boundary
