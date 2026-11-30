/** @file Registry.cpp @brief QUIC CID 注册、退役与关闭状态实现。 */
#include <Prism/Boundary/Quic/Connection/Detail/State.hpp>
#include <Prism/Foundation/Utility/Crypto/Random.hpp>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <new>
#include <span>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <vector>

namespace Prism::Boundary
{
    namespace
    {
        /** @brief 发送诊断快照；诊断异常不改变注册表数据面结果。 */
        inline auto NotifyQuicConnectionRegistryEvent(const QuicConnectionRegistryEventHandler& Handler,
            const QuicConnectionRegistryEvent Event) noexcept -> void
        {
            try
            {
                if (Handler)
                {
                    Handler(Event);
                }
            }
            catch (...)
            {
            }
        }
    } // namespace

    QuicConnectionRegistry::State::State(Options Value)
        : Options_(std::move(Value)), CloseOwner_(Options_.AdmissionBudget)
    {
        if (!Options_.AdmissionBudget)
        {
            throw std::invalid_argument("QUIC admission budget is required");
        }
    }

    QuicConnectionRegistry::QuicConnectionRegistry(Options Value)
        : State_(std::make_unique<State>(std::move(Value)))
    {
    }

    QuicConnectionRegistry::~QuicConnectionRegistry()
    {
        (void)Close();
    }

    auto QuicConnectionRegistry::Register(Registration Input) -> bool
    {
        return State_->Register(std::move(Input));
    }

    auto QuicConnectionRegistry::State::Register(Registration Input) -> bool
    {
        if (!Input.Lease)
        {
            return false;
        }
        const auto Identity = Input.Lease->Identity();
        const auto State = Input.Lease->State();
        auto Key = std::move(Input.ConnectionId);
        if (Closed_.load(std::memory_order_acquire) || Draining_.load(std::memory_order_acquire) ||
            Key.empty() || !Identity || State.Closed || Entries_.contains(Key))
        {
            return false;
        }

        if (HasOwnerAtDifferentPeer(Identity, Input.Peer))
        {
            return false;
        }

        if (HasPeer(Input.Peer) && !HasPeerOwner(Input.Peer, Identity))
        {
            return false;
        }
        const auto CidOwner = CloseOwner_.FindByConnectionId(Key);
        if (CidOwner && CidOwner->LeaseValue->Identity() != Identity)
        {
            return false;
        }

        auto Owner = CloseOwner_.Find(Identity);
        const auto NewOwner = !Owner;
        if (NewOwner)
        {
            auto Reservation = CloseOwner_.TryReserve();
            if (!Reservation)
            {
                return false;
            }
            Owner = CloseOwner_.Retain({Input.Lease, std::move(Reservation), Key});
            if (!Owner)
            {
                return false;
            }
        }
        const auto [It, Inserted] = InsertEntry(std::move(Key), Entry{Owner, std::move(Input.Peer)});
        if (!Inserted)
        {
            if (NewOwner)
            {
                CloseOwner_.Retire(Identity);
            }
            return false;
        }
        if (!NewOwner)
        {
            try
            {
                CloseOwner_.AddConnectionId(*Owner, It->first);
            }
            catch (const std::bad_alloc&)
            {
                EraseEntry(It);
                return false;
            }
        }
        if (NewOwner && !Owner->Admission->RetainOwner())
        {
            EraseEntry(It);
            Owner->Admission->Complete();
            CloseOwner_.Retire(Identity);
            return false;
        }
        return true;
    }

    auto QuicConnectionRegistry::Remove(const std::span<const std::byte> ConnectionId) -> bool
    {
        return State_->Remove(ConnectionId);
    }

    auto QuicConnectionRegistry::State::Remove(const std::span<const std::byte> ConnectionId) -> bool
    {
        const auto It = Entries_.find(ConnectionId);
        if (It == Entries_.end())
        {
            return false;
        }

        auto Owner = It->second.Owner;
        auto Lease = Owner->LeaseValue;
        const auto Identity = Lease->Identity();
        if (Lease->State().Closed)
        {
            const auto Closed = CloseOwner_.RequestClose(*Owner);
            if (!Closed)
            {
                return false;
            }
            EraseAliases(Identity);
            UpdatePhysicalRetirement();
            return true;
        }
        const auto HasOtherAlias = std::any_of(Entries_.begin(), Entries_.end(),
            [It, Identity](const auto& Pair)
            {
                return Pair.second.Owner->LeaseValue->Identity() == Identity &&
                    std::addressof(Pair.second) != std::addressof(It->second);
            });
        if (HasOtherAlias)
        {
            EraseEntry(It);
            return true;
        }

        const auto Closed = CloseOwner_.RequestClose(*Owner);
        if (!Closed)
        {
            return false;
        }
        EraseAliases(Identity);
        UpdatePhysicalRetirement();
        return true;
    }

    auto QuicConnectionRegistry::OnOwnerClosed(const std::span<const std::byte> ConnectionId) -> bool
    {
        return State_->OnOwnerClosed(ConnectionId);
    }

    auto QuicConnectionRegistry::State::OnOwnerClosed(const std::span<const std::byte> ConnectionId) -> bool
    {
        const auto Owner = CloseOwner_.FindByConnectionId(ConnectionId);
        if (!Owner)
        {
            return false;
        }
        if (!Owner->LeaseValue->State().Closed)
        {
            return false;
        }
        RetireOwner(Owner->Admission.get());
        UpdatePhysicalRetirement();
        return true;
    }

    auto QuicConnectionRegistry::OnOwnerClosed(const Prism::Contract::QuicConnectionLease& Lease) -> bool
    {
        return State_->OnOwnerClosed(Lease);
    }

    auto QuicConnectionRegistry::State::OnOwnerClosed(const Prism::Contract::QuicConnectionLease& Lease)
        -> bool
    {
        const auto Identity = Lease.Identity();
        if (!Identity)
        {
            return false;
        }
        const auto Owner = CloseOwner_.Find(Identity);
        if (!Owner || Owner->LeaseValue.get() != &Lease || !Lease.State().Closed)
        {
            return false;
        }
        RetireOwner(Owner->Admission.get());
        UpdatePhysicalRetirement();
        return true;
    }

    auto QuicConnectionRegistry::MigratePeer(const Prism::Contract::QuicConnectionLease& Lease,
        const Udp::endpoint& OldPeer, const Udp::endpoint& NewPeer) -> QuicPeerMigrationDisposition
    {
        return State_->MigratePeer(Lease, OldPeer, NewPeer);
    }

    auto QuicConnectionRegistry::State::MigratePeer(const Prism::Contract::QuicConnectionLease& Lease,
        const Udp::endpoint& OldPeer, const Udp::endpoint& NewPeer) -> QuicPeerMigrationDisposition
    {
        static_assert(std::is_nothrow_assignable_v<Udp::endpoint&, const Udp::endpoint&>);
        const auto StableOldPeer = OldPeer;
        const auto StableNewPeer = NewPeer;
        if (Closed_.load(std::memory_order_acquire) || Draining_.load(std::memory_order_acquire) ||
            Lease.State().Closed)
        {
            return QuicPeerMigrationDisposition::NotHandled;
        }
        const auto Identity = Lease.Identity();
        if (!Identity)
        {
            return QuicPeerMigrationDisposition::NotHandled;
        }
        const auto Owner = CloseOwner_.Find(Identity);
        if (!Owner || Owner->LeaseValue.get() != &Lease)
        {
            return QuicPeerMigrationDisposition::NotHandled;
        }

        auto AliasCount = std::size_t{0};
        for (const auto& [ConnectionId, Entry] : Entries_)
        {
            (void)ConnectionId;
            const auto EntryIdentity = Entry.Owner->LeaseValue->Identity();
            if (EntryIdentity == Identity)
            {
                if (Entry.Peer != StableOldPeer)
                {
                    return QuicPeerMigrationDisposition::NotHandled;
                }
                ++AliasCount;
                continue;
            }
            if (Entry.Owner->LeaseValue->State().Closed)
            {
                continue;
            }
            if (Entry.Peer == StableOldPeer || Entry.Peer == StableNewPeer)
            {
                return QuicPeerMigrationDisposition::Conflict;
            }
        }
        if (AliasCount == 0U)
        {
            return QuicPeerMigrationDisposition::NotHandled;
        }
        if (StableOldPeer == StableNewPeer)
        {
            return QuicPeerMigrationDisposition::Migrated;
        }

        auto Aliases = std::vector<const Cid*>{};
        auto PublishedIndex = std::vector<decltype(PeerIndex_)::iterator>{};
        try
        {
            Aliases.reserve(AliasCount);
            PublishedIndex.reserve(AliasCount);
        }
        catch (const std::bad_alloc&)
        {
            return QuicPeerMigrationDisposition::Failed;
        }
        for (const auto& [ConnectionId, Entry] : Entries_)
        {
            if (Entry.Owner->LeaseValue->Identity() == Identity)
            {
                Aliases.push_back(&ConnectionId);
            }
        }

        const auto RollbackPublishedIndex = [this, &PublishedIndex]() noexcept
        {
            for (auto It = PublishedIndex.rbegin(); It != PublishedIndex.rend(); ++It)
            {
                PeerIndex_.erase(*It);
            }
        };
        auto InsertIndex = std::size_t{0};
        try
        {
            for (const auto* ConnectionId : Aliases)
            {
                if (Options_.BeforePeerMigrationIndexInsert)
                {
                    Options_.BeforePeerMigrationIndexInsert(InsertIndex);
                }
                const auto Inserted = PeerIndex_.emplace(StableNewPeer, ConnectionId);
                try
                {
                    PublishedIndex.push_back(Inserted);
                }
                catch (...)
                {
                    PeerIndex_.erase(Inserted);
                    throw;
                }
                ++InsertIndex;
            }
        }
        catch (const std::bad_alloc&)
        {
            RollbackPublishedIndex();
            return QuicPeerMigrationDisposition::Failed;
        }
        catch (...)
        {
            RollbackPublishedIndex();
            throw;
        }

        for (auto& [ConnectionId, Entry] : Entries_)
        {
            (void)ConnectionId;
            if (Entry.Owner->LeaseValue->Identity() == Identity)
            {
                Entry.Peer = StableNewPeer;
            }
        }
        const auto [First, Last] = PeerIndex_.equal_range(StableOldPeer);
        for (auto It = First; It != Last;)
        {
            const auto Entry = Entries_.find(*It->second);
            if (Entry != Entries_.end() && Entry->second.Owner->LeaseValue->Identity() == Identity)
            {
                It = PeerIndex_.erase(It);
            }
            else
            {
                ++It;
            }
        }
        return QuicPeerMigrationDisposition::Migrated;
    }

    auto QuicConnectionRegistry::StopAdmission() noexcept -> void
    {
        State_->StopAdmission();
    }

    auto QuicConnectionRegistry::State::StopAdmission() noexcept -> void
    {
        Draining_.store(true, std::memory_order_release);
    }

    auto QuicConnectionRegistry::Drain() -> std::expected<void, Prism::Fault::Failure>
    {
        return State_->Drain();
    }

    auto QuicConnectionRegistry::State::Drain() -> std::expected<void, Prism::Fault::Failure>
    {
        StopAdmission();
        return RequestCloseAll();
    }

    auto QuicConnectionRegistry::Close() -> std::expected<void, Prism::Fault::Failure>
    {
        return State_->Close();
    }

    auto QuicConnectionRegistry::State::Close() -> std::expected<void, Prism::Fault::Failure>
    {
        StopAdmission();
        Closed_.store(true, std::memory_order_release);
        const auto Result = RequestCloseAll();
        UpdatePhysicalRetirement();
        return Result;
    }

    auto QuicConnectionRegistry::HasPendingClose() const noexcept -> bool
    {
        return State_->HasPendingClose();
    }

    auto QuicConnectionRegistry::State::HasPendingClose() const noexcept -> bool
    {
        return CloseOwner_.HasPendingClose();
    }

    auto QuicConnectionRegistry::CanRetryClose() const noexcept -> bool
    {
        return State_->CanRetryClose();
    }

    auto QuicConnectionRegistry::State::CanRetryClose() const noexcept -> bool
    {
        return Closed_.load(std::memory_order_acquire) && CloseOwner_.HasPendingClose();
    }

    auto QuicConnectionRegistry::Size() const noexcept -> std::size_t
    {
        return State_->Size();
    }

    auto QuicConnectionRegistry::State::Size() const noexcept -> std::size_t
    {
        return Entries_.size();
    }

    auto QuicConnectionRegistry::ActiveConnectionCount() const noexcept -> std::size_t
    {
        return State_->ActiveConnectionCount();
    }

    auto QuicConnectionRegistry::State::ActiveConnectionCount() const noexcept -> std::size_t
    {
        return Options_.AdmissionBudget->ActiveConnections();
    }

    auto QuicConnectionRegistry::IsRetired() const noexcept -> bool
    {
        return State_->IsRetired();
    }

    auto QuicConnectionRegistry::State::IsRetired() const noexcept -> bool
    {
        return PhysicallyRetired_.load(std::memory_order_acquire);
    }

    auto QuicConnectionRegistry::State::CloseObserver(
        const std::shared_ptr<QuicAdmissionBudget::Reservation>& Reservation,
        std::weak_ptr<QuicConnectionRegistry> Registry) -> std::function<void()>
    {
        return [Weak = std::move(Registry), Reservation]
        {
            if (auto Owner = Weak.lock())
            {
                Owner->State_->RetireOwner(Reservation.get());
                Owner->State_->UpdatePhysicalRetirement();
                return;
            }
            Reservation->Complete();
        };
    }

    auto QuicConnectionRegistry::State::FindPeer(const Udp::endpoint& Peer) -> EntryMap::iterator
    {
        const auto [First, Last] = PeerIndex_.equal_range(Peer);
        auto Selected = Entries_.end();
        const Prism::Contract::QuicConnectionOwner* SelectedIdentity = nullptr;
        for (auto Indexed = First; Indexed != Last; ++Indexed)
        {
            const auto It = Entries_.find(*Indexed->second);
            if (It == Entries_.end() || It->second.Owner->LeaseValue->State().Closed)
            {
                continue;
            }
            const auto Identity = It->second.Owner->LeaseValue->Identity();
            if (!SelectedIdentity)
            {
                Selected = It;
                SelectedIdentity = Identity;
                continue;
            }
            if (SelectedIdentity != Identity)
            {
                return Entries_.end();
            }
        }
        return Selected;
    }

    auto QuicConnectionRegistry::State::InsertEntry(Cid Key, Entry Value)
        -> std::pair<EntryMap::iterator, bool>
    {
        auto Result = Entries_.emplace(std::move(Key), std::move(Value));
        if (!Result.second)
        {
            return Result;
        }
        try
        {
            PeerIndex_.emplace(Result.first->second.Peer, &Result.first->first);
        }
        catch (const std::bad_alloc&)
        {
            Entries_.erase(Result.first);
            return {Entries_.end(), false};
        }
        catch (...)
        {
            Entries_.erase(Result.first);
            throw;
        }
        if (Options_.Classifier)
        {
            try
            {
                if (Options_.Classifier->TryRegisterQuicCid(Result.first->first) !=
                    QuicCidRegistration::Inserted)
                {
                    EraseEntry(Result.first, false);
                    return {Entries_.end(), false};
                }
            }
            catch (const std::bad_alloc&)
            {
                EraseEntry(Result.first, false);
                return {Entries_.end(), false};
            }
            catch (...)
            {
                EraseEntry(Result.first, false);
                throw;
            }
        }
        return Result;
    }

    auto QuicConnectionRegistry::State::InsertOwnerAliases(Cid Primary, Cid Secondary, Entry Value)
        -> EntryMap::iterator
    {
        const auto [PrimaryIt, PrimaryInserted] = InsertEntry(std::move(Primary), Value);
        if (!PrimaryInserted)
        {
            return Entries_.end();
        }
        const auto [SecondaryIt, SecondaryInserted] = InsertEntry(std::move(Secondary), std::move(Value));
        if (!SecondaryInserted)
        {
            EraseEntry(PrimaryIt);
            return Entries_.end();
        }
        (void)SecondaryIt;
        return PrimaryIt;
    }

    auto QuicConnectionRegistry::State::EraseEntry(const EntryMap::iterator It, const bool RemoveClassifier)
        -> EntryMap::iterator
    {
        if (RemoveClassifier && Options_.Classifier)
        {
            Options_.Classifier->RemoveQuicCid(It->first);
        }
        const auto [First, Last] = PeerIndex_.equal_range(It->second.Peer);
        for (auto Indexed = First; Indexed != Last; ++Indexed)
        {
            if (Indexed->second != &It->first)
                continue;
            PeerIndex_.erase(Indexed);
            break;
        }
        return Entries_.erase(It);
    }

    auto QuicConnectionRegistry::State::AllocateServerConnectionId(const Cid& ClientCid) -> std::optional<Cid>
    {
        constexpr std::size_t MaxAttempts = 8U;
        for (std::size_t Attempt = 0; Attempt < MaxAttempts; ++Attempt)
        {
            Prism::Contract::QuicServerConnectionId Bytes{};
            if (Options_.ServerConnectionIdGenerator)
            {
                auto Generated = Options_.ServerConnectionIdGenerator();
                if (!Generated)
                {
                    return std::nullopt;
                }
                Bytes = *Generated;
            }
            else
            {
                auto Storage =
                    std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(Bytes.data()), Bytes.size());
                if (!Prism::Crypto::FillRandom(Storage))
                {
                    return std::nullopt;
                }
            }

            Cid Candidate(Bytes.begin(), Bytes.end());
            if (Candidate == ClientCid || Entries_.contains(Candidate) ||
                CloseOwner_.FindByConnectionId(Candidate))
            {
                continue;
            }
            if (Options_.Classifier)
            {
                std::array<std::byte, 9> Probe{};
                Probe.front() = std::byte{0x40};
                std::copy(Candidate.begin(), Candidate.end(), Probe.begin() + 1);
                if (Options_.Classifier->Classify(Probe).Route == DatagramRoute::RegisteredCid)
                {
                    continue;
                }
            }
            return Candidate;
        }
        return std::nullopt;
    }

    auto QuicConnectionRegistry::State::HasPeer(const Udp::endpoint& Peer) const -> bool
    {
        return PeerIndex_.contains(Peer);
    }

    auto QuicConnectionRegistry::State::HasPeerOwner(const Udp::endpoint& Peer,
        const Prism::Contract::QuicConnectionOwner* Identity) const -> bool
    {
        const auto [First, Last] = PeerIndex_.equal_range(Peer);
        for (auto Indexed = First; Indexed != Last; ++Indexed)
        {
            const auto It = Entries_.find(*Indexed->second);
            if (It != Entries_.end() && It->second.Owner->LeaseValue->Identity() == Identity)
                return true;
        }
        return false;
    }

    auto QuicConnectionRegistry::State::HasOwnerAtDifferentPeer(
        const Prism::Contract::QuicConnectionOwner* Identity, const Udp::endpoint& Peer) const -> bool
    {
        return std::any_of(Entries_.begin(), Entries_.end(), [&Peer, Identity](const auto& Value)
            { return Value.second.Peer != Peer && Value.second.Owner->LeaseValue->Identity() == Identity; });
    }

    auto QuicConnectionRegistry::State::EraseAliases(const Prism::Contract::QuicConnectionOwner* Identity)
        -> void
    {
        for (auto It = Entries_.begin(); It != Entries_.end();)
        {
            if (It->second.Owner->LeaseValue->Identity() == Identity)
            {
                It = EraseEntry(It);
            }
            else
            {
                ++It;
            }
        }
    }

    auto QuicConnectionRegistry::State::RetireOwner(const QuicAdmissionBudget::Reservation* Reservation)
        -> void
    {
        const auto Owner = CloseOwner_.Find(Reservation);
        if (!Owner)
        {
            return;
        }
        const auto Identity = Owner->LeaseValue->Identity();
        EraseAliases(Identity);
        CloseOwner_.Retire(Identity);
        Owner->Admission->Complete();
    }

    auto QuicConnectionRegistry::State::RequestCloseAll() -> std::expected<void, Prism::Fault::Failure>
    {
        const auto Result = CloseOwner_.RequestCloseAll();
        for (auto It = Entries_.begin(); It != Entries_.end();)
        {
            if (It->second.Owner->CloseAccepted)
            {
                It = EraseEntry(It);
            }
            else
            {
                ++It;
            }
        }
        return Result;
    }

    auto QuicConnectionRegistry::State::DispatchAndPrune(EntryMap::iterator It,
        const BoundaryPacketView& Packet) -> QuicAdmissionDisposition
    {
        const auto PeerMatches = It->second.Peer == Packet.Peer;

        if (!PeerMatches)
        {
            return QuicAdmissionDisposition::NotHandled;
        }

        auto& Owner = It->second.Owner;
        auto& Lease = Owner->LeaseValue;
        const auto Identity = Lease->Identity();
        const auto Accepted = Lease->ReceivePacket(Packet.Payload, Packet.Peer);
        if (Accepted)
        {
            Owner->Admission->RecordAcceptedPacket();
        }

        if (Lease->State().Closed)
        {
            const auto Closed = CloseOwner_.RequestClose(*Owner);
            if (Closed)
            {
                EraseAliases(Identity);
            }
        }

        if (Accepted)
        {
            return QuicAdmissionDisposition::Accepted;
        }
        return QuicAdmissionDisposition::Rejected;
    }

    auto QuicConnectionRegistry::State::Notify(QuicConnectionRegistryStage Stage,
        const bool Accepted) noexcept -> void
    {
        NotifyQuicConnectionRegistryEvent(Options_.OnEvent, {Stage, Accepted, ActiveConnectionCount()});
    }

    auto QuicConnectionRegistry::State::UpdatePhysicalRetirement() noexcept -> void
    {
        if (Closed_.load(std::memory_order_acquire) && Entries_.empty() && CloseOwner_.Size() == 0U)
        {
            PhysicallyRetired_.store(true, std::memory_order_release);
        }
    }
} // namespace Prism::Boundary
