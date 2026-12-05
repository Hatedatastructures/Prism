/** @file QuicReg.cpp @brief QUIC CID 注册、退役与关闭状态实现。 */
#include <Prism/Boundary/Quic/Connection/Detail/State.hpp>
#include <Prism/Foundation/Utility/Crypto/Random.hpp>

#include <boost/asio/post.hpp>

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
                                                      const QuicConnectionRegistryEvent Event) noexcept
            -> void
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

    QuicReg::State::State(Options Value)
        : Options_(std::move(Value)), CloseOwner_(Options_.AdmissionBudget)
    {
        if (!Options_.AdmissionBudget)
        {
            throw std::invalid_argument("QUIC admission budget is required");
        }
    }

    QuicReg::State::~State() noexcept
    {
        while (PendingCloseRetry_)
        {
            auto Owner = std::move(PendingCloseRetry_);
            PendingCloseRetry_ = std::move(Owner->NextCloseRetry);
            Owner->CloseRetryQueued = false;
        }
    }

    QuicReg::QuicReg(Options Value)
        : State_(std::make_unique<State>(std::move(Value)))
    {
    }

    QuicReg::~QuicReg()
    {
        (void)Close();
    }

    auto QuicReg::Register(Registration Input)
        -> bool
    {
        return State_->Register(std::move(Input), *this);
    }

    auto QuicReg::State::Register(Registration Input, QuicReg& Registry)
        -> bool
    {
        RetryRegistry_ = Registry.weak_from_this();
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
        if (NewOwner)
        {
            const auto Migration = InstallPeerChange(Owner, Registry);
            if (!Migration)
            {
                EraseEntry(It);
                Owner->Admission->Complete();
                CloseOwner_.Retire(Identity);
                return false;
            }
        }
        return true;
    }

    auto QuicReg::Remove(const std::span<const std::byte> ConnectionId)
        -> bool
    {
        return State_->Remove(ConnectionId);
    }

    auto QuicReg::State::Remove(const std::span<const std::byte> ConnectionId)
        -> bool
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
            const auto Closed = RequestOwnerClose(Owner);
            if (!Closed)
            {
                return false;
            }
            EraseAliases(Identity);
            UpdatePhysicalRetirement();
            return true;
        }
        const auto HasOtherAlias =
            std::any_of(Entries_.begin(), Entries_.end(),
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

        const auto Closed = RequestOwnerClose(Owner);
        if (!Closed)
        {
            return false;
        }
        EraseAliases(Identity);
        UpdatePhysicalRetirement();
        return true;
    }

    auto QuicReg::OnOwnerClosed(const std::span<const std::byte> ConnectionId)
        -> bool
    {
        return State_->OnOwnerClosed(ConnectionId);
    }

    auto QuicReg::State::OnOwnerClosed(const std::span<const std::byte> ConnectionId)
        -> bool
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

    auto QuicReg::OnOwnerClosed(const Prism::Contract::QuicConnectionLease& Lease)
        -> bool
    {
        return State_->OnOwnerClosed(Lease);
    }

    auto QuicReg::State::OnOwnerClosed(const Prism::Contract::QuicConnectionLease& Lease)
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

    auto QuicReg::MigratePeer(const Prism::Contract::QuicConnectionLease& Lease,
                                             const Udp::endpoint& OldPeer, const Udp::endpoint& NewPeer)
        -> QuicPeerMigrationDisposition
    {
        return State_->MigratePeer(Lease, OldPeer, NewPeer);
    }

    auto QuicReg::State::MigratePeer(const Prism::Contract::QuicConnectionLease& Lease,
                                                    const Udp::endpoint& OldPeer,
                                                    const Udp::endpoint& NewPeer)
        -> QuicPeerMigrationDisposition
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

        CommitPeerMigration(Identity, StableOldPeer, StableNewPeer);
        return QuicPeerMigrationDisposition::Migrated;
    }

    auto QuicReg::State::CommitPeerMigration(
        QuicConnectionRegistryCloseOwner::OwnerIdentity Identity, const Udp::endpoint& OldPeer,
        const Udp::endpoint& NewPeer)
        -> void
    {
        for (auto& [ConnectionId, Entry] : Entries_)
        {
            (void)ConnectionId;
            if (Entry.Owner->LeaseValue->Identity() == Identity)
            {
                Entry.Peer = NewPeer;
            }
        }
        const auto [First, Last] = PeerIndex_.equal_range(OldPeer);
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
    }

    auto QuicReg::State::InstallPeerChange(
        const std::shared_ptr<QuicConnectionRegistryCloseOwner::Owner>& Owner,
        QuicReg& Registry)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!Options_.Executor)
            return {};
        const auto RegistryWeak = Registry.weak_from_this();
        if (RegistryWeak.expired())
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        try
        {
            const auto LeaseWeak = std::weak_ptr<Prism::Contract::QuicConnectionLease>(Owner->LeaseValue);
            const auto Executor = Options_.Executor;
            auto Handler = [RegistryWeak, LeaseWeak, Executor](
                               const Udp::endpoint& OldPeer,
                               const Udp::endpoint& NewPeer) -> std::expected<void, Prism::Fault::Failure>
            { return SubmitPeerChange({Executor, RegistryWeak, LeaseWeak, OldPeer, NewPeer}); };
            const auto Installed = Owner->LeaseValue->SetPeerChangeHandler(std::move(Handler));
            if (!Installed)
            {
                if (Installed.error().Code == Prism::Fault::Code::NotSupported)
                    return {};
                return std::unexpected(Installed.error());
            }
            Owner->PeerMigrationInstalled = true;
            return {};
        }
        catch (const std::bad_alloc&)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        }
        catch (...)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::GenericError});
        }
    }

    auto QuicReg::State::SubmitPeerChange(PeerChangeRequest Request)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (Request.Registry.expired() || Request.Lease.expired())
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        try
        {
            auto Executor = Request.Executor;
            Net::post(Executor,
                      [Request = std::move(Request)]() mutable { ApplyPeerChange(std::move(Request)); });
            return {};
        }
        catch (const std::bad_alloc&)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        }
        catch (...)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::GenericError});
        }
    }

    auto QuicReg::State::ApplyPeerChange(PeerChangeRequest Request) noexcept
        -> void
    {
        const auto Registry = Request.Registry.lock();
        const auto Lease = Request.Lease.lock();
        if (!Registry || !Lease)
            return;
        auto& State = *Registry->State_;
        const auto Identity = Lease->Identity();
        const auto Owner = State.CloseOwner_.Find(Identity);
        if (!Owner || Owner->LeaseValue != Lease || Lease->State().Closed ||
            State.Closed_.load(std::memory_order_acquire) || State.Draining_.load(std::memory_order_acquire))
            return;
        auto Disposition = QuicPeerMigrationDisposition::Failed;
        auto Failure = Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable};
        try
        {
            Disposition = State.MigratePeer(*Lease, Request.OldPeer, Request.NewPeer);
        }
        catch (const std::bad_alloc&)
        {
            Failure = {Prism::Fault::Code::ResourceUnavailable};
        }
        catch (...)
        {
            Failure = {Prism::Fault::Code::GenericError};
        }
        if (Disposition == QuicPeerMigrationDisposition::Migrated)
            return;
        if (Disposition == QuicPeerMigrationDisposition::Conflict)
            Failure = {Prism::Fault::Code::Blocked};
        else if (Disposition == QuicPeerMigrationDisposition::NotHandled)
            Failure = {Prism::Fault::Code::InvalidArgument};
        Owner->PeerMigrationFailure = Failure;
        State.Notify(QuicConnectionRegistryStage::PeerMigrationFailed, false, Failure);
        State.EraseAliases(Identity);
        (void)State.RetryPeerMigrationClose(Owner);
        State.UpdatePhysicalRetirement();
    }

    auto QuicReg::RetryPeerMigrationClose(const std::span<const std::byte> ConnectionId)
        -> std::expected<void, Prism::Fault::Failure>
    {
        return State_->RetryPeerMigrationClose(ConnectionId);
    }

    auto QuicReg::State::RetryPeerMigrationClose(const std::span<const std::byte> ConnectionId)
        -> std::expected<void, Prism::Fault::Failure>
    {
        return RetryPeerMigrationClose(CloseOwner_.FindByConnectionId(ConnectionId));
    }

    auto QuicReg::State::RetryPeerMigrationClose(
        const std::shared_ptr<QuicConnectionRegistryCloseOwner::Owner>& Owner)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!Owner || !Owner->PeerMigrationFailure)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        return RequestOwnerClose(Owner);
    }

    auto QuicReg::State::RequestOwnerClose(
        const std::shared_ptr<QuicConnectionRegistryCloseOwner::Owner>& Owner)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!Owner || CloseOwner_.Find(Owner->LeaseValue->Identity()) != Owner)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        // 不在此处按 CloseAccepted 快照提前返回：finalizer 可能已转为 Failed，
        // 必须让 CloseOwner 重新咨询租约并刷新真实关闭状态。
        const auto Closed = CloseOwner_.RequestClose(*Owner);
        if (!Closed)
        {
            if (Owner->PeerMigrationFailure)
                Notify(QuicConnectionRegistryStage::PeerMigrationCloseFailed, false, Closed.error());
            RememberCloseRetry(Owner);
        }
        else
        {
            ForgetCloseRetry(Owner);
        }
        UpdatePhysicalRetirement();
        return Closed;
    }

    auto QuicReg::State::RememberCloseRetry(
        const std::shared_ptr<QuicConnectionRegistryCloseOwner::Owner>& Owner) noexcept
        -> void
    {
        if (!Owner || Owner->CloseAccepted || CloseOwner_.Find(Owner->LeaseValue->Identity()) != Owner)
            return;
        if (!Owner->CloseRetryQueued)
        {
            auto* Link = &PendingCloseRetry_;
            while (*Link)
                Link = &(*Link)->NextCloseRetry;
            *Link = Owner;
            Owner->CloseRetryQueued = true;
        }
        ScheduleCloseRetry();
    }

    auto QuicReg::State::ForgetCloseRetry(
        const std::shared_ptr<QuicConnectionRegistryCloseOwner::Owner>& Owner) noexcept
        -> void
    {
        if (!Owner || !Owner->CloseRetryQueued)
            return;
        auto* Link = &PendingCloseRetry_;
        while (*Link && *Link != Owner)
            Link = &(*Link)->NextCloseRetry;
        if (*Link)
            *Link = std::move(Owner->NextCloseRetry);
        Owner->CloseRetryQueued = false;
    }

    auto QuicReg::State::RetryPendingClose(const bool Automatic)
        -> void
    {
        auto* Link = &PendingCloseRetry_;
        while (*Link && Automatic && (*Link)->AutomaticCloseRetries >= MaxAutomaticCloseRetries)
            Link = &(*Link)->NextCloseRetry;
        auto Owner = std::move(*Link);
        if (!Owner)
            return;
        *Link = std::move(Owner->NextCloseRetry);
        Owner->CloseRetryQueued = false;
        if (CloseOwner_.Find(Owner->LeaseValue->Identity()) != Owner)
            return;
        if (Automatic)
            ++Owner->AutomaticCloseRetries;
        const auto Closed = RequestOwnerClose(Owner);
        if (Closed)
            EraseAliases(Owner->LeaseValue->Identity());
    }

    auto QuicReg::State::RunCloseRetry(std::weak_ptr<QuicReg> Registry) noexcept
        -> void
    {
        const auto Target = Registry.lock();
        if (!Target || Target->State_->Draining_.load(std::memory_order_acquire))
            return;
        auto& State = *Target->State_;
        State.CloseRetryScheduled_ = false;
        try
        {
            State.RetryPendingClose(true);
            State.ScheduleCloseRetry();
        }
        catch (...)
        {
            // 原 owner 和首次关闭失败仍由 registry 保留。
        }
    }

    auto QuicReg::State::ScheduleCloseRetry() noexcept
        -> void
    {
        if (CloseRetryScheduled_ || !Options_.Executor || RetryRegistry_.expired() ||
            Draining_.load(std::memory_order_acquire))
            return;
        auto Eligible = PendingCloseRetry_;
        while (Eligible && Eligible->AutomaticCloseRetries >= MaxAutomaticCloseRetries)
            Eligible = Eligible->NextCloseRetry;
        if (!Eligible)
            return;
        try
        {
            CloseRetryScheduled_ = true;
            Net::post(Options_.Executor, [Registry = RetryRegistry_] { RunCloseRetry(Registry); });
        }
        catch (...)
        {
            CloseRetryScheduled_ = false;
        }
    }

    auto QuicReg::StopAdmission() noexcept
        -> void
    {
        State_->StopAdmission();
    }

    auto QuicReg::State::StopAdmission() noexcept
        -> void
    {
        Draining_.store(true, std::memory_order_release);
    }

    auto QuicReg::Drain()
        -> std::expected<void, Prism::Fault::Failure>
    {
        return State_->Drain();
    }

    auto QuicReg::State::Drain()
        -> std::expected<void, Prism::Fault::Failure>
    {
        StopAdmission();
        return RequestCloseAll();
    }

    auto QuicReg::Close()
        -> std::expected<void, Prism::Fault::Failure>
    {
        return State_->Close();
    }

    auto QuicReg::State::Close()
        -> std::expected<void, Prism::Fault::Failure>
    {
        StopAdmission();
        Closed_.store(true, std::memory_order_release);
        const auto Result = RequestCloseAll();
        UpdatePhysicalRetirement();
        return Result;
    }

    auto QuicReg::Size() const noexcept
        -> std::size_t
    {
        return State_->Size();
    }

    auto QuicReg::State::Size() const noexcept
        -> std::size_t
    {
        return Entries_.size();
    }

    auto QuicReg::ActiveConnectionCount() const noexcept
        -> std::size_t
    {
        return State_->ActiveConnectionCount();
    }

    auto QuicReg::State::ActiveConnectionCount() const noexcept
        -> std::size_t
    {
        return Options_.AdmissionBudget->ActiveConnections();
    }

    auto QuicReg::IsRetired() const noexcept
        -> bool
    {
        return State_->IsRetired();
    }

    auto QuicReg::State::IsRetired() const noexcept
        -> bool
    {
        return PhysicallyRetired_.load(std::memory_order_acquire);
    }

    auto QuicReg::State::CloseObserver(
        const std::shared_ptr<QuicBudget::Reservation>& Reservation,
        std::weak_ptr<QuicReg> Registry)
        -> std::function<void()>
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

    auto QuicReg::State::FindPeer(const Udp::endpoint& Peer)
        -> EntryMap::iterator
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

    auto QuicReg::State::InsertEntry(Cid Key, Entry Value)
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

    auto QuicReg::State::InsertOwnerAliases(Cid Primary, Cid Secondary, Entry Value)
        -> EntryMap::iterator
    {
        const auto PrimaryKey = Primary;
        const auto [PrimaryIt, PrimaryInserted] = InsertEntry(std::move(Primary), Value);
        (void)PrimaryIt;
        if (!PrimaryInserted)
        {
            return Entries_.end();
        }
        try
        {
            const auto [SecondaryIt, SecondaryInserted] = InsertEntry(std::move(Secondary), std::move(Value));
            (void)SecondaryIt;
            if (SecondaryInserted)
                return Entries_.find(PrimaryKey);
        }
        catch (...)
        {
            const auto Current = Entries_.find(PrimaryKey);
            if (Current != Entries_.end())
                EraseEntry(Current);
            throw;
        }
        const auto Current = Entries_.find(PrimaryKey);
        if (Current != Entries_.end())
            EraseEntry(Current);
        return Entries_.end();
    }

    auto QuicReg::State::EraseEntry(const EntryMap::iterator It, const bool RemoveClassifier)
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

    auto QuicReg::State::AllocateServerConnectionId(const Cid& ClientCid)
        -> std::optional<Cid>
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

    auto QuicReg::State::HasPeer(const Udp::endpoint& Peer) const
        -> bool
    {
        return PeerIndex_.contains(Peer);
    }

    auto QuicReg::State::HasPeerOwner(
        const Udp::endpoint& Peer, const Prism::Contract::QuicConnectionOwner* Identity) const
        -> bool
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

    auto QuicReg::State::HasOwnerAtDifferentPeer(
        const Prism::Contract::QuicConnectionOwner* Identity, const Udp::endpoint& Peer) const
        -> bool
    {
        return std::any_of(
            Entries_.begin(), Entries_.end(), [&Peer, Identity](const auto& Value)
            { return Value.second.Peer != Peer && Value.second.Owner->LeaseValue->Identity() == Identity; });
    }

    auto QuicReg::State::EraseAliases(const Prism::Contract::QuicConnectionOwner* Identity)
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

    auto QuicReg::State::RetireOwner(const QuicBudget::Reservation* Reservation)
        -> void
    {
        const auto Owner = CloseOwner_.Find(Reservation);
        if (!Owner)
        {
            return;
        }
        ForgetCloseRetry(Owner);
        const auto Identity = Owner->LeaseValue->Identity();
        EraseAliases(Identity);
        CloseOwner_.Retire(Identity);
        Owner->Admission->Complete();
    }

    auto QuicReg::State::RequestCloseAll()
        -> std::expected<void, Prism::Fault::Failure>
    {
        const auto Result = CloseOwner_.RequestCloseAll();
        for (auto Owner = PendingCloseRetry_; Owner;)
        {
            auto Next = Owner->NextCloseRetry;
            if (Owner->CloseAccepted || CloseOwner_.Find(Owner->LeaseValue->Identity()) != Owner)
                ForgetCloseRetry(Owner);
            Owner = std::move(Next);
        }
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

    auto QuicReg::State::DispatchAndPrune(EntryMap::iterator It,
                                                         const BoundaryPacketView& Packet,
                                                         const bool CloseRejected)
        -> QuicAdmissionDisposition
    {
        const auto PeerMatches = It->second.Peer == Packet.Peer;

        const auto LeaseState = It->second.Owner->LeaseValue->State();
        const auto IsShortHeader = !Packet.Payload.empty() &&
            (std::to_integer<std::uint8_t>(Packet.Payload.front()) & 0xC0U) == 0x40U;
        const auto IsExactCid = !Packet.Classification.ConnectionIdBytes.empty() &&
            QuicConnectionIdEqual{}(It->first, Packet.Classification.ConnectionIdBytes);
        const auto IsCandidate = It->second.Owner->PeerMigrationInstalled && LeaseState.HandshakeReady &&
            Packet.Classification.Kind == DatagramKind::Quic && IsShortHeader && IsExactCid;
        if (!PeerMatches && !IsCandidate)
        {
            return QuicAdmissionDisposition::NotHandled;
        }

        const auto Owner = It->second.Owner;
        const auto Lease = Owner->LeaseValue;
        const auto Identity = Lease->Identity();
        const auto Accepted = Lease->ReceivePacket(Packet.Payload, Packet.Peer);
        if (Accepted)
        {
            Owner->Admission->RecordAcceptedPacket();
        }

        if (CloseRejected && !Accepted)
        {
            EraseAliases(Identity);
            (void)RequestOwnerClose(Owner);
        }
        else if (Lease->State().Closed)
        {
            const auto Closed = RequestOwnerClose(Owner);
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

    auto QuicReg::State::Notify(QuicConnectionRegistryStage Stage, const bool Accepted,
                                               const Prism::Fault::Failure Failure) noexcept
        -> void
    {
        NotifyQuicConnectionRegistryEvent(Options_.OnEvent,
                                          {Stage, Accepted, ActiveConnectionCount(), Failure});
    }

    auto QuicReg::State::UpdatePhysicalRetirement() noexcept
        -> void
    {
        if (Closed_.load(std::memory_order_acquire) && Entries_.empty() && CloseOwner_.Size() == 0U)
        {
            PhysicallyRetired_.store(true, std::memory_order_release);
        }
    }
} // namespace Prism::Boundary
