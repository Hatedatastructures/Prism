/** @file Admission.cpp @brief QUIC 包分类、预约与协议接纳实现。 */
#include <Prism/Infra/Support/EntityId.hpp>
#include <Prism/Network/Boundary/Quic/ConnectionState.hpp>
#include <Prism/Network/Boundary/QuicInitial.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Boundary
{

    namespace
    {

        /**
         * @brief 检查包首字节是否具有 QUIC Initial 标识位。
         * @param Payload 同步借用的包字节。
         * @return 首字节符合长头、固定比特和 Initial 类型时为 true，否则为 false。
         * @note 此检查不证明包其余部分有效。
         */
        [[nodiscard]] auto IsQuicInitialPacket(const std::span<const std::byte> Payload) noexcept
            -> bool
        {
            if (Payload.size() < 5U)
            {
                if (Payload.empty())
                {
                    return false;
                }
                const auto Byte = std::to_integer<std::uint8_t>(Payload.front());
                return (Byte & 0xC0U) == 0xC0U && ((Byte >> 4U) & 3U) == 0U;
            }
            const auto Byte = std::to_integer<std::uint8_t>(Payload[0]);
            if ((Byte & 0xC0U) != 0xC0U)
            {
                return false;
            }
            const auto Version = (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(Payload[1])) << 24U) |
                (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(Payload[2])) << 16U) |
                (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(Payload[3])) << 8U) |
                static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(Payload[4]));
            const auto Type = (Byte >> 4U) & 3U;
            if (Version == 0x6B3343CFU)
            {
                return Type == 1U;
            }
            return Type == 0U;
        }

        [[nodiscard]] auto SelectBindingFromHello(
            const Prism::Contract::QuicIngressBindingSnapshot& Ingress,
            const QuicInitialHello& Hello) noexcept
            -> const Prism::Contract::QuicIngressBindingSnapshot::Binding*
        {
            std::array<std::string_view, MaxQuicInitialAlpns> Alpns{};
            for (std::size_t Index = 0; Index < Hello.AlpnCount; ++Index)
            {
                Alpns[Index] = Hello.AlpnAt(Index);
            }
            return Ingress.SelectBinding(Hello.ServerName(),
                std::span<const std::string_view>(Alpns.data(), Hello.AlpnCount));
        }

        [[nodiscard]] auto SelectQuicBindingForInitial(
            const Prism::Contract::QuicIngressBindingSnapshot& Ingress,
            const std::span<const std::byte> Payload) noexcept
            -> const Prism::Contract::QuicIngressBindingSnapshot::Binding*
        {
            if (Ingress.ListenerCount() == 1U)
            {
                return Ingress.BindingAt(0U);
            }
            QuicInitialHello Hello;
            if (!ExtractQuicInitialHello(Payload, Hello))
            {
                return nullptr;
            }
            return SelectBindingFromHello(Ingress, Hello);
        }

    } // namespace

    auto QuicRegistry::Handle(const BoundaryPacketView& Packet,
        const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>& Ingress)
        -> QuicAdmissionDisposition
    {
        return State_->Handle(Packet, Ingress, *this);
    }

    auto QuicRegistry::TryHandleKnown(const BoundaryPacketView& Packet)
        -> QuicAdmissionDisposition
    {
        if (Packet.Classification.Kind != DatagramKind::Quic)
        {
            return QuicAdmissionDisposition::NotHandled;
        }
        return State_->Handle(Packet, {}, *this);
    }

    auto QuicRegistry::State::Handle(const BoundaryPacketView& Packet,
        const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>& Ingress,
        QuicRegistry& Registry)
        -> QuicAdmissionDisposition
    {
        if (Closed_.load(std::memory_order_acquire) || Draining_.load(std::memory_order_acquire))
        {
            return QuicAdmissionDisposition::NotHandled;
        }

        RetryRegistry_ = Registry.weak_from_this();
        RetryPendingClose(false);

        if (Packet.Classification.ConnectionIdBytes.empty())
        {
            const auto It = FindPeer(Packet.Peer);
            if (It == Entries_.end())
            {
                return QuicAdmissionDisposition::NotHandled;
            }
            // Initial 不允许通过 peer fallback 进入既有 owner。
            if (IsQuicInitialPacket(Packet.Payload))
                return QuicAdmissionDisposition::Rejected;
            return DispatchAndPrune(It, Packet, false);
        }

        const auto It = Entries_.find(Packet.Classification.ConnectionIdBytes);
        if (It != Entries_.end())
        {
            if (It->second.Owner->LeaseValue->State().Closed)
            {
                return QuicAdmissionDisposition::NotHandled;
            }
            return DispatchAndPrune(It, Packet, false);
        }

        return HandleUnknownConnection(Packet, Ingress, Registry);
    }

    auto QuicRegistry::State::HandleUnknownConnection(const BoundaryPacketView& Packet,
        const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>& Ingress,
        QuicRegistry& Registry)
        -> QuicAdmissionDisposition
    {
        const auto IsInitial = IsQuicInitialPacket(Packet.Payload);
        const auto Existing = FindPeer(Packet.Peer);
        if (Existing != Entries_.end())
        {
            // 未知 CID 只在非 Initial 包上允许回退到同一 peer 的 owner。
            if (IsInitial)
                return QuicAdmissionDisposition::Rejected;

            auto Owner = Existing->second.Owner;
            auto Lease = Owner->LeaseValue;
            if (!Lease->State().HandshakeReady)
            {
                return DispatchAndPrune(Existing, Packet, false);
            }

            return QuicAdmissionDisposition::NotHandled;
        }

        if (!IsInitial)
        {
            return QuicAdmissionDisposition::NotHandled;
        }

        if (!Ingress)
        {
            return QuicAdmissionDisposition::NotHandled;
        }
        if (!Ingress->IsValid())
            return QuicAdmissionDisposition::Rejected;
        if (!Ingress->HasListener())
            return QuicAdmissionDisposition::NotHandled;

        const Cid ClientCid(Packet.Classification.ConnectionIdBytes.begin(),
            Packet.Classification.ConnectionIdBytes.end());
        const Prism::Contract::QuicIngressBindingSnapshot::Binding* SelectedBinding = nullptr;
        std::vector<std::vector<std::byte>> ReplayedPackets;

        if (Ingress->ListenerCount() == 1U)
        {
            SelectedBinding = Ingress->BindingAt(0U);
        }
        else
        {
            const auto PendingIt = PendingInitials_.find(ClientCid);
            if (PendingIt == PendingInitials_.end())
            {
                SelectedBinding = SelectQuicBindingForInitial(*Ingress, Packet.Payload);
            }
            if (SelectedBinding == nullptr)
            {
                const auto Now = std::chrono::steady_clock::now();
                constexpr auto PendingTtl = std::chrono::seconds(3);
                for (auto It = PendingInitials_.begin(); It != PendingInitials_.end();)
                {
                    if (Now - It->second.CreatedAt > PendingTtl)
                    {
                        It = PendingInitials_.erase(It);
                    }
                    else
                    {
                        ++It;
                    }
                }
                auto TargetIt = PendingInitials_.find(ClientCid);
                if (TargetIt == PendingInitials_.end())
                {
                    if (PendingInitials_.size() >= MaxPendingInitials)
                    {
                        auto Oldest = PendingInitials_.begin();
                        for (auto It = PendingInitials_.begin(); It != PendingInitials_.end(); ++It)
                        {
                            if (It->second.CreatedAt < Oldest->second.CreatedAt)
                            {
                                Oldest = It;
                            }
                        }
                        if (Oldest != PendingInitials_.end())
                        {
                            PendingInitials_.erase(Oldest);
                        }
                    }
                    PendingInitial Fresh{};
                    Fresh.CreatedAt = Now;
                    Fresh.Packets.reserve(MaxPendingInitialPackets);
                    TargetIt = PendingInitials_.emplace(ClientCid, std::move(Fresh)).first;
                }
                auto& Pending = TargetIt->second;
                if (!Pending.Assembler.Feed(Packet.Payload))
                {
                    if (Pending.Packets.empty())
                    {
                        PendingInitials_.erase(TargetIt);
                    }
                    return QuicAdmissionDisposition::Rejected;
                }
                if (Pending.Packets.size() < MaxPendingInitialPackets)
                {
                    Pending.Packets.emplace_back(Packet.Payload.begin(), Packet.Payload.end());
                }
                QuicInitialHello Hello{};
                if (Pending.Assembler.TryParseHello(Hello))
                {
                    SelectedBinding = SelectBindingFromHello(*Ingress, Hello);
                }
                if (SelectedBinding == nullptr)
                {
                    if (Pending.Packets.size() >= MaxPendingInitialPackets)
                    {
                        PendingInitials_.erase(TargetIt);
                        return QuicAdmissionDisposition::Rejected;
                    }
                    return QuicAdmissionDisposition::Accepted;
                }
                ReplayedPackets = std::move(Pending.Packets);
                PendingInitials_.erase(TargetIt);
            }
        }
        if (SelectedBinding == nullptr || !SelectedBinding->Factory)
        {
            return QuicAdmissionDisposition::Rejected;
        }

        auto Metadata = Ingress->Metadata();
        Metadata.TaskIdentity.Generation = Ingress->Generation();
        Metadata.TaskIdentity.SessionId = Prism::Foundation::Identifier::ReserveSessionId();
        if (!Metadata.TaskIdentity.SessionId)
        {
            Notify(QuicConnectionRegistryStage::SessionIdentityUnavailable, false);
            return QuicAdmissionDisposition::Rejected;
        }

        const auto ServerCid = AllocateServerConnectionId(ClientCid);
        if (!ServerCid)
        {
            return QuicAdmissionDisposition::Rejected;
        }

        auto Reservation = CloseOwner_.TryReserve();
        if (!Reservation)
        {
            return QuicAdmissionDisposition::CapacityExceeded;
        }

        auto GenerationUse = Ingress->AcquireUse(SelectedBinding->Id);
        if (!GenerationUse)
        {
            Reservation->Complete();
            return QuicAdmissionDisposition::Rejected;
        }

        Notify(QuicConnectionRegistryStage::FactoryCalled, false);
        Prism::Contract::QuicServerConnectionId ServerBytes{};
        std::copy(ServerCid->begin(), ServerCid->end(), ServerBytes.begin());
        Prism::Contract::QuicAcceptRequest AcceptRequest{
            std::vector<std::byte>(ClientCid.begin(), ClientCid.end()), Packet.Peer,
            CloseObserver(Reservation, Registry.weak_from_this()), std::move(Metadata),
            std::move(*GenerationUse), ServerBytes};
        auto Created = SelectedBinding->Factory->Create(std::move(AcceptRequest));

        if (!Created || !Created->Identity())
        {
            Reservation->Complete();
            Notify(QuicConnectionRegistryStage::FactoryReturnedNull, false);
            return QuicAdmissionDisposition::Rejected;
        }

        auto Lease = std::make_shared<Prism::Contract::QuicConnectionLease>(std::move(*Created));
        Notify(QuicConnectionRegistryStage::FactoryReturned, true);

        auto Owner = CloseOwner_.Retain({Lease, Reservation, ClientCid});
        if (!Owner)
        {
            (void)Lease->RequestClose();
            return QuicAdmissionDisposition::Rejected;
        }

        const AdmissionPublication Publication{Owner, Lease, Reservation, ClientCid, *ServerCid, Packet.Peer};
        if (PublishAdmissionAliases(Publication) != QuicAdmissionDisposition::Accepted)
            return QuicAdmissionDisposition::Rejected;

        const auto Migration = InstallPeerChange(Owner, Registry);
        if (!Migration)
        {
            CloseRejectedAdmissionOwner(Owner);
            return QuicAdmissionDisposition::Rejected;
        }

        Lease->Start();
        Notify(QuicConnectionRegistryStage::ServerStarted, true);
        const auto Client = Entries_.find(ClientCid);
        if (Client == Entries_.end())
        {
            CloseRejectedAdmissionOwner(Owner);
            return QuicAdmissionDisposition::Rejected;
        }
        if (!ReplayedPackets.empty())
        {
            QuicAdmissionDisposition LastDisposition = QuicAdmissionDisposition::Accepted;
            for (const auto& Buffered : ReplayedPackets)
            {
                const auto CurrentIt = Entries_.find(ClientCid);
                if (CurrentIt == Entries_.end())
                {
                    CloseRejectedAdmissionOwner(Owner);
                    return QuicAdmissionDisposition::Rejected;
                }
                BoundaryPacketView ReplayView = Packet;
                ReplayView.Payload = std::span<const std::byte>(Buffered.data(), Buffered.size());
                LastDisposition = DispatchAndPrune(CurrentIt, ReplayView, true);
                if (LastDisposition != QuicAdmissionDisposition::Accepted)
                {
                    if (LastDisposition == QuicAdmissionDisposition::NotHandled)
                    {
                        CloseRejectedAdmissionOwner(Owner);
                    }
                    return LastDisposition;
                }
            }
            return LastDisposition;
        }
        const auto Disposition = DispatchAndPrune(Client, Packet, true);
        if (Disposition == QuicAdmissionDisposition::NotHandled)
            CloseRejectedAdmissionOwner(Owner);
        return Disposition;
    }

    auto QuicRegistry::State::PublishAdmissionAliases(const AdmissionPublication& Input)
        -> QuicAdmissionDisposition
    {
        try
        {
            CloseOwner_.AddConnectionId(*Input.Owner, Input.ServerCid);
        }
        catch (...)
        {
            return RejectAdmissionOwner(Input.Owner);
        }

        auto InsertedIt = Entries_.end();
        try
        {
            InsertedIt = InsertOwnerAliases(Input.ClientCid, Input.ServerCid, Entry{Input.Owner, Input.Peer});
        }
        catch (...)
        {
            return RejectAdmissionOwner(Input.Owner);
        }
        if (InsertedIt == Entries_.end())
        {
            return RejectAdmissionOwner(Input.Owner);
        }
        if (!Input.Reservation->RetainOwner())
        {
            EraseAliases(Input.Lease->Identity());
            CloseOwner_.Retire(Input.Lease->Identity());
            UpdatePhysicalRetirement();
            return QuicAdmissionDisposition::Rejected;
        }
        return QuicAdmissionDisposition::Accepted;
    }

    auto QuicRegistry::State::RejectAdmissionOwner(
        const std::shared_ptr<QuicConnectionRegistryCloseOwner::Owner>& Owner) noexcept
        -> QuicAdmissionDisposition
    {
        (void)RequestOwnerClose(Owner);
        return QuicAdmissionDisposition::Rejected;
    }

    auto QuicRegistry::State::CloseRejectedAdmissionOwner(
        const std::shared_ptr<QuicConnectionRegistryCloseOwner::Owner>& Owner)
        -> void
    {
        EraseAliases(Owner->LeaseValue->Identity());
        (void)RequestOwnerClose(Owner);
        UpdatePhysicalRetirement();
    }
} // namespace Prism::Boundary
