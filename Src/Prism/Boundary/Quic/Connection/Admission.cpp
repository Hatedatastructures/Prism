/** @file Admission.cpp @brief QUIC 包分类、预约与协议接纳实现。 */
#include <Prism/Boundary/Quic/Connection/Detail/State.hpp>
#include <Prism/Foundation/Identifier/SessIdGen.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Boundary
{

    namespace
    {

        /**
         * @brief 检查数据报首字节是否具有 QUIC Initial 标识位。
         * @param Payload 同步借用的数据报字节。
         * @return 首字节符合长头、固定比特和 Initial 类型时为 true，否则为 false。
         * @note 此检查不证明数据报其余部分有效。
         */
        [[nodiscard]] auto IsQuicInitialPacket(const std::span<const std::byte> Payload) noexcept
            -> bool
        {
            if (Payload.empty())
            {
                return false;
            }
            const auto Byte = std::to_integer<std::uint8_t>(Payload.front());
            return (Byte & 0xC0) == 0xC0 && ((Byte >> 4) & 3) == 0;
        }

    } // namespace

    auto QuicReg::Handle(
        const BoundaryPacketView& Packet,
        const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>& Ingress)
        -> QuicAdmissionDisposition
    {
        return State_->Handle(Packet, Ingress, *this);
    }

    auto QuicReg::TryHandleKnown(const BoundaryPacketView& Packet)
        -> QuicAdmissionDisposition
    {
        if (Packet.Classification.Kind != DatagramKind::Quic)
        {
            return QuicAdmissionDisposition::NotHandled;
        }
        return State_->Handle(Packet, {}, *this);
    }

    auto QuicReg::State::Handle(
        const BoundaryPacketView& Packet,
        const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>& Ingress,
        QuicReg& Registry)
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

    auto QuicReg::State::HandleUnknownConnection(
        const BoundaryPacketView& Packet,
        const std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>& Ingress,
        QuicReg& Registry)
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

        auto Metadata = Ingress->Metadata();
        Metadata.TaskIdentity.Generation = Ingress->Generation();
        Metadata.TaskIdentity.SessionId = Prism::Foundation::Identifier::ReserveSessionId();
        if (!Metadata.TaskIdentity.SessionId)
        {
            Notify(QuicConnectionRegistryStage::SessionIdentityUnavailable, false);
            return QuicAdmissionDisposition::Rejected;
        }

        const Cid ClientCid(Packet.Classification.ConnectionIdBytes.begin(),
                            Packet.Classification.ConnectionIdBytes.end());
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

        auto GenerationUse = Ingress->AcquireUse();
        if (!GenerationUse)
        {
            Reservation->Complete();
            return QuicAdmissionDisposition::Rejected;
        }

        Notify(QuicConnectionRegistryStage::FactoryCalled, false);
        Prism::Contract::QuicServerConnectionId ServerBytes{};
        std::copy(ServerCid->begin(), ServerCid->end(), ServerBytes.begin());
        Prism::Contract::QuicAcceptRequest AcceptRequest{
            std::vector<std::byte>(ClientCid.begin(), ClientCid.end()),
            Packet.Peer,
            CloseObserver(Reservation, Registry.weak_from_this()),
            std::move(Metadata),
            std::move(*GenerationUse),
            ServerBytes};
        auto Created = Ingress->Factory()->Create(std::move(AcceptRequest));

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
        const auto Disposition = DispatchAndPrune(Client, Packet, true);
        if (Disposition == QuicAdmissionDisposition::NotHandled)
            CloseRejectedAdmissionOwner(Owner);
        return Disposition;
    }

    auto QuicReg::State::PublishAdmissionAliases(const AdmissionPublication& Input)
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

    auto QuicReg::State::RejectAdmissionOwner(
        const std::shared_ptr<QuicConnectionRegistryCloseOwner::Owner>& Owner) noexcept
        -> QuicAdmissionDisposition
    {
        (void)RequestOwnerClose(Owner);
        return QuicAdmissionDisposition::Rejected;
    }

    auto QuicReg::State::CloseRejectedAdmissionOwner(
        const std::shared_ptr<QuicConnectionRegistryCloseOwner::Owner>& Owner)
        -> void
    {
        EraseAliases(Owner->LeaseValue->Identity());
        (void)RequestOwnerClose(Owner);
        UpdatePhysicalRetirement();
    }
} // namespace Prism::Boundary
