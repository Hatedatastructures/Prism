/** @file DgramDisp.cpp @brief QUIC 与普通 datagram 的入口分发实现。 */
#include <Prism/Boundary/Contract/DgramDisp.hpp>

#include <atomic>
#include <array>
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <utility>
#include <vector>

namespace Prism::Boundary
{
    namespace
    {
        [[nodiscard]] auto ConsumeOne(Prism::Contract::RawDatagramIngress& Owner,
                                      Prism::Contract::DatagramPacket Packet)
            -> bool
        {
            std::array<Prism::Contract::DatagramPacket, 1> Packets{std::move(Packet)};
            return Owner.Consume(Packets) == 1U;
        }

        /** @brief 按快照既有关联的优先级查找包对应的 raw owner。 */
        [[nodiscard]] auto FindExistingRawOwner(const Prism::Contract::RawDatagramIngressSnapshot& Raw,
                                                const BoundaryPacketView& Packet)
            -> std::shared_ptr<Prism::Contract::RawDatagramIngress>
        {
            if (Packet.Classification.Kind == DatagramKind::Quic)
                return {};
            const Prism::Contract::DatagramView View{Packet.Payload, Packet.Peer, Packet.Sequence};
            for (const auto& Binding : Raw.RetiredBindings())
                if (Binding.Owner && Binding.Owner->MatchesExistingAssociation(View))
                    return Binding.Owner;
            for (const auto& Binding : Raw.Bindings())
                if (Binding.Owner && Binding.Owner->MatchesExistingAssociation(View))
                    return Binding.Owner;
            return {};
        }
    } // namespace

    DgramDisp::DgramDisp(Options OptionsValue) : Options_(std::move(OptionsValue))
    {
    }

    auto
    DgramDisp::Dispatch(const BoundaryPacketView& Packet,
                                 std::shared_ptr<const Prism::Contract::DgramSel> Selection)
        -> void
    {
        Notify(BoundaryDispatchStage::PacketReceived, Packet);
        if (Selection && !Selection->Matches(Selection->GenerationOwner(), Selection->UseState()))
        {
            Reject(Packet);
            return;
        }
        const auto IsQuicPacket = Packet.Classification.Kind == DatagramKind::Quic;
        auto RawAttempted = false;
        if (IsQuicPacket)
        {
            if (TryDispatchKnown(Packet))
            {
                return;
            }
            std::shared_ptr<const Prism::Contract::RawDatagramIngressSnapshot> RawIngress;
            if (Selection)
            {
                RawIngress = Selection->Raw();
            }
            RawAttempted = true;
            const auto Raw = DispatchRaw(RawIngress, Packet);
            if (Raw == RawDispatchResult::Consumed)
            {
                const BoundaryDispatchEvent Accepted{BoundaryDispatchStage::RawAssociationAccepted,
                                                     Packet.Classification.Kind, Packet.Classification.Route,
                                                     Packet.Payload.size()};
                Notify(Accepted);
                DatagramPackets_.fetch_add(1, std::memory_order_relaxed);
                return;
            }
            if (Raw == RawDispatchResult::ReservationFailed)
            {
                Reject(Packet);
                return;
            }
            if (Options_.QuicAdmission)
            {
                std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot> QuicIngress;
                if (Selection)
                {
                    QuicIngress = Selection->Quic();
                }
                const auto Admission = Options_.QuicAdmission(Packet, QuicIngress);
                if (Admission == QuicAdmissionDisposition::Accepted)
                {
                    Notify(BoundaryDispatchStage::QuicAdmissionAccepted, Packet);
                    QuicPackets_.fetch_add(1, std::memory_order_relaxed);
                    return;
                }
                if (Admission == QuicAdmissionDisposition::CapacityExceeded)
                {
                    Notify(BoundaryDispatchStage::QuicAdmissionRejected, Packet);
                    Notify(BoundaryDispatchStage::Rejected, Packet);
                    RejectedPackets_.fetch_add(1, std::memory_order_relaxed);
                    return;
                }
                if (Admission == QuicAdmissionDisposition::Rejected)
                {
                    Notify(BoundaryDispatchStage::QuicAdmissionRejected, Packet);
                    Reject(Packet);
                    return;
                }
                Notify(BoundaryDispatchStage::QuicAdmissionRejected, Packet);
            }
        }
        if (Options_.Datagram)
        {
            std::shared_ptr<const Prism::Contract::RawDatagramIngressSnapshot> RawIngress;
            if (Selection)
            {
                RawIngress = Selection->Raw();
            }
            Notify(BoundaryDispatchStage::DatagramFallback, Packet);
            if (!RawAttempted)
            {
                const auto Raw = DispatchRaw(RawIngress, Packet);
                if (Raw == RawDispatchResult::ReservationFailed)
                {
                    Reject(Packet);
                    return;
                }
                if (Raw == RawDispatchResult::NotMatched)
                {
                    Options_.Datagram(Packet.Own());
                }
            }
            else
            {
                Options_.Datagram(Packet.Own());
            }
            DatagramPackets_.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        Reject(Packet);
    }

    auto DgramDisp::Snapshot() const noexcept
        -> BoundarySnapshot
    {
        return {QuicPackets_.load(std::memory_order_relaxed),
                DatagramPackets_.load(std::memory_order_relaxed),
                RejectedPackets_.load(std::memory_order_relaxed)};
    }

    auto DgramDisp::TryDispatchKnown(const BoundaryPacketView& Packet)
        -> bool
    {
        if (!Options_.QuicKnown)
        {
            return false;
        }
        const auto Known = Options_.QuicKnown(Packet);
        if (Known == QuicAdmissionDisposition::NotHandled)
        {
            return false;
        }
        if (Known == QuicAdmissionDisposition::Accepted)
        {
            Notify(BoundaryDispatchStage::QuicAdmissionAccepted, Packet);
            QuicPackets_.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
        Notify(BoundaryDispatchStage::QuicAdmissionRejected, Packet);
        Reject(Packet);
        return true;
    }

    auto DgramDisp::DispatchRaw(
        const std::shared_ptr<const Prism::Contract::RawDatagramIngressSnapshot>& Ingress,
        const BoundaryPacketView& Packet)
        -> RawDispatchResult
    {
        if (!Ingress)
        {
            return RawDispatchResult::NotMatched;
        }
        const Prism::Contract::DatagramView View{Packet.Payload, Packet.Peer, Packet.Sequence};
        for (const auto& Binding : Ingress->RetiredBindings())
        {
            if (Binding.Owner && Binding.Owner->MatchesExistingAssociation(View))
            {
                if (ConsumeOne(*Binding.Owner,
                               Prism::Contract::DatagramPacket{
                                   std::vector<std::byte>(Packet.Payload.begin(), Packet.Payload.end()),
                                   Packet.Peer,
                                   Packet.Sequence,
                                   {}}))
                    return RawDispatchResult::Consumed;
            }
        }
        for (const auto& Binding : Ingress->Bindings())
        {
            if (Binding.Owner && Binding.Owner->MatchesExistingAssociation(View))
            {
                if (ConsumeOne(*Binding.Owner,
                               Prism::Contract::DatagramPacket{
                                   std::vector<std::byte>(Packet.Payload.begin(), Packet.Payload.end()),
                                   Packet.Peer,
                                   Packet.Sequence,
                                   {}}))
                    return RawDispatchResult::Consumed;
            }
        }
        for (const auto& Binding : Ingress->Bindings())
        {
            if (!Binding.Owner || !Binding.Owner->Matches(View))
            {
                continue;
            }
            auto Use = Binding.AcquireUse();
            if (!Use)
            {
                return RawDispatchResult::ReservationFailed;
            }
            if (ConsumeOne(*Binding.Owner,
                           Prism::Contract::DatagramPacket{
                               std::vector<std::byte>(Packet.Payload.begin(), Packet.Payload.end()),
                               Packet.Peer, Packet.Sequence, std::move(*Use)}))
                return RawDispatchResult::Consumed;
        }
        return RawDispatchResult::NotMatched;
    }

    auto DgramDisp::DispatchKnownBatch(
        std::span<const BoundaryPacketView> Packets,
        const std::shared_ptr<const Prism::Contract::DgramSel>& Selection)
        -> std::size_t
    {
        if (Packets.size() < 2U || !Selection ||
            !Selection->Matches(Selection->GenerationOwner(), Selection->UseState()) || !Selection->Raw())
            return 0U;
        const auto Raw = Selection->Raw();
        const auto Owner = FindExistingRawOwner(*Raw, Packets.front());
        if (!Owner)
            return 0U;
        std::vector<Prism::Contract::DatagramPacket> Owned;
        Owned.reserve(Packets.size());
        for (const auto& Packet : Packets)
        {
            if (FindExistingRawOwner(*Raw, Packet) != Owner)
                break;
            Owned.push_back({std::vector<std::byte>(Packet.Payload.begin(), Packet.Payload.end()),
                             Packet.Peer,
                             Packet.Sequence,
                             {}});
        }
        if (Owned.size() < 2U)
            return 0U;
        const auto Accepted = (std::min)(Owner->Consume(Owned), Owned.size());
        for (const auto& Packet : Packets.first(Accepted))
        {
            Notify(BoundaryDispatchStage::PacketReceived, Packet);
            Notify(BoundaryDispatchStage::RawAssociationAccepted, Packet);
        }
        DatagramPackets_.fetch_add(Accepted, std::memory_order_relaxed);
        return Accepted;
    }

    auto DgramDisp::Reject(const BoundaryPacketView& Packet) noexcept
        -> void
    {
        Notify(BoundaryDispatchStage::Rejected, Packet);
        RejectedPackets_.fetch_add(1, std::memory_order_relaxed);
    }

    auto DgramDisp::Notify(const BoundaryDispatchEvent Event) noexcept
        -> void
    {
        if (!Options_.OnEvent)
        {
            return;
        }
        try
        {
            Options_.OnEvent(Event);
        }
        catch (...)
        {
        }
    }

    auto DgramDisp::Notify(const BoundaryDispatchStage Stage,
                                    const BoundaryPacketView& Packet) noexcept
        -> void
    {
        Notify(BoundaryDispatchEvent{Stage, Packet.Classification.Kind, Packet.Classification.Route,
                                     Packet.Payload.size()});
    }
} // namespace Prism::Boundary
