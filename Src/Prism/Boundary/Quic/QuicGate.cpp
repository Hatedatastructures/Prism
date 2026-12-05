/** @file QuicGate.cpp @brief QUIC packet admission 与 readiness 实现。 */
#include <Prism/Boundary/Quic/QuicGate.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>

namespace Prism::Boundary
{
    auto QuicPacketGatewayHealth::Healthy() const noexcept
        -> bool
    {
        return SocketReady && ReceiveLoopReady && HandshakeReady && ProtocolReady && !Draining &&
            !BoundedFailure;
    }

    QuicGate::QuicGate(QuicPacketGatewayOptions OptionsValue)
        : Options_(std::move(OptionsValue))
    {
        if (!Options_.AdmissionBudget)
        {
            throw std::invalid_argument("QUIC admission budget is required");
        }
    }

    auto QuicGate::MarkSocketReady() noexcept
        -> void
    {
        if (!Closed_ && !Draining_ && !BoundedFailure_)
        {
            SocketReady_ = true;
            if (Readiness_ == QuicReadiness::Offline)
            {
                Readiness_ = QuicReadiness::Socket;
            }
        }
    }

    auto QuicGate::MarkReceiveLoopReady() noexcept
        -> void
    {
        if (SocketReady_ && !Closed_ && !Draining_ && !BoundedFailure_)
        {
            ReceiveLoopReady_ = true;
            if (Readiness_ == QuicReadiness::Socket)
            {
                Readiness_ = QuicReadiness::ReceiveLoop;
            }
        }
    }

    auto QuicGate::MarkHandshakeReady() noexcept
        -> void
    {
        if (ReceiveLoopReady_ && !Closed_ && !Draining_ && !BoundedFailure_)
        {
            HandshakeReady_ = true;
            if (Readiness_ == QuicReadiness::ReceiveLoop)
            {
                Readiness_ = QuicReadiness::Handshake;
            }
        }
    }

    auto QuicGate::MarkProtocolReady() noexcept
        -> void
    {
        if (HandshakeReady_ && !Closed_ && !Draining_ && !BoundedFailure_)
        {
            ProtocolReady_ = true;
            if (Readiness_ == QuicReadiness::Handshake)
            {
                Readiness_ = QuicReadiness::Protocol;
            }
        }
    }

    auto QuicGate::RegisterConnection(std::span<const std::byte> ConnectionId,
                                               std::function<bool(const BoundaryPacketView&)> Handler)
        -> bool
    {
        if (Closed_ || Draining_ || ConnectionId.empty() || ConnectionId.size() > MaxConnectionIdLength ||
            !Handler || DirectRoute_)
        {
            return false;
        }
        const auto Key = MakeCidKey(ConnectionId);
        auto Reservation = Options_.AdmissionBudget->TryReserve();
        if (!Reservation)
        {
            return false;
        }
        if (!Reservation->RetainOwner())
        {
            Reservation->Complete();
            return false;
        }
        auto State = DirectRoute{std::move(Key), std::move(Handler), Reservation};
        try
        {
            DirectRoute_.emplace(std::move(State));
        }
        catch (...)
        {
            Reservation->Complete();
            throw;
        }
        return true;
    }

    auto QuicGate::OnConnectionClosed(std::span<const std::byte> ConnectionId)
        -> bool
    {
        if (ConnectionId.empty())
        {
            return false;
        }
        if (!DirectRoute_ || DirectRoute_->ConnectionId != MakeCidKey(ConnectionId))
        {
            return false;
        }
        DirectRoute_->Admission->Complete();
        DirectRoute_.reset();
        return true;
    }

    auto QuicGate::Handle(const BoundaryPacketView& Packet)
        -> bool
    {
        if (Closed_ || Draining_ || Packet.Classification.Kind != DatagramKind::Quic ||
            Packet.Classification.ConnectionIdBytes.empty() || !DirectRoute_ ||
            DirectRoute_->ConnectionId != MakeCidKey(Packet.Classification.ConnectionIdBytes))
        {
            return false;
        }

        auto* State = std::addressof(*DirectRoute_);
        try
        {
            if (State->Handler && !State->Handler(Packet))
            {
                MarkBoundedFailure();
                return false;
            }
            if (Options_.Dispatch && !Options_.Dispatch(Packet))
            {
                MarkBoundedFailure();
                return false;
            }
        }
        catch (...)
        {
            MarkBoundedFailure();
            return false;
        }
        State->Admission->RecordAcceptedPacket();
        if (Options_.OnPacket)
        {
            try
            {
                Options_.OnPacket(Packet);
            }
            catch (...)
            {
                MarkBoundedFailure();
                return false;
            }
        }
        return true;
    }

    auto QuicGate::Drain() noexcept
        -> void
    {
        Draining_ = true;
        HandshakeReady_ = false;
        ProtocolReady_ = false;
        Readiness_ = QuicReadiness::Draining;
    }

    auto QuicGate::Close() noexcept
        -> void
    {
        Drain();
        Closed_ = true;
        SocketReady_ = false;
        ReceiveLoopReady_ = false;
        Readiness_ = QuicReadiness::Closed;
        if (DirectRoute_)
        {
            DirectRoute_->Admission->Complete();
            DirectRoute_.reset();
        }
    }

    auto QuicGate::Health() const noexcept
        -> QuicPacketGatewayHealth
    {
        return {
            SocketReady_, ReceiveLoopReady_, HandshakeReady_,   ProtocolReady_,
            Draining_,    BoundedFailure_,   ConnectionCount(), Options_.AdmissionBudget->AcceptedPackets(),
            Readiness_};
    }

    auto QuicGate::ConnectionCount() const noexcept
        -> std::size_t
    {
        return Options_.AdmissionBudget->ActiveConnections();
    }

    auto QuicGate::AdmissionBudget() const noexcept
        -> std::shared_ptr<QuicBudget>
    {
        return Options_.AdmissionBudget;
    }

    auto QuicGate::Readiness() const noexcept
        -> QuicReadiness
    {
        return Readiness_;
    }

    auto QuicGate::MakeCidKey(const std::span<const std::byte> ConnectionId)
        -> QuicCid
    {
        QuicCid Key;
        (void)Key.assign(ConnectionId);
        return Key;
    }

    auto QuicGate::MarkBoundedFailure() noexcept
        -> void
    {
        BoundedFailure_ = true;
        Readiness_ = QuicReadiness::Failed;
    }
} // namespace Prism::Boundary
