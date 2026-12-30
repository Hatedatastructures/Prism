/**
 * @file QuicGateway.cpp
 * @brief QUIC packet admission 与 readiness 实现。
 */
#include <Prism/Network/Boundary/QuicGateway.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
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

    QuicGateway::QuicGateway(QuicPacketGatewayOptions OptionsValue) : Options_(std::move(OptionsValue))
    {
        if (!Options_.AdmissionBudget)
        {
            throw std::invalid_argument("QUIC admission budget is required");
        }
    }

    auto QuicGateway::MarkSocketReady() noexcept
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

    auto QuicGateway::MarkReceiveLoopReady() noexcept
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

    auto QuicGateway::MarkHandshakeReady() noexcept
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

    auto QuicGateway::MarkProtocolReady() noexcept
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

    auto QuicGateway::Drain() noexcept
        -> void
    {
        Draining_ = true;
        HandshakeReady_ = false;
        ProtocolReady_ = false;
        Readiness_ = QuicReadiness::Draining;
    }

    auto QuicGateway::Close() noexcept
        -> void
    {
        Drain();
        Closed_ = true;
        SocketReady_ = false;
        ReceiveLoopReady_ = false;
        Readiness_ = QuicReadiness::Closed;
    }

    auto QuicGateway::Health() const noexcept
        -> QuicPacketGatewayHealth
    {
        return {SocketReady_, ReceiveLoopReady_, HandshakeReady_, ProtocolReady_, Draining_, BoundedFailure_,
            ConnectionCount(), Options_.AdmissionBudget->AcceptedPackets(), Readiness_};
    }

    auto QuicGateway::ConnectionCount() const noexcept
        -> std::size_t
    {
        return Options_.AdmissionBudget->ActiveConnections();
    }

    auto QuicGateway::AdmissionBudget() const noexcept
        -> std::shared_ptr<QuicBudget>
    {
        return Options_.AdmissionBudget;
    }

    auto QuicGateway::Readiness() const noexcept
        -> QuicReadiness
    {
        return Readiness_;
    }
} // namespace Prism::Boundary
