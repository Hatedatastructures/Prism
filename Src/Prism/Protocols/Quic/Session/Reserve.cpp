/**
 * @file Reserve.cpp
 * @brief QUIC Native 连接操作预约的 RAII 实现。
 */
#include <Prism/Protocols/Quic/Engine/Connection.hpp>
#include <Prism/Protocols/Quic/Session/Reservation.hpp>
#include <Prism/Protocols/Quic/Session/Types.hpp>

#include <cstring>
#include <memory>
#include <utility>

namespace Prism::Quic::Detail
{
    QuicCore::NativeCallbackScope::NativeCallbackScope(QuicSession& Owner) noexcept : Owner_(Owner)
    {
        ++Owner_.NativeCallbackDepth_;
    }

    QuicCore::NativeCallbackScope::~NativeCallbackScope() noexcept
    {
        --Owner_.NativeCallbackDepth_;
        if (Owner_.NativeCallbackDepth_ == 0)
        {
            Owner_.SchedulePendingFlush();
        }
    }

    QuicCore::OutboundReservation::OutboundReservation(QuicSession* Owner, QuicPacket* Packet) noexcept
        : Owner_(Owner), Packet_(Packet)
    {
    }

    QuicCore::OutboundReservation::OutboundReservation(OutboundReservation&& Other) noexcept
        : Owner_(std::exchange(Other.Owner_, nullptr)), Packet_(std::exchange(Other.Packet_, nullptr))
    {
    }

    auto QuicCore::OutboundReservation::TryReserve(QuicSession& Owner, const bool Control)
        -> std::expected<OutboundReservation, Prism::Fault::Failure>
    {
        bool AtCapacity = false;
        if (Control)
        {
            AtCapacity = Owner.OutboundControlPackets_ >= QuicLimits::MaxOutboundControlPackets;
        }
        else
        {
            AtCapacity = Owner.OutboundDataPackets_ >= QuicLimits::MaxOutboundDataPackets;
        }
        if (AtCapacity)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        }
        Owner.Outbound_.emplace_back();
        auto* Packet = &Owner.Outbound_.back();
        Packet->Control = Control;
        if (Control)
        {
            ++Owner.OutboundControlPackets_;
        }
        else
        {
            ++Owner.OutboundDataPackets_;
        }
        ++Owner.OpenOutboundReservations_;
        return OutboundReservation{&Owner, Packet};
    }

    QuicCore::OutboundReservation::~OutboundReservation() noexcept
    {
        if (Owner_)
        {
            auto* Owner = Owner_;
            Owner_ = nullptr;
            if (!Owner->SendInFlight_ && Owner->OpenOutboundReservations_ == 1U &&
                !Owner->Outbound_.empty() && Packet_ == &Owner->Outbound_.back())
            {
                Owner->ReleaseOutboundSlot(Packet_->Control);
                Owner->Outbound_.pop_back();
                Owner->RetireOutboundReservation();
                Owner->WakeOutboundWriter();
                return;
            }
            ++Owner->RolledBackOutboundPackets_;
            Owner->RetireOutboundReservation();
        }
    }

    auto QuicCore::OutboundReservation::Packet() noexcept
        -> QuicPacket&
    {
        return *Packet_;
    }

    auto QuicCore::OutboundReservation::Queue(const std::size_t Length, const ngtcp2_path& Path)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!Owner_ || !Packet_ || Length == 0 || Length > Packet_->Data.size())
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        if (Owner_->Closed_)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        if (Path.remote.addr != nullptr && Path.remote.addrlen == Owner_->Peer_.size() &&
            std::memcmp(Path.remote.addr, Owner_->Peer_.data(), Path.remote.addrlen) == 0)
        {
            Packet_->Peer = Owner_->Peer_;
        }
        else
        {
            const auto Peer = QuicEndpoint(Path.remote);
            if (!Peer)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            Packet_->Peer = *Peer;
        }
        Packet_->Length = Length;
        auto* Owner = std::exchange(Owner_, nullptr);
        Owner->RetireOutboundReservation();
        return {};
    }

    QuicCore::WritePermitRelease::WritePermitRelease(NotifyChannel& Permit) noexcept : Permit_(Permit)
    {
    }

    QuicCore::WritePermitRelease::~WritePermitRelease() noexcept
    {
        (void)Permit_.try_send(boost::system::error_code{});
    }

    QuicCore::OperationReservation::OperationReservation(std::shared_ptr<QuicSession> OwnerValue) noexcept
        : Owner_(std::move(OwnerValue)), Entered_(Owner_ && Owner_->Loops_.Enter())
    {
    }

    QuicCore::OperationReservation::OperationReservation(OperationReservation&& Other) noexcept
        : Owner_(std::move(Other.Owner_)), Entered_(std::exchange(Other.Entered_, false))
    {
    }

    QuicCore::OperationReservation::~OperationReservation() noexcept
    {
        if (Entered_)
        {
            Owner_->Loops_.Leave();
        }
    }

    [[nodiscard]] QuicCore::OperationReservation::operator bool() const noexcept
    {
        return Entered_;
    }
} // namespace Prism::Quic::Detail
