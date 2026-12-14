/**
 * @file Reserve.cpp
 * @brief QUIC Native 连接操作预约的 RAII 实现。
 */
#include <Prism/Protocols/Quic/Engine/Connection.hpp>
#include <Prism/Protocols/Quic/Session/Reservation.hpp>
#include <Prism/Protocols/Quic/Session/Types.hpp>

#include <memory>
#include <stdexcept>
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

    QuicCore::OutboundReservation::OutboundReservation(QuicSession& Owner, const bool Control)
        : Owner_(&Owner)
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
            throw std::logic_error("QUIC outbound reservation exceeds its limit");
        }
        Owner.Outbound_.emplace_back();
        Packet_ = &Owner.Outbound_.back();
        Packet_->Control = Control;
        if (Control)
        {
            ++Owner.OutboundControlPackets_;
        }
        else
        {
            ++Owner.OutboundDataPackets_;
        }
        ++Owner.OpenOutboundReservations_;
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
        if (Length == 0 || Length > Packet_->Data.size())
        {
            std::terminate();
        }
        if (Owner_->Closed_)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        const auto Peer = QuicEndpoint(Path.remote);
        if (!Peer)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        Packet_->Peer = *Peer;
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
