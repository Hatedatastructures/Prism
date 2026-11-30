/**
 * @file Reservation.cpp
 * @brief QUIC Native connection操作预约的实际 RAII 实现。
 */
#include <Prism/Protocols/Quic/Native/Connection.hpp>

#include <memory>
#include <stdexcept>
#include <utility>

namespace Prism::Quic::Detail
{
    NativeConnection::NativeCallbackScope::NativeCallbackScope(NativeConnection& Owner) noexcept
        : Owner_(Owner)
    {
        ++Owner_.NativeCallbackDepth_;
    }

    NativeConnection::NativeCallbackScope::~NativeCallbackScope() noexcept
    {
        --Owner_.NativeCallbackDepth_;
        if (Owner_.NativeCallbackDepth_ == 0)
            Owner_.SchedulePendingFlush();
    }

    NativeConnection::OutboundReservation::OutboundReservation(NativeConnection& Owner, const bool Control)
        : Owner_(&Owner), Control_(Control)
    {
        if (Control ? Owner.OutboundControlPackets_ >= MaxOutboundControlPackets
                    : Owner.OutboundDataPackets_ >= MaxOutboundDataPackets)
        {
            throw std::logic_error("QUIC outbound reservation exceeds its limit");
        }
        Owner.Outbound_.emplace_back();
        Owner.Outbound_.back().Control = Control;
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

    NativeConnection::OutboundReservation::~OutboundReservation() noexcept
    {
        if (Owner_)
        {
            if (!Queued_)
            {
                Owner_->Outbound_.pop_back();
            }
            Owner_->ReleaseOutboundSlot(Control_);
            auto* Owner = Owner_;
            Owner_ = nullptr;
            if (Owner->OpenOutboundReservations_ != 0)
                --Owner->OpenOutboundReservations_;
            Owner->StartSendLoop();
            if (Owner->FlushPending_)
                Owner->QueueFlush();
        }
    }

    auto NativeConnection::OutboundReservation::Packet() noexcept -> OutboundPacket&
    {
        return Owner_->Outbound_.back();
    }

    auto NativeConnection::OutboundReservation::Queue(const std::size_t Length, const ngtcp2_path& Path)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (Length == 0 || Length > Owner_->Outbound_.back().Data.size())
            std::terminate();
        const auto Peer = QuicEndpoint(Path.remote);
        if (!Peer)
        {
            auto* Owner = std::exchange(Owner_, nullptr);
            Owner->Outbound_.pop_back();
            Owner->ReleaseOutboundSlot(Control_);
            if (Owner->OpenOutboundReservations_ != 0)
                --Owner->OpenOutboundReservations_;
            Owner->StartSendLoop();
            if (Owner->FlushPending_)
                Owner->QueueFlush();
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        Owner_->Outbound_.back().Peer = *Peer;
        Owner_->Outbound_.back().Length = Length;
        Queued_ = true;
        auto* Owner = std::exchange(Owner_, nullptr);
        if (Owner->OpenOutboundReservations_ != 0)
            --Owner->OpenOutboundReservations_;
        Owner->StartSendLoop();
        if (Owner->FlushPending_)
            Owner->QueueFlush();
        return {};
    }

    NativeConnection::WritePermitRelease::WritePermitRelease(NotifyChannel& Permit) noexcept : Permit_(Permit)
    {
    }

    NativeConnection::WritePermitRelease::~WritePermitRelease() noexcept
    {
        (void)Permit_.try_send(boost::system::error_code{});
    }

    NativeConnection::OperationReservation::OperationReservation(
        std::shared_ptr<NativeConnection> OwnerValue) noexcept
        : Owner_(std::move(OwnerValue)), Entered_(Owner_ && Owner_->Loops_.Enter())
    {
    }

    NativeConnection::OperationReservation::OperationReservation(OperationReservation&& Other) noexcept
        : Owner_(std::move(Other.Owner_)), Entered_(std::exchange(Other.Entered_, false))
    {
    }

    NativeConnection::OperationReservation::~OperationReservation() noexcept
    {
        if (Entered_)
        {
            Owner_->Loops_.Leave();
        }
    }

    [[nodiscard]] NativeConnection::OperationReservation::operator bool() const noexcept
    {
        return Entered_;
    }
} // namespace Prism::Quic::Detail
