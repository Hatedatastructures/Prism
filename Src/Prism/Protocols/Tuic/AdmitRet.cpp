/**
 * @file AdmitRet.cpp
 * @brief TUIC 关闭、排空、拒绝输入与 owner 退休实现。
 */
#include <Prism/Contract/Ingress/InboundAdm.hpp>
#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Protocols/Quic/Datagram/DgramLink.hpp>
#include <Prism/Protocols/Quic/StreamLink.hpp>
#include <Prism/Protocols/Tuic/ConnAdmit.hpp>
#include <Prism/Protocols/Tuic/Detail/AdmitTypes.hpp>
#include <Prism/Protocols/Tuic/Detail/InDeliver.hpp>
#include <Prism/Protocols/Tuic/Detail/DgramSess.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/channel_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>

namespace Prism::Tuic
{
    [[nodiscard]] auto ConnAdmit::IsRetryableLifecycleFailure(
        const Prism::Fault::Failure Failure) noexcept
        -> bool
    {
        return Failure.Failed() &&
            (Failure.Code == Prism::Fault::Code::Canceled || Failure.Code == Prism::Fault::Code::WouldBlock ||
                Failure.Code == Prism::Fault::Code::Blocked);
    }

    auto ConnAdmit::PreserveLifecycleFailure(std::expected<void, Prism::Fault::Failure>& Primary,
        const Prism::Fault::Failure Secondary) noexcept
        -> void
    {
        if (Secondary.Succeeded())
            return;
        if (Primary || IsRetryableLifecycleFailure(Primary.error()))
            Primary = std::unexpected(Secondary);
    }

    auto ConnAdmit::CloseTransmission(const Prism::SharedIoCarrier& Carrier) noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!Carrier)
            return {};
        auto FirstFailure = std::expected<void, Prism::Fault::Failure>{};
        auto Cancelled = std::expected<void, Prism::Fault::Failure>{};
        try
        {
            Cancelled = Carrier->Cancel();
        }
        catch (...)
        {
            Cancelled = std::unexpected(
                Prism::Contract::InboundAdm::ExceptionFailure(std::current_exception()));
        }
        if (!Cancelled)
        {
            PreserveLifecycleFailure(FirstFailure, Cancelled.error());
        }
        auto Closed = std::expected<void, Prism::Fault::Failure>{};
        try
        {
            Closed = Carrier->Close();
        }
        catch (...)
        {
            Closed = std::unexpected(
                Prism::Contract::InboundAdm::ExceptionFailure(std::current_exception()));
        }
        if (!Closed)
        {
            PreserveLifecycleFailure(FirstFailure, Closed.error());
        }
        return FirstFailure;
    }

    auto ConnAdmit::DrainTransmission(Prism::SharedIoCarrier Carrier)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (!Carrier)
            co_return std::expected<void, Prism::Fault::Failure>{};
        auto FirstFailure = std::expected<void, Prism::Fault::Failure>{};
        auto Cancelled = std::expected<void, Prism::Fault::Failure>{};
        auto Closed = std::expected<void, Prism::Fault::Failure>{};
        try
        {
            Cancelled = Carrier->Cancel();
        }
        catch (...)
        {
            Cancelled = std::unexpected(
                Prism::Contract::InboundAdm::ExceptionFailure(std::current_exception()));
        }
        try
        {
            Closed = Carrier->Close();
        }
        catch (...)
        {
            Closed = std::unexpected(
                Prism::Contract::InboundAdm::ExceptionFailure(std::current_exception()));
        }
        auto Retired = false;
        try
        {
            const auto Activity = Carrier->Activity();
            if (!Activity)
            {
                if (!Cancelled)
                    PreserveLifecycleFailure(FirstFailure, Cancelled.error());
                if (!Closed)
                    PreserveLifecycleFailure(FirstFailure, Closed.error());
                if (!FirstFailure)
                {
                    FirstFailure =
                        std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                }
            }
            else
            {
                Activity->Seal();
                const auto Drained = co_await Activity->Drain();
                Retired = Activity->IsRetired();
                const auto Observe = [&FirstFailure, Retired](
                                         const std::expected<void, Prism::Fault::Failure>& Result) -> void
                {
                    if (!Result && !(Retired && IsRetryableLifecycleFailure(Result.error())))
                    {
                        PreserveLifecycleFailure(FirstFailure, Result.error());
                    }
                };
                Observe(Cancelled);
                Observe(Closed);
                Observe(Drained);
                if (!Retired && FirstFailure)
                {
                    FirstFailure = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                }
            }
        }
        catch (...)
        {
            PreserveLifecycleFailure(FirstFailure,
                Prism::Contract::InboundAdm::ExceptionFailure(std::current_exception()));
        }
        if (!FirstFailure)
            co_return std::unexpected(FirstFailure.error());
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto ConnAdmit::DrainStream(std::uint64_t Id)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        const auto It = ActiveStreams_.find(Id);
        if (It == ActiveStreams_.end())
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        const auto Inbound = std::static_pointer_cast<Prism::IoCarrier>(It->second.Inbound);
        const auto Underlying = [&]() -> Prism::SharedIoCarrier
        {
            if (It->second.Inbound)
            {
                return It->second.Inbound->Underlying();
            }
            return {};
        }();
        const auto Outbound = It->second.Outbound;
        auto FirstFailure = std::expected<void, Prism::Fault::Failure>{};
        const auto InboundResult = co_await DrainTransmission(Inbound);
        if (!InboundResult)
            PreserveLifecycleFailure(FirstFailure, InboundResult.error());
        const auto UnderlyingResult = co_await DrainTransmission(Underlying);
        if (!UnderlyingResult)
            PreserveLifecycleFailure(FirstFailure, UnderlyingResult.error());
        const auto OutboundResult = co_await DrainTransmission(Outbound);
        if (!OutboundResult)
            PreserveLifecycleFailure(FirstFailure, OutboundResult.error());
        if (!FirstFailure)
            co_return std::unexpected(FirstFailure.error());
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto ConnAdmit::ServeStream(std::uint64_t Id, SharedConn Connection,
        Prism::Account::StreamLease StreamLease)
        -> Net::awaitable<StreamTaskResult>
    {
        StreamTaskResult Outcome;
        try
        {
            const auto Operation = co_await RunStream(Id, std::move(Connection), StreamLease);
            if (!Operation)
                Outcome.OperationFailure = Operation.error();
        }
        catch (const boost::system::system_error& Error)
        {
            const auto ErrorCode = Error.code();
            const auto ChannelCanceled =
                Net::experimental::error::make_error_code(Net::experimental::error::channel_cancelled);
            if (!Closed_ || (ErrorCode != Net::error::operation_aborted && ErrorCode != ChannelCanceled))
            {
                RecordFatal(std::current_exception());
                Outcome.CleanupFailure = Prism::Fault::Failure{Prism::Fault::Code::Blocked};
            }
        }
        catch (...)
        {
            RecordFatal(std::current_exception());
            Outcome.CleanupFailure = Prism::Fault::Failure{Prism::Fault::Code::Blocked};
        }
        try
        {
            const auto Drained = co_await DrainStream(Id);
            if (!Drained && !(Closed_ && Drained.error().Code == Prism::Fault::Code::Canceled))
                Outcome.CleanupFailure = Drained.error();
        }
        catch (...)
        {
            RecordFatal(std::current_exception());
            Outcome.CleanupFailure = Prism::Fault::Failure{Prism::Fault::Code::Blocked};
        }
        if (Outcome.CleanupFailure)
            Outcome.RetainedLease.emplace(std::move(StreamLease));
        co_return Outcome;
    }

    auto ConnAdmit::ServeDatagrams(Prism::Quic::SharedDatagramProvider Provider,
        Prism::SharedIoCarrier Transport, std::shared_ptr<Net::cancellation_signal> Cancellation)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        auto FirstFailure = std::expected<void, Prism::Fault::Failure>{};
        try
        {
            if (!Cancellation)
            {
                RecordFailure({Prism::Fault::Code::Blocked});
                CloseOnExecutor();
                FirstFailure = std::unexpected(Failure_.Load());
            }
            else
            {
                const auto Result = co_await Net::co_spawn(Executor_, RunDatagrams(Provider, Transport),
                    Net::bind_cancellation_slot(Cancellation->slot(), Net::use_awaitable));
                if (!Result)
                    FirstFailure = std::unexpected(Result.error());
            }
        }
        catch (const boost::system::system_error& Error)
        {
            const auto ErrorCode = Error.code();
            const auto ChannelCanceled =
                Net::experimental::error::make_error_code(Net::experimental::error::channel_cancelled);
            if (!Closed_ || (ErrorCode != Net::error::operation_aborted && ErrorCode != ChannelCanceled))
            {
                RecordFatal(std::current_exception());
                FirstFailure = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
        }
        catch (...)
        {
            RecordFatal(std::current_exception());
            FirstFailure = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        const auto Drained = co_await DrainTransmission(Transport);
        if (!Drained)
            PreserveLifecycleFailure(FirstFailure, Drained.error());
        if (DatagramSession_ && !DatagramSession_->IsRetired() && FirstFailure)
            FirstFailure = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        if (!FirstFailure)
            co_return std::unexpected(FirstFailure.error());
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto ConnAdmit::AdmitAuthentication(Prism::SharedIoCarrier AuthStream,
        InputReservation Input)
        -> void
    {
        if (!Closed_ && Authenticated_ && ActiveDatagram_)
        {
            StartControl(std::move(AuthStream), std::move(Input));
            return;
        }
        if (Closed_ || AuthenticationStarted_ || Authenticated_ || AuthStream_)
        {
            QueueRejectedTransmission(std::move(AuthStream), std::move(Input));
            return;
        }
        AuthStream_ = std::move(AuthStream);
        StartAuthentication();
    }

    auto ConnAdmit::AdmitStream(Prism::SharedIoCarrier Stream, InputReservation Input)
        -> void
    {
        if (!Stream)
            return;
        if (Closed_ || Authenticated_)
        {
            if (Closed_)
                QueueRejectedTransmission(std::move(Stream), std::move(Input));
            else
                StartStream(std::move(Stream), std::move(Input));
            return;
        }
        if (PendingStreams_.size() >= Options_.MaxPendingBidiStreams)
        {
            QueueRejectedTransmission(std::move(Stream), std::move(Input));
            return;
        }
        try
        {
            PendingStreams_.push_back(std::move(Stream));
        }
        catch (...)
        {
            RecordFatal(std::current_exception());
            RetainFailedCarrier(std::move(Stream));
        }
    }

    auto ConnAdmit::AdmitDatagram(Prism::Quic::SharedDatagramProvider Provider,
        Prism::SharedIoCarrier Transport, InputReservation Input)
        -> void
    {
        if (!Provider)
            return;
        if (Provider == PendingDatagram_ || Provider == ActiveDatagram_)
            return;
        if (!Transport)
            Transport = std::make_shared<Prism::Quic::DgramLink>(Provider);
        if (Closed_)
        {
            QueueRejectedTransmission(std::move(Transport), std::move(Input));
            return;
        }
        if (PendingDatagram_ || ActiveDatagram_)
        {
            QueueRejectedTransmission(std::move(Transport), std::move(Input));
            return;
        }
        if (!Authenticated_)
        {
            PendingDatagram_ = std::move(Provider);
            PendingDatagramTransport_ = std::move(Transport);
            return;
        }
        StartDatagram(std::move(Provider), std::move(Transport));
    }

    auto ConnAdmit::QueueRejectedTransmission(Prism::SharedIoCarrier Carrier,
        InputReservation Input)
        -> void
    {
        if (!Carrier)
            return;
        auto Self = shared_from_this();
        try
        {
            Net::co_spawn(Executor_, DrainTransmission(Carrier),
                [Self, Carrier, Input = std::move(Input)](std::exception_ptr Error,
                    std::expected<void, Prism::Fault::Failure> Result) mutable
                {
                    Self->FinishRejectedTransmission(RejectedDrainCompletion{Carrier, std::move(Input),
                        std::move(Error), std::move(Result)});
                });
        }
        catch (...)
        {
            const auto Failure = std::current_exception();
            RecordFatal(Failure);
            InputEvent Event;
            Event.Carrier = std::move(Carrier);
            StoreFailedInput(std::move(Event));
        }
    }

    auto ConnAdmit::QueueRejectedTransmission(Prism::SharedIoCarrier Carrier)
        -> void
    {
        if (!Carrier)
            return;
        auto Input = ReserveInput();
        if (!Input)
        {
            RecordFailure({Prism::Fault::Code::ResourceUnavailable});
            InputEvent Event;
            Event.Carrier = std::move(Carrier);
            StoreFailedInput(std::move(Event));
            Inputs_.Block();
            return;
        }
        QueueRejectedTransmission(std::move(Carrier), std::move(*Input));
    }

    auto ConnAdmit::FinishRejectedTransmission(RejectedDrainCompletion Completion) noexcept
        -> void
    {
        if (Completion.Error)
        {
            RecordFatal(std::move(Completion.Error));
        }
        else if (!Completion.Result)
        {
            const auto Activity = Completion.Carrier->Activity();
            const auto Retired = Activity && Activity->IsRetired();
            if (IsRetryableLifecycleFailure(Completion.Result.error()))
            {
                if (Retired)
                {
                    MaybeFinishClose();
                    return;
                }
            }
            else
            {
                RecordFailure(Completion.Result.error());
            }
        }
        else
        {
            MaybeFinishClose();
            return;
        }
        InputEvent Event;
        Event.Carrier = std::move(Completion.Carrier);
        Event.Reservation.emplace(std::move(Completion.Reservation));
        StoreFailedInput(std::move(Event));
    }

    auto ConnAdmit::DrainDatagramSession()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (!ActiveDatagram_)
            co_return std::expected<void, Prism::Fault::Failure>{};
        if (DatagramSession_)
        {
            const auto Drained = co_await DatagramSession_->Drain();
            if (!Drained)
            {
                co_return std::unexpected(Drained.error());
            }
        }
        const auto CarrierDrained = co_await DrainTransmission(ActiveDatagramTransport_);
        if (!CarrierDrained)
        {
            co_return std::unexpected(CarrierDrained.error());
        }
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto ConnAdmit::DrainPendingCarriers()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        auto FirstFailure = std::expected<void, Prism::Fault::Failure>{};
        const auto AuthResult = co_await DrainTransmission(AuthStream_);
        if (!AuthResult)
            PreserveLifecycleFailure(FirstFailure, AuthResult.error());
        for (const auto& Stream : PendingStreams_)
        {
            const auto Result = co_await DrainTransmission(Stream);
            if (!Result)
                PreserveLifecycleFailure(FirstFailure, Result.error());
        }
        const auto PendingDatagramResult = co_await DrainTransmission(PendingDatagramTransport_);
        if (!PendingDatagramResult)
            PreserveLifecycleFailure(FirstFailure, PendingDatagramResult.error());
        const auto ActiveDatagramResult = co_await DrainTransmission(ActiveDatagramTransport_);
        if (!ActiveDatagramResult)
            PreserveLifecycleFailure(FirstFailure, ActiveDatagramResult.error());
        if (!ActiveStreams_.empty() || !ActiveControls_.empty() || ActiveDatagram_)
        {
            if (FirstFailure)
                FirstFailure = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        if (!FirstFailure)
            co_return std::unexpected(FirstFailure.error());
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto ConnAdmit::RetirePendingCarriers() noexcept
        -> void
    {
        if (!AuthenticationStarted_ && AuthStream_)
            RetireCarrier(std::move(AuthStream_));
        for (auto& Stream : PendingStreams_)
            RetireCarrier(std::move(Stream));
        PendingStreams_.clear();
        if (!ActiveDatagram_ && PendingDatagramTransport_)
            RetireCarrier(std::move(PendingDatagramTransport_));
        PendingDatagram_.reset();
    }

    auto ConnAdmit::RetireCarrier(Prism::SharedIoCarrier Carrier) noexcept
        -> void
    {
        if (!Carrier)
            return;
        if (!Children_.Enter())
        {
            InputEvent Event;
            Event.Carrier = std::move(Carrier);
            StoreFailedInput(std::move(Event));
            return;
        }
        auto Self = shared_from_this();
        try
        {
            Net::co_spawn(Executor_, DrainTransmission(Carrier),
                [Self, Carrier](std::exception_ptr Error,
                    std::expected<void, Prism::Fault::Failure> Result) mutable
                { Self->FinishRetiringCarrier(std::move(Carrier), std::move(Error), std::move(Result)); });
        }
        catch (...)
        {
            Children_.Leave();
            InputEvent Event;
            Event.Carrier = std::move(Carrier);
            StoreFailedInput(std::move(Event));
        }
    }

    auto ConnAdmit::FinishRetiringCarrier(Prism::SharedIoCarrier Carrier,
        std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result) noexcept
        -> void
    {
        auto Retain = false;
        if (Error)
        {
            RecordFatal(std::move(Error));
            Retain = true;
        }
        else if (!Result)
        {
            const auto Activity = Carrier->Activity();
            const auto Retired = Activity && Activity->IsRetired();
            if (!(Retired && IsRetryableLifecycleFailure(Result.error())))
            {
                if (!IsRetryableLifecycleFailure(Result.error()))
                {
                    RecordFailure(Result.error());
                }
                Retain = true;
            }
        }
        if (Retain)
        {
            InputEvent Event;
            Event.Carrier = std::move(Carrier);
            StoreFailedInput(std::move(Event));
        }
        Children_.Leave();
        MaybeFinishClose();
    }

    auto ConnAdmit::TrackRetryableInputDelivery(
        const std::shared_ptr<InDeliver>& Delivery) noexcept
        -> bool
    {
        if (Delivery->State_.load(std::memory_order_acquire) != InDeliver::DeliveryState::Retryable)
            return true;
        auto Index = RetryableInputIndex_.load(std::memory_order_acquire);
        if (!Index)
        {
            try
            {
                auto Candidate = std::make_shared<RetryableInputIndex>();
                auto Empty = std::shared_ptr<RetryableInputIndex>{};
                if (RetryableInputIndex_.compare_exchange_strong(Empty, Candidate, std::memory_order_acq_rel))
                    Index = std::move(Candidate);
                else
                    Index = std::move(Empty);
            }
            catch (...)
            {
                Delivery->MarkRetryIndexMissing();
                return false;
            }
        }
        auto ExpectedSlot = InDeliver::NoRetrySlot;
        if (!Delivery->RetrySlot_.compare_exchange_strong(ExpectedSlot, InDeliver::RegisteringRetrySlot,
                std::memory_order_acq_rel))
            return ExpectedSlot < MaxRetryableInputDeliveries ||
                ExpectedSlot == InDeliver::RegisteringRetrySlot;
        if (Delivery->State_.load(std::memory_order_acquire) != InDeliver::DeliveryState::Retryable)
        {
            Delivery->RetrySlot_.store(InDeliver::NoRetrySlot, std::memory_order_release);
            return true;
        }

        for (std::size_t SlotIndex = 0; SlotIndex < Index->Slots.size(); ++SlotIndex)
        {
            auto Expected = Index->Slots[SlotIndex].load(std::memory_order_acquire);
            if (!Expected.expired())
                continue;
            if (!Index->Slots[SlotIndex].compare_exchange_strong(Expected,
                    std::weak_ptr<InDeliver>{Delivery}, std::memory_order_acq_rel))
                continue;
            auto Registering = InDeliver::RegisteringRetrySlot;
            if (Delivery->RetrySlot_.compare_exchange_strong(Registering, SlotIndex,
                    std::memory_order_acq_rel))
                return true;
            auto Stored = std::weak_ptr<InDeliver>{Delivery};
            (void)Index->Slots[SlotIndex].compare_exchange_strong(Stored, std::weak_ptr<InDeliver>{},
                std::memory_order_acq_rel);
            return Registering == InDeliver::NoRetrySlot || Registering < MaxRetryableInputDeliveries;
        }

        Delivery->RetrySlot_.store(InDeliver::NoRetrySlot, std::memory_order_release);
        Delivery->MarkRetryIndexMissing();
        return false;
    }

    auto ConnAdmit::RemoveRetryableInputDelivery(InDeliver& Delivery) noexcept
        -> void
    {
        auto Index = RetryableInputIndex_.load(std::memory_order_acquire);
        if (!Index)
            return;
        auto SlotIndex = Delivery.RetrySlot_.load(std::memory_order_acquire);
        while (SlotIndex == InDeliver::RegisteringRetrySlot)
        {
            if (Delivery.RetrySlot_.compare_exchange_weak(SlotIndex, InDeliver::NoRetrySlot,
                    std::memory_order_acq_rel))
                return;
        }
        if (SlotIndex >= Index->Slots.size())
            return;
        if (!Delivery.RetrySlot_.compare_exchange_strong(SlotIndex, InDeliver::NoRetrySlot,
                std::memory_order_acq_rel))
            return;
        auto Expected = std::weak_ptr<InDeliver>{Delivery.shared_from_this()};
        (void)Index->Slots[SlotIndex].compare_exchange_strong(Expected, std::weak_ptr<InDeliver>{},
            std::memory_order_acq_rel);
    }

    auto ConnAdmit::RetryRejectedInputDeliveries() noexcept
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (UnindexedRetryCount_.load(std::memory_order_acquire) != 0U)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable,
                std::make_error_code(std::errc::no_buffer_space)});
        auto Index = RetryableInputIndex_.load(std::memory_order_acquire);
        if (!Index)
            return {};
        auto FirstFailure = Prism::Fault::Failure{};
        try
        {
            for (auto& Slot : Index->Slots)
            {
                auto Delivery = Slot.load(std::memory_order_acquire).lock();
                if (!Delivery)
                    continue;
                const auto Result = Delivery->RetryRejected();
                if (!Result && FirstFailure.Succeeded())
                    FirstFailure = Result.error();
            }
        }
        catch (...)
        {
            if (FirstFailure.Succeeded())
                FirstFailure = {Prism::Fault::Code::Blocked};
        }
        if (FirstFailure.Failed())
            return std::unexpected(FirstFailure);
        return {};
    }

    auto ConnAdmit::Drain()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        if (!Reclaimer_->CanDispatch())
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        co_await Net::dispatch(Executor_, Net::use_awaitable);
        if (OwnerCloseFailure_)
            RetryOwnerClose_ = true;
        Inputs_.Seal();
        CloseOnExecutor();
        if (DatagramSession_)
        {
            // 关闭未被接收时，子任务可能仍在等待原生 I/O；先返回失败以便同一 owner 重试。
            const auto Stopped = DatagramSession_->Close();
            if (!Stopped)
                co_return std::unexpected(Stopped.error());
        }
        auto FirstFailure = std::expected<void, Prism::Fault::Failure>{};
        const auto RetriedInputs = RetryRejectedInputDeliveries();
        if (!RetriedInputs)
            PreserveLifecycleFailure(FirstFailure, RetriedInputs.error());
        const auto InputsDrained = co_await Inputs_.Drain();
        if (!InputsDrained)
            PreserveLifecycleFailure(FirstFailure, InputsDrained.error());
        const auto ControlsDrained = co_await DrainControls();
        if (!ControlsDrained)
            PreserveLifecycleFailure(FirstFailure, ControlsDrained.error());
        MaybeFinishClose();
        const auto DatagramDrained = co_await DrainDatagramSession();
        if (!DatagramDrained)
        {
            if (IsRetryableLifecycleFailure(DatagramDrained.error()))
                co_return std::unexpected(DatagramDrained.error());
            PreserveLifecycleFailure(FirstFailure, DatagramDrained.error());
        }
        Children_.Seal();
        const auto ChildrenDrained = co_await Children_.Drain();
        if (!ChildrenDrained)
            PreserveLifecycleFailure(FirstFailure, ChildrenDrained.error());
        if (DatagramTaskFinished_ && DatagramSession_ && DatagramSession_->IsRetired())
        {
            DatagramSession_.reset();
            ActiveDatagram_.reset();
            ActiveDatagramTransport_.reset();
            DatagramCancellation_.reset();
        }
        MaybeFinishClose();
        const auto StoredInputsDrained = co_await DrainStoredInputs();
        if (!StoredInputsDrained)
            PreserveLifecycleFailure(FirstFailure, StoredInputsDrained.error());
        const auto CarriersDrained = co_await DrainPendingCarriers();
        if (!CarriersDrained)
            PreserveLifecycleFailure(FirstFailure, CarriersDrained.error());
        MaybeFinishClose();
        if ((NativeClosed_.load(std::memory_order_acquire) || Finalizing_) && CloseOwnerAccepted_ &&
            Inputs_.Active() == 0 && Children_.Active() == 0 && ActiveStreams_.empty() &&
            ActiveControls_.empty() && !ActiveDatagram_)
            ReleaseRetirement();
        if (!FirstFailure && !IsRetryableLifecycleFailure(FirstFailure.error()))
            (void)Failure_.TrySet(FirstFailure.error());
        const auto Failure = Failure_.Load();
        if (Failure.Failed())
            co_return std::unexpected(Failure);
        if (OwnerCloseFailure_)
            co_return std::unexpected(*OwnerCloseFailure_);
        if (!FirstFailure)
            co_return std::unexpected(FirstFailure.error());
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto ConnAdmit::DrainStoredInputs()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        /** @brief 取出失败输入，未提交时将其放回原槽。 */
        struct InputGuard final
        {
            explicit InputGuard(InputEvent& Value) : Slot(Value), Event(std::move(Value))
            {
                Slot = {};
            }

            ~InputGuard()
            {
                if (!Committed)
                    Slot = std::move(Event);
            }
            InputEvent& Slot;
            InputEvent Event;
            bool Committed{false};
        };
        std::exception_ptr Exception;
        try
        {
            for (;;)
            {
                const auto Stored =
                    (std::min)(FailedInputCount_.load(std::memory_order_acquire), FailedInputCapacity_);
                const auto Index = FailedInputDrainIndex_.load(std::memory_order_acquire);
                if (Index >= Stored)
                    break;
                InputGuard Guard(FailedInputs_[Index]);
                auto& Event = Guard.Event;
                if (Event.Carrier)
                {
                    const auto Drained = co_await DrainTransmission(Event.Carrier);
                    if (!Drained)
                        co_return std::unexpected(Drained.error());
                    if (Event.Provider && Event.Provider->IsClosed())
                        Event.Provider.reset();
                    Event.Carrier.reset();
                }
                if (Event.StreamProvider)
                {
                    const auto Activity = Event.StreamProvider->Activity();
                    const auto Closed = Event.StreamProvider->Close();
                    if (!Activity)
                        co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
                    Activity->Seal();
                    const auto Drained = co_await Activity->Drain();
                    const auto Retired = Activity->IsRetired();
                    if (!Closed && !(Retired && IsRetryableLifecycleFailure(Closed.error())))
                        co_return std::unexpected(Closed.error());
                    if (!Drained && !(Retired && IsRetryableLifecycleFailure(Drained.error())))
                        co_return std::unexpected(Drained.error());
                    if (!Retired)
                        co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                    Event.StreamProvider.reset();
                }
                if (Event.Provider)
                {
                    Event.Carrier = std::make_shared<Prism::Quic::DgramLink>(Event.Provider);
                    const auto Drained = co_await DrainTransmission(Event.Carrier);
                    if (!Drained)
                        co_return std::unexpected(Drained.error());
                    if (!Event.Provider->IsClosed())
                        co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
                    Event.Carrier.reset();
                    Event.Provider.reset();
                }
                Guard.Committed = true;
                FailedInputDrainIndex_.store(Index + 1U, std::memory_order_release);
            }
        }
        catch (...)
        {
            Exception = std::current_exception();
        }
        if (Exception)
            co_return std::unexpected(Prism::Contract::InboundAdm::ExceptionFailure(Exception));
        co_return std::expected<void, Prism::Fault::Failure>{};
    }

    auto ConnAdmit::CloseOnExecutor() noexcept
        -> void
    {
        CloseQueued_.store(true, std::memory_order_release);
        if (DatagramSession_)
        {
            const auto Stopped = DatagramSession_->Close();
            if (!Stopped && !IsRetryableLifecycleFailure(Stopped.error()))
                RecordFailure(Stopped.error());
        }
        if (!ControlsClosing_)
        {
            ControlsClosing_ = true;
            for (const auto& [Id, Control] : ActiveControls_)
            {
                (void)Id;
                const auto Stopped = CloseTransmission(Control.Carrier);
                if (!Stopped && !IsRetryableLifecycleFailure(Stopped.error()))
                    RecordFailure(Stopped.error());
            }
            ControlsClosing_ = false;
            for (auto It = ActiveControls_.begin(); It != ActiveControls_.end();)
            {
                if (It->second.Finished && It->second.Retired)
                    It = ActiveControls_.erase(It);
                else
                    ++It;
            }
        }
        if (Closed_)
        {
            MaybeFinishClose();
            return;
        }
        Closed_ = true;
        if (DatagramCancellation_)
        {
            DatagramCancellation_->emit(Net::cancellation_type::all);
        }
        const auto AuthClose = CloseTransmission(AuthStream_);
        if (!AuthClose && !IsRetryableLifecycleFailure(AuthClose.error()))
            RecordFailure(AuthClose.error());
        for (const auto& Stream : PendingStreams_)
        {
            const auto Closed = CloseTransmission(Stream);
            if (!Closed && !IsRetryableLifecycleFailure(Closed.error()))
                RecordFailure(Closed.error());
        }
        const auto PendingClose = CloseTransmission(PendingDatagramTransport_);
        if (!PendingClose && !IsRetryableLifecycleFailure(PendingClose.error()))
            RecordFailure(PendingClose.error());
        const auto DatagramClose = CloseTransmission(ActiveDatagramTransport_);
        if (!DatagramClose && !IsRetryableLifecycleFailure(DatagramClose.error()))
            RecordFailure(DatagramClose.error());
        RetirePendingCarriers();
        for (const auto& [Id, Stream] : ActiveStreams_)
        {
            (void)Id;
            if (Stream.Cancellation)
            {
                Stream.Cancellation->emit(Net::cancellation_type::all);
            }
            const auto Inbound = std::static_pointer_cast<Prism::IoCarrier>(Stream.Inbound);
            const auto InboundClose = CloseTransmission(Inbound);
            if (!InboundClose && !IsRetryableLifecycleFailure(InboundClose.error()))
                RecordFailure(InboundClose.error());
            const auto OutboundClose = CloseTransmission(Stream.Outbound);
            if (!OutboundClose && !IsRetryableLifecycleFailure(OutboundClose.error()))
                RecordFailure(OutboundClose.error());
        }
        MaybeFinishClose();
    }

    auto ConnAdmit::MaybeFinishClose() noexcept
        -> void
    {
        if (!Closed_ || Inputs_.Active() != 0 || Children_.Active() != 0 || !ActiveStreams_.empty() ||
            !ActiveControls_.empty() || ActiveDatagram_)
            return;
        const auto CloseResult = RequestOwnerClose();
        if (!CloseResult)
            return;
        if (NativeClosed_.load(std::memory_order_acquire) || Finalizing_)
            ReleaseRetirement();
    }

    auto ConnAdmit::ReleaseRetirement() noexcept
        -> void
    {
        AccountLease_.Release();
        AccountId_ = {};
        Identity_.clear();
        AuthStream_.reset();
        Exporter_ = {};
        PendingStreams_.clear();
        PendingDatagram_.reset();
        PendingDatagramTransport_.reset();
        ActiveDatagram_.reset();
        ActiveDatagramTransport_.reset();
        DatagramInput_.store({}, std::memory_order_release);
    }
} // namespace Prism::Tuic
