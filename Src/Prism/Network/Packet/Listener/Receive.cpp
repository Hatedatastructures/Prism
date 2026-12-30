/**
 * @file Receive.cpp
 * @brief UDP 监听接收槽调度、批量分类交付与停止排空实现。
 */
#include <Prism/Network/Packet/Listener/State.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/post.hpp>
#ifdef _WIN32
#include <boost/asio/windows/overlapped_ptr.hpp>
#endif
#include <boost/container/static_vector.hpp>

#include <algorithm>
#include <cstddef>
#include <utility>

namespace Prism::Boundary
{
    auto DatagramListener::State::IsStopping() const noexcept
        -> bool
    {
        return RequestedStop.load(std::memory_order_acquire) != StopMode::Running;
    }

    auto DatagramListener::State::IsReceiveEnding() const noexcept
        -> bool
    {
        return IsStopping() || ReceiveTerminating;
    }

    auto DatagramListener::State::HasReadyReceive() const noexcept
        -> bool
    {
        return !IsReceiveEnding() && ReceiveSlots->HasReady();
    }

    auto DatagramListener::State::CanOfferBatch(const std::span<const ReceivedPacket> Packets) const noexcept
        -> bool
    {
        return OnBatch && Packets.size() >= 2U && !Packets.front().Payload.empty();
    }

    auto DatagramListener::State::CanFinishReceives() const noexcept
        -> bool
    {
        return Started && !ReceiveLoopCompleted && !RetirementPosted && IsReceiveEnding() &&
            ReceivesOutstanding == 0U && !DeliveryPosted && !DeliveryRunning;
    }

    auto DatagramListener::State::CanDrain() const noexcept
        -> bool
    {
        return (!Started || ReceiveLoopCompleted) &&
            AppliedStop >= RequestedStop.load(std::memory_order_acquire);
    }

    auto DatagramListener::State::ApplyStop() noexcept
        -> void
    {
        const auto Mode = RequestedStop.load(std::memory_order_acquire);
        if (Mode <= AppliedStop)
            return;

        Ready.store(false, std::memory_order_release);
        boost::system::error_code Error;
        Socket.cancel(Error);
        if (Mode == StopMode::CloseSocket)
            Socket.close(Error);
        AppliedStop = Mode;
    }

    auto DatagramListener::State::NotifyDrain() noexcept
        -> void
    {
        if (!CanDrain())
            return;
        try
        {
            (void)Completion.try_send(boost::system::error_code{});
        }
        catch (...)
        {
            // 后续 Drain() 仍可直接观察完成状态。
        }
    }

    auto DatagramListener::State::ReportReceiveError(const boost::system::error_code Error) noexcept
        -> void
    {
        LastError = Error;
        if (!OnError)
            return;
        try
        {
            OnError(Error);
        }
        catch (...)
        {
            // 诊断回调不能破坏 packet pump 生命周期。
        }
    }

    auto DatagramListener::State::DeliverPacket(const ReceivedPacket& Packet,
        const DatagramClassification* Cached)
        -> void
    {
        if (Packet.Payload.empty())
        {
            PacketsRejected.fetch_add(1U, std::memory_order_relaxed);
            return;
        }
        try
        {
            DatagramClassification Classification;
            if (Cached)
            {
                Classification = *Cached;
            }
            else
            {
                Classification = Demux->Classify(Packet.Payload);
            }
            const auto Sequence = PacketsReceived.fetch_add(1U, std::memory_order_relaxed) + 1U;
            Handler(BoundaryPacketView{Packet.Payload, Packet.Peer, Classification, Sequence});
        }
        catch (...)
        {
            ReportPacketError(shared_from_this(),
                boost::system::errc::make_error_code(boost::system::errc::io_error));
        }
    }

    auto DatagramListener::State::DeliverKnownBatch(const std::span<const ReceivedPacket> Packets,
        const DatagramClassification& FirstClassification)
        -> std::size_t
    {
        if (Packets.size() < 2U || IsStopping())
            return 0U;

        std::array<DatagramClassification, DatagramReceiveBatchLimit> Classifications;
        boost::container::static_vector<BoundaryPacketView, DatagramReceiveBatchLimit> Views;
        const auto FirstSequence = PacketsReceived.load(std::memory_order_relaxed) + 1U;
        try
        {
            for (const auto& Packet : Packets)
            {
                if (Packet.Payload.empty())
                    break;
                auto& Classification = Classifications[Views.size()];
                if (Views.empty())
                {
                    Classification = FirstClassification;
                }
                else
                {
                    Classification = Demux->Classify(Packet.Payload);
                }
                Views.emplace_back(BoundaryPacketView{Packet.Payload, Packet.Peer, Classification,
                    FirstSequence + Views.size()});
            }
            if (Views.size() < 2U || IsStopping())
                return 0U;

            const auto Accepted = (std::min)(Views.size(),
                OnBatch(std::span<const BoundaryPacketView>(Views.data(), Views.size())));
            PacketsReceived.fetch_add(Accepted, std::memory_order_relaxed);
            return Accepted;
        }
        catch (...)
        {
            // 批送回调契约要求只在未接纳时抛出，单包路径会重新取得路由。
            return 0U;
        }
    }

    auto DatagramListener::State::DeliverReady(std::span<const ReceivedPacket> Packets)
        -> void
    {
        if (!DeliveredFirst)
        {
            DeliverPacket(Packets.front(), nullptr);
            DeliveredFirst = true;
            Packets = Packets.subspan(1U);
        }
        if (IsStopping())
            return;
        if (Packets.empty())
            return;
        std::size_t Accepted = 0U;
        if (CanOfferBatch(Packets))
        {
            try
            {
                const auto Classification = Demux->Classify(Packets.front().Payload);
                Accepted = DeliverKnownBatch(Packets, Classification);
            }
            catch (...)
            {
                ReportPacketError(shared_from_this(),
                    boost::system::errc::make_error_code(boost::system::errc::io_error));
                return;
            }
        }
        for (const auto& Packet : Packets.subspan(Accepted))
        {
            if (IsStopping())
                break;
            DeliverPacket(Packet, nullptr);
        }
    }

    auto DatagramListener::State::StartReceives()
        -> void
    {
        for (std::size_t Index = 0;
            Index < Detail::ReceiveWindow::Depth && !ReceiveTerminating && !IsStopping(); ++Index)
            SubmitReceive(Index);
        FinishReceives();
    }

    auto DatagramListener::State::SubmitReceive(const std::size_t Index) noexcept
        -> void
    {
        try
        {
            auto& Slot = ReceiveSlots->At(Index);
            ++ReceivesOutstanding;
            Slot.InFlight = true;
#ifdef _WIN32
            if (UroRecvMsg != nullptr)
            {
                Slot.PrepareWinUro();
                Net::windows::overlapped_ptr Overlapped(Executor,
                    [Owner = shared_from_this(), Index](const boost::system::error_code Error,
                        const std::size_t Size) { Owner->ReceiveCompleted(Index, Error, Size); });
                DWORD Transferred = 0;
                const int Rc = UroRecvMsg(static_cast<SOCKET>(Socket.native_handle()), &Slot.Message,
                    &Transferred, Overlapped.get(), nullptr);
                DWORD LastError = 0;
                if (Rc != 0)
                    LastError = static_cast<DWORD>(::WSAGetLastError());
                if (LastError == ERROR_PORT_UNREACHABLE)
                    LastError = WSAECONNREFUSED;
                if (Rc != 0 && LastError != WSA_IO_PENDING)
                {
                    Overlapped.complete(boost::system::error_code(static_cast<int>(LastError),
                                            boost::system::system_category()),
                        Transferred);
                }
                else
                {
                    Overlapped.release();
                }
                return;
            }
#endif
            Slot.SegmentSize = 0U;
            Socket.async_receive_from(Net::buffer(Slot.Buffer), Slot.Peer,
                Net::bind_cancellation_slot(Slot.Cancellation.slot(),
                    [Owner = shared_from_this(), Index](const boost::system::error_code Error,
                        const std::size_t Size) { Owner->ReceiveCompleted(Index, Error, Size); }));
        }
        catch (...)
        {
            --ReceivesOutstanding;
            ReceiveSlots->At(Index).InFlight = false;
            FailReceive(CurrentExceptionError());
        }
    }

    auto DatagramListener::State::ReceiveCompleted(const std::size_t Index,
        const boost::system::error_code Error, const std::size_t Size) noexcept
        -> void
    {
        --ReceivesOutstanding;
        auto& Slot = ReceiveSlots->At(Index);
        Slot.InFlight = false;
        if (IsReceiveEnding())
        {
            FinishReceives();
            return;
        }
        auto ResultError = Error;
        if (!ResultError)
        {
            if (Size > Detail::ReceiveWindow::BufferSize)
            {
                ResultError = boost::system::errc::make_error_code(boost::system::errc::message_size);
            }
            else
            {
#ifdef _WIN32
                if (UroRecvMsg != nullptr)
                    Slot.FinalizeWinUro(Size);
#endif
            }
        }
        ReceiveSlots->Complete(Index, ResultError, Size);
        if (DeliveryPosted)
            return;
        DeliveryPosted = true;
        try
        {
            Net::post(Executor, [Owner = shared_from_this()] { Owner->DeliverCompleted(); });
        }
        catch (...)
        {
            DeliveryPosted = false;
            FailReceive(CurrentExceptionError());
        }
    }

    auto DatagramListener::State::DeliverCompleted() noexcept
        -> void
    {
        DeliveryPosted = false;
        DeliveryRunning = true;
        while (HasReadyReceive())
        {
            const auto Index = ReceiveSlots->NextIndex();
            const auto Error = ReceiveSlots->At(Index).Error;
            if (Error)
            {
                ReceiveSlots->Retire();
                if (!IsRecoverableReceiveError(Error))
                    FailReceive(Error);
                else
                    SubmitReceive(Index);
                continue;
            }
            std::array<ReceivedPacket, DatagramReceiveBatchLimit> Packets;
            std::size_t PacketCount = 0U;
            std::size_t SlotCount = 0U;
            const auto ReadyTotal = ReceiveSlots->ReadyCount();
            for (; SlotCount < ReadyTotal; ++SlotCount)
            {
                const auto SlotIdx = ReceiveSlots->ReadyIndexAt(SlotCount);
                auto& Slot = ReceiveSlots->At(SlotIdx);
                if (!Slot.Completed || Slot.Error)
                    break;
                auto Stride = Slot.Size;
                if (Slot.SegmentSize > 0U && Slot.SegmentSize < Slot.Size)
                    Stride = Slot.SegmentSize;
                std::size_t Segments = 1U;
                if (Slot.Size > 0U && Stride < Slot.Size)
                    Segments = (Slot.Size + Stride - 1U) / Stride;
                if (PacketCount != 0U && PacketCount + Segments > Packets.size())
                    break;
                if (Slot.Size == 0U || Stride >= Slot.Size)
                {
                    Packets[PacketCount++] = {std::span(Slot.Buffer).first(Slot.Size), Slot.Peer};
                }
                else
                {
                    for (std::size_t Offset = 0U; Offset < Slot.Size; Offset += Stride)
                    {
                        const auto Len = (std::min)(Stride, Slot.Size - Offset);
                        Packets[PacketCount++] = {std::span(Slot.Buffer).subspan(Offset, Len), Slot.Peer};
                        if (PacketCount == Packets.size())
                        {
                            DeliverReady(std::span(Packets).first(PacketCount));
                            PacketCount = 0U;
                        }
                    }
                }
            }
            if (PacketCount != 0U)
                DeliverReady(std::span(Packets).first(PacketCount));
            for (std::size_t Retired = 0; Retired < SlotCount; ++Retired)
            {
                const auto SlotIndex = ReceiveSlots->NextIndex();
                ReceiveSlots->Retire();
                if (!IsReceiveEnding())
                    SubmitReceive(SlotIndex);
            }
        }
        DeliveryRunning = false;
        FinishReceives();
    }

    auto DatagramListener::State::FailReceive(const boost::system::error_code Error) noexcept
        -> void
    {
        if (!ReceiveTerminating)
        {
            ReceiveTerminating = true;
            Ready.store(false, std::memory_order_release);
#ifdef _WIN32
            if (UroRecvMsg != nullptr)
            {
                boost::system::error_code Ignored;
                Socket.cancel(Ignored);
            }
#endif
            for (std::size_t Index = 0; Index < Detail::ReceiveWindow::Depth; ++Index)
            {
                auto& Slot = ReceiveSlots->At(Index);
                if (Slot.InFlight)
                    Slot.Cancellation.emit(Net::cancellation_type::terminal);
            }
            ReportReceiveError(Error);
        }
        FinishReceives();
    }

    auto DatagramListener::State::FinishReceives() noexcept
        -> void
    {
        if (!CanFinishReceives())
            return;
        Ready.store(false, std::memory_order_release);
        RetirementPosted = true;
        try
        {
            // 退栈后在同一 strand 释放槽，避免取消回调仍借用槽内状态。
            Net::post(Executor,
                [Owner = shared_from_this()]
                {
                    Owner->ReceiveSlots.reset();
                    Owner->ReceiveLoopCompleted = true;
                    Owner->ApplyStop();
                    Owner->NotifyDrain();
                });
        }
        catch (...)
        {
            // 退休任务无法投递时保留接收槽到 state 析构，并在 strand 发布已完成事实。
            ReportReceiveError(CurrentExceptionError());
            ReceiveLoopCompleted = true;
            ApplyStop();
            NotifyDrain();
        }
    }

    auto IsRecoverableReceiveError(const boost::system::error_code Error) noexcept
        -> bool
    {
        if (Error == Net::error::connection_refused || Error == Net::error::connection_reset ||
            Error == Net::error::message_size || Error == Net::error::no_buffer_space ||
            Error == Net::error::no_memory || Error == Net::error::host_unreachable ||
            Error == Net::error::network_unreachable || Error == Net::error::connection_aborted ||
            Error == Net::error::interrupted || Error == Net::error::try_again ||
            Error == Net::error::would_block)
        {
            return true;
        }
#ifdef _WIN32
        if (Error.category() == boost::system::system_category())
        {
            const int Value = Error.value();
            if (Value == WSAENETRESET || Value == WSAECONNRESET || Value == WSAEMSGSIZE ||
                Value == ERROR_PORT_UNREACHABLE)
            {
                return true;
            }
        }
#endif
        return false;
    }
} // namespace Prism::Boundary
