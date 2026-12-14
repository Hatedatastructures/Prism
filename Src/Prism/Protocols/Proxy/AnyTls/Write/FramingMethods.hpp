/** @file FramingMethods.hpp @brief AnyTLS 帧写入器的内联函数定义。 */
#pragma once
#include <Prism/Protocols/Proxy/AnyTls/Write/Framing.hpp>

namespace Prism::Anytls::Detail
{
    inline auto AppendFrameToBatch(std::vector<std::byte>& Batch, const FrameView Value)
        -> std::size_t
    {
        const auto PayloadBytes = Value.Payload.size();
        const std::array<std::byte, 7> Header{
            static_cast<std::byte>(Value.Kind),
            static_cast<std::byte>((Value.StreamId >> 24U) & 0xFFU),
            static_cast<std::byte>((Value.StreamId >> 16U) & 0xFFU),
            static_cast<std::byte>((Value.StreamId >> 8U) & 0xFFU),
            static_cast<std::byte>(Value.StreamId & 0xFFU),
            static_cast<std::byte>((PayloadBytes >> 8U) & 0xFFU),
            static_cast<std::byte>(PayloadBytes & 0xFFU),
        };
        const auto FrameSize = Header.size() + PayloadBytes;
        Batch.reserve(Batch.size() + FrameSize);
        Batch.insert(Batch.end(), Header.begin(), Header.end());
        if (PayloadBytes != 0U)
        {
            Batch.insert(Batch.end(), Value.Payload.begin(), Value.Payload.end());
        }
        return FrameSize;
    }

    inline auto FrameWrite::Send(Frame Value)
        -> Net::awaitable<WriteResult>
    {
        if (Value.Payload.size() > 65535U)
            co_return WriteResult{.Failure = {Prism::Fault::Code::InvalidArgument}};
        const auto PayloadBytes = Value.Payload.size();
        co_await Net::dispatch(Tasks_->Executor(), Net::use_awaitable);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        const auto Space = co_await AwaitCapacity(PayloadBytes + 7U);
        if (Space.Failed())
            co_return WriteResult{.Failure = Space};
        bool Reserved = true;
        try
        {
            {
                const auto FrameSize = AppendFrameToBatch(Batch_,
                    FrameView{Value.Kind, Value.StreamId, std::span<const std::byte>(Value.Payload)});
                Reserved = false;
                AcceptedBytes_ += FrameSize;
            }
            const auto Failure = co_await AwaitDelivery(AcceptedBytes_);
            if (Failure.Failed())
                co_return WriteResult{.Failure = Failure};
            co_return WriteResult{.PayloadBytes = PayloadBytes};
        }
        catch (...)
        {
            if (Reserved)
                ReleaseBudget(PayloadBytes + 7U);
            const auto Failure = WriterFailureFromException(std::current_exception());
            RecordFailure(Failure);
            (void)Close();
            co_return WriteResult{.Failure = Failure};
        }
    }

    inline auto FrameWrite::QueueWindow(FrameView Value, bool FlushNow, std::shared_ptr<const bool> FinSent)
        -> Net::awaitable<WriteResult>
    {
        co_await Net::dispatch(Tasks_->Executor(), Net::use_awaitable);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        const auto PayloadBytes = Value.Payload.size();
        if (PayloadBytes > 65535U)
            co_return WriteResult{.Failure = {Prism::Fault::Code::InvalidArgument}};
        const auto Space = co_await AwaitCapacity(PayloadBytes + 7U);
        if (Space.Failed())
            co_return WriteResult{.Failure = Space};
        // 容量等待可能让同一流先提交 FIN；检查与插入在同一串行域完成。
        if (FinSent && *FinSent)
        {
            ReleaseBudget(PayloadBytes + 7U);
            NotifyWaiters();
            co_return WriteResult{.Failure = {Prism::Fault::Code::Canceled}};
        }
        bool Reserved = true;
        try
        {
            const auto FrameSize = AppendFrameToBatch(Batch_, Value);
            Reserved = false;
            AcceptedBytes_ += FrameSize;
            if (FlushNow || Batch_.size() >= BatchThreshold)
            {
                const auto Failure = StartFlush();
                if (Failure.Failed())
                    co_return WriteResult{.Failure = Failure};
            }
            co_return WriteResult{.PayloadBytes = PayloadBytes};
        }
        catch (...)
        {
            if (Reserved)
                ReleaseBudget(PayloadBytes + 7U);
            const auto Failure = WriterFailureFromException(std::current_exception());
            RecordFailure(Failure);
            (void)Close();
            co_return WriteResult{.Failure = Failure};
        }
    }

    inline auto FrameWrite::SendEncoded(std::vector<std::byte> Wire, std::size_t PayloadBytes,
        std::shared_ptr<EncodedReservation> Reservation)
        -> Net::awaitable<WriteResult>
    {
        co_await Net::dispatch(Tasks_->Executor(), Net::use_awaitable);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (PayloadBytes > 65535U)
            co_return WriteResult{.Failure = {Prism::Fault::Code::InvalidArgument}};
        if (FirstFailure_.Failed())
            co_return WriteResult{.Failure = FirstFailure_};
        if (Closed_)
            co_return WriteResult{.Failure = {Prism::Fault::Code::Canceled}};
        try
        {
            Batch_.insert(Batch_.end(), Wire.begin(), Wire.end());
            AcceptedBytes_ += Wire.size();
            Reservation->Transfer();
            std::vector<std::byte>{}.swap(Wire);
            const auto Failure = co_await AwaitDelivery(AcceptedBytes_);
            if (Failure.Failed())
                co_return WriteResult{.Failure = Failure};
            co_return WriteResult{.PayloadBytes = PayloadBytes};
        }
        catch (...)
        {
            const auto Failure = WriterFailureFromException(std::current_exception());
            RecordFailure(Failure);
            (void)Close();
            co_return WriteResult{.Failure = Failure};
        }
    }

    inline auto FrameWrite::AwaitCapacity(std::size_t Bytes)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        if (Bytes > BatchWindowLimit)
            co_return Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable};
        while (true)
        {
            if (FirstFailure_.Failed())
                co_return FirstFailure_;
            if (Closed_)
                co_return Prism::Fault::Failure{Prism::Fault::Code::Canceled};
            if (TryReserve(Bytes))
                co_return Prism::Fault::Failure{};
            const auto Started = StartFlush();
            if (Started.Failed())
                co_return Started;
            try
            {
                auto Signal = std::make_shared<WaitSignal>(Tasks_->Executor(), 1);
                CapacityWaiters_.push_back(Signal);
                boost::system::error_code Error;
                const auto Failure =
                    co_await Signal->async_receive(Net::redirect_error(Net::use_awaitable, Error));
                if (Error)
                    co_return Prism::Fault::FromNative(static_cast<std::error_code>(Error));
                if (Failure.Failed())
                    co_return Failure;
            }
            catch (...)
            {
                const auto Failure = WriterFailureFromException(std::current_exception());
                RecordFailure(Failure);
                (void)Close();
                co_return Failure;
            }
        }
    }

    inline auto FrameWrite::AwaitDelivery(std::uint64_t Target)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        if (FirstFailure_.Failed())
            co_return FirstFailure_;
        if (Closed_)
            co_return Prism::Fault::Failure{Prism::Fault::Code::Canceled};
        if (Target <= WrittenBytes_)
            co_return Prism::Fault::Failure{};
        try
        {
            auto Signal = std::make_shared<WaitSignal>(Tasks_->Executor(), 1);
            DeliveryWaiters_.push_back({Target, Signal});
            const auto Started = StartFlush();
            if (Started.Failed())
                co_return Started;
            boost::system::error_code Error;
            const auto Failure =
                co_await Signal->async_receive(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                co_return Prism::Fault::FromNative(static_cast<std::error_code>(Error));
            co_return Failure;
        }
        catch (...)
        {
            const auto Failure = WriterFailureFromException(std::current_exception());
            RecordFailure(Failure);
            (void)Close();
            co_return Failure;
        }
    }

    inline auto FrameWrite::FlushBatch(std::shared_ptr<FrameWrite> Owner)
        -> Net::awaitable<void>
    {
        Prism::Fault::Failure Failure;
        try
        {
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            while (!Owner->Closed_ && !Owner->Batch_.empty())
            {
                Owner->Inflight_.clear();
                Owner->Inflight_.swap(Owner->Batch_);
                std::size_t Offset = 0;
                while (Offset < Owner->Inflight_.size())
                {
                    const auto Chunk = std::span<const std::byte>(Owner->Inflight_).subspan(Offset);
                    const auto Written = co_await WriteWire(Owner, Chunk);
                    if (Written.Bytes > Chunk.size())
                    {
                        Failure = WriterFailureOr(Written.Failure, Prism::Fault::Code::IoError);
                        break;
                    }
                    Offset += Written.Bytes;
                    Owner->WrittenBytes_ += Written.Bytes;
                    if (Written.Bytes != 0U)
                        Owner->NotifyWaiters();
                    if (Written.Failure.Failed())
                    {
                        Failure = Written.Failure;
                        break;
                    }
                    if (Written.Bytes == 0U)
                    {
                        Failure = {Prism::Fault::Code::IoError};
                        break;
                    }
                }
                if (Failure.Failed())
                    break;
                const auto Completed = Owner->Inflight_.size();
                Owner->Inflight_.clear();
                Owner->ReleaseBudget(Completed);
                Owner->NotifyWaiters();
            }
        }
        catch (...)
        {
            Failure = WriterFailureFromException(std::current_exception());
        }
        Owner->Flushing_ = false;
        const auto Remaining = Owner->Inflight_.size();
        Owner->Inflight_.clear();
        Owner->ReleaseBudget(Remaining);
        if (Failure.Failed())
        {
            Owner->RecordFailure(Failure);
            (void)Owner->Close();
        }
        Owner->NotifyWaiters();
    }
} // namespace Prism::Anytls::Detail
