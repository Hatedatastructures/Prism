/**
 * @file State.cpp
 * @brief 双向中继共享状态方法、缓冲自适应与拒绝排空实现。
 */
#include <Prism/Network/Relay/State.hpp>

#include <Prism/Contracts/Services/Stream.hpp>
#include <Prism/Infra/Executor/Strand.hpp>

#include <boost/asio/this_coro.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <new>
#include <system_error>
#include <utility>
#include <variant>

namespace Prism::Network::Relay::Detail
{
    auto CurrentFailure() noexcept
        -> Fault::Failure
    {
        try
        {
            throw;
        }
        catch (const std::bad_alloc&)
        {
            return {Fault::Code::ResourceUnavailable};
        }
        catch (const boost::system::system_error& Error)
        {
            return Fault::FromNative(static_cast<std::error_code>(Error.code()));
        }
        catch (const std::system_error& Error)
        {
            return Fault::FromNative(Error.code());
        }
        catch (...)
        {
            return {Fault::Code::IoError};
        }
    }

    auto MakeFirstTransferHandler(const std::shared_ptr<Prism::Contract::Services::FirstTransfer>& Observer)
        -> std::function<void(std::size_t)>
    {
        if (Observer)
        {
            return [Observer](const std::size_t Direction) noexcept { Observer->OnFirstTransfer(Direction); };
        }
        return {};
    }

    auto MakeRelayExecutor(const Net::any_io_executor& Executor)
        -> Net::any_io_executor
    {
        return Prism::Executor::MakeStrand(Executor);
    }

    RelayState::RelayState(Request& Value, const bool Raw, Net::any_io_executor Domain)
        : Executor(std::move(Domain)), Idle(Executor), Input(std::move(Value)), RawOutbound(Raw)
    {
    }

    auto RelayState::AdaptBuffer(const std::size_t Direction, const std::size_t Transferred) noexcept
        -> void
    {
        const auto Current = Buffers[Direction].Size();
        // 稳态全速（已达上限且无内存压力）每 64 批采样一次 BytePool::UsedBytes，消除 8 核原子缓存行争用。
        if (Current == Input.BufferSize && !MemoryConstrained && Transferred > Current / 4U &&
            ((++AdaptProbeCounter[Direction] & 63U) != 0U))
            return;
        const auto Minimum = (std::min)(InitialBufferSize, Input.BufferSize);
        const auto Maximum = BufferLimit();
        auto Next = Current;
        if (Current > Maximum)
        {
            Next = Maximum;
            FullReads[Direction] = 0;
            SmallReads[Direction] = 0;
        }
        else if (Transferred == Current && Current < Maximum)
        {
            SmallReads[Direction] = 0;
            if (++FullReads[Direction] < 1U)
                return;
            Next = Current + (std::min)(Current, Maximum - Current);
            FullReads[Direction] = 0;
        }
        else if (Transferred <= Current / 4U && Current > Minimum)
        {
            FullReads[Direction] = 0;
            if (++SmallReads[Direction] >= 8U)
            {
                Next = (std::max)(Minimum, Current / 2U);
                SmallReads[Direction] = 0;
            }
        }
        else
        {
            FullReads[Direction] = 0;
            SmallReads[Direction] = 0;
        }
        if (Next == Current)
            return;
        auto Replacement = Input.Bytes->TryAcquireCompact(Next);
        if (Replacement)
            Buffers[Direction] = std::move(*Replacement);
    }

    auto RelayState::Record(const std::size_t Direction, const Fault::Failure Failure) noexcept
        -> void
    {
        if (Direction < PendingTraffic.size())
        {
            FlushTraffic(Direction);
        }
        if (Failure.Succeeded())
            return;
        if (Output.DirectionFailure[Direction].Succeeded())
        {
            Output.DirectionFailure[Direction] = Failure;
        }
        if (Output.Failure.Succeeded() || Output.Failure.Code == Fault::Code::Canceled)
        {
            Output.Failure = Failure;
        }
    }

    auto RelayState::Close() noexcept
        -> void
    {
        FlushTraffic(0U);
        FlushTraffic(1U);
        if (Closed)
            return;
        Closed = true;
        CloseCarrier(Input.Inbound, 0);
        CloseCarrier(Outbound(), 1);
        try
        {
            (void)Idle.cancel();
        }
        catch (...)
        {
            Record(0, CurrentFailure());
        }
    }

    auto RelayState::FinishPump()
        -> void
    {
        ++Completed;
        if (Completed == 2)
            (void)Idle.cancel();
    }

    auto RelayState::AcceptReadiness(const std::size_t Direction, const Transport::RelayWaitResult& Ready)
        -> bool
    {
        if (Closed)
            return false;
        if (Ready.Failure.Failed())
        {
            Record(Direction, Ready.Failure);
            Close();
            return false;
        }
        if (Ready.Idle)
        {
            Buffers[Direction].Release();
            FullReads[Direction] = 0;
            SmallReads[Direction] = 0;
            TrimOnIdle[Direction] = false;
        }
        return true;
    }

    auto RelayState::TryRead(const std::size_t Direction, std::span<std::byte> Buffer, const bool Cancelled)
        -> std::optional<IoResult>
    {
        if (Cancelled)
            return IoResult{0, {Fault::Code::Canceled}};
        if (!TryImmediateRead[Direction])
            return std::nullopt;
        return Direct[Direction]->TryRead(Buffer);
    }

    auto RelayState::TryWrite(const std::size_t Direction, std::span<const std::byte> Buffer,
        const bool Cancelled)
        -> std::optional<IoResult>
    {
        if (Cancelled)
            return IoResult{0, {Fault::Code::Canceled}};
        return Direct[Direction]->TryWrite(Buffer);
    }

    auto RelayState::TryShutdown(const std::size_t Direction, const bool Cancelled)
        -> std::optional<Prism::IoTransport::ControlResult>
    {
        if (Cancelled)
            return std::unexpected(Fault::Failure{Fault::Code::Canceled});
        if (!Direct[Direction])
            return std::nullopt;
        return Direct[Direction]->ShutdownSend();
    }

    auto RelayState::ReadIdleAfter(const std::size_t Direction) const noexcept
        -> std::chrono::milliseconds
    {
        if (Buffers[Direction].Size() == 0)
        {
            return std::chrono::milliseconds{0};
        }
        return std::chrono::duration_cast<std::chrono::milliseconds>(BufferIdleTime);
    }

    auto RelayState::PrepareReadBuffer(const std::size_t Direction)
        -> bool
    {
        if (Buffers[Direction].Size() != 0)
            return true;
        auto InitialSize = InitialBufferSize;
        if (Direct[Direction])
        {
            InitialSize = DirectInitialBufferSize;
        }
        const auto Size = (std::min)(InitialSize, Input.BufferSize);
        auto Storage = Input.Bytes->TryAcquireCompact(Size);
        if (!Storage)
        {
            Record(Direction, Storage.error());
            Close();
            return false;
        }
        Buffers[Direction] = std::move(*Storage);
        return true;
    }

    auto RelayState::ContinueAfterRead(const std::size_t Direction, const IoResult Part)
        -> bool
    {
        if (Part.Failure.Succeeded() && Part.Bytes != 0)
            return true;
        auto Failure = Part.Failure;
        if (Failure.Succeeded())
            Failure = {Fault::Code::WouldBlock};
        Record(Direction, Failure);
        Close();
        return false;
    }

    auto RelayState::AcceptRead(const std::size_t Direction, const IoResult Part, const std::size_t Capacity)
        -> bool
    {
        if (Part.Bytes <= Capacity)
            return true;
        Record(Direction, {Fault::Code::InvalidArgument});
        Close();
        return false;
    }

    auto RelayState::NeedsTick() const noexcept
        -> bool
    {
        return Input.IdleTimeout.count() > 0 || Input.Observation.Sink;
    }

    auto RelayState::NextTick() const noexcept
        -> std::chrono::steady_clock::time_point
    {
        const auto Timeout = LastActivity + Input.IdleTimeout;
        if (!Input.Observation.Sink)
        {
            return Timeout;
        }
        const auto Progress = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
        if (Input.IdleTimeout.count() <= 0)
        {
            return Progress;
        }
        return (std::min)(Timeout, Progress);
    }

    auto RelayState::Touch() noexcept
        -> void
    {
        if (Input.IdleTimeout.count() > 0)
        {
            ActivitySeen = true;
        }
    }

    auto RelayState::InitIdleClock() noexcept
        -> void
    {
        if (Input.IdleTimeout.count() > 0)
        {
            LastActivity = std::chrono::steady_clock::now();
            ActivitySeen = false;
        }
    }

    auto RelayState::Outbound() const
        -> const SharedIoTransport&
    {
        return std::get<SharedIoTransport>(Input.Outbound);
    }

    auto RelayState::Source(const std::size_t Direction) const
        -> const SharedIoTransport&
    {
        if (Direction == 0)
        {
            return Input.Inbound;
        }
        return Outbound();
    }

    auto RelayState::Destination(const std::size_t Direction) const
        -> const SharedIoTransport&
    {
        if (Direction == 0)
        {
            return Outbound();
        }
        return Input.Inbound;
    }

    auto RelayState::ReportFirstTransfer(const std::size_t Direction) noexcept
        -> void
    {
        if (Direction >= FirstTransferReported.size() || FirstTransferReported[Direction] ||
            !Input.FirstTransfer)
        {
            return;
        }
        FirstTransferReported[Direction] = true;
        Input.FirstTransfer->OnFirstTransfer(Direction);
    }

    auto RelayState::FlushTraffic(const std::size_t Direction) noexcept
        -> void
    {
        const auto Bytes = std::exchange(PendingTraffic[Direction], 0U);
        if (Bytes == 0U || !Input.Observation.Sink)
        {
            return;
        }
        auto Flow = Foundation::TrafficObservation::Direction::Download;
        if (Direction == 0)
        {
            Flow = Foundation::TrafficObservation::Direction::Upload;
        }
        Input.Observation.Transfer(static_cast<std::size_t>(Bytes), Flow);
    }

    auto RelayState::CommitWrite(const std::size_t Direction, const std::size_t Remaining,
        const IoResult Part)
        -> bool
    {
        if (Part.Bytes > Remaining)
        {
            Record(Direction, {Fault::Code::InvalidArgument});
            Close();
            return false;
        }
        Output.Total[Direction] += Part.Bytes;
        if (Part.Bytes != 0U)
        {
            ReportFirstTransfer(Direction);
            if (Input.Observation.Sink)
            {
                PendingTraffic[Direction] += Part.Bytes;
                if (PendingTraffic[Direction] >= TrafficBatchSize)
                {
                    FlushTraffic(Direction);
                }
            }
        }
        if (Part.Failure.Failed() || Part.Bytes == 0)
        {
            auto Failure = Part.Failure;
            if (Failure.Succeeded())
                Failure = {Fault::Code::WouldBlock};
            Record(Direction, Failure);
            Close();
            return false;
        }
        Touch();
        return true;
    }

    auto RelayState::BufferLimit() noexcept
        -> std::size_t
    {
        const auto Limit = Input.Bytes->LimitBytes();
        const auto HighWater = (std::max)(PressureHighWater, (Limit / 4U) * 3U);
        const auto LowWater = (std::max)(PressureLowWater, Limit / 2U);
        const auto Used = Input.Bytes->UsedBytes();
        if (Used >= HighWater)
            MemoryConstrained = true;
        else if (Used <= LowWater)
            MemoryConstrained = false;
        if (MemoryConstrained)
        {
            return (std::min)(Input.BufferSize, PressureBufferSize);
        }
        return Input.BufferSize;
    }

    auto RelayState::CloseCarrier(const SharedIoTransport& Carrier, const std::size_t Direction) noexcept
        -> void
    {
        try
        {
            const auto Cancel = Carrier->Cancel();
            if (!Cancel)
                Record(Direction, Cancel.error());
        }
        catch (...)
        {
            Record(Direction, CurrentFailure());
        }
        try
        {
            const auto Close = Carrier->Close();
            if (!Close)
                Record(Direction, Close.error());
        }
        catch (...)
        {
            Record(Direction, CurrentFailure());
        }
    }

    auto Reject(Request Input, const Fault::Failure Failure)
        -> Net::awaitable<Result>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        Result Output{.Failure = Failure};
        SharedIoTransport Outbound;
        if (auto* Carrier = std::get_if<SharedIoTransport>(&Input.Outbound))
            Outbound = std::move(*Carrier);
        else
        {
            boost::system::error_code Error;
            std::get<Net::ip::tcp::socket>(Input.Outbound).close(Error);
            if (Error)
                Output.DirectionFailure[1] = Fault::FromNative(static_cast<std::error_code>(Error));
        }
        std::array<SharedIoTransport, 2> Carriers{std::move(Input.Inbound), std::move(Outbound)};
        for (std::size_t Direction = 0; Direction < Carriers.size(); ++Direction)
        {
            const auto& Carrier = Carriers[Direction];
            if (!Carrier)
                continue;
            const auto Close = Carrier->Close();
            if (!Close)
            {
                Output.RetirementPending = true;
                Output.DirectionFailure[Direction] = Close.error();
                if (Output.Failure.Succeeded())
                    Output.Failure = Close.error();
                continue;
            }
            auto Activity = Carrier->Activity();
            if (!Activity)
            {
                Output.RetirementPending = true;
                Output.DirectionFailure[Direction] = {Fault::Code::Blocked};
                if (Output.Failure.Succeeded())
                    Output.Failure = {Fault::Code::Blocked};
                continue;
            }
            const auto DrainResult = co_await Activity->Drain();
            if (!DrainResult)
            {
                Output.DirectionFailure[Direction] = DrainResult.error();
                if (Output.Failure.Succeeded())
                    Output.Failure = DrainResult.error();
            }
            if (!Activity->IsRetired())
                Output.RetirementPending = true;
        }
        co_return Output;
    }
} // namespace Prism::Network::Relay::Detail
