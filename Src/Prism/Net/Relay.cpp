/** @file Relay.cpp @brief 有界双向中继状态、泵循环与运行入口。 */
#include <Prism/Contract/Services/FirstTransferObserver.hpp>
#include <Prism/Net/Relay/Relay.hpp>
#include <Prism/Net/Services/StreamRelay.hpp>
#include <Prism/Transport/ConnectionLifetime.hpp>
#include <Prism/Transport/IByteStream.hpp>
#include <Prism/Transport/RelayLane.hpp>
#include <Prism/Transport/RelaySession.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <new>
#include <span>
#include <system_error>
#include <utility>

namespace Prism::Network::Relay
{
    namespace
    {
        [[nodiscard]] auto CurrentFailure() noexcept -> Fault::Failure;

        [[nodiscard]] auto MakeRelayExecutor(const Net::any_io_executor& Executor) -> Net::any_io_executor
        {
            if (Executor.target<Net::strand<Net::any_io_executor>>())
                return Executor;
            return Net::make_strand(Executor);
        }

        class RelayState final
        {
        public:
            static constexpr std::size_t InitialBufferSize{4U * 1024U};
            static constexpr std::size_t DirectInitialBufferSize{16U * 1024U};
            static constexpr std::size_t PressureBufferSize{16U * 1024U};
            static constexpr std::size_t PressureHighWater{20U * 1024U * 1024U};
            static constexpr std::size_t PressureLowWater{16U * 1024U * 1024U};
            static constexpr std::size_t ImmediateBatchSize{16U};
            static constexpr auto BufferIdleTime{std::chrono::seconds(2)};

            explicit RelayState(Request Value)
                : Input(std::move(Value)), Executor(MakeRelayExecutor(Input.Inbound->Executor())),
                  Idle(Executor)
            {
            }

            auto AdaptBuffer(const std::size_t Direction, const std::size_t Transferred) noexcept -> void
            {
                const auto Current = Buffers[Direction].Size();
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
                    if (++FullReads[Direction] < 2U)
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

            auto Record(const std::size_t Direction, Fault::Failure Failure) noexcept -> void
            {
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

            auto Close() noexcept -> void
            {
                if (Closed)
                    return;
                Closed = true;
                CloseCarrier(Input.Inbound, 0);
                CloseCarrier(Input.Outbound, 1);
                try
                {
                    (void)Idle.cancel();
                }
                catch (...)
                {
                    Record(0, CurrentFailure());
                }
            }

            auto FinishPump() -> void
            {
                ++Completed;
                if (Completed == 2)
                    (void)Idle.cancel();
            }

            [[nodiscard]] auto AcceptReadiness(const std::size_t Direction,
                const Transport::RelayWaitResult& Ready) -> bool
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

            [[nodiscard]] auto TryRead(const std::size_t Direction, std::span<std::byte> Buffer,
                const bool Cancelled) -> std::optional<IoResult>
            {
                if (Cancelled)
                    return IoResult{0, {Fault::Code::Canceled}};
                if (!TryImmediateRead[Direction])
                    return std::nullopt;
                return Direct[Direction]->TryRead(Buffer);
            }

            [[nodiscard]] auto TryWrite(const std::size_t Direction, std::span<const std::byte> Buffer,
                const bool Cancelled) -> std::optional<IoResult>
            {
                if (Cancelled)
                    return IoResult{0, {Fault::Code::Canceled}};
                return Direct[Direction]->TryWrite(Buffer);
            }

            [[nodiscard]] auto TryShutdown(const std::size_t Direction, const bool Cancelled)
                -> std::optional<Prism::Transmission::ControlResult>
            {
                if (Cancelled)
                    return std::unexpected(Fault::Failure{Fault::Code::Canceled});
                if (!Direct[Direction])
                    return std::nullopt;
                return Direct[Direction]->ShutdownSend();
            }

            [[nodiscard]] auto AcceptRead(const std::size_t Direction, const IoResult Part,
                const std::size_t Capacity) -> bool
            {
                if (Part.Bytes <= Capacity)
                    return true;
                Record(Direction, {Fault::Code::InvalidArgument});
                Close();
                return false;
            }

            auto Touch() -> void
            {
                if (Input.IdleTimeout.count() > 0)
                {
                    LastActivity = std::chrono::steady_clock::now();
                }
            }

            /** @brief 借用状态自有传输；调用者须保持 RelayState owner 存活。 */
            [[nodiscard]] auto Source(const std::size_t Direction) const -> const SharedTransmission&
            {
                return Direction == 0 ? Input.Inbound : Input.Outbound;
            }

            [[nodiscard]] auto Destination(const std::size_t Direction) const -> const SharedTransmission&
            {
                return Direction == 0 ? Input.Outbound : Input.Inbound;
            }

            auto ReportFirstTransfer(const std::size_t Direction) noexcept -> void
            {
                if (Direction >= FirstTransferReported.size() || FirstTransferReported[Direction] ||
                    !Input.FirstTransfer)
                {
                    return;
                }
                FirstTransferReported[Direction] = true;
                Input.FirstTransfer->OnFirstTransfer(Direction);
            }

            [[nodiscard]] auto CommitWrite(const std::size_t Direction, const std::size_t Remaining,
                const IoResult Part) -> bool
            {
                if (Part.Bytes > Remaining)
                {
                    Record(Direction, {Fault::Code::InvalidArgument});
                    Close();
                    return false;
                }
                Output.Total[Direction] += Part.Bytes;
                if (Part.Bytes != 0U)
                    ReportFirstTransfer(Direction);
                if (Input.Observation.Sink)
                {
                    const auto Flow = Direction == 0 ? Foundation::TrafficObservation::Direction::Upload
                                                     : Foundation::TrafficObservation::Direction::Download;
                    Input.Observation.Transfer(Part.Bytes, Flow);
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

            Request Input;
            std::array<Memory::OwnedBytes, 2> Buffers;
            std::array<std::unique_ptr<Transport::RelaySession>, 2> Direct;
            std::array<std::unique_ptr<Transport::IByteStream>, 2> Fast;
            std::array<std::shared_ptr<Transport::RelaySessionRetirement>, 2> Retirement;
            std::array<std::size_t, 2> FullReads{};
            std::array<std::size_t, 2> SmallReads{};
            std::array<bool, 2> TryImmediateRead{};
            std::array<bool, 2> TrimOnIdle{};
            // 同一个 strand 只做一次类型擦除，双向泵与定时器共享该执行器。
            const Net::any_io_executor Executor;
            Net::steady_timer Idle;
            std::chrono::steady_clock::time_point LastActivity{};
            Result Output;
            std::size_t Completed{0};
            bool Closed{false};
            bool MemoryConstrained{false};
            std::array<bool, 2> FirstTransferReported{};

        private:
            /** @brief 按共享池的预约块观察值限制缓冲，并用滞回避免边界抖动。 */
            [[nodiscard]] auto BufferLimit() noexcept -> std::size_t
            {
                const auto Used = Input.Bytes->UsedBytes();
                if (Used >= PressureHighWater)
                    MemoryConstrained = true;
                else if (Used <= PressureLowWater)
                    MemoryConstrained = false;
                return MemoryConstrained ? (std::min)(Input.BufferSize, PressureBufferSize)
                                         : Input.BufferSize;
            }

            auto CloseCarrier(const SharedTransmission& Carrier, const std::size_t Direction) noexcept -> void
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
        };

        [[nodiscard]] auto ShutdownDestination(const std::shared_ptr<RelayState> Owner,
            const std::size_t Direction) -> Net::awaitable<Prism::Transmission::ControlResult>
        {
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            const auto DestinationIndex = 1U - Direction;
            const auto Immediate = Owner->TryShutdown(DestinationIndex, !!Cancellation.cancelled());
            if (Immediate)
                co_return *Immediate;
            if (Owner->Fast[DestinationIndex])
                co_return co_await Owner->Fast[DestinationIndex]->ShutdownWrite();
            co_return co_await Owner->Destination(Direction)->WriteShutdown();
        }

        [[nodiscard]] auto Pump(const std::shared_ptr<RelayState> Owner, const std::size_t Direction)
            -> Net::awaitable<void>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            std::size_t ImmediateOperations = 0;
            while (!Owner->Closed)
            {
                bool Suspended = false;
                if (Owner->Direct[Direction] &&
                    (Owner->Buffers[Direction].Size() == 0 || Owner->TrimOnIdle[Direction]))
                {
                    const auto IdleAfter = Owner->Buffers[Direction].Size() == 0
                        ? std::chrono::milliseconds{0}
                        : std::chrono::duration_cast<std::chrono::milliseconds>(RelayState::BufferIdleTime);
                    const auto Ready = co_await Owner->Direct[Direction]->WaitReadable(IdleAfter);
                    Suspended = true;
                    if (!Owner->AcceptReadiness(Direction, Ready))
                        break;
                    if (Ready.Idle)
                        continue;
                    Owner->TryImmediateRead[Direction] = true;
                }
                if (Owner->Buffers[Direction].Size() == 0)
                {
                    const auto Size =
                        (std::min)(Owner->Direct[Direction] ? RelayState::DirectInitialBufferSize
                                                            : RelayState::InitialBufferSize,
                            Owner->Input.BufferSize);
                    auto Storage = Owner->Input.Bytes->TryAcquireCompact(Size);
                    if (!Storage)
                    {
                        Owner->Record(Direction, Storage.error());
                        Owner->Close();
                        break;
                    }
                    Owner->Buffers[Direction] = std::move(*Storage);
                }
                const auto Buffer = Owner->Buffers[Direction].WritableBytes();
                IoResult Part;
                if (Owner->Fast[Direction])
                {
                    Part = co_await Owner->Fast[Direction]->ReadSome(Buffer);
                }
                else if (Owner->Direct[Direction])
                {
                    const auto Cancellation = co_await Net::this_coro::cancellation_state;
                    const auto Immediate = Owner->TryRead(Direction, Buffer, !!Cancellation.cancelled());
                    if (Immediate)
                        Part = *Immediate;
                    else
                    {
                        Part = co_await Owner->Direct[Direction]->Read(Buffer);
                        Suspended = true;
                    }
                }
                else
                {
                    Part = co_await Owner->Source(Direction)->ReadSome(Buffer);
                }
                if (!Owner->AcceptRead(Direction, Part, Buffer.size()))
                    break;
                Owner->TryImmediateRead[Direction] = Part.Bytes != 0;
                std::size_t Written = 0;
                while (Written < Part.Bytes)
                {
                    const auto Window = Buffer.subspan(Written, Part.Bytes - Written);
                    const auto Destination = 1U - Direction;
                    IoResult Sent;
                    bool ImmediateWrite = false;
                    if (Owner->Direct[Destination])
                    {
                        const auto Cancellation = co_await Net::this_coro::cancellation_state;
                        const auto Immediate =
                            Owner->TryWrite(Destination, Window, !!Cancellation.cancelled());
                        ImmediateWrite = Immediate.has_value();
                        if (Immediate)
                            Sent = *Immediate;
                        else
                        {
                            boost::system::error_code Error;
                            Sent.Bytes = co_await Owner->Direct[Destination]->Write(Window, Error);
                            Suspended = true;
                            if (Error)
                                Sent.Failure = Fault::FromNative(static_cast<std::error_code>(Error));
                        }
                    }
                    else if (Owner->Fast[Destination])
                    {
                        Sent = co_await Owner->Fast[Destination]->WriteSome(Window);
                    }
                    else
                    {
                        Sent = co_await Owner->Destination(Direction)->WriteSome(Window);
                    }
                    if (!Owner->CommitWrite(Direction, Part.Bytes - Written, Sent))
                        break;
                    Written += Sent.Bytes;
                    if (ImmediateWrite)
                        ++ImmediateOperations;
                    if (ImmediateOperations >= RelayState::ImmediateBatchSize)
                    {
                        ImmediateOperations = 0;
                        co_await Net::post(Owner->Executor, Net::use_awaitable);
                        Suspended = true;
                    }
                }
                if (Written < Part.Bytes)
                    break;
                if (Part.Failure.Code == Fault::Code::Eof)
                {
                    const auto Shutdown = co_await ShutdownDestination(Owner, Direction);
                    if (!Shutdown)
                    {
                        Owner->Record(Direction, Shutdown.error());
                        Owner->Close();
                    }
                    break;
                }
                if (Part.Failure.Failed() || Part.Bytes == 0)
                {
                    auto Failure = Part.Failure;
                    if (Failure.Succeeded())
                        Failure = {Fault::Code::WouldBlock};
                    Owner->Record(Direction, Failure);
                    Owner->Close();
                    break;
                }
                Owner->TrimOnIdle[Direction] = Part.Bytes <= Buffer.size() / 4U && Owner->Direct[Direction] &&
                    !Owner->Direct[Direction]->HasBufferedInput();
                Owner->AdaptBuffer(Direction, Part.Bytes);
                if (Suspended)
                    ImmediateOperations = 0;
                else if (++ImmediateOperations == RelayState::ImmediateBatchSize)
                {
                    ImmediateOperations = 0;
                    co_await Net::post(Owner->Executor, Net::use_awaitable);
                }
            }
            Owner->Buffers[Direction].Release();
            Owner->FinishPump();
        }

        [[nodiscard]] auto WaitIdle(const std::shared_ptr<RelayState> Owner) -> Net::awaitable<void>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            while (!Owner->Closed && Owner->Completed != 2)
            {
                Owner->Idle.expires_at(Owner->LastActivity + Owner->Input.IdleTimeout);
                boost::system::error_code Error;
                co_await Owner->Idle.async_wait(Net::redirect_error(Net::use_awaitable, Error));
                if (Error == Net::error::operation_aborted)
                {
                    const auto Cancellation = co_await Net::this_coro::cancellation_state;
                    if (Cancellation.cancelled() != Net::cancellation_type::none)
                    {
                        Owner->Close();
                    }
                    continue;
                }
                if (Error)
                {
                    Owner->Record(0, Fault::FromNative(static_cast<std::error_code>(Error)));
                }
                else if (std::chrono::steady_clock::now() < Owner->LastActivity + Owner->Input.IdleTimeout)
                {
                    continue;
                }
                else
                {
                    Owner->Record(0, {Fault::Code::Timeout});
                }
                Owner->Close();
            }
        }

        [[nodiscard]] auto Reject(Request Input, Fault::Failure Failure) -> Net::awaitable<Result>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            Result Output{.Failure = Failure};
            std::array<SharedTransmission, 2> Carriers{std::move(Input.Inbound), std::move(Input.Outbound)};
            for (std::size_t Direction = 0; Direction < Carriers.size(); ++Direction)
            {
                const auto& Carrier = Carriers[Direction];
                if (!Carrier)
                    continue;
                const auto Close = Carrier->Close();
                if (!Close)
                {
                    Output.DirectionFailure[Direction] = Close.error();
                    Output.Failure = Close.error();
                    continue;
                }
                auto Activity = Carrier->Activity();
                if (!Activity)
                {
                    Output.DirectionFailure[Direction] = {Fault::Code::Blocked};
                    Output.Failure = {Fault::Code::Blocked};
                    continue;
                }
                const auto DrainResult = co_await Activity->Drain();
                if (!DrainResult)
                {
                    Output.DirectionFailure[Direction] = DrainResult.error();
                    Output.Failure = DrainResult.error();
                }
            }
            co_return Output;
        }

        [[nodiscard]] auto CurrentFailure() noexcept -> Fault::Failure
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

        [[nodiscard]] auto FinishByteRelay(const std::shared_ptr<RelayState> Owner) -> Net::awaitable<void>
        {
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            std::array<bool, 2> Pending{};
            for (std::size_t Direction = 0; Direction < Owner->Direct.size(); ++Direction)
            {
                auto& Session = Owner->Direct[Direction];
                auto& Retirement = Owner->Retirement[Direction];
                try
                {
                    if (Retirement)
                    {
                        const auto Finished = co_await Retirement->Retire();
                        if (Finished.Failure.Failed())
                            Owner->Record(Direction, Finished.Failure);
                        Pending[Direction] = !Finished.Retired;
                        if (Pending[Direction])
                        {
                            if (Finished.Failure.Succeeded())
                                Owner->Record(Direction, {Fault::Code::Blocked});
                            Retirement->RequestRetirement();
                        }
                    }
                    else if (Session)
                    {
                        const auto Finished = Session->Finish();
                        if (!Finished)
                            Owner->Record(Direction, Finished.error());
                        Pending[Direction] = Session->HasPendingRetirement();
                    }
                }
                catch (...)
                {
                    Owner->Record(Direction, CurrentFailure());
                    Pending[Direction] = true;
                    if (Retirement)
                        Retirement->RequestRetirement();
                }
            }
            for (std::size_t Direction = 0; Direction < Owner->Direct.size(); ++Direction)
            {
                if (Pending[Direction])
                    continue;
                try
                {
                    const auto Activity = Owner->Source(Direction)->Activity();
                    if (!Activity)
                    {
                        Owner->Record(Direction, {Fault::Code::Blocked});
                        continue;
                    }
                    const auto Drained = co_await Activity->Drain();
                    if (!Drained)
                        Owner->Record(Direction, Drained.error());
                }
                catch (...)
                {
                    Owner->Record(Direction, CurrentFailure());
                }
            }
        }

        [[nodiscard]] auto RunByteRelay(const std::shared_ptr<RelayState> Owner) -> Net::awaitable<bool>
        {
            if (!Owner->Input.RelayBuffers || Owner->Input.BufferSize > Transport::BufferPool::BlockSize)
            {
                co_return false;
            }
            // 混合链保留可直接驱动的预约，由下方双泵处理。
            if (!Owner->Direct[0] || !Owner->Direct[1])
                co_return false;
            std::shared_ptr<Transport::ConnectionLifetime> Lifetime;
            std::optional<Transport::ConnectionLifetime::Directions> Directions;
            std::array<std::unique_ptr<Transport::IByteStream>, 2> Streams;
            std::array<bool, 2> Transferred{};
            const auto BeforeCandidate = Owner->Output;
            try
            {
                Lifetime = std::make_shared<Transport::ConnectionLifetime>(Owner->Input.Inbound->Executor());
                Directions = Lifetime->AcquireDirections();
                bool Prepared = Directions.has_value();
                if (!Prepared)
                    Owner->Record(0, {Fault::Code::Canceled});
                for (std::size_t Direction = 0; Direction < Owner->Direct.size(); ++Direction)
                {
                    if (!Prepared)
                        break;
                    if (!Owner->Direct[Direction])
                        continue;
                    auto Retirement = Transport::RelaySessionRetirement::Create(Owner->Direct[Direction]);
                    if (Retirement)
                    {
                        Owner->Retirement[Direction] = std::move(*Retirement);
                    }
                    else
                    {
                        Owner->Record(Direction, Retirement.error());
                        Prepared = false;
                        break;
                    }
                }
                if (Prepared)
                {
                    for (std::size_t Direction = 0; Direction < Owner->Retirement.size(); ++Direction)
                    {
                        if (!Owner->Retirement[Direction])
                            continue;
                        const auto Result = Owner->Retirement[Direction]->Session()->PrepareStream(Lifetime);
                        if (Result)
                            continue;
                        Owner->Record(Direction, Result.error());
                        Prepared = false;
                        break;
                    }
                }
                if (Prepared)
                {
                    for (std::size_t Direction = 0; Direction < Owner->Direct.size(); ++Direction)
                    {
                        if (!Owner->Retirement[Direction])
                            continue;
                        auto Result = Owner->Retirement[Direction]->Session()->CommitStream();
                        if (!Result)
                        {
                            Owner->Record(Direction, Result.error());
                            Prepared = false;
                            break;
                        }
                        Streams[Direction] = std::move(*Result);
                        Transferred[Direction] = true;
                    }
                }
                if (Prepared && Streams[0] && Streams[1])
                {
                    const auto Output = co_await Transport::RelayLane::Run(Transport::RelayLaneInput{
                        .First = std::move(Streams[0]),
                        .Second = std::move(Streams[1]),
                        .Buffers = Owner->Input.RelayBuffers.get(),
                        .Lifetime = Lifetime,
                        .Directions = std::move(Directions),
                        .BufferSize = Owner->Input.BufferSize,
                        .Observation = Owner->Input.Observation,
                        .FirstTransfer = Owner->Input.FirstTransfer
                            ? [Observer = Owner->Input.FirstTransfer](const std::size_t Direction) noexcept
                            { Observer->OnFirstTransfer(Direction); }
                            : std::function<void(std::size_t)>{},
                        .IdleTimeout = Owner->Input.IdleTimeout});
                    Owner->Output = Result{Output.Failure, Output.Total, Output.DirectionFailure};
                }
            }
            catch (...)
            {
                Owner->Record(0, CurrentFailure());
            }

            const auto TransferCount =
                static_cast<std::size_t>(Transferred[0]) + static_cast<std::size_t>(Transferred[1]);
            if (TransferCount == 0U)
            {
                // 迁移在提交前失败时，原 socket 和预读仍由 RelaySession 保持；
                // 释放预约后交回旧 Pump，不能把可选优化失败变成连接终止。
                bool CanFallback = true;
                for (std::size_t Direction = 0; Direction < Owner->Retirement.size(); ++Direction)
                {
                    auto& Retirement = Owner->Retirement[Direction];
                    if (!Retirement)
                        continue;
                    const auto Finished = Retirement->ReleaseUncommitted();
                    if (!Finished)
                    {
                        Owner->Record(Direction, Finished.error());
                        CanFallback = false;
                    }
                    if (!Retirement->IsRetired())
                        CanFallback = false;
                }
                Directions.reset();
                Lifetime.reset();
                if (CanFallback)
                {
                    Owner->Output = BeforeCandidate;
                    for (auto& Retirement : Owner->Retirement)
                        Retirement.reset();
                    co_return false;
                }
                Owner->Close();
                for (auto& Retirement : Owner->Retirement)
                    if (Retirement && !Retirement->IsRetired())
                        (void)Retirement->Arm();
                co_await FinishByteRelay(Owner);
                co_return true;
            }

            // 一端已经移交后不能安全回退：关闭两端并等待退休，保留真实失败。
            if (Lifetime)
                Lifetime->Cancel();
            Directions.reset();
            for (auto& Stream : Streams)
                Stream.reset();
            Owner->Close();
            for (std::size_t Direction = 0; Direction < Owner->Retirement.size(); ++Direction)
            {
                const auto& Retirement = Owner->Retirement[Direction];
                if (Retirement && !Retirement->Arm())
                    Owner->Record(Direction, {Fault::Code::Blocked});
            }
            try
            {
                co_await FinishByteRelay(Owner);
            }
            catch (...)
            {
                Owner->Record(0, CurrentFailure());
                for (std::size_t Direction = 0; Direction < Owner->Retirement.size(); ++Direction)
                {
                    try
                    {
                        if (Owner->Retirement[Direction])
                            Owner->Retirement[Direction]->RequestRetirement();
                    }
                    catch (...)
                    {
                        Owner->Record(Direction, CurrentFailure());
                    }
                }
            }
            co_return true;
        }

        auto ReleaseNonDirectSessions(const std::shared_ptr<RelayState>& Owner) noexcept -> void
        {
            for (std::size_t Direction = 0; Direction < Owner->Direct.size(); ++Direction)
            {
                auto& Session = Owner->Direct[Direction];
                if (!Session || Session->CanPumpDirect())
                    continue;
                const auto Finished = Session->Finish();
                if (!Finished)
                {
                    Owner->Record(Direction, Finished.error());
                    Owner->Close();
                }
                if (!Session->HasPendingRetirement())
                    Session.reset();
            }
        }

        [[nodiscard]] auto RunOnExecutor(const std::shared_ptr<RelayState> Owner) -> Net::awaitable<Result>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            co_await Net::post(Owner->Executor, Net::use_awaitable);
            const auto Domain = Owner->Input.Inbound->Executor();
            for (std::size_t Direction = 0; Direction < Owner->Direct.size(); ++Direction)
            {
                try
                {
                    Owner->Direct[Direction] =
                        co_await Transport::RelaySession::Open(Owner->Source(Direction), Domain);
                }
                catch (...)
                {
                    Owner->Record(Direction, CurrentFailure());
                    Owner->Close();
                    break;
                }
            }
            if (!Owner->Closed && co_await RunByteRelay(Owner))
                co_return std::move(Owner->Output);
            ReleaseNonDirectSessions(Owner);
            Owner->Touch();
            try
            {
                for (std::size_t Direction = 0; Direction < Owner->Direct.size(); ++Direction)
                {
                    if (Owner->Direct[Direction] || Owner->Closed)
                        continue;
                    if (Owner->Source(Direction)->Executor() != Owner->Executor)
                        continue;
                    Owner->Fast[Direction] = Owner->Source(Direction)->AcquireRelayStream();
                    if (Owner->Fast[Direction] && Owner->Fast[Direction]->Executor() != Owner->Executor)
                        Owner->Fast[Direction].reset();
                }
                for (std::size_t Direction = 0; Direction < Owner->Buffers.size(); ++Direction)
                {
                    if (Owner->Closed)
                        break;
                    if (Owner->Direct[Direction])
                        continue;
                    const auto Size = (std::min)(RelayState::InitialBufferSize, Owner->Input.BufferSize);
                    auto Storage = Owner->Input.Bytes->TryAcquireCompact(Size);
                    if (!Storage)
                    {
                        Owner->Record(Direction, Storage.error());
                        Owner->Close();
                        break;
                    }
                    Owner->Buffers[Direction] = std::move(*Storage);
                }
                using Net::experimental::awaitable_operators::operator&&;
                if (!Owner->Closed && Owner->Input.IdleTimeout.count() > 0)
                    co_await (Pump(Owner, 0) && Pump(Owner, 1) && WaitIdle(Owner));
                else if (!Owner->Closed)
                    co_await (Pump(Owner, 0) && Pump(Owner, 1));
            }
            catch (...)
            {
                Owner->Record(0, CurrentFailure());
            }
            // 两个泵均已退出；借用流可持有 activity 预约，必须先释放再等待 drain。
            for (auto& Stream : Owner->Fast)
                Stream.reset();
            Owner->Close();
            for (std::size_t Direction = 0; Direction < Owner->Direct.size(); ++Direction)
            {
                auto& Session = Owner->Direct[Direction];
                if (!Session)
                    continue;
                const auto Finished = Session->Finish();
                if (!Finished)
                    Owner->Record(Direction, Finished.error());
            }
            co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
            const auto First = co_await Owner->Input.Inbound->Activity()->Drain();
            if (!First)
                Owner->Record(0, First.error());
            const auto Second = co_await Owner->Input.Outbound->Activity()->Drain();
            if (!Second)
                Owner->Record(1, Second.error());
            co_return std::move(Owner->Output);
        }
    } // namespace

    auto Run(Request Input) -> Net::awaitable<Result>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        if (!Input.Inbound || !Input.Outbound)
        {
            co_return co_await Reject(std::move(Input), {Fault::Code::BadGateway});
        }
        if (!Input.Bytes)
        {
            co_return co_await Reject(std::move(Input), {Fault::Code::ResourceUnavailable});
        }
        if (Input.BufferSize < 2 || Input.BufferSize > Input.Bytes->BlockSize())
        {
            co_return co_await Reject(std::move(Input), {Fault::Code::InvalidArgument});
        }
        auto Owner = std::make_shared<RelayState>(std::move(Input));
        co_return co_await Net::co_spawn(Owner->Executor, RunOnExecutor(Owner), Net::use_awaitable);
    }
} // namespace Prism::Network::Relay

namespace Prism::Network
{
    StreamRelayService::StreamRelayService(StreamRelayOptions Options) : Options_(std::move(Options))
    {
    }

    auto StreamRelayService::Run(Prism::Contract::StreamRelayRequest Request)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return RunOwned(Options_, std::move(Request));
    }

    auto StreamRelayService::RunOwned(StreamRelayOptions Options, Prism::Contract::StreamRelayRequest Request)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        Prism::Foundation::TrafficObservation Observation{Options.Traffic,
            Prism::Foundation::TrafficEvent{.Generation = Request.Metadata.TaskIdentity.Generation,
                .Worker = Request.Metadata.TaskIdentity.WorkerId,
                .Session = Request.Metadata.TaskIdentity.SessionId,
                .Stream = Request.Metadata.TaskIdentity.StreamId,
                .Task = Request.Metadata.TaskIdentity.TaskId,
                .Account = Request.AccountId}};
        Observation.Transfer(Request.InitialUploadBytes,
            Prism::Foundation::TrafficObservation::Direction::Upload);
        const auto Result =
            co_await Prism::Network::Relay::Run({std::move(Request.Inbound), std::move(Request.Outbound),
                Options.BufferSize, Options.IdleTimeout, Observation, Options.Bytes});
        Observation.Complete(Result.Failure);
        if (Result.Failure.Failed())
            co_return std::unexpected(Result.Failure);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }
} // namespace Prism::Network
