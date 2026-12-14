/** @file Relay.cpp @brief 有界双向中继状态、泵循环与运行入口。 */
#include <Prism/Contracts/Services/Stream.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Network/Dialer/RelayService.hpp>
#include <Prism/Network/Relay.hpp>
#include <Prism/Network/Transport/Activity/ConnLifetime.hpp>
#include <Prism/Network/Transport/Relay/Lane.hpp>
#include <Prism/Network/Transport/Relay/Session.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Network/Transport/Stream/ByteStream.hpp>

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
        [[nodiscard]] auto CurrentFailure() noexcept
            -> Fault::Failure;

        /**
         * @brief 为转发方向构造首次传输通知函数。
         * @param Observer 可选的共享观察者。
         * @return 持有观察者的通知函数；观察者为空时返回空函数。
         */
        [[nodiscard]] auto MakeFirstTransferHandler(
            const std::shared_ptr<Prism::Contract::Services::FirstTransfer>& Observer)
            -> std::function<void(std::size_t)>
        {
            if (Observer)
            {
                return [Observer](const std::size_t Direction) noexcept
                { Observer->OnFirstTransfer(Direction); };
            }
            return {};
        }

        [[nodiscard]] auto MakeRelayExecutor(const Net::any_io_executor& Executor)
            -> Net::any_io_executor
        {
            return Prism::Executor::MakeStrand(Executor);
        }

        /** @brief 持有中继请求、执行域、缓冲及双向转发状态。 */
        class RelayState final
        {
        public:
            static constexpr std::size_t InitialBufferSize{64U * 1024U};
            static constexpr std::size_t DirectInitialBufferSize{64U * 1024U};
            static constexpr std::size_t PressureBufferSize{16U * 1024U};
            static constexpr std::size_t PressureHighWater{20U * 1024U * 1024U};
            static constexpr std::size_t PressureLowWater{16U * 1024U * 1024U};
            static constexpr std::size_t ImmediateBatchSize{64U};
            static constexpr std::uint64_t TrafficBatchSize{8U * 1024U * 1024U};
            static constexpr auto BufferIdleTime{std::chrono::seconds(2)};

            explicit RelayState(Request& Value, const bool Raw, Net::any_io_executor Domain)
                : Executor(std::move(Domain)), Idle(Executor), Input(std::move(Value)), RawOutbound(Raw)
            {
            }

            auto AdaptBuffer(const std::size_t Direction, const std::size_t Transferred) noexcept
                -> void
            {
                const auto Current = Buffers[Direction].Size();
                // 稳态全速（已达上限且无内存压力）每 64 批采样一次 BytePool::UsedBytes，消除 8 核原子缓存行争用。
                if (Current == Input.BufferSize && !MemoryConstrained &&
                    Transferred > Current / 4U && ((++AdaptProbeCounter[Direction] & 63U) != 0U))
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

            auto Record(const std::size_t Direction, Fault::Failure Failure) noexcept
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

            auto Close() noexcept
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

            auto FinishPump()
                -> void
            {
                ++Completed;
                if (Completed == 2)
                    (void)Idle.cancel();
            }

            [[nodiscard]] auto AcceptReadiness(const std::size_t Direction,
                const Transport::RelayWaitResult& Ready)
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

            [[nodiscard]] auto TryRead(const std::size_t Direction, std::span<std::byte> Buffer,
                const bool Cancelled)
                -> std::optional<IoResult>
            {
                if (Cancelled)
                    return IoResult{0, {Fault::Code::Canceled}};
                if (!TryImmediateRead[Direction])
                    return std::nullopt;
                return Direct[Direction]->TryRead(Buffer);
            }

            [[nodiscard]] auto TryWrite(const std::size_t Direction, std::span<const std::byte> Buffer,
                const bool Cancelled)
                -> std::optional<IoResult>
            {
                if (Cancelled)
                    return IoResult{0, {Fault::Code::Canceled}};
                return Direct[Direction]->TryWrite(Buffer);
            }

            [[nodiscard]] auto TryShutdown(const std::size_t Direction, const bool Cancelled)
                -> std::optional<Prism::IoTransport::ControlResult>
            {
                if (Cancelled)
                    return std::unexpected(Fault::Failure{Fault::Code::Canceled});
                if (!Direct[Direction])
                    return std::nullopt;
                return Direct[Direction]->ShutdownSend();
            }

            /**
             * @brief 计算读取等待使用的缓冲空闲期限。
             * @param Direction 读取方向。
             * @return 缓冲为空时返回零，否则返回预设空闲时长。
             */
            [[nodiscard]] auto ReadIdleAfter(const std::size_t Direction) const noexcept
                -> std::chrono::milliseconds
            {
                if (Buffers[Direction].Size() == 0)
                {
                    return std::chrono::milliseconds{0};
                }
                return std::chrono::duration_cast<std::chrono::milliseconds>(BufferIdleTime);
            }

            /** @brief 保证当前读取方向有缓冲；获取失败由同一个 relay owner 关闭载体。 */
            [[nodiscard]] auto PrepareReadBuffer(const std::size_t Direction)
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

            /** @brief EOF 半关闭由泵处理；其余读终态统一保留首因并关闭。 */
            [[nodiscard]] auto ContinueAfterRead(const std::size_t Direction, const IoResult Part)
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

            [[nodiscard]] auto AcceptRead(const std::size_t Direction, const IoResult Part,
                const std::size_t Capacity)
                -> bool
            {
                if (Part.Bytes <= Capacity)
                    return true;
                Record(Direction, {Fault::Code::InvalidArgument});
                Close();
                return false;
            }

            /** @brief 是否需要监视空闲或提交尚未到达批量阈值的字节。 */
            [[nodiscard]] auto NeedsTick() const noexcept
                -> bool
            {
                return Input.IdleTimeout.count() > 0 || Input.Observation.Sink;
            }

            /**
             * @brief 复用现有定时器，空闲检查优先于统计刷新。
             * @return 下一个工作域唤醒时间。
             */
            [[nodiscard]] auto NextTick() const noexcept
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

            auto Touch() noexcept
                -> void
            {
                if (Input.IdleTimeout.count() > 0)
                {
                    ActivitySeen = true;
                }
            }

            auto InitIdleClock() noexcept
                -> void
            {
                if (Input.IdleTimeout.count() > 0)
                {
                    LastActivity = std::chrono::steady_clock::now();
                    ActivitySeen = false;
                }
            }

            [[nodiscard]] auto Outbound() const
                -> const SharedIoTransport&
            {
                return std::get<SharedIoTransport>(Input.Outbound);
            }

            /** @brief 借用状态自有传输；调用者须保持 RelayState owner 存活。 */
            [[nodiscard]] auto Source(const std::size_t Direction) const
                -> const SharedIoTransport&
            {
                if (Direction == 0)
                {
                    return Input.Inbound;
                }
                return Outbound();
            }

            [[nodiscard]] auto Destination(const std::size_t Direction) const
                -> const SharedIoTransport&
            {
                if (Direction == 0)
                {
                    return Outbound();
                }
                return Input.Inbound;
            }

            auto ReportFirstTransfer(const std::size_t Direction) noexcept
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

            auto FlushTraffic(const std::size_t Direction) noexcept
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

            [[nodiscard]] auto CommitWrite(const std::size_t Direction, const std::size_t Remaining,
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

            // 执行域和定时器构造成功后才移动载体，构造失败仍能由调用方关闭。
            const Net::any_io_executor Executor;
            Net::steady_timer Idle;
            Request Input;
            bool RawOutbound{false};
            std::array<Memory::OwnedBytes, 2> Buffers;
            std::array<std::unique_ptr<Transport::RelaySession>, 2> Direct;
            std::array<std::unique_ptr<Transport::ByteStream>, 2> Fast;
            std::array<std::shared_ptr<Transport::RelaySessionRetirement>, 2> Retirement;
            std::array<std::size_t, 2> FullReads{};
            std::array<std::size_t, 2> SmallReads{};
            std::array<bool, 2> TryImmediateRead{};
            std::array<bool, 2> TrimOnIdle{};
            std::array<std::uint32_t, 2> AdaptProbeCounter{};
            std::chrono::steady_clock::time_point LastActivity{};
            bool ActivitySeen{false};
            Result Output;
            std::size_t Completed{0};
            bool Closed{false};
            bool MemoryConstrained{false};
            std::array<bool, 2> FirstTransferReported{};
            std::array<std::size_t, 2> PendingTraffic{0, 0};

        private:
            /** @brief 按共享池的预约块观察值限制缓冲，并用滞回避免边界抖动。 */
            [[nodiscard]] auto BufferLimit() noexcept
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

            auto CloseCarrier(const SharedIoTransport& Carrier, const std::size_t Direction) noexcept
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
        };

        [[nodiscard]] auto ShutdownDestination(const std::shared_ptr<RelayState> Owner,
            const std::size_t Direction)
            -> Net::awaitable<Prism::IoTransport::ControlResult>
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

        [[nodiscard]] auto ReadDirect(RelayState& Owner, const std::size_t Direction, bool& Suspended)
            -> Net::awaitable<IoResult>
        {
            const auto Buffer = Owner.Buffers[Direction].WritableBytes();
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            const auto Immediate = Owner.TryRead(Direction, Buffer, !!Cancellation.cancelled());
            if (Immediate)
            {
                co_return *Immediate;
            }
            Suspended = true;
            co_return co_await Owner.Direct[Direction]->Read(Buffer);
        }

        [[nodiscard]] auto ReadChunk(RelayState& Owner, const std::size_t Direction, bool& Suspended)
            -> Net::awaitable<IoResult>
        {
            const auto Buffer = Owner.Buffers[Direction].WritableBytes();
            if (Owner.Fast[Direction])
            {
                return Owner.Fast[Direction]->ReadSome(Buffer);
            }
            if (Owner.Direct[Direction])
            {
                return ReadDirect(Owner, Direction, Suspended);
            }
            return Owner.Source(Direction)->ReadSome(Buffer);
        }

        [[nodiscard]] auto ReserveWrite(RelayState& Owner, const std::size_t Direction,
            const std::size_t Bytes)
            -> Net::awaitable<std::optional<Contract::PayPermit>>
        {
            auto Way = Contract::PayloadDirection::Upload;
            if (Direction != 0U)
            {
                Way = Contract::PayloadDirection::Download;
            }
            auto Grant = co_await (*Owner.Input.Budget)->Acquire({Bytes, Way, false});
            if (!Grant)
            {
                Owner.Record(Direction, Grant.error());
                Owner.Close();
                co_return std::nullopt;
            }
            const bool Stopped = Owner.Closed || (Owner.Input.IsCancelled && Owner.Input.IsCancelled());
            if (Stopped)
            {
                Owner.Record(Direction, {Fault::Code::Canceled});
                Owner.Close();
                co_return std::nullopt;
            }
            if (Grant->Bytes() == 0U || Grant->Bytes() > Bytes)
            {
                Owner.Record(Direction, {Fault::Code::InvalidArgument});
                Owner.Close();
                co_return std::nullopt;
            }
            co_return std::move(*Grant);
        }

        [[nodiscard]] auto Pump(const std::shared_ptr<RelayState> Owner, const std::size_t Direction)
            -> Net::awaitable<void>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            std::size_t ImmediateOperations = 0;
            while (!Owner->Closed)
            {
                bool Suspended = false;
#ifndef _WIN32
                if (Owner->Direct[Direction] &&
                    (Owner->Buffers[Direction].Size() == 0 || Owner->TrimOnIdle[Direction]))
                {
                    const auto IdleAfter = Owner->ReadIdleAfter(Direction);
                    const auto Ready = co_await Owner->Direct[Direction]->WaitReadable(IdleAfter);
                    Suspended = true;
                    if (!Owner->AcceptReadiness(Direction, Ready))
                        break;
                    if (Ready.Idle)
                        continue;
                    Owner->TryImmediateRead[Direction] = true;
                }
#endif
                if (!Owner->PrepareReadBuffer(Direction))
                    break;
                const auto Buffer = Owner->Buffers[Direction].WritableBytes();
                const auto Part = co_await ReadChunk(*Owner, Direction, Suspended);
                if (!Owner->AcceptRead(Direction, Part, Buffer.size()))
                    break;
                Owner->TryImmediateRead[Direction] = Part.Bytes != 0;
                std::size_t Written = 0;
                while (Written < Part.Bytes)
                {
                    auto Window = Buffer.subspan(Written, Part.Bytes - Written);
                    std::optional<Contract::PayPermit> Permit;
                    if (Contract::RequiresPermit(Owner->Input.Budget))
                    {
                        Permit = co_await ReserveWrite(*Owner, Direction, Window.size());
                        if (!Permit)
                        {
                            break;
                        }
                        Window = Window.first(static_cast<std::size_t>(Permit->Bytes()));
                    }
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
                    if (Permit)
                    {
                        Permit->Finish(Sent.Bytes);
                    }
                    if (!Owner->CommitWrite(Direction, Window.size(), Sent))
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
                if (!Owner->ContinueAfterRead(Direction, Part))
                    break;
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
            Owner->FlushTraffic(Direction);
            Owner->FinishPump();
        }

        [[nodiscard]] auto WaitIdle(const std::shared_ptr<RelayState> Owner)
            -> Net::awaitable<void>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            while (!Owner->Closed && Owner->Completed != 2)
            {
                Owner->Idle.expires_at(Owner->NextTick());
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
                else
                {
                    Owner->Input.Observation.PublishProgress(Owner->PendingTraffic);
                    if (Owner->Input.IdleTimeout.count() <= 0)
                    {
                        continue;
                    }
                    if (std::exchange(Owner->ActivitySeen, false))
                    {
                        Owner->LastActivity = std::chrono::steady_clock::now();
                    }
                    if (std::chrono::steady_clock::now() < Owner->LastActivity + Owner->Input.IdleTimeout)
                    {
                        continue;
                    }
                    Owner->Record(0, {Fault::Code::Timeout});
                }
                Owner->Close();
            }
        }

        [[nodiscard]] auto Reject(Request Input, Fault::Failure Failure)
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

        [[nodiscard]] auto CurrentFailure() noexcept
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

        [[nodiscard]] auto FinishByteRelay(const std::shared_ptr<RelayState> Owner)
            -> Net::awaitable<void>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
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
                }
            }
            for (std::size_t Direction = 0; Direction < Owner->Retirement.size(); ++Direction)
            {
                const auto& Retirement = Owner->Retirement[Direction];
                if (!Pending[Direction] || !Retirement)
                    continue;
                const auto Receipt = Retirement->RequestRetirementReceipt();
                if (!Receipt)
                    Owner->Record(Direction, Receipt.error());
            }
            for (std::size_t Direction = 0; Direction < Owner->Direct.size(); ++Direction)
            {
                const auto& Retirement = Owner->Retirement[Direction];
                if (Pending[Direction] && Retirement)
                    Pending[Direction] = !Retirement->IsRetired();
                if (Pending[Direction])
                {
                    Owner->Output.RetirementPending = true;
                    Owner->Record(Direction, {Fault::Code::Blocked});
                    continue;
                }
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

        enum class RawPreparation
        {
            Ready,
            Fallback,
            Failed
        };

        /** @brief 准备失败时归还已登记的两端预约，再允许通用泵使用原载体。 */
        [[nodiscard]] auto PrepareRaw(const std::shared_ptr<RelayState>& Owner,
            const std::shared_ptr<Transport::ConnLifetime>& Lifetime)
            -> RawPreparation
        {
            bool Ready = true;
            for (auto& Retirement : Owner->Retirement)
            {
                if (!Retirement->Session()->PrepareStream(Lifetime))
                {
                    Ready = false;
                    break;
                }
            }
            if (Ready)
                return RawPreparation::Ready;
            bool Released = true;
            for (std::size_t Direction = 0; Direction < Owner->Retirement.size(); ++Direction)
            {
                auto& Retirement = Owner->Retirement[Direction];
                const auto Finished = Retirement->ReleaseUncommitted();
                if (!Finished)
                {
                    Owner->Record(Direction, Finished.error());
                    Released = false;
                }
                if (!Retirement->IsRetired())
                    Released = false;
                else
                    Retirement.reset();
            }
            if (Released)
            {
                return RawPreparation::Fallback;
            }
            return RawPreparation::Failed;
        }

        /** @brief 原生出站和两端均无 TLS 时可回退未提交预约。 */
        [[nodiscard]] auto CanRollbackRaw(const RelayState& Owner) noexcept
            -> bool
        {
            return Owner.RawOutbound && !Owner.Direct[0]->HasTls() && !Owner.Direct[1]->HasTls();
        }

        /** @brief 保存字节流转发的生命周期、方向预约和两端流。 */
        struct ByteLaneWork final
        {
            std::shared_ptr<Transport::ConnLifetime> Lifetime;
            std::optional<Transport::ConnLifetime::Directions> Directions;
            std::array<std::unique_ptr<Transport::ByteStream>, 2> Streams;
        };

        [[nodiscard]] auto PrepareAndRunLane(const std::shared_ptr<RelayState>& Owner, ByteLaneWork& Work,
            const std::size_t LaneBuffer)
            -> Net::awaitable<bool>
        {
            auto& Lifetime = Work.Lifetime;
            auto& Directions = Work.Directions;
            auto& Streams = Work.Streams;
            Lifetime = std::make_shared<Transport::ConnLifetime>(Owner->Input.Inbound->Executor());
            Directions = Lifetime->AcquireDirections();
            bool Prepared = Directions.has_value();
            if (!Prepared)
                Owner->Record(0, {Fault::Code::Canceled});
            const bool CanRollback = CanRollbackRaw(*Owner);
            for (std::size_t Direction = 0; Prepared && !CanRollback && Direction < Owner->Direct.size();
                ++Direction)
            {
                const auto Activated = co_await Owner->Direct[Direction]->ActivateTls();
                if (!Activated)
                {
                    Owner->Record(Direction, Activated.error());
                    Prepared = false;
                }
            }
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
                    if (Owner->Input.Register)
                    {
                        Registration Item{.Retirement = Owner->Retirement[Direction], .Direction = Direction};
                        const auto Registered = Owner->Input.Register(Item);
                        if (!Registered)
                        {
                            Owner->Record(Direction, Registered.error());
                            Prepared = false;
                            break;
                        }
                    }
                }
                else
                {
                    Owner->Record(Direction, Retirement.error());
                    Prepared = false;
                    break;
                }
            }
            if (Prepared && CanRollback)
            {
                const auto Preparation = PrepareRaw(Owner, Lifetime);
                if (Preparation != RawPreparation::Ready)
                {
                    Directions.reset();
                    if (Preparation == RawPreparation::Fallback)
                        co_return false;
                    Prepared = false;
                }
            }
            if (Prepared && !CanRollback)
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
                }
            }
            if (Prepared && Streams[0] && Streams[1])
            {
                const auto Output = co_await Transport::RelayLane::Run(
                    Transport::RelayLaneInput{.First = std::move(Streams[0]),
                        .Second = std::move(Streams[1]),
                        .Buffers = Owner->Input.RelayBuffers.get(),
                        .Lifetime = Lifetime,
                        .Directions = std::move(Directions),
                        .BufferSize = LaneBuffer,
                        .Observation = Owner->Input.Observation,
                        .FirstTransfer = MakeFirstTransferHandler(Owner->Input.FirstTransfer),
                        .IdleTimeout = Owner->Input.IdleTimeout});
                Owner->Output = Result{Output.Failure, Output.Total, Output.DirectionFailure};
            }
            co_return true;
        }

        [[nodiscard]] auto RunByteRelay(const std::shared_ptr<RelayState> Owner)
            -> Net::awaitable<bool>
        {
            // 混合链继续使用已经预约的直接端点和通用端点。
            if (!Owner->Direct[0] || !Owner->Direct[1])
                co_return false;
            auto LaneBuffer = Owner->Input.BufferSize;
            if (!Owner->Input.ReadLimit && CanRollbackRaw(*Owner) && Owner->Input.NativeBufferSize != 0)
                LaneBuffer = Owner->Input.NativeBufferSize;
            auto Limit = Transport::BufferPool::BlockSize;
            if (Owner->RawOutbound)
            {
                Limit = Transport::RelayLaneInput::MaxBufferSize;
            }
            if (!Owner->Input.RelayBuffers || LaneBuffer < 2U || LaneBuffer > Limit)
            {
                co_return false;
            }
            ByteLaneWork Work;
            auto& Lifetime = Work.Lifetime;
            auto& Directions = Work.Directions;
            auto& Streams = Work.Streams;
            try
            {
                if (!co_await PrepareAndRunLane(Owner, Work, LaneBuffer))
                    co_return false;
            }
            catch (...)
            {
                Owner->Record(0, CurrentFailure());
            }

            // 准备开始后无论是否提交，均关闭两端并等待退休，保留真实失败。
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
                        {
                            if (!Owner->Retirement[Direction]->IsRetired())
                                Owner->Output.RetirementPending = true;
                            Owner->Retirement[Direction]->RequestRetirement();
                        }
                    }
                    catch (...)
                    {
                        Owner->Record(Direction, CurrentFailure());
                    }
                }
            }
            co_return true;
        }

        auto ReleaseNonDirectSessions(const std::shared_ptr<RelayState>& Owner) noexcept
            -> void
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

        [[nodiscard]] auto RunOnExecutor(const std::shared_ptr<RelayState> Owner)
            -> Net::awaitable<Result>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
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
            if (!Owner->Closed && !*Owner->Input.Budget && co_await RunByteRelay(Owner))
                co_return std::move(Owner->Output);
            ReleaseNonDirectSessions(Owner);
            Owner->InitIdleClock();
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
                if (!Owner->Closed && Owner->NeedsTick())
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
            const auto Second = co_await Owner->Outbound()->Activity()->Drain();
            if (!Second)
                Owner->Record(1, Second.error());
            co_return std::move(Owner->Output);
        }
    } // namespace

    namespace
    {
        /** @brief 记录回复是否已尝试及对应失败结果。 */
        struct ReplyResult final
        {
            Fault::Failure Failure{};
            bool Attempted{false};
        };

        /** @brief 取消后不得启动回复；一旦调用，即使异常也不能重复回复。 */
        [[nodiscard]] auto ReplyOnce(Request& Input, Fault::Failure Status)
            -> Net::awaitable<ReplyResult>
        {
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            bool Canceled = Status.Code == Fault::Code::Canceled ||
                Cancellation.cancelled() != Net::cancellation_type::none;
            try
            {
                if (Input.IsCancelled && Input.IsCancelled())
                    Canceled = true;
            }
            catch (...)
            {
                Input.Reply = {};
                co_return ReplyResult{CurrentFailure(), false};
            }
            if (Canceled)
            {
                Input.Reply = {};
                co_return ReplyResult{{Fault::Code::Canceled}, false};
            }
            if (!Input.Reply)
                co_return ReplyResult{};
            auto Action = std::move(Input.Reply);
            Input.Reply = {};
            Fault::Failure Failure;
            try
            {
                Failure = co_await Action(Status);
            }
            catch (...)
            {
                Failure = CurrentFailure();
            }
            co_return ReplyResult{Failure, true};
        }

        /** @brief 先尝试失败回复，再关闭与排空；设置失败仍是返回首因。 */
        [[nodiscard]] auto RejectSetup(Request& Input, Fault::Failure Failure)
            -> Net::awaitable<Result>
        {
            const auto ReplyFailure = co_await ReplyOnce(Input, Failure);
            auto Output = co_await Reject(std::move(Input), Failure);
            Output.SetupFailed = true;
            if (ReplyFailure.Attempted)
                Output.FailureReply = ReplyFailure.Failure;
            co_return Output;
        }

        /**
         * @brief 包装、装饰并登记上游端点。
         * @param Input 持有端点和一次性装饰动作的请求，原地更新载体。
         * @return 上游准备首因。发生装饰失败时仍登记可关闭的原载体。
         */
        [[nodiscard]] auto PrepareOutbound(Request& Input)
            -> Fault::Failure
        {
            if (auto* Socket = std::get_if<Net::ip::tcp::socket>(&Input.Outbound))
            {
                if (!Socket->is_open())
                    return {Fault::Code::BadGateway};
                Input.Outbound = SharedIoTransport{std::make_shared<Transport::Reliable>(std::move(*Socket))};
            }
            auto& Carrier = std::get<SharedIoTransport>(Input.Outbound);
            if (!Carrier)
                return {Fault::Code::BadGateway};
            Fault::Failure Failure;
            if (auto Decorate = std::exchange(Input.DecorateOutbound, {}))
            {
                try
                {
                    auto Decorated = Decorate(Carrier);
                    if (Decorated)
                        Carrier = std::move(Decorated);
                    else
                        Failure = {Fault::Code::IoError};
                }
                catch (...)
                {
                    Failure = CurrentFailure();
                }
            }
            if (!Input.Register)
                return Failure;
            Registration Item{.Outbound = Carrier};
            try
            {
                const auto Registered = Input.Register(Item);
                if (!Registered)
                {
                    if (Failure.Failed())
                    {
                        return Failure;
                    }
                    return Registered.error();
                }
                if (!Item.Outbound)
                {
                    if (Failure.Failed())
                    {
                        return Failure;
                    }
                    return Fault::Failure{Fault::Code::Blocked};
                }
                Carrier = std::move(Item.Outbound);
            }
            catch (...)
            {
                if (Failure.Succeeded())
                    Failure = CurrentFailure();
            }
            return Failure;
        }

        /** @brief 判断端点能否按原生上限准备，装饰后的上游由实际载体处理。
         * @param Input 转发请求。
         * @return 对未装饰的原生 socket 返回真。
         */
        [[nodiscard]] auto HasRawOutbound(const Request& Input) noexcept
            -> bool
        {
            return std::holds_alternative<Net::ip::tcp::socket>(Input.Outbound) && !Input.DecorateOutbound;
        }

        [[nodiscard]] auto RunPreparedValue(Request Input)
            -> Net::awaitable<Result>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            if (Input.SetupFailure.Failed())
                co_return co_await RejectSetup(Input, Input.SetupFailure);
            if (!Input.Budget)
            {
                co_return co_await RejectSetup(Input, Input.Budget.error());
            }
            const bool Raw = HasRawOutbound(Input);
            Fault::Failure SetupFailure;
            try
            {
                SetupFailure = PrepareOutbound(Input);
            }
            catch (...)
            {
                SetupFailure = CurrentFailure();
            }
            if (Input.ReadLimit)
                Input.BufferSize = (std::min)(Input.BufferSize, *Input.ReadLimit);
            if (SetupFailure.Succeeded())
            {
                if (!Input.Inbound)
                    SetupFailure = {Fault::Code::BadGateway};
                else if (!Input.Bytes)
                    SetupFailure = {Fault::Code::ResourceUnavailable};
                else if (Input.BufferSize < 2 || Input.BufferSize > Input.Bytes->BlockSize())
                    SetupFailure = {Fault::Code::InvalidArgument};
            }
            std::shared_ptr<RelayState> Owner;
            if (SetupFailure.Succeeded())
            {
                const auto Executor = co_await Net::this_coro::executor;
                try
                {
                    Owner = std::make_shared<RelayState>(Input, Raw, Executor);
                }
                catch (...)
                {
                    SetupFailure = CurrentFailure();
                }
            }
            if (!Owner)
            {
                if (SetupFailure.Succeeded())
                    SetupFailure = {Fault::Code::ResourceUnavailable};
                co_return co_await RejectSetup(Input, SetupFailure);
            }
            const auto ReplyFailure = co_await ReplyOnce(Owner->Input, {});
            if (ReplyFailure.Failure.Failed())
            {
                auto Result = co_await Reject(std::move(Owner->Input), ReplyFailure.Failure);
                Result.ReplyFailed = ReplyFailure.Attempted;
                Result.SetupFailed = !ReplyFailure.Attempted;
                co_return Result;
            }
            Result Output;
            Fault::Failure Fatal;
            try
            {
                Output = co_await RunOnExecutor(Owner);
            }
            catch (...)
            {
                Fatal = CurrentFailure();
            }
            if (Fatal.Succeeded())
                co_return Output;
            Owner->Record(0, Fatal);
            for (auto& Stream : Owner->Fast)
                Stream.reset();
            Owner->Close();
            for (std::size_t Direction = 0; Direction < Owner->Retirement.size(); ++Direction)
                if (Owner->Retirement[Direction] && !Owner->Retirement[Direction]->Arm())
                    Owner->Record(Direction, {Fault::Code::Blocked});
            try
            {
                co_await FinishByteRelay(Owner);
            }
            catch (...)
            {
                Owner->Record(0, CurrentFailure());
                for (const auto& Retirement : Owner->Retirement)
                    if (Retirement)
                    {
                        if (!Retirement->IsRetired())
                            Owner->Output.RetirementPending = true;
                        Retirement->RequestRetirement();
                    }
            }
            co_return std::move(Owner->Output);
        }

        [[nodiscard]] auto RunPrepared(const std::shared_ptr<Request> Submission)
            -> Net::awaitable<Result>
        {
            co_return co_await RunPreparedValue(std::move(*Submission));
        }
    } // namespace

    auto Run(Request Input)
        -> Net::awaitable<Result>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        if (!Input.Inbound)
            co_return co_await Reject(std::move(Input), {Fault::Code::BadGateway});
        std::shared_ptr<Request> Submission;
        Fault::Failure Failure;
        try
        {
            const auto Executor = MakeRelayExecutor(Input.Inbound->Executor());
            const auto CurrentExecutor = co_await Net::this_coro::executor;
            if (CurrentExecutor == Executor)
                co_return co_await RunPreparedValue(std::move(Input));
            Submission = std::make_shared<Request>(std::move(Input));
            auto Operation = RunPrepared(Submission);
            co_return co_await Net::co_spawn(Executor, std::move(Operation), Net::use_awaitable);
        }
        catch (...)
        {
            Failure = CurrentFailure();
        }
        if (Submission && Submission->Inbound)
            co_return co_await RejectSetup(*Submission, Failure);
        if (!Submission)
            co_return co_await RejectSetup(Input, Failure);
        co_return Result{.Failure = Failure};
    }
} // namespace Prism::Network::Relay

namespace Prism::Network
{
    RelayService::RelayService(StreamRelayOptions Options) : Options_(std::move(Options))
    {
    }

    auto RelayService::Run(Prism::Contract::StreamRelayRequest Request)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        return RunOwned(Options_, std::move(Request));
    }

    auto RelayService::RunOwned(StreamRelayOptions Options, Prism::Contract::StreamRelayRequest Request)
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        Prism::Foundation::TrafficObservation Observation{Options.Traffic,
            Prism::Foundation::TrafficEvent{.Generation = Request.Metadata.TaskIdentity.Generation,
                .Worker = Request.Metadata.TaskIdentity.WorkerId,
                .Session = Request.Metadata.TaskIdentity.SessionId,
                .Stream = Request.Metadata.TaskIdentity.StreamId,
                .Task = Request.Metadata.TaskIdentity.TaskId,
                .Account = Request.AccountId,
                .Protocol = static_cast<std::uint64_t>(Request.Protocol)}};
        if (Request.Protocol != Prism::Contract::ProtocolType::Unknown)
        {
            Observation.Owner.Ingress = 1U;
            Observation.Owner.Transport = Prism::Foundation::TrafficTransport::Quic;
        }
        Observation.Transfer(Request.InitialUploadBytes,
            Prism::Foundation::TrafficObservation::Direction::Upload);
        Prism::Network::Relay::Request Relay{std::move(Request.Inbound), std::move(Request.Outbound),
            Options.BufferSize, Options.IdleTimeout, Observation, Options.Bytes};
        Relay.Budget = Prism::Account::TransferFor(Request.Lease.Binding());
        const auto Result = co_await Prism::Network::Relay::Run(std::move(Relay));
        Observation.Complete(Result.Failure);
        if (Result.Failure.Failed())
            co_return std::unexpected(Result.Failure);
        co_return std::expected<void, Prism::Fault::Failure>{};
    }
} // namespace Prism::Network
