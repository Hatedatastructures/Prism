/**
 * @file GenericPump.cpp
 * @brief 通用有序字节流单方向中继泵实现。
 */
#include <Prism/Network/Transport/Relay/Lane/State.hpp>

#include <Prism/Network/Transport/Stream/PrefixIo.hpp>
#include <Prism/Network/Transport/Stream/TcpStream.hpp>

#include <boost/asio/this_coro.hpp>

#include <algorithm>
#include <cstddef>
#include <exception>
#include <span>
#include <utility>

namespace Prism::Transport::Detail
{
    namespace
    {
        /**
         * @brief 判断写入循环是否结束；取消时记录对应方向的失败。
         * @param Owner 本次中继的共享状态。
         * @param Direction 方向下标，须为 0 或 1。
         * @param WriteFailed 本次写入是否已失败。
         * @return 写入失败或生命周期已取消时为 true，否则为 false。
         */
        [[nodiscard]] auto ShouldStopAfterWrite(LaneState& Owner, const std::size_t Direction,
            const bool WriteFailed)
            -> bool
        {
            if (WriteFailed)
            {
                return true;
            }
            if (Owner.Lifetime->IsCanceled())
            {
                Owner.Fail(Direction, {Prism::Fault::Code::Canceled});
                return true;
            }
            return false;
        }

        /** @brief 保存单方向分块写入的目标流与同步预算。 */
        struct RelayWriteTarget final
        {
            /** @brief 记录写入进度和故障的中继状态。 */
            LaneState& Owner;
            /** @brief 当前写入对应的方向下标。 */
            std::size_t Direction{0U};
            /** @brief 通用写入目标字节流。 */
            ByteStream* ActiveSink{nullptr};
            /** @brief 可直写时的 TCP 目标流，非 TCP 时为空。 */
            TcpStream* TcpSink{nullptr};
            /** @brief 连续同步读写已消耗的公平预算字节数。 */
            std::size_t& SyncBytes;
        };

        /**
         * @brief 持续写出当前读取分块，优先使用同步非阻塞路径。
         * @param Target 写入目标流与中继状态。
         * @param Remaining 待写出的只读字节切片。
         * @return 全部写出返回 true，取消或失败时返回 false。
         */
        [[nodiscard]] auto WriteRelayChunk(RelayWriteTarget Target, std::span<const std::byte> Remaining)
            -> Net::awaitable<bool>
        {
            constexpr std::size_t SyncFairnessBudget = 256U * 1024U;
            while (!Remaining.empty())
            {
                if (Target.Owner.Lifetime->IsCanceled())
                {
                    Target.Owner.Fail(Target.Direction, {Prism::Fault::Code::Canceled});
                    co_return false;
                }
                Prism::IoResult Written;
                bool DidSyncWrite = false;
                if (Target.SyncBytes < SyncFairnessBudget)
                {
                    if (const auto SyncWritten = Target.ActiveSink->TryWriteSomeSync(Remaining))
                    {
                        Written = *SyncWritten;
                        Target.SyncBytes += Written.Bytes;
                        DidSyncWrite = true;
                    }
                }
                if (!DidSyncWrite)
                {
                    Target.SyncBytes = 0U;
                    if (Target.TcpSink)
                        Written = co_await Target.TcpSink->WriteSomeDirect(Remaining);
                    else
                        Written = co_await Target.ActiveSink->WriteSome(Remaining);
                }
                if (Written.Bytes > Remaining.size())
                {
                    Target.Owner.Fail(Target.Direction, {Prism::Fault::Code::InvalidArgument});
                    co_return false;
                }
                Target.Owner.RecordWrite(Target.Direction, Written.Bytes);
                Remaining = Remaining.subspan(Written.Bytes);
                if (Written.Failure.Failed() || Written.Bytes == 0U)
                {
                    auto Cause = Prism::Fault::Failure{Prism::Fault::Code::WouldBlock};
                    if (Written.Failure.Failed())
                        Cause = Written.Failure;
                    Target.Owner.Fail(Target.Direction, Cause);
                    co_return false;
                }
            }
            co_return true;
        }

        /** @brief 保存单方向分块读取的源流与同步预算。 */
        struct RelayReadSource final
        {
            /** @brief 通用读取源字节流。 */
            ByteStream* ActiveSource{nullptr};
            /** @brief 可直读时的 TCP 源流，非 TCP 时为空。 */
            TcpStream* TcpSource{nullptr};
            /** @brief 连续同步读写已消耗的公平预算字节数。 */
            std::size_t& SyncBytes;
        };

        /**
         * @brief 从源流读取一批字节，优先使用同步非阻塞路径。
         * @param Source 读取源流与同步预算。
         * @param[out] Buffer 接收读取字节的可写缓冲。
         * @return 实际读取字节数及终态结果。
         */
        [[nodiscard]] auto ReadRelayChunk(RelayReadSource Source, std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult>
        {
            constexpr std::size_t SyncFairnessBudget = 256U * 1024U;
            if (Source.SyncBytes < SyncFairnessBudget)
            {
                if (const auto SyncRead = Source.ActiveSource->TryReadSomeSync(Buffer))
                {
                    Source.SyncBytes += SyncRead->Bytes;
                    co_return *SyncRead;
                }
            }
            Source.SyncBytes = 0U;
            if (Source.TcpSource)
                co_return co_await Source.TcpSource->ReadSomeDirect(Buffer);
            co_return co_await Source.ActiveSource->ReadSome(Buffer);
        }
    } // namespace

    auto RunGenericPump(PumpInput Input)
        -> Net::awaitable<void>
    {
        try
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            auto& Owner = *Input.Owner;
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled() || Owner.Lifetime->IsCanceled())
            {
                Owner.Fail(Input.Direction, {Prism::Fault::Code::Canceled});
                co_return;
            }
            co_await Net::this_coro::reset_cancellation_state(Net::enable_total_cancellation());
            if (Owner.Lifetime->IsCanceled())
            {
                Owner.Fail(Input.Direction, {Prism::Fault::Code::Canceled});
                co_return;
            }
            auto& Source = *Owner.Streams[Input.Direction];
            auto& Sink = *Owner.Streams[1U - Input.Direction];
            auto* TcpSource = dynamic_cast<TcpStream*>(&Source);
            auto* TcpSink = dynamic_cast<TcpStream*>(&Sink);
            auto* PrefixSource = dynamic_cast<PrefixIo*>(&Source);
            auto* PrefixSink = dynamic_cast<PrefixIo*>(&Sink);
            ByteStream* DirectSink = nullptr;
            if (PrefixSink && PrefixSink->DirectWriteStream() &&
                PrefixSink->DirectWriteStream()->Executor() == Owner.Worker)
                DirectSink = PrefixSink->DirectWriteStream();
            auto Buffer = Input.Buffer->Bytes();
            Buffer = Buffer.first((std::min)(Buffer.size(), Owner.BufferSize));
            const auto TargetBufferSize = (std::min)(Owner.BufferSize, BufferPool::BlockSize);
            bool BulkUpgradeAttempted = false;
            std::size_t SyncBytes = 0U;
            while (true)
            {
                if (Owner.Lifetime->IsCanceled())
                {
                    Owner.Fail(Input.Direction, {Prism::Fault::Code::Canceled});
                    break;
                }
                if (!BulkUpgradeAttempted && Buffer.size() < TargetBufferSize &&
                    Owner.ReadTotal[Input.Direction] >= 65536U)
                {
                    BulkUpgradeAttempted = true;
                    if (auto Upgraded = Owner.Buffers.Acquire(BufferPool::SizeClass::Block))
                    {
                        *Input.Buffer = std::move(*Upgraded);
                        Buffer = Input.Buffer->Bytes().first(TargetBufferSize);
                    }
                }
                ByteStream* ActiveSource = &Source;
                if (PrefixSource && PrefixSource->DirectStreamIfDrained() &&
                    PrefixSource->DirectStreamIfDrained()->Executor() == Owner.Worker)
                    ActiveSource = PrefixSource->DirectStreamIfDrained();
                const auto Read =
                    co_await ReadRelayChunk(RelayReadSource{ActiveSource, TcpSource, SyncBytes}, Buffer);
                if (Read.Bytes > Buffer.size())
                {
                    Owner.Fail(Input.Direction, {Prism::Fault::Code::InvalidArgument});
                    break;
                }
                Owner.RecordRead(Input.Direction, Read.Bytes);
                if (Owner.ReadTotal[Input.Direction] >= 65536U)
                {
                    if (TcpSource)
                        TcpSource->TuneBulkBuffers();
                    if (TcpSink)
                        TcpSink->TuneBulkBuffers();
                }
                bool WriteFailed = false;
                if (Read.Bytes != 0U)
                {
                    auto* ActiveSink = DirectSink;
                    if (!ActiveSink)
                        ActiveSink = &Sink;
                    const auto WroteOk = co_await WriteRelayChunk(
                        RelayWriteTarget{Owner, Input.Direction, ActiveSink, TcpSink, SyncBytes},
                        std::span<const std::byte>(Buffer.first(Read.Bytes)));
                    WriteFailed = !WroteOk;
                }
                if (ShouldStopAfterWrite(Owner, Input.Direction, WriteFailed))
                    break;
                if (Read.Failure.Code == Prism::Fault::Code::Eof)
                {
                    ByteStream::ControlResult Shutdown;
                    if (TcpSink)
                        Shutdown = co_await TcpSink->ShutdownWriteDirect();
                    else
                        Shutdown = co_await Sink.ShutdownWrite();
                    if (!Shutdown)
                        Owner.Fail(Input.Direction, Shutdown.error());
                    break;
                }
                if (Read.Failure.Failed() || Read.Bytes == 0)
                {
                    auto Cause = Prism::Fault::Failure{Prism::Fault::Code::WouldBlock};
                    if (Read.Failure.Failed())
                        Cause = Read.Failure;
                    Owner.Fail(Input.Direction, Cause);
                    break;
                }
            }
        }
        catch (...)
        {
            Input.Owner->Fail(Input.Direction, FailureFromException(std::current_exception()));
        }
    }
} // namespace Prism::Transport::Detail
