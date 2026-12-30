/**
 * @file TcpPump.cpp
 * @brief 原生 TCP 批量分散读写单方向中继泵实现。
 */
#include <Prism/Network/Transport/Relay/Lane/State.hpp>
#include <Prism/Network/Transport/Relay/Lane/TcpAccess.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/container/small_vector.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <exception>
#include <optional>
#include <span>
#include <type_traits>
#include <utility>

namespace Prism::Transport::Detail
{
    namespace
    {
        /** @brief 用于 TCP 批量读取的可写窗口集合。 */
        using TcpMutableBuffers = boost::container::small_vector<Net::mutable_buffer,
            RelayLaneInput::MaxBufferSize / BufferPool::BlockSize>;
        /** @brief 用于 TCP 批量写入的只读窗口集合。 */
        using TcpConstBuffers = boost::container::small_vector<Net::const_buffer,
            RelayLaneInput::MaxBufferSize / BufferPool::BlockSize>;
        /** @brief 首个窗口之外可选的缓冲租约。 */
        using TcpSpareBuffers = std::array<std::optional<BufferLease>,
            RelayLaneInput::MaxBufferSize / BufferPool::BlockSize - 1U>;

        /** @brief 单个方向的 owner 与 TCP 两端；PumpInput 持有 owner 和方向预约直至泵退栈。 */
        struct TcpLane final
        {
            /** @brief 本方向所属的双向中继状态。 */
            LaneState& Owner;
            /** @brief 本方向在中继状态中的下标。 */
            std::size_t Direction;
            /** @brief 本方向读取数据的 TCP 流。 */
            TcpStream& Source;
            /** @brief 本方向写入数据的 TCP 流。 */
            TcpStream& Sink;
        };

        /** @brief 一批读窗口及其额外租约；首个窗口借用 PumpInput 的 Buffer。 */
        struct TcpReadBatch final
        {
            /** @brief 借用方向泵首个租约形成的读取窗口。 */
            std::span<std::byte> Base;
            /** @brief 本批读取额外持有的缓冲租约。 */
            TcpSpareBuffers Spare;
            /** @brief 指向首个窗口和额外租约的读取序列。 */
            TcpMutableBuffers Buffers;
            /** @brief 本批累计读取的字节数和终态。 */
            Prism::IoResult Read;
        };

        /** @brief 待写窗口及已提交字节，在同步短写与异步续写之间保持。 */
        struct TcpWriteBatch final
        {
            /** @brief 借用的读取窗口序列。 */
            const TcpMutableBuffers& Buffers;
            /** @brief 本批需要写入的总字节数。 */
            std::size_t Total;
            /** @brief 本批已经写入的字节数。 */
            std::size_t Consumed{0};
        };

        /**
         * @brief 跳过已消费字节，生成剩余可写或只读窗口。
         * @tparam BufferSeq 缓冲序列类型。
         * @param Buffers 借用的原始窗口序列。
         * @param Used 从序列开头跳过的字节数。
         * @return 剩余窗口视图；其底层缓冲仍由调用方持有。
         */
        template <class BufferSeq>
        [[nodiscard]] auto RemainingTcpBuffers(const BufferSeq& Buffers, const std::size_t Used)
            -> BufferSeq
        {
            using BufferType = typename BufferSeq::value_type;
            using BytePtr = std::conditional_t<std::is_same_v<BufferType, Net::mutable_buffer>, std::byte*,
                const std::byte*>;
            BufferSeq Remaining;
            auto Skip = Used;
            for (const auto& Buffer : Buffers)
            {
                if (Skip >= Buffer.size())
                {
                    Skip -= Buffer.size();
                    continue;
                }
                Remaining.emplace_back(static_cast<BytePtr>(Buffer.data()) + Skip, Buffer.size() - Skip);
                Skip = 0;
            }
            return Remaining;
        }

        /**
         * @brief 从可写窗口生成指定长度的只读前缀。
         * @param Buffers 借用的原始窗口序列。
         * @param Bytes 最多包含的字节数。
         * @return 指向原缓冲的只读窗口序列；容量不足时包含实际可用部分。
         */
        [[nodiscard]] auto ToConstTcpBuffers(const TcpMutableBuffers& Buffers, const std::size_t Bytes)
            -> TcpConstBuffers
        {
            TcpConstBuffers Result;
            auto Remaining = Bytes;
            for (const auto& Buffer : Buffers)
            {
                if (Remaining == 0U)
                    break;
                const auto Count = (std::min)(Remaining, Buffer.size());
                Result.emplace_back(Buffer.data(), Count);
                Remaining -= Count;
            }
            return Result;
        }

        /**
         * @brief 尝试读取预读前缀或即时读取 TCP 批量窗口。
         * @param Source 读取数据的 TCP 流。
         * @param[out] PrefixBuffer 可用于接收预读前缀的缓冲。
         * @param Buffers 借用的批量接收窗口。
         * @return 有即时结果时返回字节数和失败；需要异步等待时为空。
         */
        [[nodiscard]] auto TryReadTcpBatch(TcpStream& Source, std::span<std::byte> PrefixBuffer,
            const TcpMutableBuffers& Buffers)
            -> std::optional<Prism::IoResult>
        {
            Prism::IoResult Read;
            if (!PrefixBuffer.empty())
            {
                if (const auto Prefix = TcpStreamAccess::ReadPrefix(Source, PrefixBuffer))
                    Read = *Prefix;
                else
                {
                    boost::system::error_code Error;
                    const auto Attempt =
                        TcpStreamAccess::TryReadBatch(BatchReadAttempt{Source, Buffers, Error});
                    if (!Attempt.HasResult)
                        return std::nullopt;
                    Read = DirectIoResult(Attempt.Bytes, Error);
                }
            }
            else
            {
                boost::system::error_code Error;
                const auto Attempt = TcpStreamAccess::TryReadBatch(BatchReadAttempt{Source, Buffers, Error});
                if (!Attempt.HasResult)
                    return std::nullopt;
                Read = DirectIoResult(Attempt.Bytes, Error);
            }
            return Read;
        }

#ifndef _WIN32
        /**
         * @brief 尝试合并当前批次中立即可读的 TCP 数据。
         * @param Lane 记录方向及额外读取字节的中继状态。
         * @param[in,out] Batch 接收追加读取结果的缓冲批次。
         */
        auto CoalesceTcpRead(TcpLane& Lane, TcpReadBatch& Batch)
            -> void
        {
            auto& Read = Batch.Read;
            const auto& Buffers = Batch.Buffers;
            if (Read.Failure.Failed())
                return;
            if (TcpStreamAccess::HasReadPrefix(Lane.Source))
                return;
            const auto Capacity = Net::buffer_size(Buffers);
            while (Read.Bytes < Capacity)
            {
                const auto Remaining = RemainingTcpBuffers(Buffers, Read.Bytes);
                if (Remaining.empty())
                    return;
                const auto Available = TryReadTcpBatch(Lane.Source, {}, Remaining);
                if (!Available)
                    return;
                if (Available->Bytes > Net::buffer_size(Remaining))
                {
                    Read = {Read.Bytes, {Prism::Fault::Code::InvalidArgument}};
                    return;
                }
                Read.Bytes += Available->Bytes;
                Lane.Owner.RecordRead(Lane.Direction, Available->Bytes);
                if (Available->Failure.Failed())
                {
                    Read.Failure = Available->Failure;
                    return;
                }
                if (Available->Bytes == 0U)
                    return;
            }
        }
#endif

        /** @brief 表示 TCP 批量写入的即时结果。 */
        enum class TcpScatterWriteState
        {
            /** @brief 当前写入步骤成功；批次进度由调用方继续检查。 */
            Complete,
            /** @brief 尚有数据，需要转为异步等待。 */
            NeedsAsync,
            /** @brief 写入失败或无法继续。 */
            Failed
        };

        /** @brief 保存 TCP 分散写入的状态及失败原因。 */
        struct TcpScatterWriteResult final
        {
            /** @brief 当前批量写入的状态。 */
            TcpScatterWriteState State{TcpScatterWriteState::Complete};
            /** @brief 失败时记录的原因。 */
            Prism::Fault::Failure Failure{};
        };

        /** @brief 一次写完成的实际字节、可写上界与原生错误。 */
        struct TcpWriteCompletion final
        {
            /** @brief 本次提交允许写入的最大字节数。 */
            std::size_t Capacity;
            /** @brief 本次写入实际报告的字节数。 */
            std::size_t Bytes;
            /** @brief 本次写入的原生错误。 */
            boost::system::error_code Error;
        };

        /**
         * @brief 校验并累计一次 TCP 批量写入进度。
         * @param Lane 接收方向流量和结果的中继状态。
         * @param[in,out] Batch 更新已消费字节数的批次。
         * @param Completion 本次写入的容量、字节数和错误。
         * @return 本次提交的成功或失败状态；零进度报告 WouldBlock。
         */
        [[nodiscard]] auto CommitTcpWrite(TcpLane& Lane, TcpWriteBatch& Batch,
            const TcpWriteCompletion& Completion)
            -> TcpScatterWriteResult
        {
            if (Completion.Bytes > Completion.Capacity)
                return {TcpScatterWriteState::Failed, {Prism::Fault::Code::InvalidArgument}};
            Lane.Owner.RecordWrite(Lane.Direction, Completion.Bytes);
            Batch.Consumed += Completion.Bytes;
            const auto Failure = DirectIoResult(Completion.Bytes, Completion.Error).Failure;
            if (Failure.Failed() || Completion.Bytes == 0U)
            {
                if (Failure.Failed())
                {
                    return {TcpScatterWriteState::Failed, Failure};
                }
                return {TcpScatterWriteState::Failed, Prism::Fault::Failure{Prism::Fault::Code::WouldBlock}};
            }
            return {TcpScatterWriteState::Complete, {}};
        }

        /**
         * @brief 尝试即时写完 TCP 批次中的剩余数据。
         * @param Lane 目标流及方向状态。
         * @param[in,out] Batch 保存写入进度的批次。
         * @return 写入完成、需要异步等待或失败的状态及原因。
         */
        [[nodiscard]] auto TryWriteTcpBatch(TcpLane& Lane, TcpWriteBatch& Batch)
            -> TcpScatterWriteResult
        {
            while (Batch.Consumed < Batch.Total)
            {
                if (Lane.Owner.Lifetime->IsCanceled())
                    return {TcpScatterWriteState::Failed, {Prism::Fault::Code::Canceled}};
                boost::system::error_code Error;
                TcpStreamAccess::ImmediateAttempt Attempt;
                if (Batch.Consumed == 0U)
                    Attempt = TcpStreamAccess::TryMutableWriteBatch(
                        MutableBatchWriteAttempt{Lane.Sink, Batch.Buffers, Batch.Total, Error});
                else
                {
                    const auto MutableBuffers = RemainingTcpBuffers(Batch.Buffers, Batch.Consumed);
                    TcpConstBuffers RemainingBuffers;
                    for (const auto& Buffer : MutableBuffers)
                        RemainingBuffers.emplace_back(Buffer.data(), Buffer.size());
                    Attempt = TcpStreamAccess::TryWriteBatch(BatchWriteAttempt{Lane.Sink, RemainingBuffers,
                        Batch.Total - Batch.Consumed, Error});
                }
                if (!Attempt.HasResult)
                    return {TcpScatterWriteState::NeedsAsync, {}};
                const auto Remaining = Batch.Total - Batch.Consumed;
                const auto Committed = CommitTcpWrite(Lane, Batch, {Remaining, Attempt.Bytes, Error});
                if (Committed.State == TcpScatterWriteState::Failed)
                    return Committed;
            }
            return {TcpScatterWriteState::Complete, {}};
        }

#ifndef _WIN32
        /**
         * @brief 等待 TCP 数据并读取到一组缓冲窗口。
         * @param Owner 中继生命周期和取消状态。
         * @param Source 待读取的 TCP 流。
         * @param Buffers 借用的接收窗口及其内存，须保持有效至操作完成。
         * @return 等待读取后交付字节数和失败原因。
         */
        [[nodiscard]] auto ReadTcpAsync(LaneState& Owner, TcpStream& Source, const TcpMutableBuffers& Buffers)
            -> Net::awaitable<Prism::IoResult>
        {
            auto& Socket = TcpStreamAccess::Socket(Source);
            TcpStreamAccess::BeginAsyncRead(Source);
            Prism::IoResult Read;
            if (!Socket.non_blocking())
            {
                boost::system::error_code Error;
                const auto Bytes =
                    co_await Socket.async_read_some(Buffers, Net::redirect_error(Net::use_awaitable, Error));
                TcpStreamAccess::CompleteRead(Source,
                    TcpStreamAccess::ReadCompletion{Bytes, Net::buffer_size(Buffers), Error});
                Read = DirectIoResult(Bytes, Error);
            }
            else
            {
                for (;;)
                {
                    if (Owner.Lifetime->IsCanceled())
                    {
                        Read = {0U, {Prism::Fault::Code::Canceled}};
                        break;
                    }
                    boost::system::error_code WaitError;
                    co_await Socket.async_wait(Net::socket_base::wait_read,
                        Net::redirect_error(Net::use_awaitable, WaitError));
                    if (WaitError)
                    {
                        Read = DirectIoResult(0U, WaitError);
                        break;
                    }
                    if (Owner.Lifetime->IsCanceled())
                    {
                        Read = {0U, {Prism::Fault::Code::Canceled}};
                        break;
                    }
                    TcpStreamAccess::PrepareImmediateRead(Source);
                    boost::system::error_code Error;
                    const auto Attempt =
                        TcpStreamAccess::TryReadBatch(BatchReadAttempt{Source, Buffers, Error});
                    if (!Attempt.HasResult)
                        continue;
                    Read = DirectIoResult(Attempt.Bytes, Error);
                    break;
                }
            }
            TcpStreamAccess::EndAsyncRead(Source);
            co_return Read;
        }
#endif

        /**
         * @brief 使用方向初始租约和可用额外块构造读取窗口。
         * @param[in,out] Input 接管方向初始租约的泵输入。
         * @param[out] Batch 保存窗口及额外租约的批次。
         * @note 额外块由批次持有至本泵退栈。
         */
        auto PrepareTcpReadBatch(PumpInput& Input, TcpReadBatch& Batch)
            -> void
        {
            auto& Owner = *Input.Owner;
            Input.Buffer = std::move(Owner.InitialBuffers[Input.Direction]);
            Owner.InitialBuffers[Input.Direction].reset();
            Batch.Base = Input.Buffer->Bytes();
            Batch.Base = Batch.Base.first((std::min)(Batch.Base.size(), Owner.BufferSize));
            const auto DesiredSpareBuffers =
                (Owner.BufferSize + BufferPool::BlockSize - 1U) / BufferPool::BlockSize - 1U;
            for (std::size_t Index = 0; Index < DesiredSpareBuffers; ++Index)
            {
                if (!Owner.Buffers.HasBlockHeadroom())
                    break;
                auto Acquired = Owner.Buffers.Acquire(BufferPool::SizeClass::Block);
                if (!Acquired)
                    break;
                Batch.Spare[Index].emplace(std::move(*Acquired));
            }
            Batch.Buffers.emplace_back(Batch.Base.data(), Batch.Base.size());
            auto RemainingCapacity = Owner.BufferSize - Batch.Base.size();
            for (auto& Spare : Batch.Spare)
            {
                if (!Spare || RemainingCapacity == 0U)
                    break;
                const auto Bytes = Spare->Bytes();
                const auto Count = (std::min)(RemainingCapacity, Bytes.size());
                Batch.Buffers.emplace_back(Bytes.data(), Count);
                RemainingCapacity -= Count;
            }
        }

        /** @brief 表示 TCP 批次读取后的处理方式。 */
        enum class TcpReadDisposition
        {
            /** @brief 继续处理或读取下一批。 */
            Continue,
            /** @brief 对端读取结束，需关闭写方向。 */
            Shutdown,
            /** @brief 已记录失败，停止本方向泵。 */
            Stop
        };

        /**
         * @brief 提交首读结果并处理取消、空 EOF 和越界。
         * @param[in,out] Input 可归还未使用缓冲的方向泵输入。
         * @param Lane 用于记录读取和失败的方向状态。
         * @param[in,out] Batch 保存首读结果及额外缓冲的批次。
         * @return 返回继续、关闭写方向或停止泵的处理方式。
         * @note 满足空 EOF 条件时先归还未使用的租约。
         */
        [[nodiscard]] auto CommitInitialTcpRead(PumpInput& Input, TcpLane& Lane, TcpReadBatch& Batch)
            -> TcpReadDisposition
        {
            if (Lane.Owner.Lifetime->IsCanceled())
            {
                Lane.Owner.Fail(Lane.Direction, {Prism::Fault::Code::Canceled});
                return TcpReadDisposition::Stop;
            }
            if (Batch.Read.Bytes == 0U && Batch.Read.Failure.Code == Prism::Fault::Code::Eof &&
                Lane.Owner.InitialBuffers[1U - Lane.Direction])
            {
                Lane.Owner.EndEmptyTcpDirection();
                Input.Buffer.reset();
                for (auto& Spare : Batch.Spare)
                    Spare.reset();
                return TcpReadDisposition::Shutdown;
            }
            Lane.Owner.RecordRead(Lane.Direction, Batch.Read.Bytes);
            if (Batch.Read.Bytes > Net::buffer_size(Batch.Buffers))
            {
                Lane.Owner.Fail(Lane.Direction, {Prism::Fault::Code::InvalidArgument});
                return TcpReadDisposition::Stop;
            }
            return TcpReadDisposition::Continue;
        }

        /**
         * @brief 写完本批后处理取消、读取终态和零进度。
         * @param Lane 用于记录失败的方向状态。
         * @param Read 已处理批次的读取结果。
         * @return 返回继续、关闭写方向或停止泵的处理方式。
         */
        [[nodiscard]] auto FinishTcpRead(TcpLane& Lane, const Prism::IoResult& Read)
            -> TcpReadDisposition
        {
            if (Lane.Owner.Lifetime->IsCanceled())
            {
                Lane.Owner.Fail(Lane.Direction, {Prism::Fault::Code::Canceled});
                return TcpReadDisposition::Stop;
            }
            if (Read.Failure.Code == Prism::Fault::Code::Eof)
                return TcpReadDisposition::Shutdown;
            if (Read.Failure.Failed())
            {
                Lane.Owner.Fail(Lane.Direction, Read.Failure);
                return TcpReadDisposition::Stop;
            }
            if (Read.Bytes == 0U)
            {
                Lane.Owner.Fail(Lane.Direction, {Prism::Fault::Code::WouldBlock});
                return TcpReadDisposition::Stop;
            }
            if (Lane.Owner.Lifetime->IsCanceled())
            {
                Lane.Owner.Fail(Lane.Direction, {Prism::Fault::Code::Canceled});
                return TcpReadDisposition::Stop;
            }
            return TcpReadDisposition::Continue;
        }

#ifndef _WIN32
        /**
         * @brief 在非 Windows 平台异步写出剩余 TCP 分散缓冲批次。
         * @param Lane 目标流及方向状态。
         * @param[in,out] Write 保存写入进度的批次。
         * @return 等待写完或失败后返回分散写入结果。
         */
        [[nodiscard]] auto WriteTcpBatchAsync(TcpLane& Lane, TcpWriteBatch& Write)
            -> Net::awaitable<TcpScatterWriteResult>
        {
            TcpScatterWriteResult Wrote{TcpScatterWriteState::Complete, {}};
            std::optional<TcpConstBuffers> Payload;
            TcpStreamAccess::BeginAsyncWrite(Lane.Sink);
            while (Write.Consumed < Write.Total)
            {
                if (Lane.Owner.Lifetime->IsCanceled())
                {
                    Wrote = {TcpScatterWriteState::Failed, {Prism::Fault::Code::Canceled}};
                    break;
                }
                if (!Payload)
                    Payload.emplace(ToConstTcpBuffers(Write.Buffers, Write.Total));
                const auto RemainingBuffers = RemainingTcpBuffers(*Payload, Write.Consumed);
                auto& Socket = TcpStreamAccess::Socket(Lane.Sink);
                std::size_t Written = 0U;
                boost::system::error_code Error;
                if (!Socket.non_blocking())
                {
                    Written = co_await Socket.async_write_some(RemainingBuffers,
                        Net::redirect_error(Net::use_awaitable, Error));
                    TcpStreamAccess::CompleteWrite(Lane.Sink, Written, Error);
                }
                else
                {
                    co_await Socket.async_wait(Net::socket_base::wait_write,
                        Net::redirect_error(Net::use_awaitable, Error));
                    if (!Error && Lane.Owner.Lifetime->IsCanceled())
                    {
                        Wrote = {TcpScatterWriteState::Failed, {Prism::Fault::Code::Canceled}};
                        break;
                    }
                    if (!Error)
                    {
                        TcpStreamAccess::PrepareImmediateWrite(Lane.Sink);
                        const auto Attempt = TcpStreamAccess::TryWriteBatch(BatchWriteAttempt{
                            Lane.Sink, RemainingBuffers, Write.Total - Write.Consumed, Error});
                        if (!Attempt.HasResult)
                            continue;
                        Written = Attempt.Bytes;
                    }
                }
                Wrote = CommitTcpWrite(Lane, Write, {Net::buffer_size(RemainingBuffers), Written, Error});
                if (Wrote.State == TcpScatterWriteState::Failed)
                    break;
            }
            TcpStreamAccess::EndAsyncWrite(Lane.Sink);
            co_return Wrote;
        }
#endif

        /**
         * @brief 先尝试同步读取，尚未就绪时等待当前方向的一次异步读取。
         * @param[in,out] Lane 由本方向泵保活的来源和中继状态。
         * @param[in,out] Batch 接收字节的缓冲，租约须保持到读取完成。
         * @return 本次读取的字节数和终态。
         */
        [[nodiscard]] auto ReadTcpActiveBatch(TcpLane& Lane, TcpReadBatch& Batch)
            -> Net::awaitable<Prism::IoResult>
        {
            if (const auto Immediate = TryReadTcpBatch(Lane.Source, Batch.Base, Batch.Buffers))
                co_return *Immediate;
#ifdef _WIN32
            auto& SourceSocket = TcpStreamAccess::Socket(Lane.Source);
            TcpStreamAccess::BeginAsyncRead(Lane.Source);
            boost::system::error_code ReadError;
            std::size_t ReadCapacity = 0U;
            std::size_t ReadBytes = 0U;
            if (Batch.Buffers.size() == 1U)
            {
                ReadCapacity = Batch.Base.size();
                ReadBytes = co_await SourceSocket.async_read_some(
                    Net::buffer(Batch.Base.data(), Batch.Base.size()),
                    Net::redirect_error(Net::use_awaitable, ReadError));
            }
            else
            {
                ReadCapacity = Net::buffer_size(Batch.Buffers);
                ReadBytes = co_await SourceSocket.async_read_some(Batch.Buffers,
                    Net::redirect_error(Net::use_awaitable, ReadError));
            }
            TcpStreamAccess::CompleteRead(Lane.Source,
                TcpStreamAccess::ReadCompletion{ReadBytes, ReadCapacity, ReadError});
            TcpStreamAccess::EndAsyncRead(Lane.Source);
            co_return DirectIoResult(ReadBytes, ReadError);
#else
            co_return co_await ReadTcpAsync(Lane.Owner, Lane.Source, Batch.Buffers);
#endif
        }

        /**
         * @brief 先尝试同步写出批次，未就绪时转入异步分散写入。
         * @param Lane 目标流及方向状态。
         * @param Batch 当前读取窗口与基础缓冲。
         * @param[in,out] Write 跟踪消费进度的写入批次。
         * @return 写完或失败时的分散写入结果。
         */
        [[nodiscard]] auto WriteTcpActiveBatch(TcpLane& Lane, TcpReadBatch& Batch, TcpWriteBatch& Write)
            -> Net::awaitable<TcpScatterWriteResult>
        {
            auto Wrote = TryWriteTcpBatch(Lane, Write);
            if (Wrote.State != TcpScatterWriteState::NeedsAsync)
                co_return Wrote;
#ifdef _WIN32
            Wrote = {TcpScatterWriteState::Complete, {}};
            std::optional<TcpConstBuffers> Payload;
            auto& SinkSocket = TcpStreamAccess::Socket(Lane.Sink);
            TcpStreamAccess::BeginAsyncWrite(Lane.Sink);
            while (Write.Consumed < Write.Total)
            {
                if (Lane.Owner.Lifetime->IsCanceled())
                {
                    Wrote = {TcpScatterWriteState::Failed, {Prism::Fault::Code::Canceled}};
                    break;
                }
                std::size_t Written = 0U;
                std::size_t Capacity = 0U;
                boost::system::error_code WriteError;
                if (Write.Buffers.size() == 1U)
                {
                    Capacity = Write.Total - Write.Consumed;
                    Written = co_await SinkSocket.async_write_some(
                        Net::buffer(Batch.Base.data() + Write.Consumed, Capacity),
                        Net::redirect_error(Net::use_awaitable, WriteError));
                }
                else
                {
                    if (!Payload)
                        Payload.emplace(ToConstTcpBuffers(Write.Buffers, Write.Total));
                    const auto RemainingBuffers = RemainingTcpBuffers(*Payload, Write.Consumed);
                    Capacity = Net::buffer_size(RemainingBuffers);
                    Written = co_await SinkSocket.async_write_some(RemainingBuffers,
                        Net::redirect_error(Net::use_awaitable, WriteError));
                }
                TcpStreamAccess::CompleteWrite(Lane.Sink, Written, WriteError);
                Wrote = CommitTcpWrite(Lane, Write, {Capacity, Written, WriteError});
                if (Wrote.State == TcpScatterWriteState::Failed)
                    break;
            }
            TcpStreamAccess::EndAsyncWrite(Lane.Sink);
            co_return Wrote;
#else
            static_cast<void>(Batch);
            co_return co_await WriteTcpBatchAsync(Lane, Write);
#endif
        }

        /**
         * @brief 首次可读后逐批保序读写 TCP 数据。
         * @param[in,out] Input 方向泵的状态、预约和缓冲。
         * @return 等待泵退出，初始缓冲申请失败时返回失败，其余结果记录在中继状态。
         */
        [[nodiscard]] auto PumpTcpActive(PumpInput& Input)
            -> Net::awaitable<std::optional<Prism::Fault::Failure>>
        {
            auto& Owner = *Input.Owner;
            TcpLane Lane{Owner, Input.Direction,
                *static_cast<TcpStream*>(Owner.Streams[Input.Direction].get()),
                *static_cast<TcpStream*>(Owner.Streams[1U - Input.Direction].get())};
            if (Owner.Lifetime->IsCanceled())
            {
                Owner.Fail(Input.Direction, {Prism::Fault::Code::Canceled});
                co_return std::nullopt;
            }
            const auto Prepared = PrepareInitialTcpBuffers(Input);
            if (!Prepared)
                co_return Prepared.error();
            TcpReadBatch Batch;
            PrepareTcpReadBatch(Input, Batch);
            Batch.Read = co_await ReadTcpActiveBatch(Lane, Batch);
            const auto First = CommitInitialTcpRead(Input, Lane, Batch);
            if (First == TcpReadDisposition::Shutdown)
            {
                const auto Shutdown = co_await Lane.Sink.ShutdownWriteDirect();
                if (!Shutdown)
                    Owner.Fail(Input.Direction, Shutdown.error());
                co_return std::nullopt;
            }
            if (First == TcpReadDisposition::Stop)
                co_return std::nullopt;
            while (Batch.Read.Bytes <= Net::buffer_size(Batch.Buffers))
            {
                if (Lane.Owner.Lifetime->IsCanceled())
                {
                    Lane.Owner.Fail(Lane.Direction, {Prism::Fault::Code::Canceled});
                    break;
                }
#ifndef _WIN32
                CoalesceTcpRead(Lane, Batch);
#endif
                if (Batch.Read.Bytes != 0U)
                {
                    TcpWriteBatch Write{Batch.Buffers, Batch.Read.Bytes};
                    const auto Wrote = co_await WriteTcpActiveBatch(Lane, Batch, Write);
                    if (Wrote.State == TcpScatterWriteState::Failed)
                    {
                        Lane.Owner.Fail(Lane.Direction, Wrote.Failure);
                        break;
                    }
                }
                const auto Next = FinishTcpRead(Lane, Batch.Read);
                if (Next == TcpReadDisposition::Shutdown)
                {
                    const auto Shutdown = co_await Lane.Sink.ShutdownWriteDirect();
                    if (!Shutdown)
                        Lane.Owner.Fail(Lane.Direction, Shutdown.error());
                    break;
                }
                if (Next == TcpReadDisposition::Stop)
                    break;
                Batch.Read = co_await ReadTcpActiveBatch(Lane, Batch);
                Lane.Owner.RecordRead(Lane.Direction, Batch.Read.Bytes);
#ifndef _WIN32
                if (Lane.Owner.ReadTotal[Lane.Direction] >= 65536U)
                {
                    Lane.Source.TuneBulkBuffers();
                    Lane.Sink.TuneBulkBuffers();
                }
#endif
            }
            co_return std::nullopt;
        }
    } // namespace

    auto RunTcpPump(PumpInput Input)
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
            auto* Source = static_cast<TcpStream*>(Owner.Streams[Input.Direction].get());
#ifdef _WIN32
            const bool WaitBeforeBuffer = !Owner.Buffers.HasBlockHeadroom();
#else
            const bool WaitBeforeBuffer = true;
#endif
            if (WaitBeforeBuffer && !TcpStreamAccess::HasReadPrefix(*Source))
            {
                const auto Ready = co_await WaitForInitialTcpData(*Source);
                if (Ready.Failed())
                {
                    Owner.Fail(Input.Direction, Ready);
                    co_return;
                }
            }
            if (Owner.Lifetime->IsCanceled())
            {
                Owner.Fail(Input.Direction, {Prism::Fault::Code::Canceled});
                co_return;
            }
            const auto BufferFailure = co_await PumpTcpActive(Input);
            if (!BufferFailure)
                co_return;
            Source = static_cast<TcpStream*>(Owner.Streams[Input.Direction].get());
            auto* Sink = static_cast<TcpStream*>(Owner.Streams[1U - Input.Direction].get());
            auto Terminal = TcpStreamAccess::PendingReadTerminal(*Source);
            if (!Terminal && !TcpStreamAccess::HasReadPrefix(*Source))
            {
                const auto Probe = co_await ProbeTcpAfterBufferFailure(*Source);
                if (Owner.Lifetime->IsCanceled())
                {
                    Owner.Fail(Input.Direction, {Prism::Fault::Code::Canceled});
                    co_return;
                }
                if (Probe.Bytes == 0U && Probe.Failure.Failed())
                    Terminal = Probe.Failure;
            }
            const auto Cause = Terminal.value_or(*BufferFailure);
            if (Cause.Code == Prism::Fault::Code::Eof)
            {
                Owner.EndEmptyTcpDirection();
                const auto Shutdown = co_await Sink->ShutdownWriteDirect();
                if (!Shutdown)
                    Owner.Fail(Input.Direction, Shutdown.error());
            }
            else
                Owner.Fail(Input.Direction, Cause);
        }
        catch (...)
        {
            Input.Owner->Fail(Input.Direction, FailureFromException(std::current_exception()));
        }
    }
} // namespace Prism::Transport::Detail
