/**
 * @file TcpAccess.cpp
 * @brief TCP 中继流预读消费与原生批量同步 I/O 实现。
 */
#ifdef _WIN32
// clang-format off
#include <winsock2.h>
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
// clang-format on
#else
#include <cerrno>
#include <sys/socket.h>

#include <unistd.h>
#endif

#include <Prism/Network/Transport/Relay/Lane/TcpAccess.hpp>

#include <Prism/Network/Transport/Relay/Lane.hpp>

#include <boost/asio/error.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <system_error>
#include <vector>

namespace Prism::Transport::Detail
{
    namespace
    {
        /**
         * @brief 判断即时 socket 操作是否应改为异步等待。
         * @param Error 本次操作的原生错误。
         * @return would_block、try_again 或 interrupted 时为 true，否则为 false。
         */
        [[nodiscard]] auto IsTransient(const boost::system::error_code& Error) noexcept
            -> bool
        {
            return Error == Net::error::would_block || Error == Net::error::try_again ||
                Error == Net::error::interrupted;
        }
    } // namespace

    auto TcpStreamAccess::HasReadPrefix(const TcpStream& Stream) noexcept
        -> bool
    {
        for (auto Index = Stream.SegmentIndex_; Index < Stream.ReadSegments_.size(); ++Index)
        {
            const auto& Segment = Stream.ReadSegments_[Index];
            std::size_t Offset = 0;
            if (Index == Stream.SegmentIndex_)
            {
                Offset = Stream.PrefixOffset_;
            }
            if (Offset < Segment.Bytes.size() || Segment.Terminal.Failed())
                return true;
        }
        return false;
    }

    auto TcpStreamAccess::PendingReadTerminal(const TcpStream& Stream) noexcept
        -> std::optional<Prism::Fault::Failure>
    {
        for (auto Index = Stream.SegmentIndex_; Index < Stream.ReadSegments_.size(); ++Index)
        {
            const auto& Segment = Stream.ReadSegments_[Index];
            std::size_t Offset = 0;
            if (Index == Stream.SegmentIndex_)
            {
                Offset = Stream.PrefixOffset_;
            }
            if (Offset < Segment.Bytes.size())
                return std::nullopt;
            if (Segment.Terminal.Failed())
                return Segment.Terminal;
        }
        return std::nullopt;
    }

    auto TcpStreamAccess::ReadPrefix(TcpStream& Stream, std::span<std::byte> Buffer) noexcept
        -> std::optional<Prism::IoResult>
    {
        if (Buffer.empty())
            return Prism::IoResult{};
        while (Stream.SegmentIndex_ < Stream.ReadSegments_.size())
        {
            auto& Segment = Stream.ReadSegments_[Stream.SegmentIndex_];
            if (Stream.PrefixOffset_ < Segment.Bytes.size())
            {
                const auto Count = (std::min)(Buffer.size(), Segment.Bytes.size() - Stream.PrefixOffset_);
                std::memcpy(Buffer.data(), Segment.Bytes.data() + Stream.PrefixOffset_, Count);
                Stream.PrefixOffset_ += Count;
                if (Stream.PrefixOffset_ != Segment.Bytes.size())
                    return Prism::IoResult{Count, {}};
                std::vector<std::byte>().swap(Segment.Bytes);
                Stream.PrefixOffset_ = 0;
                if (Segment.Terminal.Failed())
                {
                    if (Segment.Delivery == TcpReadTerminalDelivery::WithLastPrefix)
                    {
                        return Prism::IoResult{Count, Segment.Terminal};
                    }
                    return Prism::IoResult{Count, Prism::Fault::Failure{}};
                }
                ++Stream.SegmentIndex_;
                return Prism::IoResult{Count, {}};
            }
            if (Segment.Terminal.Failed())
                return Prism::IoResult{0, Segment.Terminal};
            ++Stream.SegmentIndex_;
        }
        return std::nullopt;
    }

    auto TcpStreamAccess::TryRead(TcpStream& Stream, std::span<std::byte> Buffer,
        boost::system::error_code& Error) noexcept
        -> ImmediateAttempt
    {
        const bool CanAttempt = Stream.NonBlocking_ && Stream.ImmediateReadsEnabled_ &&
            Stream.DirectReadBytes_ < Stream.DirectImmediateIoBudget_;
        if (!CanAttempt)
        {
            Stream.DirectReadBytes_ = 0;
            return {};
        }
        const auto Bytes = Stream.Socket_.read_some(Net::buffer(Buffer.data(), Buffer.size()), Error);
        if (!Error)
            Stream.DirectReadBytes_ += Bytes;
        if (Bytes != 0 || !IsTransient(Error))
            return {true, Bytes};
        Stream.ImmediateReadsEnabled_ = false;
        Stream.DirectReadBytes_ = 0;
        return {};
    }

    auto TcpStreamAccess::TryWrite(TcpStream& Stream, std::span<const std::byte> Buffer,
        boost::system::error_code& Error) noexcept
        -> ImmediateAttempt
    {
        const bool CanAttempt = Stream.NonBlocking_ && Stream.ImmediateWritesEnabled_ && !Buffer.empty() &&
            Stream.DirectWriteBytes_ < Stream.DirectImmediateIoBudget_;
        if (!CanAttempt)
        {
            Stream.DirectWriteBytes_ = 0;
            return {};
        }
        const auto Bytes = Stream.Socket_.write_some(Net::buffer(Buffer.data(), Buffer.size()), Error);
        if (!Error)
            Stream.DirectWriteBytes_ += Bytes;
        if (Bytes != 0 || !IsTransient(Error))
            return {true, Bytes};
        Stream.ImmediateWritesEnabled_ = false;
        Stream.DirectWriteBytes_ = 0;
        return {};
    }

    auto TcpStreamAccess::TryReadBatch(BatchReadAttempt Input) noexcept
        -> ImmediateAttempt
    {
        auto& Stream = Input.Stream;
        const bool CanAttempt = Stream.NonBlocking_ && Stream.ImmediateReadsEnabled_ &&
            Stream.DirectReadBytes_ < Stream.DirectImmediateIoBudget_;
        if (!CanAttempt)
        {
            Stream.DirectReadBytes_ = 0;
            return {};
        }
#ifdef _WIN32
        std::array<WSABUF, RelayLaneInput::MaxBufferSize / BufferPool::BlockSize> Buffers;
        if (Input.Buffers.size() > Buffers.size())
        {
            Input.Error = Net::error::invalid_argument;
            return {true, 0};
        }
        std::size_t Count = 0;
        for (const auto& Buffer : Input.Buffers)
        {
            Buffers[Count++] = WSABUF{static_cast<ULONG>(Buffer.size()), static_cast<char*>(Buffer.data())};
        }
        DWORD Bytes = 0;
        DWORD Flags = 0;
        const auto Result = ::WSARecv(Stream.Socket_.native_handle(), Buffers.data(),
            static_cast<DWORD>(Count), &Bytes, &Flags, nullptr, nullptr);
        if (Result == SOCKET_ERROR)
        {
            Input.Error = boost::system::error_code(::WSAGetLastError(), boost::system::system_category());
            Bytes = 0;
        }
        else if (Bytes == 0U)
        {
            Input.Error = Net::error::eof;
        }
#else
        const auto Bytes = Stream.Socket_.read_some(Input.Buffers, Input.Error);
#endif
        if (!Input.Error)
            Stream.DirectReadBytes_ += Bytes;
        if (Bytes != 0 || !IsTransient(Input.Error))
            return {true, Bytes};
        Stream.ImmediateReadsEnabled_ = false;
        Stream.DirectReadBytes_ = 0;
        return {};
    }

    template <class AttemptType>
    auto TcpStreamAccess::TryWriteBatchImpl(AttemptType Input) noexcept
        -> ImmediateAttempt
    {
        auto& Stream = Input.Stream;
        const bool CanAttempt = Stream.NonBlocking_ && Stream.ImmediateWritesEnabled_ &&
            Stream.DirectWriteBytes_ < Stream.DirectImmediateIoBudget_;
        if (!CanAttempt)
        {
            Stream.DirectWriteBytes_ = 0;
            return {};
        }
#ifdef _WIN32
        std::array<WSABUF, RelayLaneInput::MaxBufferSize / BufferPool::BlockSize> Buffers;
        if (Input.Buffers.size() > Buffers.size())
        {
            Input.Error = Net::error::invalid_argument;
            return {true, 0};
        }
        std::size_t Count = 0;
        std::size_t Remaining = Input.Bytes;
        for (const auto& Buffer : Input.Buffers)
        {
            if (Remaining == 0U)
                break;
            const auto Bytes = (std::min)(Remaining, Buffer.size());
            Buffers[Count++] =
                WSABUF{static_cast<ULONG>(Bytes), const_cast<char*>(static_cast<const char*>(Buffer.data()))};
            Remaining -= Bytes;
        }
        DWORD Bytes = 0;
        const auto Result = ::WSASend(Stream.Socket_.native_handle(), Buffers.data(),
            static_cast<DWORD>(Count), &Bytes, 0, nullptr, nullptr);
        if (Result == SOCKET_ERROR)
        {
            Input.Error = boost::system::error_code(::WSAGetLastError(), boost::system::system_category());
            Bytes = 0;
        }
#else
        std::array<iovec, RelayLaneInput::MaxBufferSize / BufferPool::BlockSize> Buffers;
        if (Input.Buffers.size() > Buffers.size())
        {
            Input.Error = Net::error::invalid_argument;
            return {true, 0};
        }
        std::size_t Count = 0;
        std::size_t Remaining = Input.Bytes;
        for (const auto& Buffer : Input.Buffers)
        {
            if (Remaining == 0U)
                break;
            const auto Bytes = (std::min)(Remaining, Buffer.size());
            Buffers[Count++] = iovec{const_cast<void*>(Buffer.data()), Bytes};
            Remaining -= Bytes;
        }
        msghdr Message{};
        Message.msg_iov = Buffers.data();
        Message.msg_iovlen = Count;
        const auto Written = ::sendmsg(Stream.Socket_.native_handle(), &Message, 0);
        std::size_t Bytes = 0;
        if (Written >= 0)
        {
            Bytes = static_cast<std::size_t>(Written);
        }
        if (Written < 0)
            Input.Error = boost::system::error_code(errno, boost::system::system_category());
#endif
        if (!Input.Error)
            Stream.DirectWriteBytes_ += Bytes;
        if (Bytes != 0 || !IsTransient(Input.Error))
            return {true, Bytes};
        Stream.ImmediateWritesEnabled_ = false;
        Stream.DirectWriteBytes_ = 0;
        return {};
    }

    auto TcpStreamAccess::TryWriteBatch(BatchWriteAttempt Input) noexcept
        -> ImmediateAttempt
    {
        return TryWriteBatchImpl(Input);
    }

    auto TcpStreamAccess::TryMutableWriteBatch(MutableBatchWriteAttempt Input) noexcept
        -> ImmediateAttempt
    {
        return TryWriteBatchImpl(Input);
    }

    auto TcpStreamAccess::PrepareImmediateRead(TcpStream& Stream) noexcept
        -> void
    {
        Stream.DirectReadBytes_ = 0;
        Stream.ImmediateReadsEnabled_ = true;
    }

    auto TcpStreamAccess::BeginAsyncRead(TcpStream& Stream) noexcept
        -> void
    {
        Stream.AsyncReadPending_ = true;
    }

    auto TcpStreamAccess::EndAsyncRead(TcpStream& Stream) noexcept
        -> void
    {
        Stream.AsyncReadPending_ = false;
    }

    auto TcpStreamAccess::BeginAsyncWrite(TcpStream& Stream) noexcept
        -> void
    {
        Stream.AsyncWritePending_ = true;
    }

    auto TcpStreamAccess::EndAsyncWrite(TcpStream& Stream) noexcept
        -> void
    {
        Stream.AsyncWritePending_ = false;
    }

    auto TcpStreamAccess::CompleteRead(TcpStream& Stream, const ReadCompletion& Info) noexcept
        -> void
    {
        if (!Info.Error && Info.Bytes != 0U)
        {
            // 满缓冲或大块读取（>=16 KiB）恢复同步即时读，短包/RPC 直走 IOCP 避免多余 WSAEWOULDBLOCK。
            if (Info.Bytes == Info.Capacity || Info.Bytes >= 16384U)
                Stream.ImmediateReadsEnabled_ = true;
            Stream.DirectReadBytes_ = 0U;
        }
    }

    auto TcpStreamAccess::PrepareWrite(TcpStream& Stream) noexcept
        -> void
    {
        Stream.DirectWriteBytes_ = 0;
    }

    auto TcpStreamAccess::PrepareImmediateWrite(TcpStream& Stream) noexcept
        -> void
    {
        Stream.DirectWriteBytes_ = 0;
        Stream.ImmediateWritesEnabled_ = true;
    }

    auto TcpStreamAccess::CompleteWrite(TcpStream& Stream, const std::size_t Bytes,
        const boost::system::error_code& Error) noexcept
        -> void
    {
        if (!Error && Bytes != 0U)
        {
            Stream.ImmediateWritesEnabled_ = true;
            Stream.DirectWriteBytes_ = 0U;
        }
    }

    auto TcpStreamAccess::Socket(TcpStream& Stream) noexcept
        -> Net::ip::tcp::socket&
    {
        return Stream.Socket_;
    }

    auto DirectIoResult(const std::size_t Bytes, const boost::system::error_code& Error) noexcept
        -> Prism::IoResult
    {
        if (!Error)
            return {Bytes, {}};
        return {Bytes, Prism::Fault::FromNative(static_cast<std::error_code>(Error))};
    }

    auto WaitForInitialTcpData(TcpStream& Source)
        -> Net::awaitable<Prism::Fault::Failure>
    {
        auto& Socket = TcpStreamAccess::Socket(Source);
        boost::system::error_code Error;
        TcpStreamAccess::BeginAsyncRead(Source);
        co_await Socket.async_wait(Net::socket_base::wait_read,
            Net::redirect_error(Net::use_awaitable, Error));
        TcpStreamAccess::EndAsyncRead(Source);
        if (!Error)
            TcpStreamAccess::PrepareImmediateRead(Source);
        co_return Prism::Fault::FromNative(static_cast<std::error_code>(Error));
    }

    auto ProbeTcpAfterBufferFailure(TcpStream& Source)
        -> Net::awaitable<Prism::IoResult>
    {
        std::byte Byte;
        boost::system::error_code Error;
        TcpStreamAccess::BeginAsyncRead(Source);
        const auto Bytes = co_await TcpStreamAccess::Socket(Source).async_receive(Net::buffer(&Byte, 1U),
            Net::socket_base::message_peek, Net::redirect_error(Net::use_awaitable, Error));
        TcpStreamAccess::EndAsyncRead(Source);
        if (Bytes == 0U && !Error)
            co_return Prism::IoResult{0U, {Prism::Fault::Code::Eof}};
        co_return DirectIoResult(Bytes, Error);
    }
} // namespace Prism::Transport::Detail
