/** @file RelayLane.cpp @brief 直接读写字节流的有界双向泵。 */
#ifdef _WIN32
#include <winsock2.h>
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cerrno>
#include <sys/socket.h>

#include <unistd.h>
#endif

#include <Prism/Transport/ConnectionLifetime.hpp>
#include <Prism/Transport/RelayLane.hpp>
#include <Prism/Transport/TcpStream.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/container/small_vector.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <thread>
#include <type_traits>
#include <utility>

namespace Prism::Transport
{
    namespace Detail
    {
        struct BatchReadAttempt final
        {
            TcpStream& Stream;
            std::span<const Net::mutable_buffer> Buffers;
            boost::system::error_code& Error;
        };

        struct BatchWriteAttempt final
        {
            TcpStream& Stream;
            std::span<const Net::const_buffer> Buffers;
            std::size_t Bytes;
            boost::system::error_code& Error;
        };

        struct MutableBatchWriteAttempt final
        {
            TcpStream& Stream;
            std::span<const Net::mutable_buffer> Buffers;
            std::size_t Bytes;
            boost::system::error_code& Error;
        };

        namespace
        {
            [[nodiscard]] auto IsTransient(const boost::system::error_code& Error) noexcept -> bool
            {
                return Error == Net::error::would_block || Error == Net::error::try_again ||
                    Error == Net::error::interrupted;
            }
        } // namespace

        struct TcpStreamAccess final
        {
            struct ImmediateAttempt final
            {
                bool HasResult{false};
                std::size_t Bytes{0};
            };

            [[nodiscard]] static auto HasReadPrefix(const TcpStream& Stream) noexcept -> bool
            {
                for (auto Index = Stream.SegmentIndex_; Index < Stream.ReadSegments_.size(); ++Index)
                {
                    const auto& Segment = Stream.ReadSegments_[Index];
                    const auto Offset = Index == Stream.SegmentIndex_ ? Stream.PrefixOffset_ : 0U;
                    if (Offset < Segment.Bytes.size() || Segment.Terminal.Failed())
                        return true;
                }
                return false;
            }

            /** @brief 仅在没有待交付前缀字节时读取下一终态，不消费任何内容。 */
            [[nodiscard]] static auto PendingReadTerminal(const TcpStream& Stream) noexcept
                -> std::optional<Prism::Fault::Failure>
            {
                for (auto Index = Stream.SegmentIndex_; Index < Stream.ReadSegments_.size(); ++Index)
                {
                    const auto& Segment = Stream.ReadSegments_[Index];
                    const auto Offset = Index == Stream.SegmentIndex_ ? Stream.PrefixOffset_ : 0U;
                    if (Offset < Segment.Bytes.size())
                        return std::nullopt;
                    if (Segment.Terminal.Failed())
                        return Segment.Terminal;
                }
                return std::nullopt;
            }

            [[nodiscard]] static auto ReadPrefix(TcpStream& Stream, std::span<std::byte> Buffer) noexcept
                -> std::optional<Prism::IoResult>
            {
                if (Buffer.empty())
                    return Prism::IoResult{};
                while (Stream.SegmentIndex_ < Stream.ReadSegments_.size())
                {
                    auto& Segment = Stream.ReadSegments_[Stream.SegmentIndex_];
                    if (Stream.PrefixOffset_ < Segment.Bytes.size())
                    {
                        const auto Count =
                            (std::min)(Buffer.size(), Segment.Bytes.size() - Stream.PrefixOffset_);
                        std::memcpy(Buffer.data(), Segment.Bytes.data() + Stream.PrefixOffset_, Count);
                        Stream.PrefixOffset_ += Count;
                        if (Stream.PrefixOffset_ != Segment.Bytes.size())
                            return Prism::IoResult{Count, {}};
                        std::vector<std::byte>().swap(Segment.Bytes);
                        Stream.PrefixOffset_ = 0;
                        if (Segment.Terminal.Failed())
                            return Prism::IoResult{Count,
                                Segment.Delivery == TcpReadTerminalDelivery::WithLastPrefix
                                    ? Segment.Terminal
                                    : Prism::Fault::Failure{}};
                        ++Stream.SegmentIndex_;
                        return Prism::IoResult{Count, {}};
                    }
                    if (Segment.Terminal.Failed())
                        return Prism::IoResult{0, Segment.Terminal};
                    ++Stream.SegmentIndex_;
                }
                return std::nullopt;
            }

            [[nodiscard]] static auto TryRead(TcpStream& Stream, std::span<std::byte> Buffer,
                boost::system::error_code& Error) noexcept -> ImmediateAttempt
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

            [[nodiscard]] static auto TryWrite(TcpStream& Stream, std::span<const std::byte> Buffer,
                boost::system::error_code& Error) noexcept -> ImmediateAttempt
            {
                const bool CanAttempt = Stream.NonBlocking_ && Stream.ImmediateWritesEnabled_ &&
                    !Buffer.empty() && Stream.DirectWriteBytes_ < Stream.DirectImmediateIoBudget_;
                if (!CanAttempt)
                {
                    Stream.DirectWriteBytes_ = 0;
                    return {};
                }
                const auto Bytes =
                    Stream.Socket_.write_some(Net::buffer(Buffer.data(), Buffer.size()), Error);
                if (!Error)
                    Stream.DirectWriteBytes_ += Bytes;
                if (Bytes != 0 || !IsTransient(Error))
                    return {true, Bytes};
                Stream.ImmediateWritesEnabled_ = false;
                Stream.DirectWriteBytes_ = 0;
                return {};
            }

            [[nodiscard]] static auto TryReadBatch(BatchReadAttempt Input) noexcept -> ImmediateAttempt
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
                    Buffers[Count++] =
                        WSABUF{static_cast<ULONG>(Buffer.size()), static_cast<char*>(Buffer.data())};
                }
                DWORD Bytes = 0;
                DWORD Flags = 0;
                const auto Result = ::WSARecv(Stream.Socket_.native_handle(), Buffers.data(),
                    static_cast<DWORD>(Count), &Bytes, &Flags, nullptr, nullptr);
                if (Result == SOCKET_ERROR)
                {
                    Input.Error =
                        boost::system::error_code(::WSAGetLastError(), boost::system::system_category());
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

            [[nodiscard]] static auto TryWriteBatch(BatchWriteAttempt Input) noexcept -> ImmediateAttempt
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
                    Buffers[Count++] = WSABUF{static_cast<ULONG>(Bytes),
                        const_cast<char*>(reinterpret_cast<const char*>(Buffer.data()))};
                    Remaining -= Bytes;
                }
                DWORD Bytes = 0;
                const auto Result = ::WSASend(Stream.Socket_.native_handle(), Buffers.data(),
                    static_cast<DWORD>(Count), &Bytes, 0, nullptr, nullptr);
                if (Result == SOCKET_ERROR)
                {
                    Input.Error =
                        boost::system::error_code(::WSAGetLastError(), boost::system::system_category());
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
                const auto Bytes = Written < 0 ? std::size_t{0} : static_cast<std::size_t>(Written);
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

            [[nodiscard]] static auto TryMutableWriteBatch(MutableBatchWriteAttempt Input) noexcept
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
                    Buffers[Count++] = WSABUF{static_cast<ULONG>(Bytes), static_cast<char*>(Buffer.data())};
                    Remaining -= Bytes;
                }
                DWORD Bytes = 0;
                const auto Result = ::WSASend(Stream.Socket_.native_handle(), Buffers.data(),
                    static_cast<DWORD>(Count), &Bytes, 0, nullptr, nullptr);
                if (Result == SOCKET_ERROR)
                {
                    Input.Error =
                        boost::system::error_code(::WSAGetLastError(), boost::system::system_category());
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
                    Buffers[Count++] = iovec{Buffer.data(), Bytes};
                    Remaining -= Bytes;
                }
                msghdr Message{};
                Message.msg_iov = Buffers.data();
                Message.msg_iovlen = Count;
                const auto Written = ::sendmsg(Stream.Socket_.native_handle(), &Message, 0);
                const auto Bytes = Written < 0 ? std::size_t{0} : static_cast<std::size_t>(Written);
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

            static auto PrepareRead(TcpStream& Stream) noexcept -> void
            {
                Stream.DirectReadBytes_ = 0;
            }

            static auto PrepareImmediateRead(TcpStream& Stream) noexcept -> void
            {
                Stream.DirectReadBytes_ = 0;
                Stream.ImmediateReadsEnabled_ = true;
            }

            static auto BeginAsyncRead(TcpStream& Stream) noexcept -> void
            {
                Stream.AsyncReadPending_ = true;
            }

            static auto EndAsyncRead(TcpStream& Stream) noexcept -> void
            {
                Stream.AsyncReadPending_ = false;
            }

            static auto BeginAsyncWrite(TcpStream& Stream) noexcept -> void
            {
                Stream.AsyncWritePending_ = true;
            }

            static auto EndAsyncWrite(TcpStream& Stream) noexcept -> void
            {
                Stream.AsyncWritePending_ = false;
            }

            static auto CompleteRead(TcpStream& Stream, const std::size_t Bytes,
                const boost::system::error_code& Error) noexcept -> void
            {
                if (!Error && Bytes != 0U)
                    Stream.ImmediateReadsEnabled_ = true;
            }

            static auto PrepareWrite(TcpStream& Stream) noexcept -> void
            {
                Stream.DirectWriteBytes_ = 0;
            }

            static auto PrepareImmediateWrite(TcpStream& Stream) noexcept -> void
            {
                Stream.DirectWriteBytes_ = 0;
                Stream.ImmediateWritesEnabled_ = true;
            }

            static auto CompleteWrite(TcpStream& Stream, const std::size_t Bytes,
                const boost::system::error_code& Error) noexcept -> void
            {
                if (!Error && Bytes != 0U)
                    Stream.ImmediateWritesEnabled_ = true;
            }

            [[nodiscard]] static auto Socket(TcpStream& Stream) noexcept -> Net::ip::tcp::socket&
            {
                return Stream.Socket_;
            }
        };
    } // namespace Detail

    namespace
    {
        [[nodiscard]] auto DiagnosticClockTicks() noexcept -> std::uint64_t
        {
#ifdef _WIN32
            LARGE_INTEGER Value{};
            return ::QueryPerformanceCounter(&Value) != 0 ? static_cast<std::uint64_t>(Value.QuadPart) : 0U;
#else
            return static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
#endif
        }

        [[nodiscard]] auto FailureFromException(std::exception_ptr Error) noexcept -> Prism::Fault::Failure;

        class LaneState final : public std::enable_shared_from_this<LaneState>
        {
        public:
            LaneState(RelayLaneInput Input, Net::any_io_executor Executor)
                : Streams{std::move(Input.First), std::move(Input.Second)}, Buffers(*Input.Buffers),
                  BufferSize(Input.BufferSize), Observation(std::move(Input.Observation)),
                  FirstTransfer(std::move(Input.FirstTransfer)), IdleTimeout(Input.IdleTimeout),
                  Worker(std::move(Executor)), WorkerThread(std::this_thread::get_id()),
                  Lifetime(std::move(Input.Lifetime)), Directions(std::move(Input.Directions))
            {
                try
                {
                    if (const auto* Path = std::getenv("PRISM_RELAY_DIAGNOSTICS"))
                        DiagnosticPath = Path;
                    if (!DiagnosticPath.empty())
                        WriteShapes = std::make_unique<std::array<WriteShape, 2>>();
                }
                catch (...)
                {
                    DiagnosticPath.clear();
                    WriteShapes.reset();
                }
                DiagnosticTimingEnabled = std::getenv("PRISM_RELAY_DIAGNOSTICS_TIMING") != nullptr;
                ReadCoalescingEnabled = std::getenv("PRISM_DISABLE_TCP_READ_COALESCING") == nullptr;
            }

            auto Record(const std::size_t Direction, const Prism::Fault::Failure Failure) noexcept -> void
            {
                if (Failure.Succeeded())
                    return;
                if (Output.DirectionFailure[Direction].Succeeded())
                    Output.DirectionFailure[Direction] = Failure;
                RecordFailure(Failure);
            }

            auto RecordFailure(const Prism::Fault::Failure Failure) noexcept -> void
            {
                if (Failure.Succeeded())
                    return;
                if (Output.Failure.Succeeded() || Output.Failure.Code == Prism::Fault::Code::Canceled)
                    Output.Failure = Failure;
            }

            auto Fail(const std::size_t Direction, const Prism::Fault::Failure Failure) noexcept -> void
            {
                Record(Direction, Failure);
                Lifetime->Cancel();
            }

            auto RecordWrite(const std::size_t Direction, const std::size_t Bytes) noexcept -> void
            {
                Output.Total[Direction] += Bytes;
                if (Bytes == 0)
                    return;
                if (WriteShapes)
                    (*WriteShapes)[Direction].Record(Bytes);
                if (IdleTimeout.count() > 0)
                    LastActivity = std::chrono::steady_clock::now();
                if (FirstTransfer && !FirstTransferReported[Direction])
                {
                    FirstTransferReported[Direction] = true;
                    FirstTransfer(Direction);
                }
                if (Observation.Sink)
                {
                    PendingTraffic[Direction] += Bytes;
                    if (PendingTraffic[Direction] >= TrafficBatchSize)
                        FlushTraffic(Direction);
                }
            }

            auto RecordRead(const std::size_t Direction, const std::size_t Bytes) noexcept -> void
            {
                ReadTotal[Direction] += Bytes;
            }

            auto FlushTraffic(const std::size_t Direction) noexcept -> void
            {
                const auto Bytes = std::exchange(PendingTraffic[Direction], 0U);
                if (Bytes == 0U || !Observation.Sink)
                    return;
                const auto Way = Direction == 0 ? Prism::Foundation::TrafficObservation::Direction::Upload
                                                : Prism::Foundation::TrafficObservation::Direction::Download;
                Observation.Transfer(Bytes, Way);
            }

            auto WriteShapeDiagnostics() noexcept -> void
            {
                if (DiagnosticPath.empty() || !WriteShapes)
                    return;
                std::FILE* Stream = nullptr;
#ifdef _WIN32
                (void)::fopen_s(&Stream, DiagnosticPath.c_str(), "a");
#else
                Stream = std::fopen(DiagnosticPath.c_str(), "a");
#endif
                if (!Stream)
                    return;
                for (std::size_t Direction = 0; Direction < WriteShapes->size(); ++Direction)
                {
                    const auto& Shape = (*WriteShapes)[Direction];
                    (void)std::fprintf(Stream,
                        "worker=%llu session=%llu stream=%llu mode=lane-write-shape direction=%zu "
                        "writeCalls=%llu writeBytes=%llu maxWriteBytes=%llu firstWriteQpc=%llu "
                        "lastWriteQpc=%llu bucketBytes=1024 bucketCounts=",
                        static_cast<unsigned long long>(Observation.Owner.Worker.Value()),
                        static_cast<unsigned long long>(Observation.Owner.Session.Value()),
                        static_cast<unsigned long long>(Observation.Owner.Stream.Value()), Direction,
                        static_cast<unsigned long long>(Shape.Calls),
                        static_cast<unsigned long long>(Shape.BytesTotal),
                        static_cast<unsigned long long>(Shape.Maximum),
                        static_cast<unsigned long long>(Shape.FirstQpc),
                        static_cast<unsigned long long>(Shape.LastQpc));
                    auto First = true;
                    for (std::size_t Bucket = 0; Bucket < Shape.Counts.size(); ++Bucket)
                    {
                        if (Shape.Counts[Bucket] == 0)
                            continue;
                        (void)std::fprintf(Stream, "%s%zu:%llu", First ? "" : ",",
                            Bucket * WriteShape::BucketSize,
                            static_cast<unsigned long long>(Shape.Counts[Bucket]));
                        First = false;
                    }
                    (void)std::fprintf(Stream, "\n");
                }
                (void)std::fclose(Stream);
            }

            auto CloseStreams() noexcept -> void
            {
                Streams[0].reset();
                Streams[1].reset();
            }

            auto ReleaseUnusedBuffers() noexcept -> void
            {
                for (auto& Buffer : InitialBuffers)
                    Buffer.reset();
            }

            template <class Handler>
            auto InstallCompletion(Handler HandlerValue) noexcept -> void
            {
                using Value = std::decay_t<Handler>;
                static_assert(
                    sizeof(Value) <= CompletionCapacity && alignof(Value) <= alignof(std::max_align_t));
                static_assert(std::is_nothrow_move_constructible_v<Value>);
                std::construct_at(reinterpret_cast<Value*>(CompletionStorage_), std::move(HandlerValue));
                Completion_ = [](void* Storage)
                {
                    auto* Held = std::launder(reinterpret_cast<Value*>(Storage));
                    Value Completion(std::move(*Held));
                    std::destroy_at(Held);
                    std::move(Completion)();
                };
            }

            auto FrameStarted(const std::size_t Direction) noexcept -> void
            {
                Pumps_[Direction].FrameReturned = false;
            }

            auto FrameReturned(const std::size_t Direction) noexcept -> void
            {
                Pumps_[Direction].FrameReturned = true;
                QueueCompletion();
            }

            auto HandlerStarted(const std::size_t Direction) noexcept -> void
            {
                Pumps_[Direction].HandlerReturned = false;
                Pumps_[Direction].HandlerInvoked = false;
            }

            auto HandlerReturned(const std::size_t Direction, const bool Invoked) noexcept -> void
            {
                auto& Status = Pumps_[Direction];
                Status.HandlerReturned = true;
                Status.HandlerInvoked = Invoked;
                if (!Invoked && !Launching_)
                {
                    RecordFailure({Prism::Fault::Code::IoError});
                    Lifetime->Cancel();
                }
                QueueCompletion();
            }

            auto LaunchFinished() noexcept -> void
            {
                Launching_ = false;
                for (const auto& Status : Pumps_)
                {
                    if (Status.HandlerReturned && !Status.HandlerInvoked)
                    {
                        RecordFailure({Prism::Fault::Code::IoError});
                        Lifetime->Cancel();
                    }
                }
                QueueCompletion();
            }

            struct WriteShape final
            {
                static constexpr std::size_t BucketSize = 1024U;
                static constexpr std::size_t BucketCount = RelayLaneInput::MaxBufferSize / BucketSize + 1U;

                auto Record(const std::size_t Bytes) noexcept -> void
                {
                    const auto Qpc = DiagnosticClockTicks();
                    if (Calls == 0U)
                        FirstQpc = Qpc;
                    LastQpc = Qpc;
                    ++Calls;
                    BytesTotal += Bytes;
                    Maximum = (std::max)(Maximum, Bytes);
                    const auto Bucket = (std::min)(Bytes / BucketSize, BucketCount - 1U);
                    ++Counts[Bucket];
                }

                std::array<std::uint64_t, BucketCount> Counts{};
                std::uint64_t Calls{0};
                std::uint64_t BytesTotal{0};
                std::uint64_t FirstQpc{0};
                std::uint64_t LastQpc{0};
                std::size_t Maximum{0};
            };

            std::array<std::unique_ptr<IByteStream>, 2> Streams;
            BufferPool& Buffers;
            std::size_t BufferSize;
            Prism::Foundation::TrafficObservation Observation;
            std::function<void(std::size_t)> FirstTransfer;
            std::chrono::milliseconds IdleTimeout;
            Net::any_io_executor Worker;
            std::thread::id WorkerThread;
            std::shared_ptr<ConnectionLifetime> Lifetime;
            std::optional<ConnectionLifetime::Directions> Directions;
            RelayLaneResult Output;
            std::array<std::size_t, 2> ReadTotal{};
            std::optional<Net::steady_timer> Idle;
            std::chrono::steady_clock::time_point LastActivity{};
            std::array<bool, 2> FirstTransferReported{};
            std::array<std::size_t, 2> PendingTraffic{};
            std::array<std::optional<BufferLease>, 2> InitialBuffers;
            bool BuffersPrepared{false};
            bool CallerCanceled{false};
            bool IdleStopped{false};
            bool DiagnosticTimingEnabled{false};
            bool ReadCoalescingEnabled{true};
            std::string DiagnosticPath;
            std::unique_ptr<std::array<WriteShape, 2>> WriteShapes;

        private:
            static constexpr std::size_t TrafficBatchSize = 8U * 1024U * 1024U;

            struct PumpStatus final
            {
                bool FrameReturned{true};
                bool HandlerReturned{true};
                bool HandlerInvoked{true};
            };

            [[nodiscard]] auto PumpsReturned() const noexcept -> bool
            {
                for (const auto& Status : Pumps_)
                {
                    if (!Status.FrameReturned || !Status.HandlerReturned)
                        return false;
                }
                return true;
            }

            auto QueueCompletion() noexcept -> void
            {
                if (Launching_ || CompletionPosted_ || !Completion_ || !PumpsReturned())
                    return;
                const auto Complete = [Owner = shared_from_this()]
                {
                    Owner->CompletionPosted_ = false;
                    const auto Completion = std::exchange(Owner->Completion_, nullptr);
                    if (Completion)
                        Completion(Owner->CompletionStorage_);
                };
                CompletionPosted_ = true;
                try
                {
                    Net::post(Worker, Complete);
                }
                catch (...)
                {
                    RecordFailure(FailureFromException(std::current_exception()));
                    Lifetime->Cancel();
                    // QueueCompletion 只由 worker executor 上的 frame/handler 退出触发。
                    // post 分配失败时用 dispatch 先尝试同域内联恢复；最后的直接调用
                    // 保证 RunPumps 不会因没有后续事件而永久悬挂。
                    try
                    {
                        Net::dispatch(Worker, Complete);
                    }
                    catch (...)
                    {
                        CompletionPosted_ = false;
                        RecordFailure({Prism::Fault::Code::ResourceUnavailable});
                        Lifetime->Cancel();
                        if (WorkerThread == std::this_thread::get_id())
                            Complete();
                    }
                }
            }

            static constexpr std::size_t CompletionCapacity = 128;
            std::array<PumpStatus, 2> Pumps_{};
            alignas(std::max_align_t) std::byte CompletionStorage_[CompletionCapacity];
            void (*Completion_)(void*){nullptr};
            bool Launching_{true};
            bool CompletionPosted_{false};
        };

        class FrameReceipt final
        {
        public:
            FrameReceipt(LaneState& Owner, const std::size_t Direction) noexcept
                : Owner_(&Owner), Direction_(Direction)
            {
                Owner_->FrameStarted(Direction_);
            }

            FrameReceipt(const FrameReceipt&) = delete;
            auto operator=(const FrameReceipt&) -> FrameReceipt& = delete;
            FrameReceipt(FrameReceipt&& Other) noexcept
                : Owner_(std::exchange(Other.Owner_, nullptr)), Direction_(Other.Direction_)
            {
            }
            ~FrameReceipt()
            {
                if (Owner_)
                    Owner_->FrameReturned(Direction_);
            }

        private:
            LaneState* Owner_;
            std::size_t Direction_;
        };

        struct PumpInput final
        {
            std::shared_ptr<LaneState> Owner;
            std::size_t Direction;
            FrameReceipt Receipt;
            ConnectionLifetime::IoGuard Guard;
            std::optional<BufferLease> Buffer;
        };

        struct PumpResources final
        {
            ConnectionLifetime::IoGuard FirstGuard;
            ConnectionLifetime::IoGuard SecondGuard;
            std::optional<BufferLease> FirstBuffer;
            std::optional<BufferLease> SecondBuffer;
        };

        [[nodiscard]] auto AcquireBuffers(BufferPool& Pool, const BufferPool::SizeClass Size) noexcept
            -> std::expected<std::array<BufferLease, 2>, Prism::Fault::Failure>
        {
            auto First = Pool.Acquire(Size);
            if (!First)
                return std::unexpected(First.error());
            auto Second = Pool.Acquire(Size);
            if (!Second)
                return std::unexpected(Second.error());
            return std::array<BufferLease, 2>{std::move(*First), std::move(*Second)};
        }

        [[nodiscard]] auto PrepareInitialTcpBuffers(LaneState& Owner) noexcept
            -> std::expected<void, Prism::Fault::Failure>
        {
            if (Owner.BuffersPrepared)
                return {};
            const auto Size = Owner.BufferSize <= BufferPool::SmallSize ? BufferPool::SizeClass::Small
                                                                        : BufferPool::SizeClass::Block;
            auto Buffers = AcquireBuffers(Owner.Buffers, Size);
            if (!Buffers && Size == BufferPool::SizeClass::Block &&
                Buffers.error().Code == Prism::Fault::Code::ResourceUnavailable)
                Buffers = AcquireBuffers(Owner.Buffers, BufferPool::SizeClass::Small);
            if (!Buffers)
                return std::unexpected(Buffers.error());
            Owner.InitialBuffers[0].emplace(std::move((*Buffers)[0]));
            Owner.InitialBuffers[1].emplace(std::move((*Buffers)[1]));
            Owner.BuffersPrepared = true;
            return {};
        }

        [[nodiscard]] auto FailureFromException(const std::exception_ptr Error) noexcept
            -> Prism::Fault::Failure
        {
            try
            {
                if (Error)
                    std::rethrow_exception(Error);
            }
            catch (const std::bad_alloc&)
            {
                return {Prism::Fault::Code::ResourceUnavailable};
            }
            catch (const boost::system::system_error& Value)
            {
                return Prism::Fault::FromNative(static_cast<std::error_code>(Value.code()));
            }
            catch (const std::system_error& Value)
            {
                return Prism::Fault::FromNative(Value.code());
            }
            catch (...)
            {
                return {Prism::Fault::Code::IoError};
            }
            return {};
        }

        auto ArmIdle(const std::shared_ptr<LaneState>& Owner) -> void;

        class IdleCompletion final
        {
        public:
            explicit IdleCompletion(std::weak_ptr<LaneState> Owner) noexcept : Owner_(std::move(Owner))
            {
            }

            auto operator()(const boost::system::error_code Error) -> void
            {
                const auto Owner = Owner_.lock();
                if (!Owner || Owner->IdleStopped || Error == Net::error::operation_aborted)
                    return;
                if (Error)
                {
                    Owner->Fail(0, Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                    return;
                }
                if (std::chrono::steady_clock::now() >= Owner->LastActivity + Owner->IdleTimeout)
                {
                    Owner->Fail(0, {Prism::Fault::Code::Timeout});
                    return;
                }
                try
                {
                    ArmIdle(Owner);
                }
                catch (...)
                {
                    Owner->Fail(0, FailureFromException(std::current_exception()));
                }
            }

        private:
            std::weak_ptr<LaneState> Owner_;
        };

        auto ArmIdle(const std::shared_ptr<LaneState>& Owner) -> void
        {
            Owner->Idle->expires_at(Owner->LastActivity + Owner->IdleTimeout);
            Owner->Idle->async_wait(IdleCompletion{Owner});
        }

        auto StopIdle(LaneState& Owner) noexcept -> void
        {
            Owner.IdleStopped = true;
            if (Owner.Idle)
            {
                try
                {
                    (void)Owner.Idle->cancel();
                }
                catch (...)
                {
                    Owner.RecordFailure(FailureFromException(std::current_exception()));
                }
            }
        }

        struct GenericDiagnostics final
        {
            std::shared_ptr<LaneState> Owner;
            const std::string* Path{nullptr};
            bool Enabled{false};
            bool Entered{false};
            // 已进入 transfer loop；不代表首次 read/write 已成功。
            bool LoopArmed{false};
            std::size_t Direction{0};
            int TcpSource{-1};
            int TcpSink{-1};
            std::size_t ReadCalls{0};
            std::size_t ReadBytes{0};
            std::size_t WriteCalls{0};
            std::size_t WriteBytes{0};
            // 统计所有零字节写结果（包括带错误的结果），不是内核零写完成次数。
            std::size_t ZeroWriteResults{0};
            Prism::Fault::Failure LastReadFailure{};
            Prism::Fault::Failure LastWriteFailure{};
            bool ReadEof{false};
            bool ShutdownAttempted{false};
            bool ShutdownSucceeded{false};
            Prism::Fault::Failure ShutdownFailure{};
            // 取得 write result 后失败/零写，或写前取消导致的写方向失败。
            bool WriteFailed{false};

            auto Initialize(const PumpInput& Input) noexcept -> void
            {
                Direction = Input.Direction;
                if (!Input.Owner || Input.Owner->DiagnosticPath.empty())
                    return;
                Owner = Input.Owner;
                Path = &Owner->DiagnosticPath;
                Enabled = true;
            }

            auto Enter() noexcept -> void
            {
                Entered = true;
            }

            auto ArmLoop() noexcept -> void
            {
                LoopArmed = true;
            }

            auto RecordStreams(const bool Source, const bool Sink) noexcept -> void
            {
                TcpSource = Source ? 1 : 0;
                TcpSink = Sink ? 1 : 0;
            }

            auto RecordRead(const Prism::IoResult& Read) noexcept -> void
            {
                if (!Enabled)
                    return;
                ++ReadCalls;
                ReadBytes += Read.Bytes;
                if (Read.Failure.Failed())
                    LastReadFailure = Read.Failure;
            }

            auto RecordReadFailure(const Prism::Fault::Failure Failure) noexcept -> void
            {
                if (Enabled)
                    LastReadFailure = Failure;
            }

            auto RecordWrite(const Prism::IoResult& Written) noexcept -> void
            {
                if (!Enabled)
                    return;
                ++WriteCalls;
                WriteBytes += Written.Bytes;
                if (Written.Bytes == 0)
                    ++ZeroWriteResults;
                if (Written.Failure.Failed())
                    LastWriteFailure = Written.Failure;
            }

            auto RecordWriteFailure(const Prism::Fault::Failure Failure) noexcept -> void
            {
                if (!Enabled)
                    return;
                LastWriteFailure = Failure;
                WriteFailed = true;
            }

            // EOF 是正常半关闭；ReadEof=1 时 LastReadFailure=Eof 只表示读方向终态。
            auto RecordEof() noexcept -> void
            {
                if (!Enabled)
                    return;
                ReadEof = true;
                ShutdownAttempted = true;
            }

            auto RecordShutdown(const std::expected<void, Prism::Fault::Failure>& Shutdown) noexcept -> void
            {
                if (!Enabled)
                    return;
                ShutdownSucceeded = static_cast<bool>(Shutdown);
                if (!Shutdown)
                    ShutdownFailure = Shutdown.error();
            }

            ~GenericDiagnostics()
            {
                if (!Enabled || !Owner || !Path || Path->empty())
                    return;
                std::FILE* Stream = nullptr;
#ifdef _WIN32
                (void)::fopen_s(&Stream, Path->c_str(), "a");
                const auto ProcessId = static_cast<unsigned long>(::GetCurrentProcessId());
#else
                Stream = std::fopen(Path->c_str(), "a");
                const auto ProcessId = static_cast<unsigned long>(::getpid());
#endif
                if (!Stream)
                    return;
                (void)std::fprintf(Stream,
                    "pid=%lu worker=%llu session=%llu stream=%llu mode=generic direction=%zu "
                    "entered=%d loopArmed=%d tcpSource=%d tcpSink=%d "
                    "readCalls=%zu readBytes=%zu writeCalls=%zu writeBytes=%zu "
                    "zeroWriteResults=%zu readEof=%d shutdownAttempted=%d "
                    "shutdownSucceeded=%d shutdownFailure=%d lastReadFailure=%d "
                    "lastWriteFailure=%d writeFailed=%d failure=%d directionFailure=%d "
                    "lifetimeCanceled=%d\n",
                    ProcessId, static_cast<unsigned long long>(Owner->Observation.Owner.Worker.Value()),
                    static_cast<unsigned long long>(Owner->Observation.Owner.Session.Value()),
                    static_cast<unsigned long long>(Owner->Observation.Owner.Stream.Value()), Direction,
                    Entered ? 1 : 0, LoopArmed ? 1 : 0, TcpSource, TcpSink, ReadCalls, ReadBytes, WriteCalls,
                    WriteBytes, ZeroWriteResults, ReadEof ? 1 : 0, ShutdownAttempted ? 1 : 0,
                    ShutdownSucceeded ? 1 : 0, static_cast<int>(ShutdownFailure.Code),
                    static_cast<int>(LastReadFailure.Code), static_cast<int>(LastWriteFailure.Code),
                    WriteFailed ? 1 : 0, static_cast<int>(Owner->Output.Failure.Code),
                    static_cast<int>(Owner->Output.DirectionFailure[Direction].Code),
                    (Owner->Lifetime && Owner->Lifetime->IsCanceled()) ? 1 : 0);
                std::fclose(Stream);
            }
        };

        [[nodiscard]] auto Pump(PumpInput Input) -> Net::awaitable<void>
        {
            GenericDiagnostics Diagnostics;
            Diagnostics.Initialize(Input);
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
                Diagnostics.Enter();
                auto& Source = *Owner.Streams[Input.Direction];
                auto& Sink = *Owner.Streams[1U - Input.Direction];
                auto* TcpSource = dynamic_cast<TcpStream*>(Owner.Streams[Input.Direction].get());
                auto* TcpSink = dynamic_cast<TcpStream*>(Owner.Streams[1U - Input.Direction].get());
                Diagnostics.RecordStreams(TcpSource != nullptr, TcpSink != nullptr);
                auto Buffer = Input.Buffer->Bytes();
                Buffer = Buffer.first((std::min)(Buffer.size(), Owner.BufferSize));
                Diagnostics.ArmLoop();
                while (true)
                {
                    if (Owner.Lifetime->IsCanceled())
                    {
                        Owner.Fail(Input.Direction, {Prism::Fault::Code::Canceled});
                        break;
                    }
                    const auto Read = TcpSource ? co_await TcpSource->ReadSomeDirect(Buffer)
                                                : co_await Source.ReadSome(Buffer);
                    Diagnostics.RecordRead(Read);
                    if (Read.Bytes > Buffer.size())
                    {
                        Diagnostics.RecordReadFailure({Prism::Fault::Code::InvalidArgument});
                        Owner.Fail(Input.Direction, {Prism::Fault::Code::InvalidArgument});
                        break;
                    }
                    Owner.RecordRead(Input.Direction, Read.Bytes);
                    auto Remaining = std::span<const std::byte>(Buffer.first(Read.Bytes));
                    bool WriteFailed = false;
                    while (!Remaining.empty())
                    {
                        if (Owner.Lifetime->IsCanceled())
                        {
                            Diagnostics.RecordWriteFailure({Prism::Fault::Code::Canceled});
                            Owner.Fail(Input.Direction, {Prism::Fault::Code::Canceled});
                            WriteFailed = true;
                            break;
                        }
                        const auto Written = TcpSink ? co_await TcpSink->WriteSomeDirect(Remaining)
                                                     : co_await Sink.WriteSome(Remaining);
                        Diagnostics.RecordWrite(Written);
                        if (Written.Bytes > Remaining.size())
                        {
                            Diagnostics.RecordWriteFailure({Prism::Fault::Code::InvalidArgument});
                            Owner.Fail(Input.Direction, {Prism::Fault::Code::InvalidArgument});
                            WriteFailed = true;
                            break;
                        }
                        Owner.RecordWrite(Input.Direction, Written.Bytes);
                        Remaining = Remaining.subspan(Written.Bytes);
                        if (Written.Failure.Failed() || Written.Bytes == 0)
                        {
                            const auto Failure = Written.Failure.Failed()
                                ? Written.Failure
                                : Prism::Fault::Failure{Prism::Fault::Code::WouldBlock};
                            Diagnostics.RecordWriteFailure(Failure);
                            Owner.Fail(Input.Direction, Failure);
                            WriteFailed = true;
                            break;
                        }
                    }
                    if (WriteFailed)
                        break;
                    if (Owner.Lifetime->IsCanceled())
                    {
                        Owner.Fail(Input.Direction, {Prism::Fault::Code::Canceled});
                        break;
                    }
                    if (Read.Failure.Code == Prism::Fault::Code::Eof)
                    {
                        Diagnostics.RecordEof();
                        const auto Shutdown =
                            TcpSink ? co_await TcpSink->ShutdownWriteDirect() : co_await Sink.ShutdownWrite();
                        Diagnostics.RecordShutdown(Shutdown);
                        if (!Shutdown)
                            Owner.Fail(Input.Direction, Shutdown.error());
                        break;
                    }
                    if (Read.Failure.Failed())
                    {
                        Owner.Fail(Input.Direction, Read.Failure);
                        break;
                    }
                    if (Read.Bytes == 0)
                    {
                        Diagnostics.RecordReadFailure({Prism::Fault::Code::WouldBlock});
                        Owner.Fail(Input.Direction, {Prism::Fault::Code::WouldBlock});
                        break;
                    }
                }
            }
            catch (...)
            {
                Input.Owner->Fail(Input.Direction, FailureFromException(std::current_exception()));
            }
        }

        [[nodiscard]] auto DirectIoResult(const std::size_t Bytes,
            const boost::system::error_code& Error) noexcept -> Prism::IoResult
        {
            if (!Error)
                return {Bytes, {}};
            return {Bytes, Prism::Fault::FromNative(static_cast<std::error_code>(Error))};
        }

        using TcpMutableBuffers = boost::container::small_vector<Net::mutable_buffer,
            RelayLaneInput::MaxBufferSize / BufferPool::BlockSize>;
        using TcpConstBuffers = boost::container::small_vector<Net::const_buffer,
            RelayLaneInput::MaxBufferSize / BufferPool::BlockSize>;
        using TcpSpareBuffers = std::array<std::optional<BufferLease>,
            RelayLaneInput::MaxBufferSize / BufferPool::BlockSize - 1U>;

        struct TcpReadMetrics final
        {
            bool TimingEnabled{false};
            std::size_t Calls{0};
            std::size_t Direct{0};
            std::size_t Async{0};
            std::size_t SlowAsync{0};
            std::size_t SlowDirect{0};
            std::size_t Full{0};
            std::chrono::nanoseconds DirectWait{};
            std::chrono::nanoseconds MaxDirectWait{};
            std::chrono::nanoseconds AsyncWait{};
            std::chrono::nanoseconds MaxAsyncWait{};
        };

        struct TcpWriteMetrics final
        {
            bool TimingEnabled{false};
            std::size_t Calls{0};
            std::size_t Direct{0};
            std::size_t SlowDirect{0};
            std::chrono::nanoseconds DirectWait{};
            std::chrono::nanoseconds MaxDirectWait{};
            std::size_t Async{0};
            std::size_t SlowAsync{0};
            std::chrono::nanoseconds AsyncWait{};
            std::chrono::nanoseconds MaxAsyncWait{};
        };

        [[nodiscard]] auto RemainingTcpBuffers(const TcpMutableBuffers& Buffers, const std::size_t Used)
            -> TcpMutableBuffers
        {
            TcpMutableBuffers Remaining;
            auto Skip = Used;
            for (const auto& Buffer : Buffers)
            {
                if (Skip >= Buffer.size())
                {
                    Skip -= Buffer.size();
                    continue;
                }
                Remaining.emplace_back(static_cast<std::byte*>(Buffer.data()) + Skip, Buffer.size() - Skip);
                Skip = 0;
            }
            return Remaining;
        }

        [[nodiscard]] auto RemainingTcpBuffers(const TcpConstBuffers& Buffers, const std::size_t Used)
            -> TcpConstBuffers
        {
            TcpConstBuffers Remaining;
            auto Skip = Used;
            for (const auto& Buffer : Buffers)
            {
                if (Skip >= Buffer.size())
                {
                    Skip -= Buffer.size();
                    continue;
                }
                Remaining.emplace_back(static_cast<const std::byte*>(Buffer.data()) + Skip,
                    Buffer.size() - Skip);
                Skip = 0;
            }
            return Remaining;
        }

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

        [[nodiscard]] auto TryReadTcpBatch(TcpStream& Source, std::span<std::byte> PrefixBuffer,
            const TcpMutableBuffers& Buffers) -> std::optional<Prism::IoResult>
        {
            Prism::IoResult Read;
            if (!PrefixBuffer.empty())
            {
                if (const auto Prefix = Detail::TcpStreamAccess::ReadPrefix(Source, PrefixBuffer))
                    Read = *Prefix;
                else
                {
                    boost::system::error_code Error;
                    const auto Attempt = Detail::TcpStreamAccess::TryReadBatch(
                        Detail::BatchReadAttempt{Source, Buffers, Error});
                    if (!Attempt.HasResult)
                        return std::nullopt;
                    Read = DirectIoResult(Attempt.Bytes, Error);
                }
            }
            else
            {
                boost::system::error_code Error;
                const auto Attempt =
                    Detail::TcpStreamAccess::TryReadBatch(Detail::BatchReadAttempt{Source, Buffers, Error});
                if (!Attempt.HasResult)
                    return std::nullopt;
                Read = DirectIoResult(Attempt.Bytes, Error);
            }
            return Read;
        }

        [[nodiscard]] auto TryReadTcpTracked(TcpStream& Source, std::span<std::byte> PrefixBuffer,
            const TcpMutableBuffers& Buffers, TcpReadMetrics& Metrics) -> std::optional<Prism::IoResult>
        {
            std::chrono::steady_clock::time_point Started{};
            if (Metrics.TimingEnabled)
            {
                ++Metrics.Calls;
                Started = std::chrono::steady_clock::now();
            }
            auto Read = TryReadTcpBatch(Source, PrefixBuffer, Buffers);
            if (Metrics.TimingEnabled)
            {
                const auto Elapsed = std::chrono::steady_clock::now() - Started;
                Metrics.DirectWait += Elapsed;
                Metrics.MaxDirectWait = (std::max)(Metrics.MaxDirectWait, Elapsed);
                if (Elapsed >= std::chrono::milliseconds{1})
                    ++Metrics.SlowDirect;
                if (Read)
                    ++Metrics.Direct;
            }
            return Read;
        }

        auto CoalesceTcpRead(LaneState& Owner, const std::size_t Direction, TcpStream& Source,
            const TcpMutableBuffers& Buffers, Prism::IoResult& Read, TcpReadMetrics& Metrics) -> void
        {
            if (Read.Failure.Failed())
                return;
            if (Detail::TcpStreamAccess::HasReadPrefix(Source))
                return;
            const auto Capacity = Net::buffer_size(Buffers);
            while (Read.Bytes < Capacity)
            {
                const auto Remaining = RemainingTcpBuffers(Buffers, Read.Bytes);
                if (Remaining.empty())
                    return;
                const auto Available = TryReadTcpTracked(Source, {}, Remaining, Metrics);
                if (!Available)
                    return;
                if (Available->Bytes > Net::buffer_size(Remaining))
                {
                    Read = {Read.Bytes, {Prism::Fault::Code::InvalidArgument}};
                    return;
                }
                Read.Bytes += Available->Bytes;
                Owner.RecordRead(Direction, Available->Bytes);
                if (Available->Failure.Failed())
                {
                    Read.Failure = Available->Failure;
                    return;
                }
                if (Available->Bytes == 0U)
                    return;
            }
        }

        enum class TcpScatterWriteState
        {
            Complete,
            NeedsAsync,
            Failed
        };

        struct TcpScatterWriteResult final
        {
            TcpScatterWriteState State{TcpScatterWriteState::Complete};
            Prism::Fault::Failure Failure{};
        };

        struct DirectTcpWriteResult final
        {
            TcpScatterWriteResult State{};
            std::size_t Consumed{0};
        };

        [[nodiscard]] auto TryWriteTcpBatch(LaneState& Owner, const std::size_t Direction, TcpStream& Sink,
            const TcpMutableBuffers& Buffers, const std::size_t Total, std::size_t& Consumed)
            -> TcpScatterWriteResult
        {
            while (Consumed < Total)
            {
                if (Owner.Lifetime->IsCanceled())
                    return {TcpScatterWriteState::Failed, {Prism::Fault::Code::Canceled}};
                boost::system::error_code Error;
                const auto Attempt = Consumed == 0U
                    ? Detail::TcpStreamAccess::TryMutableWriteBatch(
                          Detail::MutableBatchWriteAttempt{Sink, Buffers, Total, Error})
                    : [&]
                {
                    const auto MutableBuffers = RemainingTcpBuffers(Buffers, Consumed);
                    TcpConstBuffers RemainingBuffers;
                    for (const auto& Buffer : MutableBuffers)
                        RemainingBuffers.emplace_back(Buffer.data(), Buffer.size());
                    return Detail::TcpStreamAccess::TryWriteBatch(
                        Detail::BatchWriteAttempt{Sink, RemainingBuffers, Total - Consumed, Error});
                }();
                if (!Attempt.HasResult)
                    return {TcpScatterWriteState::NeedsAsync, {}};
                const auto Remaining = Total - Consumed;
                if (Attempt.Bytes > Remaining)
                    return {TcpScatterWriteState::Failed, {Prism::Fault::Code::InvalidArgument}};
                Owner.RecordWrite(Direction, Attempt.Bytes);
                Consumed += Attempt.Bytes;
                const auto Failure = DirectIoResult(Attempt.Bytes, Error).Failure;
                if (Failure.Failed() || Attempt.Bytes == 0U)
                {
                    return {TcpScatterWriteState::Failed,
                        Failure.Failed() ? Failure : Prism::Fault::Failure{Prism::Fault::Code::WouldBlock}};
                }
            }
            return {TcpScatterWriteState::Complete, {}};
        }

        [[nodiscard]] auto ReadTcpAsync(LaneState& Owner, TcpStream& Source, const TcpMutableBuffers& Buffers,
            TcpReadMetrics& Metrics) -> Net::awaitable<Prism::IoResult>
        {
            std::chrono::steady_clock::time_point Started{};
            if (Metrics.TimingEnabled)
            {
                ++Metrics.Async;
                Started = std::chrono::steady_clock::now();
            }
            auto& Socket = Detail::TcpStreamAccess::Socket(Source);
            Detail::TcpStreamAccess::BeginAsyncRead(Source);
            Prism::IoResult Read;
            if (!Socket.non_blocking())
            {
                boost::system::error_code Error;
                const auto Bytes =
                    co_await Socket.async_read_some(Buffers, Net::redirect_error(Net::use_awaitable, Error));
                Detail::TcpStreamAccess::CompleteRead(Source, Bytes, Error);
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
                    Detail::TcpStreamAccess::PrepareImmediateRead(Source);
                    boost::system::error_code Error;
                    const auto Attempt = Detail::TcpStreamAccess::TryReadBatch(
                        Detail::BatchReadAttempt{Source, Buffers, Error});
                    if (!Attempt.HasResult)
                        continue;
                    Read = DirectIoResult(Attempt.Bytes, Error);
                    break;
                }
            }
            Detail::TcpStreamAccess::EndAsyncRead(Source);
            if (Metrics.TimingEnabled)
            {
                const auto Elapsed = std::chrono::steady_clock::now() - Started;
                Metrics.AsyncWait += Elapsed;
                Metrics.MaxAsyncWait = (std::max)(Metrics.MaxAsyncWait, Elapsed);
                if (Elapsed >= std::chrono::milliseconds{1})
                    ++Metrics.SlowAsync;
            }
            co_return Read;
        }

        /** @brief 在首次数据到达或对端关闭前不预约池缓冲。 */
        [[nodiscard]] auto WaitForInitialTcpData(TcpStream& Source) -> Net::awaitable<Prism::Fault::Failure>
        {
            auto& Socket = Detail::TcpStreamAccess::Socket(Source);
            boost::system::error_code Error;
            Detail::TcpStreamAccess::BeginAsyncRead(Source);
            co_await Socket.async_wait(Net::socket_base::wait_read,
                Net::redirect_error(Net::use_awaitable, Error));
            Detail::TcpStreamAccess::EndAsyncRead(Source);
            if (!Error)
                Detail::TcpStreamAccess::PrepareImmediateRead(Source);
            co_return Prism::Fault::FromNative(static_cast<std::error_code>(Error));
        }

        /** @brief 池耗尽时区分空 EOF 和待转发数据，不消耗 socket 中的字节。 */
        [[nodiscard]] auto ProbeTcpAfterBufferFailure(TcpStream& Source) -> Net::awaitable<Prism::IoResult>
        {
            std::byte Byte;
            boost::system::error_code Error;
            Detail::TcpStreamAccess::BeginAsyncRead(Source);
            const auto Bytes =
                co_await Detail::TcpStreamAccess::Socket(Source).async_receive(Net::buffer(&Byte, 1U),
                    Net::socket_base::message_peek, Net::redirect_error(Net::use_awaitable, Error));
            Detail::TcpStreamAccess::EndAsyncRead(Source);
            if (Bytes == 0U && !Error)
                co_return Prism::IoResult{0U, {Prism::Fault::Code::Eof}};
            co_return DirectIoResult(Bytes, Error);
        }

        /** @brief 首次可读后创建活跃 TCP 泵；外层帧保活 Input 直到本协程完成。 */
        [[nodiscard]] auto PumpTcpActive(PumpInput& Input) -> Net::awaitable<void>
        {
            try
            {
                auto& Owner = *Input.Owner;
                auto* Source = static_cast<TcpStream*>(Owner.Streams[Input.Direction].get());
                auto* Sink = static_cast<TcpStream*>(Owner.Streams[1U - Input.Direction].get());
                if (Owner.Lifetime->IsCanceled())
                {
                    Owner.Fail(Input.Direction, {Prism::Fault::Code::Canceled});
                    co_return;
                }
                const auto Prepared = PrepareInitialTcpBuffers(Owner);
                if (!Prepared)
                {
                    const auto Terminal = Detail::TcpStreamAccess::PendingReadTerminal(*Source);
                    if (Terminal)
                    {
                        if (Terminal->Code == Prism::Fault::Code::Eof)
                        {
                            const auto Shutdown = co_await Sink->ShutdownWriteDirect();
                            if (!Shutdown)
                                Owner.Fail(Input.Direction, Shutdown.error());
                        }
                        else
                        {
                            Owner.Fail(Input.Direction, *Terminal);
                        }
                        co_return;
                    }
                    if (!Detail::TcpStreamAccess::HasReadPrefix(*Source))
                    {
                        const auto Probe = co_await ProbeTcpAfterBufferFailure(*Source);
                        if (Owner.Lifetime->IsCanceled())
                        {
                            Owner.Fail(Input.Direction, {Prism::Fault::Code::Canceled});
                            co_return;
                        }
                        if (Probe.Bytes == 0U && Probe.Failure.Code == Prism::Fault::Code::Eof)
                        {
                            const auto Shutdown = co_await Sink->ShutdownWriteDirect();
                            if (!Shutdown)
                                Owner.Fail(Input.Direction, Shutdown.error());
                            co_return;
                        }
                        if (Probe.Bytes == 0U && Probe.Failure.Failed())
                        {
                            Owner.Fail(Input.Direction, Probe.Failure);
                            co_return;
                        }
                    }
                    Owner.Fail(Input.Direction, Prepared.error());
                    co_return;
                }
                Input.Buffer = std::move(Owner.InitialBuffers[Input.Direction]);
                Owner.InitialBuffers[Input.Direction].reset();
                auto BaseBuffer = Input.Buffer->Bytes();
                BaseBuffer = BaseBuffer.first((std::min)(BaseBuffer.size(), Owner.BufferSize));
                TcpSpareBuffers SpareBuffers;
                const auto DesiredSpareBuffers =
                    (Owner.BufferSize + BufferPool::BlockSize - 1U) / BufferPool::BlockSize - 1U;
                for (std::size_t Index = 0; Index < DesiredSpareBuffers; ++Index)
                {
                    if (!Owner.Buffers.HasBlockHeadroom())
                        break;
                    auto Acquired = Owner.Buffers.Acquire(BufferPool::SizeClass::Block);
                    if (!Acquired)
                        break;
                    SpareBuffers[Index].emplace(std::move(*Acquired));
                }
                TcpMutableBuffers Buffers;
                Buffers.emplace_back(BaseBuffer.data(), BaseBuffer.size());
                auto RemainingCapacity = Owner.BufferSize - BaseBuffer.size();
                for (auto& Spare : SpareBuffers)
                {
                    if (!Spare || RemainingCapacity == 0U)
                        break;
                    const auto Bytes = Spare->Bytes();
                    const auto Count = (std::min)(RemainingCapacity, Bytes.size());
                    Buffers.emplace_back(Bytes.data(), Count);
                    RemainingCapacity -= Count;
                }
                TcpReadMetrics ReadMetrics{.TimingEnabled = Owner.DiagnosticTimingEnabled};
                TcpWriteMetrics WriteMetrics{.TimingEnabled = Owner.DiagnosticTimingEnabled};
                Prism::IoResult CurrentRead;
                const auto Initial = TryReadTcpTracked(*Source, BaseBuffer, Buffers, ReadMetrics);
                if (Initial)
                {
                    CurrentRead = *Initial;
                }
                else
                {
                    CurrentRead = co_await ReadTcpAsync(Owner, *Source, Buffers, ReadMetrics);
                }
                if (Owner.Lifetime->IsCanceled())
                {
                    Owner.Fail(Input.Direction, {Prism::Fault::Code::Canceled});
                    co_return;
                }
                if (CurrentRead.Bytes == 0U && CurrentRead.Failure.Code == Prism::Fault::Code::Eof &&
                    Owner.InitialBuffers[1U - Input.Direction])
                {
                    Owner.InitialBuffers[1U - Input.Direction].reset();
                    Owner.BuffersPrepared = false;
                    Input.Buffer.reset();
                    for (auto& Spare : SpareBuffers)
                        Spare.reset();
                    const auto Shutdown = co_await Sink->ShutdownWriteDirect();
                    if (!Shutdown)
                        Owner.Fail(Input.Direction, Shutdown.error());
                    co_return;
                }
                if (CurrentRead.Bytes == Net::buffer_size(Buffers))
                    ++ReadMetrics.Full;
                Owner.RecordRead(Input.Direction, CurrentRead.Bytes);
                if (CurrentRead.Bytes > Net::buffer_size(Buffers))
                {
                    Owner.Fail(Input.Direction, {Prism::Fault::Code::InvalidArgument});
                }

                while (CurrentRead.Bytes <= Net::buffer_size(Buffers))
                {
                    if (Owner.Lifetime->IsCanceled())
                    {
                        Owner.Fail(Input.Direction, {Prism::Fault::Code::Canceled});
                        break;
                    }
                    if (Owner.ReadCoalescingEnabled)
                        CoalesceTcpRead(Owner, Input.Direction, *Source, Buffers, CurrentRead, ReadMetrics);

                    if (CurrentRead.Bytes != 0U)
                    {
                        DirectTcpWriteResult Direct;
                        std::chrono::steady_clock::time_point Started{};
                        if (WriteMetrics.TimingEnabled)
                        {
                            ++WriteMetrics.Calls;
                            ++WriteMetrics.Direct;
                            Started = std::chrono::steady_clock::now();
                        }
                        Direct.State = TryWriteTcpBatch(Owner, Input.Direction, *Sink, Buffers,
                            CurrentRead.Bytes, Direct.Consumed);
                        if (WriteMetrics.TimingEnabled)
                        {
                            const auto Elapsed = std::chrono::steady_clock::now() - Started;
                            WriteMetrics.DirectWait += Elapsed;
                            WriteMetrics.MaxDirectWait = (std::max)(WriteMetrics.MaxDirectWait, Elapsed);
                            if (Elapsed >= std::chrono::milliseconds{1})
                                ++WriteMetrics.SlowDirect;
                        }

                        auto Wrote = Direct.State;
                        if (Direct.State.State == TcpScatterWriteState::NeedsAsync)
                        {
                            std::optional<TcpConstBuffers> Payload;
                            Detail::TcpStreamAccess::BeginAsyncWrite(*Sink);
                            while (Direct.Consumed < CurrentRead.Bytes)
                            {
                                if (Owner.Lifetime->IsCanceled())
                                {
                                    Wrote = {TcpScatterWriteState::Failed, {Prism::Fault::Code::Canceled}};
                                    break;
                                }
                                std::chrono::steady_clock::time_point Started{};
                                if (WriteMetrics.TimingEnabled)
                                {
                                    ++WriteMetrics.Calls;
                                    ++WriteMetrics.Async;
                                    Started = std::chrono::steady_clock::now();
                                }
                                if (!Payload)
                                    Payload.emplace(ToConstTcpBuffers(Buffers, CurrentRead.Bytes));
                                const auto RemainingBuffers = RemainingTcpBuffers(*Payload, Direct.Consumed);
                                auto& Socket = Detail::TcpStreamAccess::Socket(*Sink);
                                std::size_t Written = 0U;
                                boost::system::error_code Error;
                                if (!Socket.non_blocking())
                                {
                                    Written = co_await Socket.async_write_some(RemainingBuffers,
                                        Net::redirect_error(Net::use_awaitable, Error));
                                    Detail::TcpStreamAccess::CompleteWrite(*Sink, Written, Error);
                                }
                                else
                                {
                                    co_await Socket.async_wait(Net::socket_base::wait_write,
                                        Net::redirect_error(Net::use_awaitable, Error));
                                    if (!Error && Owner.Lifetime->IsCanceled())
                                    {
                                        Wrote = {TcpScatterWriteState::Failed,
                                            {Prism::Fault::Code::Canceled}};
                                        break;
                                    }
                                    if (!Error)
                                    {
                                        Detail::TcpStreamAccess::PrepareImmediateWrite(*Sink);
                                        const auto Attempt = Detail::TcpStreamAccess::TryWriteBatch(
                                            Detail::BatchWriteAttempt{*Sink, RemainingBuffers,
                                                CurrentRead.Bytes - Direct.Consumed, Error});
                                        if (!Attempt.HasResult)
                                            continue;
                                        Written = Attempt.Bytes;
                                    }
                                }
                                if (WriteMetrics.TimingEnabled)
                                {
                                    const auto Elapsed = std::chrono::steady_clock::now() - Started;
                                    WriteMetrics.AsyncWait += Elapsed;
                                    WriteMetrics.MaxAsyncWait =
                                        (std::max)(WriteMetrics.MaxAsyncWait, Elapsed);
                                    if (Elapsed >= std::chrono::milliseconds{1})
                                        ++WriteMetrics.SlowAsync;
                                }
                                const auto Remaining = Net::buffer_size(RemainingBuffers);
                                if (Written > Remaining)
                                {
                                    Wrote = {TcpScatterWriteState::Failed,
                                        {Prism::Fault::Code::InvalidArgument}};
                                    break;
                                }
                                Owner.RecordWrite(Input.Direction, Written);
                                Direct.Consumed += Written;
                                const auto Failure = DirectIoResult(Written, Error).Failure;
                                if (Failure.Failed() || Written == 0U)
                                {
                                    Wrote = {TcpScatterWriteState::Failed,
                                        Failure.Failed()
                                            ? Failure
                                            : Prism::Fault::Failure{Prism::Fault::Code::WouldBlock}};
                                    break;
                                }
                                Wrote = {TcpScatterWriteState::Complete, {}};
                            }
                            Detail::TcpStreamAccess::EndAsyncWrite(*Sink);
                        }
                        if (Wrote.State == TcpScatterWriteState::Failed)
                        {
                            Owner.Fail(Input.Direction, Wrote.Failure);
                            break;
                        }
                    }

                    if (Owner.Lifetime->IsCanceled())
                    {
                        Owner.Fail(Input.Direction, {Prism::Fault::Code::Canceled});
                        break;
                    }
                    if (CurrentRead.Failure.Code == Prism::Fault::Code::Eof)
                    {
                        const auto Shutdown = co_await Sink->ShutdownWriteDirect();
                        if (!Shutdown)
                            Owner.Fail(Input.Direction, Shutdown.error());
                        break;
                    }
                    if (CurrentRead.Failure.Failed())
                    {
                        Owner.Fail(Input.Direction, CurrentRead.Failure);
                        break;
                    }
                    if (CurrentRead.Bytes == 0U)
                    {
                        Owner.Fail(Input.Direction, {Prism::Fault::Code::WouldBlock});
                        break;
                    }
                    if (Owner.Lifetime->IsCanceled())
                    {
                        Owner.Fail(Input.Direction, {Prism::Fault::Code::Canceled});
                        break;
                    }

                    const auto Available = TryReadTcpTracked(*Source, BaseBuffer, Buffers, ReadMetrics);
                    if (Available)
                    {
                        CurrentRead = *Available;
                    }
                    else
                    {
                        CurrentRead = co_await ReadTcpAsync(Owner, *Source, Buffers, ReadMetrics);
                    }
                    if (CurrentRead.Bytes == Net::buffer_size(Buffers))
                        ++ReadMetrics.Full;
                    Owner.RecordRead(Input.Direction, CurrentRead.Bytes);
                }
                if (!Owner.DiagnosticPath.empty())
                {
                    std::FILE* Stream = nullptr;
#ifdef _WIN32
                    (void)::fopen_s(&Stream, Owner.DiagnosticPath.c_str(), "a");
#else
                    Stream = std::fopen(Owner.DiagnosticPath.c_str(), "a");
#endif
                    if (Stream)
                    {
                        std::fprintf(Stream,
                            "worker=%llu session=%llu stream=%llu direction=%zu readCalls=%zu "
                            "directReads=%zu directReadSlow=%zu "
                            "directReadMs=%.3f directReadMaxMs=%.3f asyncReads=%zu full=%zu "
                            "readBytes=%zu asyncReadSlow=%zu asyncReadMs=%.3f "
                            "asyncReadMaxMs=%.3f "
                            "writeCalls=%zu directWrites=%zu directWriteSlow=%zu "
                            "directWriteMs=%.3f directWriteMaxMs=%.3f asyncWrites=%zu "
                            "asyncWriteSlow=%zu asyncWriteMs=%.3f asyncWriteMaxMs=%.3f "
                            "failure=%d directionFailure=%d lifetimeCanceled=%d\n",
                            static_cast<unsigned long long>(Owner.Observation.Owner.Worker.Value()),
                            static_cast<unsigned long long>(Owner.Observation.Owner.Session.Value()),
                            static_cast<unsigned long long>(Owner.Observation.Owner.Stream.Value()),
                            Input.Direction, ReadMetrics.Calls, ReadMetrics.Direct, ReadMetrics.SlowDirect,
                            std::chrono::duration<double, std::milli>(ReadMetrics.DirectWait).count(),
                            std::chrono::duration<double, std::milli>(ReadMetrics.MaxDirectWait).count(),
                            ReadMetrics.Async, ReadMetrics.Full, Owner.ReadTotal[Input.Direction],
                            ReadMetrics.SlowAsync,
                            std::chrono::duration<double, std::milli>(ReadMetrics.AsyncWait).count(),
                            std::chrono::duration<double, std::milli>(ReadMetrics.MaxAsyncWait).count(),
                            WriteMetrics.Calls, WriteMetrics.Direct, WriteMetrics.SlowDirect,
                            std::chrono::duration<double, std::milli>(WriteMetrics.DirectWait).count(),
                            std::chrono::duration<double, std::milli>(WriteMetrics.MaxDirectWait).count(),
                            WriteMetrics.Async, WriteMetrics.SlowAsync,
                            std::chrono::duration<double, std::milli>(WriteMetrics.AsyncWait).count(),
                            std::chrono::duration<double, std::milli>(WriteMetrics.MaxAsyncWait).count(),
                            static_cast<int>(Owner.Output.Failure.Code),
                            static_cast<int>(Owner.Output.DirectionFailure[Input.Direction].Code),
                            Owner.Lifetime->IsCanceled() ? 1 : 0);
                        std::fclose(Stream);
                    }
                }
            }
            catch (...)
            {
                Input.Owner->Fail(Input.Direction, FailureFromException(std::current_exception()));
            }
        }

        /** @brief 在首包到达前只保留轻量的 TCP 泵与方向所有权。 */
        [[nodiscard]] auto PumpTcp(PumpInput Input) -> Net::awaitable<void>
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
                if (!Detail::TcpStreamAccess::HasReadPrefix(*Source))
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
                co_await PumpTcpActive(Input);
            }
            catch (...)
            {
                Input.Owner->Fail(Input.Direction, FailureFromException(std::current_exception()));
            }
        }

        class CancelOwner final
        {
        public:
            explicit CancelOwner(std::shared_ptr<LaneState> Owner) noexcept : Owner_(std::move(Owner))
            {
            }

            auto operator()() const noexcept -> void
            {
                Owner_->CallerCanceled = true;
                Owner_->Lifetime->Cancel();
            }

        private:
            std::shared_ptr<LaneState> Owner_;
        };

        class ParentCancelHandler final
        {
        public:
            explicit ParentCancelHandler(std::weak_ptr<LaneState> Owner) noexcept : Owner_(std::move(Owner))
            {
            }

            auto operator()(const Net::cancellation_type_t Type) const noexcept -> void
            {
                if (Type == Net::cancellation_type::none)
                    return;
                const auto Owner = Owner_.lock();
                if (!Owner)
                    return;
                try
                {
                    Net::post(Owner->Worker, CancelOwner{Owner});
                }
                catch (...)
                {
                    try
                    {
                        Net::dispatch(Owner->Worker, CancelOwner{Owner});
                    }
                    catch (...)
                    {
                        Owner->RecordFailure({Prism::Fault::Code::ResourceUnavailable});
                        if (Owner->WorkerThread == std::this_thread::get_id())
                            CancelOwner{Owner}();
                    }
                }
            }

        private:
            std::weak_ptr<LaneState> Owner_;
        };

        class ParentCancellation final
        {
        public:
            ParentCancellation(Net::cancellation_slot Slot, const std::shared_ptr<LaneState>& Owner)
                : Slot_(Slot)
            {
                if (!Slot_.is_connected())
                    return;
                Slot_.assign(ParentCancelHandler{Owner});
            }

            ~ParentCancellation()
            {
                if (Slot_.is_connected())
                    Slot_.clear();
            }

        private:
            Net::cancellation_slot Slot_;
        };

        class PumpCompletion final
        {
        public:
            PumpCompletion(std::shared_ptr<LaneState> Owner, const std::size_t Direction) noexcept
                : Owner_(std::move(Owner)), Direction_(Direction)
            {
                Owner_->HandlerStarted(Direction_);
            }

            PumpCompletion(const PumpCompletion&) = delete;
            auto operator=(const PumpCompletion&) -> PumpCompletion& = delete;
            PumpCompletion(PumpCompletion&& Other) noexcept
                : Owner_(std::move(Other.Owner_)), Direction_(Other.Direction_), Invoked_(Other.Invoked_)
            {
            }
            ~PumpCompletion()
            {
                if (Owner_)
                    Owner_->HandlerReturned(Direction_, Invoked_);
            }

            auto operator()(const std::exception_ptr Error) noexcept -> void
            {
                Invoked_ = true;
                if (Error)
                    Owner_->Fail(Direction_, FailureFromException(Error));
            }

        private:
            std::shared_ptr<LaneState> Owner_;
            std::size_t Direction_;
            bool Invoked_{false};
        };

        auto LaunchPump(PumpInput Input) -> void
        {
            const auto Owner = Input.Owner;
            const auto Direction = Input.Direction;
            const auto Executor = Owner->Streams[Direction]->Executor();
            const auto IsTcp = dynamic_cast<TcpStream*>(Owner->Streams[Direction].get()) != nullptr &&
                dynamic_cast<TcpStream*>(Owner->Streams[1U - Direction].get()) != nullptr;
            auto Task = IsTcp ? PumpTcp(std::move(Input)) : Pump(std::move(Input));
            auto Completion = PumpCompletion(Owner, Direction);
            const auto Way = static_cast<ConnectionLifetime::Direction>(Direction);
            Net::co_spawn(Executor, std::move(Task),
                Net::bind_cancellation_slot(Owner->Lifetime->Slot(Way), std::move(Completion)));
        }

        auto LaunchPumps(const std::shared_ptr<LaneState>& Owner, PumpResources Resources) noexcept -> void
        {
            try
            {
                LaunchPump(PumpInput{Owner, 0U, FrameReceipt(*Owner, 0U), std::move(Resources.FirstGuard),
                    std::move(Resources.FirstBuffer)});
                if (!Owner->Lifetime->IsCanceled())
                {
                    LaunchPump(PumpInput{Owner, 1U, FrameReceipt(*Owner, 1U),
                        std::move(Resources.SecondGuard), std::move(Resources.SecondBuffer)});
                }
            }
            catch (...)
            {
                Owner->RecordFailure(FailureFromException(std::current_exception()));
                Owner->Lifetime->Cancel();
            }
            Owner->LaunchFinished();
        }

        [[nodiscard]] auto RunPumps(std::shared_ptr<LaneState> Owner, PumpResources Resources)
        {
            auto Token = Net::deferred;
            return Net::async_initiate<decltype(Token), void()>(
                [Owner = std::move(Owner), Resources = std::move(Resources)](auto Handler) mutable noexcept
                {
                    Owner->InstallCompletion(std::move(Handler));
                    LaunchPumps(Owner, std::move(Resources));
                },
                Token);
        }

        [[nodiscard]] auto RunOnWorker(const std::shared_ptr<LaneState> Owner)
            -> Net::awaitable<RelayLaneResult>
        {
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            std::exception_ptr Error;
            try
            {
                ParentCancellation Parent(Cancellation.slot(), Owner);
                if (!!Cancellation.cancelled())
                {
                    Owner->RecordFailure({Prism::Fault::Code::Canceled});
                }
                else
                {
                    if (Owner->IdleTimeout.count() > 0)
                    {
                        Owner->LastActivity = std::chrono::steady_clock::now();
                        Owner->Idle.emplace(Owner->Streams[0]->Executor());
                        ArmIdle(Owner);
                    }
                    auto FirstGuard = Owner->Directions->TakeFirst();
                    auto SecondGuard = Owner->Directions->TakeSecond();
                    if (!FirstGuard || !SecondGuard)
                    {
                        Owner->RecordFailure({Prism::Fault::Code::Canceled});
                    }
                    else
                    {
                        PumpResources Resources{std::move(*FirstGuard), std::move(*SecondGuard), {}, {}};
                        const bool IsTcp = dynamic_cast<TcpStream*>(Owner->Streams[0].get()) != nullptr &&
                            dynamic_cast<TcpStream*>(Owner->Streams[1].get()) != nullptr;
                        bool Ready = true;
                        if (!IsTcp)
                        {
                            const auto Size = Owner->BufferSize <= BufferPool::SmallSize
                                ? BufferPool::SizeClass::Small
                                : BufferPool::SizeClass::Block;
                            auto Buffers = AcquireBuffers(Owner->Buffers, Size);
                            if (!Buffers && Size == BufferPool::SizeClass::Block &&
                                Buffers.error().Code == Prism::Fault::Code::ResourceUnavailable)
                                Buffers = AcquireBuffers(Owner->Buffers, BufferPool::SizeClass::Small);
                            if (!Buffers)
                            {
                                Owner->RecordFailure(Buffers.error());
                                Ready = false;
                            }
                            else
                            {
                                Resources.FirstBuffer.emplace(std::move((*Buffers)[0]));
                                Resources.SecondBuffer.emplace(std::move((*Buffers)[1]));
                            }
                        }
                        if (Ready)
                            co_await RunPumps(Owner, std::move(Resources));
                    }
                }
            }
            catch (...)
            {
                Error = std::current_exception();
                Owner->Lifetime->Cancel();
            }
            StopIdle(*Owner);
            if (Error)
                Owner->RecordFailure(FailureFromException(Error));
            Owner->Directions.reset();
            bool DrainReady = false;
            const auto Draining = Owner->Lifetime->BeginDrain();
            if (!Draining)
                Owner->RecordFailure(Draining.error());
            else if (*Draining)
            {
                co_await Owner->Lifetime->WaitForIdle();
                DrainReady = true;
            }
            else
                DrainReady = true;
            Owner->RecordFailure(Owner->Lifetime->CancellationFailure());
            if (Owner->CallerCanceled)
                Owner->RecordFailure({Prism::Fault::Code::Canceled});
            Owner->FlushTraffic(0U);
            Owner->FlushTraffic(1U);
            Owner->WriteShapeDiagnostics();
            if (Owner->Output.Failure.Succeeded() &&
                (Owner->ReadTotal[0] != Owner->Output.Total[0] ||
                    Owner->ReadTotal[1] != Owner->Output.Total[1]))
            {
                Owner->RecordFailure({Prism::Fault::Code::IoError});
            }
            if (DrainReady)
            {
                Owner->ReleaseUnusedBuffers();
                Owner->CloseStreams();
            }
            co_return Owner->Output;
        }

        [[nodiscard]] auto HasValidOwnership(const RelayLaneInput& Input) noexcept -> bool
        {
            return Input.First && Input.Second && Input.Buffers && Input.Lifetime && Input.Directions &&
                Input.Directions->IsFor(*Input.Lifetime);
        }

        [[nodiscard]] auto RejectInput(RelayLaneInput& Input, const Prism::Fault::Failure Failure,
            const Net::any_io_executor& Executor) noexcept -> RelayLaneResult
        {
            if (Input.Lifetime && Input.Lifetime->Executor() == Executor)
                Input.Lifetime->Cancel();
            Input.Directions.reset();
            Input.First.reset();
            Input.Second.reset();
            return RelayLaneResult{.Failure = Failure};
        }
    } // namespace

    auto RelayLane::Run(RelayLaneInput Input) -> Net::awaitable<RelayLaneResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        const auto Executor = co_await Net::this_coro::executor;
        if (!!Cancellation.cancelled())
            co_return RejectInput(Input, {Prism::Fault::Code::Canceled}, Executor);
        co_await Net::this_coro::reset_cancellation_state(Net::enable_total_cancellation());
        if (!HasValidOwnership(Input))
            co_return RejectInput(Input, {Prism::Fault::Code::InvalidArgument}, Executor);
        if (Input.BufferSize < 2U || Input.BufferSize > RelayLaneInput::MaxBufferSize)
            co_return RejectInput(Input, {Prism::Fault::Code::InvalidArgument}, Executor);
        std::shared_ptr<LaneState> Owner;
        try
        {
            if (Input.First->Executor() != Executor || Input.Second->Executor() != Executor ||
                Input.Lifetime->Executor() != Executor)
                co_return RejectInput(Input, {Prism::Fault::Code::InvalidArgument}, Executor);
            Owner = std::make_shared<LaneState>(std::move(Input), Executor);
        }
        catch (...)
        {
            co_return RejectInput(Input, FailureFromException(std::current_exception()), Executor);
        }
        co_return co_await RunOnWorker(std::move(Owner));
    }
} // namespace Prism::Transport
