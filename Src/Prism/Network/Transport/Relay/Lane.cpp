/** @file Lane.cpp @brief 直接读写字节流的有界双向泵。 */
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

#include <Prism/Network/Transport/Activity/ConnLifetime.hpp>
#include <Prism/Network/Transport/Relay/Lane.hpp>
#include <Prism/Network/Transport/Stream/PrefixIo.hpp>
#include <Prism/Network/Transport/Stream/TcpStream.hpp>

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
#include <vector>

namespace Prism::Transport
{
    namespace Detail
    {
        /** @brief 保存一次 TCP 批量读取的流、缓冲和错误输出。 */
        struct BatchReadAttempt final
        {
            /** @brief 待读取的 TCP 流。 */
            TcpStream& Stream;
            /** @brief 借用的批量接收窗口。 */
            std::span<const Net::mutable_buffer> Buffers;
            /** @brief 接收本次尝试原生错误的位置。 */
            boost::system::error_code& Error;
        };

        /** @brief 保存一次 TCP 批量写入的流、缓冲和进度。 */
        struct BatchWriteAttempt final
        {
            /** @brief 待写入的 TCP 流。 */
            TcpStream& Stream;
            /** @brief 借用的批量只读输入窗口。 */
            std::span<const Net::const_buffer> Buffers;
            /** @brief 本次最多写入的字节数。 */
            std::size_t Bytes;
            /** @brief 接收本次尝试原生错误的位置。 */
            boost::system::error_code& Error;
        };

        /** @brief 保存使用可写缓冲序列的 TCP 批量写入参数。 */
        struct MutableBatchWriteAttempt final
        {
            /** @brief 待写入的 TCP 流。 */
            TcpStream& Stream;
            /** @brief 借用的可写窗口序列，写入时只读取其内容。 */
            std::span<const Net::mutable_buffer> Buffers;
            /** @brief 本次最多写入的字节数。 */
            std::size_t Bytes;
            /** @brief 接收本次尝试原生错误的位置。 */
            boost::system::error_code& Error;
        };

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

        /** @brief 集中访问 TCP 流的中继读写和状态。 */
        struct TcpStreamAccess final
        {
            /** @brief 记录即时 I/O 尝试是否有结果及处理字节数。 */
            struct ImmediateAttempt final
            {
                /** @brief 是否已经取得可交付的即时结果。 */
                bool HasResult{false};
                /** @brief 本次即时操作处理的字节数。 */
                std::size_t Bytes{0};
            };

            /**
             * @brief 检查是否还有预读字节或保存的读取终态。
             * @param Stream 待检查的 TCP 流。
             * @return 存在未交付字节或终态时为 true，否则为 false。
             */
            [[nodiscard]] static auto HasReadPrefix(const TcpStream& Stream) noexcept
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

            /**
             * @brief 查询下一读取终态，不消费预读内容。
             * @param Stream 待检查的 TCP 流。
             * @return 前面没有待交付字节且存在终态时返回该失败，否则为空。
             */
            [[nodiscard]] static auto PendingReadTerminal(const TcpStream& Stream) noexcept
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

            /**
             * @brief 消费并交付 TCP 流中的一段预读数据或终态。
             * @param[in,out] Stream 持有预读分段和消费位置的 TCP 流。
             * @param[out] Buffer 接收预读字节的缓冲。
             * @return 有预读结果时交付字节数和终态；非空缓冲无待交付内容时为空，空缓冲返回零字节成功。
             */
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

            /**
             * @brief 尝试在非阻塞 socket 上即时读取。
             * @param[in,out] Stream 提供 socket 并记录即时读取预算的 TCP 流。
             * @param[out] Buffer 接收读取字节的缓冲。
             * @param[out] Error 执行 socket 操作时接收原生错误的位置。
             * @return 有可交付即时结果时标记 HasResult，否则需要异步等待。
             */
            [[nodiscard]] static auto TryRead(TcpStream& Stream, std::span<std::byte> Buffer,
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

            /**
             * @brief 尝试在非阻塞 socket 上即时写入。
             * @param[in,out] Stream 提供 socket 并记录即时写入预算的 TCP 流。
             * @param Buffer 本次写入的只读缓冲。
             * @param[out] Error 执行 socket 操作时接收原生错误的位置。
             * @return 有可交付即时结果时标记 HasResult，否则需要异步等待。
             */
            [[nodiscard]] static auto TryWrite(TcpStream& Stream, std::span<const std::byte> Buffer,
                boost::system::error_code& Error) noexcept
                -> ImmediateAttempt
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

            /**
             * @brief 尝试向多个缓冲窗口即时读取 TCP 数据。
             * @param Input 借用的 TCP 流、接收窗口及错误输出。
             * @return 有可交付即时结果时标记 HasResult，否则需要异步等待。
             */
            [[nodiscard]] static auto TryReadBatch(BatchReadAttempt Input) noexcept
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

            /**
             * @brief 尝试即时写入只读或可写缓冲窗口序列。
             * @tparam AttemptType 批量写入尝试类型。
             * @param Input 借用的 TCP 流、输入窗口、字节上限及错误输出。
             * @return 有可交付即时结果时标记 HasResult，否则需要异步等待。
             */
            template <class AttemptType>
            [[nodiscard]] static auto TryWriteBatchImpl(AttemptType Input) noexcept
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
                    Buffers[Count++] = WSABUF{static_cast<ULONG>(Bytes),
                        const_cast<char*>(static_cast<const char*>(Buffer.data()))};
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

            /**
             * @brief 尝试即时写入多个只读缓冲窗口。
             * @param Input 借用的 TCP 流、输入窗口、字节上限及错误输出。
             * @return 有可交付即时结果时标记 HasResult，否则需要异步等待。
             */
            [[nodiscard]] static auto TryWriteBatch(BatchWriteAttempt Input) noexcept
                -> ImmediateAttempt
            {
                return TryWriteBatchImpl(Input);
            }

            /**
             * @brief 尝试从多个可写窗口即时发送数据。
             * @param Input 借用的 TCP 流、输入窗口、字节上限及错误输出。
             * @return 有可交付即时结果时标记 HasResult，否则需要异步等待。
             */
            [[nodiscard]] static auto TryMutableWriteBatch(MutableBatchWriteAttempt Input) noexcept
                -> ImmediateAttempt
            {
                return TryWriteBatchImpl(Input);
            }

            /**
             * @brief 重置 TCP 即时读取的字节预算。
             * @param[in,out] Stream 待读取的 TCP 流。
             */
            static auto PrepareRead(TcpStream& Stream) noexcept
                -> void
            {
                Stream.DirectReadBytes_ = 0;
            }

            /**
             * @brief 重置预算并重新允许即时读取。
             * @param[in,out] Stream 待读取的 TCP 流。
             */
            static auto PrepareImmediateRead(TcpStream& Stream) noexcept
                -> void
            {
                Stream.DirectReadBytes_ = 0;
                Stream.ImmediateReadsEnabled_ = true;
            }

            /**
             * @brief 标记异步读取开始。
             * @param[in,out] Stream 持有读取状态的 TCP 流。
             */
            static auto BeginAsyncRead(TcpStream& Stream) noexcept
                -> void
            {
                Stream.AsyncReadPending_ = true;
            }

            /**
             * @brief 标记异步读取已结束。
             * @param[in,out] Stream 持有读取状态的 TCP 流。
             */
            static auto EndAsyncRead(TcpStream& Stream) noexcept
                -> void
            {
                Stream.AsyncReadPending_ = false;
            }

            /**
             * @brief 标记异步写入开始。
             * @param[in,out] Stream 持有写入状态的 TCP 流。
             */
            static auto BeginAsyncWrite(TcpStream& Stream) noexcept
                -> void
            {
                Stream.AsyncWritePending_ = true;
            }

            /**
             * @brief 标记异步写入已结束。
             * @param[in,out] Stream 持有写入状态的 TCP 流。
             */
            static auto EndAsyncWrite(TcpStream& Stream) noexcept
                -> void
            {
                Stream.AsyncWritePending_ = false;
            }

            /** @brief 异步读取完成统计，用于恢复即时读判定。 */
            struct ReadCompletion final
            {
                std::size_t Bytes{0U};
                std::size_t Capacity{0U};
                const boost::system::error_code& Error;
            };

            /**
             * @brief 根据异步读取结果决定是否恢复即时读取。
             * @param[in,out] Stream 持有即时读取状态的 TCP 流。
             * @param Info 本次读取字节数、缓冲容量和原生错误。
             */
            static auto CompleteRead(TcpStream& Stream, const ReadCompletion& Info) noexcept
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

            /**
             * @brief 重置 TCP 即时写入的字节预算。
             * @param[in,out] Stream 待写入的 TCP 流。
             */
            static auto PrepareWrite(TcpStream& Stream) noexcept
                -> void
            {
                Stream.DirectWriteBytes_ = 0;
            }

            /**
             * @brief 重置预算并重新允许即时写入。
             * @param[in,out] Stream 待写入的 TCP 流。
             */
            static auto PrepareImmediateWrite(TcpStream& Stream) noexcept
                -> void
            {
                Stream.DirectWriteBytes_ = 0;
                Stream.ImmediateWritesEnabled_ = true;
            }

            /**
             * @brief 根据异步写入结果决定是否恢复即时写入。
             * @param[in,out] Stream 持有即时写入状态的 TCP 流。
             * @param Bytes 本次写入的字节数。
             * @param Error 本次写入的原生错误。
             */
            static auto CompleteWrite(TcpStream& Stream, const std::size_t Bytes,
                const boost::system::error_code& Error) noexcept
                -> void
            {
                if (!Error && Bytes != 0U)
                {
                    Stream.ImmediateWritesEnabled_ = true;
                    Stream.DirectWriteBytes_ = 0U;
                }
            }

            /**
             * @brief 获取 TCP 流持有的 socket。
             * @param Stream 提供 socket 的 TCP 流。
             * @return 借用的 socket 引用，有效期不超过该流。
             */
            [[nodiscard]] static auto Socket(TcpStream& Stream) noexcept
                -> Net::ip::tcp::socket&
            {
                return Stream.Socket_;
            }
        };
    } // namespace Detail

    namespace
    {
        /**
         * @brief 将中继异常转换为领域失败。
         * @param Error 待转换的异常；空异常指针表示无失败。
         * @return 内存、原生系统或其他异常对应的失败；无异常时返回成功。
         */
        [[nodiscard]] auto FailureFromException(std::exception_ptr Error) noexcept
            -> Prism::Fault::Failure;

        /** @brief 保存双向中继的资源、进度和完成状态。 */
        class LaneState final : public std::enable_shared_from_this<LaneState>
        {
        public:
            /**
             * @brief 接管两条中继流和生命周期状态。
             * @param Input 按值移交的中继资源和观察配置；缓冲池须保持有效。
             * @param Executor 中继 worker 使用的执行器。
             */
            LaneState(RelayLaneInput Input, Net::any_io_executor Executor)
                : Streams{std::move(Input.First), std::move(Input.Second)}, Buffers(*Input.Buffers),
                  BufferSize(Input.BufferSize), Observation(std::move(Input.Observation)),
                  FirstTransfer(std::move(Input.FirstTransfer)), IdleTimeout(Input.IdleTimeout),
                  Worker(std::move(Executor)), WorkerThread(std::this_thread::get_id()),
                  Lifetime(std::move(Input.Lifetime)), Directions(std::move(Input.Directions))
            {
            }

            /**
             * @brief 记录指定方向的首个失败并更新整体失败。
             * @param Direction 方向下标，须为 0 或 1。
             * @param Failure 待记录的结果；成功值被忽略。
             */
            auto Record(const std::size_t Direction, const Prism::Fault::Failure Failure) noexcept
                -> void
            {
                if (Failure.Succeeded())
                    return;
                if (Output.DirectionFailure[Direction].Succeeded())
                    Output.DirectionFailure[Direction] = Failure;
                RecordFailure(Failure);
            }

            /**
             * @brief 记录整体失败；已有取消原因可被后续失败替换。
             * @param Failure 待记录的结果；成功值被忽略。
             */
            auto RecordFailure(const Prism::Fault::Failure Failure) noexcept
                -> void
            {
                if (Failure.Succeeded())
                    return;
                if (Output.Failure.Succeeded() || Output.Failure.Code == Prism::Fault::Code::Canceled)
                    Output.Failure = Failure;
            }

            /**
             * @brief 记录方向失败并请求取消中继生命周期。
             * @param Direction 方向下标，须为 0 或 1。
             * @param Failure 待记录的失败。
             */
            auto Fail(const std::size_t Direction, const Prism::Fault::Failure Failure) noexcept
                -> void
            {
                Record(Direction, Failure);
                Lifetime->Cancel();
            }

            /**
             * @brief 记录写入进度，并按需要通知首字节和刷新流量。
             * @param Direction 方向下标，须为 0 或 1。
             * @param Bytes 本次写入的字节数。
             */
            auto RecordWrite(const std::size_t Direction, const std::size_t Bytes) noexcept
                -> void
            {
                Output.Total[Direction] += Bytes;
                if (Bytes == 0)
                    return;
                if (IdleTimeout.count() > 0)
                    ActivitySeen = true;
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

            /**
             * @brief 累计一个方向读取的字节数。
             * @param Direction 方向下标，须为 0 或 1。
             * @param Bytes 本次读取的字节数。
             */
            auto RecordRead(const std::size_t Direction, const std::size_t Bytes) noexcept
                -> void
            {
                ReadTotal[Direction] += Bytes;
            }

            /** @brief 是否需要在工作线程上检查超时或提交字节进度。 */
            [[nodiscard]] auto NeedsTick() const noexcept
                -> bool
            {
                return IdleTimeout.count() > 0 || Observation.Sink;
            }

            /** @brief 是否允许共享工作线程时钟。 */
            [[nodiscard]] auto CanShareTick() const noexcept
                -> bool
            {
                return IdleTimeout.count() <= 0 || IdleTimeout >= std::chrono::milliseconds(1000);
            }

            /**
             * @brief 双向写入与定时器在同一执行域，按时钟合并增量。
             * @param Now 当前单调时刻。
             * @return 已达到空闲期限时返回 true。
             */
            [[nodiscard]] auto OnTick(const std::chrono::steady_clock::time_point Now) noexcept
                -> bool
            {
                Observation.PublishProgress(PendingTraffic);
                if (IdleTimeout.count() <= 0)
                {
                    return false;
                }
                if (std::exchange(ActivitySeen, false))
                {
                    LastActivity = Now;
                }
                return Now >= LastActivity + IdleTimeout;
            }

            /**
             * @brief 将指定方向累积的流量交给观察器。
             * @param Direction 方向下标，须为 0 或 1。
             */
            auto FlushTraffic(const std::size_t Direction) noexcept
                -> void
            {
                const auto Bytes = std::exchange(PendingTraffic[Direction], 0U);
                if (Bytes == 0U || !Observation.Sink)
                    return;
                auto Way = Prism::Foundation::TrafficObservation::Direction::Download;
                if (Direction == 0)
                {
                    Way = Prism::Foundation::TrafficObservation::Direction::Upload;
                }
                Observation.Transfer(Bytes, Way);
            }

            /** @brief 释放本状态持有的两条流。 */
            auto CloseStreams() noexcept
                -> void
            {
                Streams[0].reset();
                Streams[1].reset();
            }

            /** @brief 归还尚未移交给方向泵的初始缓冲。 */
            auto ReleaseUnusedBuffers() noexcept
                -> void
            {
                for (auto& Buffer : InitialBuffers)
                    Buffer.reset();
            }

            /**
             * @brief 在内置存储中接管一次完成处理器。
             * @tparam Handler 完成处理器类型，须满足内置存储的大小和移动约束。
             * @param HandlerValue 按值移交的处理器。
             */
            template <class Handler>
            auto InstallCompletion(Handler HandlerValue) noexcept
                -> void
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

            /**
             * @brief 标记方向泵的协程帧已进入。
             * @param Direction 方向下标，须为 0 或 1。
             */
            auto FrameStarted(const std::size_t Direction) noexcept
                -> void
            {
                Pumps_[Direction].FrameReturned = false;
            }

            /**
             * @brief 标记方向泵的协程帧已返回，并尝试交付完成。
             * @param Direction 方向下标，须为 0 或 1。
             */
            auto FrameReturned(const std::size_t Direction) noexcept
                -> void
            {
                Pumps_[Direction].FrameReturned = true;
                QueueCompletion(true);
            }

            /**
             * @brief 标记方向泵的完成处理器尚未调用或返回。
             * @param Direction 方向下标，须为 0 或 1。
             */
            auto HandlerStarted(const std::size_t Direction) noexcept
                -> void
            {
                Pumps_[Direction].HandlerReturned = false;
                Pumps_[Direction].HandlerInvoked = false;
            }

            /**
             * @brief 登记处理器是否调用并已返回，必要时记录失败。
             * @param Direction 方向下标，须为 0 或 1。
             * @param Invoked 处理器是否实际执行。
             */
            auto HandlerReturned(const std::size_t Direction, const bool Invoked) noexcept
                -> void
            {
                auto& Status = Pumps_[Direction];
                Status.HandlerReturned = true;
                Status.HandlerInvoked = Invoked;
                if (!Invoked && !Launching_)
                {
                    RecordFailure({Prism::Fault::Code::IoError});
                    Lifetime->Cancel();
                }
                QueueCompletion(true);
            }

            /** @brief 标记两方向启动阶段结束，检查未调用处理器并尝试完成。 */
            auto LaunchFinished() noexcept
                -> void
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
                QueueCompletion(false);
            }

            /** @brief 接管的两个方向对应的流。 */
            std::array<std::unique_ptr<ByteStream>, 2> Streams;
            /** @brief 借用的缓冲池，须保持至中继完成。 */
            BufferPool& Buffers;
            /** @brief 方向泵申请缓冲时使用的字节数。 */
            std::size_t BufferSize;
            /** @brief 中继使用的流量观察配置。 */
            Prism::Foundation::TrafficObservation Observation;
            /** @brief 可选的首个非零写入通知。 */
            std::function<void(std::size_t)> FirstTransfer;
            /** @brief 空闲超时期限；非正值时不更新空闲计时。 */
            std::chrono::milliseconds IdleTimeout;
            /** @brief 中继完成处理使用的 worker 执行器。 */
            Net::any_io_executor Worker;
            /** @brief 创建状态时的线程标识，用于完成投递失败时判断能否直接调用。 */
            std::thread::id WorkerThread;
            /** @brief 中继共享的取消和活动生命周期。 */
            std::shared_ptr<ConnLifetime> Lifetime;
            /** @brief 尚未交给方向泵的双向活动预约。 */
            std::optional<ConnLifetime::Directions> Directions;
            /** @brief 累计的方向结果和整体失败。 */
            RelayLaneResult Output;
            /** @brief 两个方向各自累计读取的字节数。 */
            std::array<std::size_t, 2> ReadTotal{};
            /** @brief 启用空闲检测时使用的定时器。 */
            std::optional<Net::steady_timer> Idle;
            /** @brief 是否注册在线程共享粗粒度空闲超时轮上。 */
            bool UsesCoarseIdleWheel{false};
            /** @brief 最近一次非零写入的时间。 */
            std::chrono::steady_clock::time_point LastActivity{};
            /** @brief 当前空闲周期内是否观察到非零写入，避免每次写调用 steady_clock::now()。 */
            bool ActivitySeen{false};
            /** @brief 两个方向是否已报告首个非零写入。 */
            std::array<bool, 2> FirstTransferReported{};
            /** @brief 两个方向尚未提交观察器的流量字节数。 */
            std::array<std::size_t, 2> PendingTraffic{};
            /** @brief 尚未移交给方向泵的初始缓冲预约。 */
            std::array<std::optional<BufferLease>, 2> InitialBuffers;
            /** @brief 初始缓冲是否已准备。 */
            bool BuffersPrepared{false};
            /** @brief 调用方是否请求取消。 */
            bool CallerCanceled{false};
            /** @brief 空闲定时器是否已停止。 */
            bool IdleStopped{false};

        private:
            /** @brief 触发流量观察提交的累计字节阈值。 */
            static constexpr std::size_t TrafficBatchSize = 8U * 1024U * 1024U;

            /** @brief 记录单方向泵的协程帧和处理器返回状态。 */
            struct PumpStatus final
            {
                /** @brief 方向泵的协程帧是否已返回。 */
                bool FrameReturned{true};
                /** @brief 方向泵的完成处理器是否已返回。 */
                bool HandlerReturned{true};
                /** @brief 方向泵的完成处理器是否实际执行。 */
                bool HandlerInvoked{true};
            };

            /**
             * @brief 检查两个方向的帧和处理器是否均已返回。
             * @return 全部返回时为 true，否则为 false。
             */
            [[nodiscard]] auto PumpsReturned() const noexcept
                -> bool
            {
                for (const auto& Status : Pumps_)
                {
                    if (!Status.FrameReturned || !Status.HandlerReturned)
                        return false;
                }
                return true;
            }

            /** @brief 启动阶段结束且两方向退出后尝试交付完成处理器。 */
            auto QueueCompletion(const bool AllowInline) noexcept
                -> void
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
                    // 已在工作线程上且处于启动完成后路径时使用 dispatch 内联完成，省去每连接关闭 1 次额外 IOCP post。
                    if (AllowInline && WorkerThread == std::this_thread::get_id())
                        Net::dispatch(Worker, Complete);
                    else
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

            /** @brief 内置完成处理器存储的字节容量。 */
            static constexpr std::size_t CompletionCapacity = 128;
            /** @brief 两个方向的帧与处理器返回状态。 */
            std::array<PumpStatus, 2> Pumps_{};
            /** @brief 按最大对齐要求预留的完成处理器存储。 */
            alignas(std::max_align_t) std::byte CompletionStorage_[CompletionCapacity];
            /** @brief 调用并销毁内置完成处理器的函数。 */
            void (*Completion_)(void*){nullptr};
            /** @brief 两个方向的启动流程是否仍在进行。 */
            bool Launching_{true};
            /** @brief 完成处理器是否已安排交付。 */
            bool CompletionPosted_{false};
        };

        /** @brief 登记泵协程帧并在析构时记录其返回。 */
        class FrameReceipt final
        {
        public:
            /**
             * @brief 登记一个方向的泵协程帧。
             * @param Owner 借用的中继状态，须活到回执销毁。
             * @param Direction 方向下标，须为 0 或 1。
             */
            FrameReceipt(LaneState& Owner, const std::size_t Direction) noexcept
                : Owner_(&Owner), Direction_(Direction)
            {
                Owner_->FrameStarted(Direction_);
            }

            /**
             * @brief 禁止复制帧回执。
             * @param 1 不可复制的源回执。
             */
            FrameReceipt(const FrameReceipt&) = delete;

            /**
             * @brief 禁止复制赋值帧回执。
             * @param 1 不可复制的源回执。
             * @return 此操作不可调用。
             */
            auto operator=(const FrameReceipt&) -> FrameReceipt& = delete;

            /**
             * @brief 移交帧返回登记责任。
             * @param Other 被移动的源回执。
             */
            FrameReceipt(FrameReceipt&& Other) noexcept
                : Owner_(std::exchange(Other.Owner_, nullptr)), Direction_(Other.Direction_)
            {
            }

            /** @brief 持有登记责任时标记对应方向的帧已返回。 */
            ~FrameReceipt()
            {
                if (Owner_)
                    Owner_->FrameReturned(Direction_);
            }

        private:
            /** @brief 借用的中继状态；移交后为空。 */
            LaneState* Owner_;
            /** @brief 对应的方向下标。 */
            std::size_t Direction_;
        };

        /** @brief 保存单方向泵所需的状态、预约和缓冲。 */
        struct PumpInput final
        {
            /** @brief 方向泵运行期间持有的中继状态。 */
            std::shared_ptr<LaneState> Owner;
            /** @brief 本次泵处理的方向下标。 */
            std::size_t Direction;
            /** @brief 在泵帧返回时登记完成的回执。 */
            FrameReceipt Receipt;
            /** @brief 本方向持有的生命周期预约。 */
            ConnLifetime::IoGuard Guard;
            /** @brief 非 TCP 直通路径可用的缓冲租约。 */
            std::optional<BufferLease> Buffer;
        };

        /** @brief 持有双向泵启动所需的预约和缓冲。 */
        struct PumpResources final
        {
            /** @brief 第一个方向的生命周期预约。 */
            ConnLifetime::IoGuard FirstGuard;
            /** @brief 第二个方向的生命周期预约。 */
            ConnLifetime::IoGuard SecondGuard;
            /** @brief 第一个方向可选的缓冲租约。 */
            std::optional<BufferLease> FirstBuffer;
            /** @brief 第二个方向可选的缓冲租约。 */
            std::optional<BufferLease> SecondBuffer;
        };

        /**
         * @brief 从缓冲池取得两个方向的缓冲租约。
         * @param Pool 借用的缓冲池。
         * @param Size 两个缓冲使用的大小类别。
         * @return 成功时返回两个租约；任一申请失败时返回错误。
         */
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

        /**
         * @brief 为 TCP 方向泵准备初始缓冲。
         * @param Owner 接收缓冲租约的中继状态。
         * @return 已准备或申请成功时返回成功；申请失败时返回错误。
         * @note 大块资源不足时尝试申请小块。
         */
        [[nodiscard]] auto PrepareInitialTcpBuffers(LaneState& Owner) noexcept
            -> std::expected<void, Prism::Fault::Failure>
        {
            if (Owner.BuffersPrepared)
                return {};
            auto Size = BufferPool::SizeClass::Block;
            if (Owner.BufferSize <= BufferPool::SmallSize)
            {
                Size = BufferPool::SizeClass::Small;
            }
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
            return Prism::Fault::FromException(Error);
        }

        /**
         * @brief 按最近活动时间安排空闲计时器。
         * @param Owner 持有计时器和超时配置的中继状态。
         */
        auto ArmIdle(const std::shared_ptr<LaneState>& Owner)
            -> void;

        /** @brief 在空闲计时完成时处理中继状态。 */
        class IdleCompletion final
        {
        public:
            /**
             * @brief 保存空闲计时器所属的中继状态。
             * @param Owner 中继状态的弱引用。
             */
            explicit IdleCompletion(std::weak_ptr<LaneState> Owner) noexcept : Owner_(std::move(Owner))
            {
            }

            /**
             * @brief 处理超时、计时器失败或重新安排计时。
             * @param Error 计时器完成时的原生错误。
             */
            auto operator()(const boost::system::error_code Error)
                -> void
            {
                const auto Owner = Owner_.lock();
                if (!Owner || Owner->IdleStopped || Error == Net::error::operation_aborted)
                    return;
                if (Error)
                {
                    Owner->Fail(0, Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                    return;
                }
                if (Owner->OnTick(std::chrono::steady_clock::now()))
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
            /** @brief 避免计时器回调延长中继状态寿命的弱引用。 */
            std::weak_ptr<LaneState> Owner_;
        };

        /** @brief 每工作线程共享粗粒度空闲超时轮（IdleTimeout >= 1000ms 时替代每连接 steady_timer）。 */
        struct CoarseIdleWheel final
        {
            std::uintptr_t ContextTag{0U};
            std::optional<Net::steady_timer> Timer;
            std::vector<std::weak_ptr<LaneState>> Lanes;
            std::size_t ActiveCount{0U};
            bool Armed{false};

            auto ScheduleTick() -> void
            {
                if (!Timer || !Armed)
                    return;
                Timer->expires_after(std::chrono::milliseconds(500));
                Timer->async_wait([this](const boost::system::error_code& Error) noexcept
                    {
                        if (!Error && Armed)
                        {
                            Tick();
                        }
                    });
            }

            /** @brief 复用空闲检查遍历，按工作线程定时刷新仍在转发的连接。 */
            auto Tick() -> void
            {
                const auto Now = std::chrono::steady_clock::now();
                std::size_t WriteIdx = 0U;
                for (std::size_t ReadIdx = 0U; ReadIdx < Lanes.size(); ++ReadIdx)
                {
                    auto Owner = Lanes[ReadIdx].lock();
                    if (!Owner || Owner->IdleStopped)
                    {
                        continue;
                    }
                    if (Owner->OnTick(Now))
                    {
                        Owner->Fail(0, {Prism::Fault::Code::Timeout});
                        continue;
                    }
                    if (WriteIdx != ReadIdx)
                    {
                        Lanes[WriteIdx] = std::move(Lanes[ReadIdx]);
                    }
                    ++WriteIdx;
                }
                Lanes.resize(WriteIdx);
                if (ActiveCount == 0U && Lanes.empty())
                {
                    Armed = false;
                    Timer.reset();
                    return;
                }
                ScheduleTick();
            }

            [[nodiscard]] auto Register(const Net::any_io_executor& Executor,
                const std::shared_ptr<LaneState>& Owner) -> bool
            {
                const auto Tag = reinterpret_cast<std::uintptr_t>(&Executor.context());
                if (ContextTag != Tag)
                {
                    if (ActiveCount != 0U)
                        return false;
                    Armed = false;
                    Timer.reset();
                    Lanes.clear();
                    ContextTag = Tag;
                }
                Lanes.push_back(Owner);
                ++ActiveCount;
                if (!Armed)
                {
                    Timer.emplace(Executor);
                    Armed = true;
                    ScheduleTick();
                }
                return true;
            }

            auto Unregister() noexcept -> void
            {
                if (ActiveCount == 0U)
                    return;
                --ActiveCount;
                if (ActiveCount == 0U)
                {
                    Armed = false;
                    Lanes.clear();
                    Timer.reset();
                }
            }
        };

        thread_local CoarseIdleWheel ThreadIdleWheel{};

        auto ArmIdle(const std::shared_ptr<LaneState>& Owner)
            -> void
        {
            auto Next = Owner->LastActivity + Owner->IdleTimeout;
            if (Owner->Observation.Sink)
            {
                const auto Progress = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
                if (Owner->IdleTimeout.count() <= 0 || Progress < Next)
                {
                    Next = Progress;
                }
            }
            Owner->Idle->expires_at(Next);
            Owner->Idle->async_wait(IdleCompletion{Owner});
        }

        /**
         * @brief 停止空闲计时并记录取消计时器时的异常。
         * @param Owner 持有空闲计时器的中继状态。
         */
        auto StopIdle(LaneState& Owner) noexcept
            -> void
        {
            Owner.IdleStopped = true;
            if (std::exchange(Owner.UsesCoarseIdleWheel, false))
            {
                ThreadIdleWheel.Unregister();
                return;
            }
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

        /**
         * @brief 判断写入循环是否结束；取消时记录对应方向的失败。
         * @param Owner 本次中继的共享状态。
         * @param Direction 方向下标，须为 0 或 1。
         * @param WriteFailed 本次写入是否已失败。
         * @return 写入失败或生命周期已取消时为 true，否则为 false。
         */
        [[nodiscard]] auto ShouldStopAfterWrite(LaneState& Owner, std::size_t Direction, bool WriteFailed)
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

        /**
         * @brief 执行一个方向的通用字节流中继泵。
         * @param Input 按值持有的方向状态、预约和缓冲。
         * @return 等待本方向泵退出；失败记录在中继状态。
         * @note 读取 EOF 后向目标流请求写半关闭。
         */
        struct RelayWriteTarget final
        {
            LaneState& Owner;
            std::size_t Direction{0U};
            ByteStream* ActiveSink{nullptr};
            TcpStream* TcpSink{nullptr};
            std::size_t& SyncBytes;
        };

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

        struct RelayReadSource final
        {
            ByteStream* ActiveSource{nullptr};
            TcpStream* TcpSource{nullptr};
            std::size_t& SyncBytes;
        };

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

        [[nodiscard]] auto Pump(PumpInput Input)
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

        /**
         * @brief 将原生 TCP 操作结果转换为中继结果。
         * @param Bytes 本次操作处理的字节数。
         * @param Error 本次操作的原生错误。
         * @return 保留字节数并映射原生错误的结果。
         */
        [[nodiscard]] auto DirectIoResult(const std::size_t Bytes,
            const boost::system::error_code& Error) noexcept
            -> Prism::IoResult
        {
            if (!Error)
                return {Bytes, {}};
            return {Bytes, Prism::Fault::FromNative(static_cast<std::error_code>(Error))};
        }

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
            if (Detail::TcpStreamAccess::HasReadPrefix(Lane.Source))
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
                Detail::TcpStreamAccess::ImmediateAttempt Attempt;
                if (Batch.Consumed == 0U)
                    Attempt = Detail::TcpStreamAccess::TryMutableWriteBatch(
                        Detail::MutableBatchWriteAttempt{Lane.Sink, Batch.Buffers, Batch.Total, Error});
                else
                {
                    const auto MutableBuffers = RemainingTcpBuffers(Batch.Buffers, Batch.Consumed);
                    TcpConstBuffers RemainingBuffers;
                    for (const auto& Buffer : MutableBuffers)
                        RemainingBuffers.emplace_back(Buffer.data(), Buffer.size());
                    Attempt = Detail::TcpStreamAccess::TryWriteBatch(Detail::BatchWriteAttempt{Lane.Sink,
                        RemainingBuffers, Batch.Total - Batch.Consumed, Error});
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
            auto& Socket = Detail::TcpStreamAccess::Socket(Source);
            Detail::TcpStreamAccess::BeginAsyncRead(Source);
            Prism::IoResult Read;
#ifdef _WIN32
            const bool UseDirectIocp = true;
#else
            const bool UseDirectIocp = !Socket.non_blocking();
#endif
            if (UseDirectIocp)
            {
                boost::system::error_code Error;
                const auto Bytes =
                    co_await Socket.async_read_some(Buffers, Net::redirect_error(Net::use_awaitable, Error));
                Detail::TcpStreamAccess::CompleteRead(Source,
                    Detail::TcpStreamAccess::ReadCompletion{Bytes, Net::buffer_size(Buffers), Error});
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
            co_return Read;
        }

        /**
         * @brief 等待首次可读，不提前预约池缓冲。
         * @param Source 等待可读事件的 TCP 流。
         * @return 等待结束后交付成功或原生失败。
         */
        [[nodiscard]] auto WaitForInitialTcpData(TcpStream& Source)
            -> Net::awaitable<Prism::Fault::Failure>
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

        /**
         * @brief 池耗尽时窥视一个字节以区分空 EOF 和待转发数据。
         * @param Source 待检查的 TCP 流。
         * @return 等待后交付窥视字节数及失败；零字节成功转换为 EOF。
         * @note 此操作不消耗 socket 中的字节。
         */
        [[nodiscard]] auto ProbeTcpAfterBufferFailure(TcpStream& Source)
            -> Net::awaitable<Prism::IoResult>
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
                Lane.Owner.InitialBuffers[1U - Lane.Direction].reset();
                Lane.Owner.BuffersPrepared = false;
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

        [[nodiscard]] auto WriteTcpBatchAsync(TcpLane& Lane, TcpWriteBatch& Write)
            -> Net::awaitable<TcpScatterWriteResult>
        {
            TcpScatterWriteResult Wrote{TcpScatterWriteState::Complete, {}};
            std::optional<TcpConstBuffers> Payload;
            Detail::TcpStreamAccess::BeginAsyncWrite(Lane.Sink);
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
                auto& Socket = Detail::TcpStreamAccess::Socket(Lane.Sink);
                std::size_t Written = 0U;
                boost::system::error_code Error;
#ifdef _WIN32
                const bool UseDirectIocpWrite = true;
#else
                const bool UseDirectIocpWrite = !Socket.non_blocking();
#endif
                if (UseDirectIocpWrite)
                {
                    Written = co_await Socket.async_write_some(RemainingBuffers,
                        Net::redirect_error(Net::use_awaitable, Error));
                    Detail::TcpStreamAccess::CompleteWrite(Lane.Sink, Written, Error);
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
                        Detail::TcpStreamAccess::PrepareImmediateWrite(Lane.Sink);
                        const auto Attempt = Detail::TcpStreamAccess::TryWriteBatch(Detail::BatchWriteAttempt{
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
            Detail::TcpStreamAccess::EndAsyncWrite(Lane.Sink);
            co_return Wrote;
        }

        /**
         * @brief 首次可读后逐批保序读写 TCP 数据。
         * @param[in,out] Input 方向泵的状态、预约和缓冲。
         * @return 等待泵退出；初始缓冲申请失败时返回失败，其余结果记录在中继状态。
         */
        [[nodiscard]] auto ReadTcpActiveBatch(TcpLane& Lane, TcpReadBatch& Batch)
            -> Net::awaitable<Prism::IoResult>
        {
            if (const auto Immediate = TryReadTcpBatch(Lane.Source, Batch.Base, Batch.Buffers))
                co_return *Immediate;
#ifdef _WIN32
            auto& SourceSocket = Detail::TcpStreamAccess::Socket(Lane.Source);
            Detail::TcpStreamAccess::BeginAsyncRead(Lane.Source);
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
            Detail::TcpStreamAccess::CompleteRead(Lane.Source,
                Detail::TcpStreamAccess::ReadCompletion{ReadBytes, ReadCapacity, ReadError});
            Detail::TcpStreamAccess::EndAsyncRead(Lane.Source);
            co_return DirectIoResult(ReadBytes, ReadError);
#else
            co_return co_await ReadTcpAsync(Lane.Owner, Lane.Source, Batch.Buffers);
#endif
        }

        [[nodiscard]] auto WriteTcpActiveBatch(TcpLane& Lane, TcpReadBatch& Batch, TcpWriteBatch& Write)
            -> Net::awaitable<TcpScatterWriteResult>
        {
            auto Wrote = TryWriteTcpBatch(Lane, Write);
            if (Wrote.State != TcpScatterWriteState::NeedsAsync)
                co_return Wrote;
#ifdef _WIN32
            Wrote = {TcpScatterWriteState::Complete, {}};
            std::optional<TcpConstBuffers> Payload;
            auto& SinkSocket = Detail::TcpStreamAccess::Socket(Lane.Sink);
            Detail::TcpStreamAccess::BeginAsyncWrite(Lane.Sink);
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
                Detail::TcpStreamAccess::CompleteWrite(Lane.Sink, Written, WriteError);
                Wrote = CommitTcpWrite(Lane, Write, {Capacity, Written, WriteError});
                if (Wrote.State == TcpScatterWriteState::Failed)
                    break;
            }
            Detail::TcpStreamAccess::EndAsyncWrite(Lane.Sink);
            co_return Wrote;
#else
            co_return co_await WriteTcpBatchAsync(Lane, Write);
#endif
        }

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
            const auto Prepared = PrepareInitialTcpBuffers(Owner);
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

        /**
         * @brief 执行一个方向的 TCP 中继泵。
         * @param Input 按值持有的方向状态和预约。
         * @return 等待本方向泵退出；失败记录在中继状态。
         * @note 首次可读前不预约池缓冲。
         */
        [[nodiscard]] auto PumpTcp(PumpInput Input)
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
                if (WaitBeforeBuffer && !Detail::TcpStreamAccess::HasReadPrefix(*Source))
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
                auto Terminal = Detail::TcpStreamAccess::PendingReadTerminal(*Source);
                if (!Terminal && !Detail::TcpStreamAccess::HasReadPrefix(*Source))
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

        /** @brief 持有中继状态并在执行时请求取消。 */
        class CancelOwner final
        {
        public:
            /**
             * @brief 保存需要取消的中继状态。
             * @param Owner 执行取消前保活的中继状态。
             */
            explicit CancelOwner(std::shared_ptr<LaneState> Owner) noexcept : Owner_(std::move(Owner))
            {
            }

            /** @brief 标记调用方取消并请求生命周期取消。 */
            auto operator()() const noexcept
                -> void
            {
                Owner_->CallerCanceled = true;
                Owner_->Lifetime->Cancel();
            }

        private:
            /** @brief 等待执行取消时持有的中继状态。 */
            std::shared_ptr<LaneState> Owner_;
        };

        /** @brief 将父级取消请求转交中继状态。 */
        class ParentCancelHandler final
        {
        public:
            /**
             * @brief 保存父级取消请求的目标。
             * @param Owner 中继状态的弱引用。
             */
            explicit ParentCancelHandler(std::weak_ptr<LaneState> Owner) noexcept : Owner_(std::move(Owner))
            {
            }

            /**
             * @brief 将父级取消请求派发到中继 worker。
             * @param Type 取消类型；none 不触发取消。
             */
            auto operator()(const Net::cancellation_type_t Type) const noexcept
                -> void
            {
                if (Type == Net::cancellation_type::none)
                    return;
                const auto Owner = Owner_.lock();
                if (!Owner)
                    return;
                try
                {
                    Net::dispatch(Owner->Worker, CancelOwner{Owner});
                }
                catch (...)
                {
                    try
                    {
                        Net::post(Owner->Worker, CancelOwner{Owner});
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
            /** @brief 避免取消槽延长中继状态寿命的弱引用。 */
            std::weak_ptr<LaneState> Owner_;
        };

        /** @brief 管理父级取消槽的处理器注册。 */
        class ParentCancellation final
        {
        public:
            /**
             * @brief 在已连接的父级取消槽中注册转交处理器。
             * @param Slot 父级协程的取消槽。
             * @param Owner 接收取消请求的中继状态。
             */
            ParentCancellation(Net::cancellation_slot Slot, const std::shared_ptr<LaneState>& Owner)
                : Slot_(Slot)
            {
                if (!Slot_.is_connected())
                    return;
                Slot_.assign(ParentCancelHandler{Owner});
            }

            /** @brief 清除已连接取消槽中的处理器。 */
            ~ParentCancellation()
            {
                if (Slot_.is_connected())
                    Slot_.clear();
            }

        private:
            /** @brief 保存注册处理器的父级取消槽。 */
            Net::cancellation_slot Slot_;
        };

        /** @brief 接收泵的完成结果并记录处理器返回。 */
        class PumpCompletion final
        {
        public:
            /**
             * @brief 登记方向泵的完成处理器。
             * @param Owner 泵运行期间持有的中继状态。
             * @param Direction 方向下标，须为 0 或 1。
             */
            PumpCompletion(std::shared_ptr<LaneState> Owner, const std::size_t Direction) noexcept
                : Owner_(std::move(Owner)), Direction_(Direction)
            {
                Owner_->HandlerStarted(Direction_);
            }

            /**
             * @brief 禁止复制泵完成处理器。
             * @param 1 不可复制的源处理器。
             */
            PumpCompletion(const PumpCompletion&) = delete;

            /**
             * @brief 禁止复制赋值泵完成处理器。
             * @param 1 不可复制的源处理器。
             * @return 此操作不可调用。
             */
            auto operator=(const PumpCompletion&) -> PumpCompletion& = delete;

            /**
             * @brief 移交处理器的中继状态和调用记录。
             * @param Other 被移动的源处理器。
             */
            PumpCompletion(PumpCompletion&& Other) noexcept
                : Owner_(std::move(Other.Owner_)), Direction_(Other.Direction_), Invoked_(Other.Invoked_)
            {
            }

            /** @brief 登记处理器是否调用及其退栈。 */
            ~PumpCompletion()
            {
                if (Owner_)
                    Owner_->HandlerReturned(Direction_, Invoked_);
            }

            /**
             * @brief 接收方向泵完成时的异常。
             * @param Error 泵交付的异常；非空时记录失败并请求取消。
             */
            auto operator()(const std::exception_ptr Error) noexcept
                -> void
            {
                Invoked_ = true;
                if (Error)
                    Owner_->Fail(Direction_, FailureFromException(Error));
            }

        private:
            /** @brief 完成处理器持有的中继状态。 */
            std::shared_ptr<LaneState> Owner_;
            /** @brief 完成处理器对应的方向下标。 */
            std::size_t Direction_;
            /** @brief 完成处理器是否实际执行。 */
            bool Invoked_{false};
        };

        /**
         * @brief 在对应执行器启动一个方向的泵协程。
         * @param Input 按值移交的方向状态、预约及缓冲。
         */
        auto LaunchPump(PumpInput Input)
            -> void
        {
            const auto Owner = Input.Owner;
            const auto Direction = Input.Direction;
            const auto Executor = Owner->Streams[Direction]->Executor();
            const auto IsTcp = dynamic_cast<TcpStream*>(Owner->Streams[Direction].get()) != nullptr &&
                dynamic_cast<TcpStream*>(Owner->Streams[1U - Direction].get()) != nullptr;
            auto Task = [&]() -> Net::awaitable<void>
            {
                if (IsTcp)
                {
                    return PumpTcp(std::move(Input));
                }
                return Pump(std::move(Input));
            }();
            auto Completion = PumpCompletion(Owner, Direction);
            const auto Way = static_cast<ConnLifetime::Direction>(Direction);
            Net::co_spawn(Executor, std::move(Task),
                Net::bind_cancellation_slot(Owner->Lifetime->Slot(Way), std::move(Completion)));
        }

        /**
         * @brief 启动可运行的双向泵，并记录启动完成。
         * @param Owner 双向泵共享的中继状态。
         * @param Resources 按值移交的方向预约和可选缓冲。
         */
        auto LaunchPumps(const std::shared_ptr<LaneState>& Owner, PumpResources Resources) noexcept
            -> void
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

        /**
         * @brief 准备启动双向泵的异步操作。
         * @param Owner 双向泵共享的中继状态。
         * @param Resources 按值移交的方向预约和可选缓冲。
         * @return 可等待的延迟操作；两方向泵帧和完成处理器退出后交付完成。
         */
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

        /**
         * @brief 在 worker 上运行双向中继并按状态等待生命周期排空。
         * @param Owner 按值持有的中继状态和资源。
         * @return 等待后交付各方向字节数及记录的失败。
         */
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
                    if (Owner->NeedsTick())
                    {
                        Owner->LastActivity = std::chrono::steady_clock::now();
                        if (Owner->CanShareTick() &&
                            ThreadIdleWheel.Register(Owner->Streams[0]->Executor(), Owner))
                        {
                            Owner->UsesCoarseIdleWheel = true;
                        }
                        else
                        {
                            Owner->Idle.emplace(Owner->Streams[0]->Executor());
                            ArmIdle(Owner);
                        }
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
                            auto Size = BufferPool::SizeClass::Block;
                            if (Owner->BufferSize <= BufferPool::SmallSize)
                            {
                                Size = BufferPool::SizeClass::Small;
                            }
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

        /**
         * @brief 检查中继输入是否包含匹配的双向资源。
         * @param Input 待检查的两条流、缓冲池和生命周期预约。
         * @return 所需资源均存在且方向预约属于该生命周期时为 true，否则为 false。
         */
        [[nodiscard]] auto HasValidOwnership(const RelayLaneInput& Input) noexcept
            -> bool
        {
            return Input.First && Input.Second && Input.Buffers && Input.Lifetime && Input.Directions &&
                Input.Directions->IsFor(*Input.Lifetime);
        }

        /**
         * @brief 拒绝中继输入并释放已接管的方向预约和流。
         * @param[in,out] Input 待释放的中继输入。
         * @param Failure 返回给调用方的失败。
         * @param Executor 当前执行器；与生命周期匹配时请求取消。
         * @return 带指定失败的中继结果。
         */
        [[nodiscard]] auto RejectInput(RelayLaneInput& Input, const Prism::Fault::Failure Failure,
            const Net::any_io_executor& Executor) noexcept
            -> RelayLaneResult
        {
            if (Input.Lifetime && Input.Lifetime->Executor() == Executor)
                Input.Lifetime->Cancel();
            Input.Directions.reset();
            Input.First.reset();
            Input.Second.reset();
            return RelayLaneResult{.Failure = Failure};
        }
    } // namespace

    auto RelayLane::Run(RelayLaneInput Input)
        -> Net::awaitable<RelayLaneResult>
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
