/**
 * @file TcpStream.cpp
 * @brief 已连接 TCP socket 的异步读写及半关闭。
 */
#ifdef _WIN32
#include <winsock2.h>
#endif

#include <Prism/Network/Transport/Stream/TcpStream.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/socket_base.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <system_error>
#include <tuple>
#include <type_traits>
#include <utility>

namespace Prism::Transport
{
    namespace
    {
        /**
         * @brief 判断同步操作是否需要等待后重试。
         * @param Error 同步套接字操作返回的错误。
         * @return 错误为 would_block、try_again 或 interrupted 时为 true，否则为 false。
         */
        [[nodiscard]] auto NeedsAsyncIo(const boost::system::error_code& Error) noexcept
            -> bool
        {
            return Error == Net::error::would_block || Error == Net::error::try_again ||
                Error == Net::error::interrupted;
        }

        /**
         * @brief 从环境变量解析直通泵连续即时操作的字节预算。
         * @param DefaultBudget 环境变量未设置或无效时使用的默认字节预算。
         * @return 校验通过的字节预算；无效或未设置时返回默认值。
         */
        [[nodiscard]] auto ResolveDirectImmediateIoBudget(const std::size_t DefaultBudget) noexcept
            -> std::size_t
        {
            if (const auto* Text = std::getenv("PRISM_DIRECT_IO_BUDGET_BYTES"); Text && *Text)
            {
                char* End = nullptr;
                errno = 0;
                const auto Value = std::strtoull(Text, &End, 10);
                if (errno == 0 && End != Text && *End == '\0' && Value >= 64U * 1024U &&
                    Value <= 64U * 1024U * 1024U)
                {
                    return static_cast<std::size_t>(Value);
                }
            }
            return DefaultBudget;
        }

        /** @brief 在读取作用域内记录异步读取是否在途。 */
        struct PendingReadScope final
        {
            /**
             * @brief 标记读取进入在途状态。
             * @param Pending 借用的状态标志，须保持有效直至作用域退出。
             */
            explicit PendingReadScope(bool& Pending) noexcept : Pending_(Pending)
            {
                Pending_ = true;
            }

            /** @brief 离开作用域时清除在途标志。 */
            ~PendingReadScope() noexcept
            {
                Pending_ = false;
            }

            /** @brief 借用的读取在途标志。 */
            bool& Pending_;
        };

    } // namespace

    static_assert(std::is_nothrow_move_constructible_v<Net::ip::tcp::socket>);
    static_assert(noexcept(std::declval<Net::ip::tcp::socket&>().get_executor()));
    static_assert(std::is_nothrow_move_constructible_v<TcpStreamInput>);
    static_assert(std::is_nothrow_copy_constructible_v<Net::any_io_executor>);
    static_assert(std::is_nothrow_constructible_v<TcpStream, TcpStreamInput>);

    TcpStreamRetirement::TcpStreamRetirement(Net::any_io_executor Executor) noexcept
        : Executor_(std::move(Executor))
    {
    }

    TcpStreamRetirement::~TcpStreamRetirement() noexcept
    {
#ifdef _WIN32
        if (Native_)
            (void)::closesocket(*Native_);
#endif
    }

    auto TcpStreamRetirement::TakeSocket(Net::ip::tcp::socket&& Socket) noexcept
        -> void
    {
        assert(!Socket_ && !Native_ && !Retired_);
        Socket_.emplace(std::move(Socket));
    }

    auto TcpStreamRetirement::Retired() noexcept
        -> void
    {
        Retired_ = true;
    }

    auto TcpStreamRetirement::Close() noexcept
        -> ByteStream::ControlResult
    {
        if (CloseUnknown_)
        {
            if (CloseFailure_.Failed())
            {
                return std::unexpected(CloseFailure_);
            }
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        if (!Retired_)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        if (Socket_ && Socket_->is_open())
        {
#ifdef _WIN32
            // Windows 直接调用 Socket_->close()（单次 closesocket），避开 Boost.Asio Socket::release() 的
            // GetModuleHandleA/GetProcAddress(CancelIoEx+NtSetInformationFile) PEB 锁与 FileReplaceCompletionInformation 系统调用。
            boost::system::error_code Error;
            Socket_->close(Error);
            Socket_.reset();
            if (Error)
            {
                const auto Failure = Prism::Fault::FromNative(static_cast<std::error_code>(Error));
                if (CloseFailure_.Succeeded())
                    CloseFailure_ = Failure;
                return std::unexpected(Failure);
            }
            Closed_ = true;
            return {};
#else
            boost::system::error_code Error;
            const auto Handle = Socket_->release(Error);
            if (!Error)
            {
                Native_ = Handle;
            }
            if (Error)
            {
                const auto Failure = Prism::Fault::FromNative(static_cast<std::error_code>(Error));
                if (CloseFailure_.Succeeded())
                    CloseFailure_ = Failure;
                return std::unexpected(Failure);
            }
            Socket_.reset();
#endif
        }
        if (!Native_)
        {
            Closed_ = true;
            return {};
        }
#ifdef _WIN32
        if (::closesocket(*Native_) != 0)
        {
            const auto Error =
                boost::system::error_code(::WSAGetLastError(), boost::system::system_category());
            const auto Failure = Prism::Fault::FromNative(static_cast<std::error_code>(Error));
            if (CloseFailure_.Succeeded())
                CloseFailure_ = Failure;
            return std::unexpected(Failure);
        }
        Native_.reset();
#else
        const auto Handle = *Native_;
        if (::close(Handle) != 0)
        {
            const auto NativeError = errno;
            const auto Failure =
                Prism::Fault::FromNative(std::error_code(NativeError, std::generic_category()));
            if (CloseFailure_.Succeeded())
                CloseFailure_ = Failure;
            // POSIX may leave the descriptor state unspecified after close()
            // reports an error. Retrying could close an unrelated descriptor.
            Native_.reset();
            CloseUnknown_ = true;
            return std::unexpected(Failure);
        }
        Native_.reset();
#endif
        Closed_ = true;
        return {};
    }

    TcpStream::RetirementSentinel::~RetirementSentinel() noexcept
    {
        if (Owner)
            Owner->Retired();
    }

    TcpStream::TcpStream(TcpStreamInput Input) noexcept
        : Retirement_{std::move(Input.Retirement)}, Executor_(Input.Socket.get_executor()),
          Socket_(std::move(Input.Socket)), ReadSegments_(std::move(Input.ReadSegments))
    {
        NonBlocking_ = Socket_.non_blocking();
        if (!NonBlocking_)
        {
            boost::system::error_code Error;
            Socket_.non_blocking(true, Error);
            NonBlocking_ = !Error;
        }
        static const std::size_t CachedDirectImmediateIoBudget =
            ResolveDirectImmediateIoBudget(DefaultDirectImmediateIoBudget);
        DirectImmediateIoBudget_ = CachedDirectImmediateIoBudget;
    }

    auto TcpStream::TuneBulkBuffers() noexcept
        -> void
    {
        if (BulkBuffersTuned_)
            return;
        BulkBuffersTuned_ = true;
#ifdef _WIN32
        boost::system::error_code PeerError;
        const auto Remote = Socket_.remote_endpoint(PeerError);
        // Windows 回环高并发保持默认 64 KiB 驻留 L3 缓存；公网/非回环高 RTT 链路扩大至 512 KiB 解除 BDP 瓶颈。
        if (PeerError || Remote.address().is_loopback())
        {
            return;
        }
        boost::system::error_code Error;
        constexpr int WanBulkSocketBufferBytes = 512 * 1024;
        Socket_.set_option(Net::socket_base::receive_buffer_size(WanBulkSocketBufferBytes), Error);
        Socket_.set_option(Net::socket_base::send_buffer_size(WanBulkSocketBufferBytes), Error);
#else
        // Linux 保持内核 TCP 缓冲自动调优（tcp_rmem/tcp_wmem），避免连接后手设 SO_RCVBUF/SO_SNDBUF 关闭动态扩窗。
#endif
    }

    TcpStream::~TcpStream() noexcept
    {
        if (Retirement_.Owner)
            Retirement_.Owner->TakeSocket(std::move(Socket_));
    }

    template <bool CheckCancellation>
    auto TcpStream::ReadSomeImpl(std::span<std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        if constexpr (CheckCancellation)
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
        }
        if (Buffer.empty())
            co_return Prism::IoResult{};
        while (SegmentIndex_ < ReadSegments_.size())
        {
            auto& Segment = ReadSegments_[SegmentIndex_];
            if (PrefixOffset_ < Segment.Bytes.size())
            {
                const auto Count = (std::min)(Buffer.size(), Segment.Bytes.size() - PrefixOffset_);
                std::memcpy(Buffer.data(), Segment.Bytes.data() + PrefixOffset_, Count);
                PrefixOffset_ += Count;
                if (PrefixOffset_ != Segment.Bytes.size())
                    co_return Prism::IoResult{Count, {}};
                std::vector<std::byte>().swap(Segment.Bytes);
                PrefixOffset_ = 0;
                if (Segment.Terminal.Failed())
                {
                    if (Segment.Delivery == TcpReadTerminalDelivery::WithLastPrefix)
                    {
                        co_return Prism::IoResult{Count, Segment.Terminal};
                    }
                    co_return Prism::IoResult{Count, Prism::Fault::Failure{}};
                }
                ++SegmentIndex_;
                co_return Prism::IoResult{Count, {}};
            }
            if (Segment.Terminal.Failed())
                co_return Prism::IoResult{0, Segment.Terminal};
            ++SegmentIndex_;
        }
        boost::system::error_code Error;
        const bool CanAttemptRead = NonBlocking_ && ImmediateReadsEnabled_ &&
            ImmediateReads_ < ImmediateIoBudget;
        if (CanAttemptRead)
        {
            const auto Bytes = Socket_.read_some(Net::buffer(Buffer.data(), Buffer.size()), Error);
            if (!Error)
                ++ImmediateReads_;
            const bool HasResult = Bytes != 0 || !NeedsAsyncIo(Error);
            if (HasResult)
                co_return Prism::IoResult{Bytes,
                    Prism::Fault::FromNative(static_cast<std::error_code>(Error))};
            ImmediateReadsEnabled_ = false;
        }
        ImmediateReads_ = 0;
        PendingReadScope Pending(AsyncReadPending_);
        const auto Bytes = co_await Socket_.async_read_some(Net::buffer(Buffer.data(), Buffer.size()),
            Net::redirect_error(Net::use_awaitable, Error));
        if (!Error && (Bytes == Buffer.size() || Bytes >= 4096U))
            ImmediateReadsEnabled_ = true;
        co_return Prism::IoResult{Bytes, Prism::Fault::FromNative(static_cast<std::error_code>(Error))};
    }

    auto TcpStream::ReadSome(std::span<std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        return ReadSomeImpl<true>(Buffer);
    }

    auto TcpStream::ReadSomeDirect(std::span<std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        return ReadSomeImpl<false>(Buffer);
    }

    template <bool CheckCancellation>
    auto TcpStream::WriteSomeImpl(std::span<const std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        if constexpr (CheckCancellation)
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
        }
        boost::system::error_code Error;
        const bool CanAttemptWrite = NonBlocking_ && ImmediateWritesEnabled_ && !Buffer.empty() &&
            ImmediateWrites_ < ImmediateIoBudget;
        if (CanAttemptWrite)
        {
            const auto Bytes = Socket_.write_some(Net::buffer(Buffer.data(), Buffer.size()), Error);
            if (!Error)
                ++ImmediateWrites_;
            const bool HasResult = Bytes != 0 || !NeedsAsyncIo(Error);
            if (HasResult)
                co_return Prism::IoResult{Bytes,
                    Prism::Fault::FromNative(static_cast<std::error_code>(Error))};
            ImmediateWritesEnabled_ = false;
        }
        ImmediateWrites_ = 0;
        AsyncWritePending_ = true;
        const auto Bytes = co_await Socket_.async_write_some(Net::buffer(Buffer.data(), Buffer.size()),
            Net::redirect_error(Net::use_awaitable, Error));
        AsyncWritePending_ = false;
        if (!Error && Bytes != 0U)
            ImmediateWritesEnabled_ = true;
        co_return Prism::IoResult{Bytes, Prism::Fault::FromNative(static_cast<std::error_code>(Error))};
    }

    auto TcpStream::WriteSome(std::span<const std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        return WriteSomeImpl<true>(Buffer);
    }

    auto TcpStream::WriteSomeDirect(std::span<const std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        return WriteSomeImpl<false>(Buffer);
    }

    template <bool CheckCancellation>
    auto TcpStream::ShutdownWriteImpl()
        -> Net::awaitable<ControlResult>
    {
        if constexpr (CheckCancellation)
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        boost::system::error_code Error;
        Socket_.shutdown(Net::ip::tcp::socket::shutdown_send, Error);
        if (Error)
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
        co_return ControlResult{};
    }

    auto TcpStream::ShutdownWrite()
        -> Net::awaitable<ControlResult>
    {
        return ShutdownWriteImpl<true>();
    }

    auto TcpStream::ShutdownWriteDirect()
        -> Net::awaitable<ControlResult>
    {
        return ShutdownWriteImpl<false>();
    }

    auto TcpStream::Executor() const
        -> Net::any_io_executor
    {
        return Executor_;
    }

    auto TcpStream::TryReadSomeSync(std::span<std::byte> Buffer) noexcept
        -> std::optional<Prism::IoResult>
    {
        if (Buffer.empty())
            return Prism::IoResult{};
        while (SegmentIndex_ < ReadSegments_.size())
        {
            auto& Segment = ReadSegments_[SegmentIndex_];
            if (PrefixOffset_ < Segment.Bytes.size())
            {
                const auto Count = (std::min)(Buffer.size(), Segment.Bytes.size() - PrefixOffset_);
                std::memcpy(Buffer.data(), Segment.Bytes.data() + PrefixOffset_, Count);
                PrefixOffset_ += Count;
                if (PrefixOffset_ != Segment.Bytes.size())
                    return Prism::IoResult{Count, {}};
                std::vector<std::byte>().swap(Segment.Bytes);
                PrefixOffset_ = 0;
                if (Segment.Terminal.Failed())
                {
                    if (Segment.Delivery == TcpReadTerminalDelivery::WithLastPrefix)
                        return Prism::IoResult{Count, Segment.Terminal};
                    return Prism::IoResult{Count, Prism::Fault::Failure{}};
                }
                ++SegmentIndex_;
                return Prism::IoResult{Count, {}};
            }
            if (Segment.Terminal.Failed())
                return Prism::IoResult{0, Segment.Terminal};
            ++SegmentIndex_;
        }
        if (!NonBlocking_ || !ImmediateReadsEnabled_ || ImmediateReads_ >= ImmediateIoBudget)
        {
            ImmediateReads_ = 0;
            return std::nullopt;
        }
        boost::system::error_code Error;
        const auto Bytes = Socket_.read_some(Net::buffer(Buffer.data(), Buffer.size()), Error);
        if (!Error)
            ++ImmediateReads_;
        if (Bytes != 0 || !NeedsAsyncIo(Error))
            return Prism::IoResult{Bytes, Prism::Fault::FromNative(static_cast<std::error_code>(Error))};
        ImmediateReadsEnabled_ = false;
        ImmediateReads_ = 0;
        return std::nullopt;
    }

    auto TcpStream::TryWriteSomeSync(std::span<const std::byte> Buffer) noexcept
        -> std::optional<Prism::IoResult>
    {
        if (Buffer.empty())
            return Prism::IoResult{};
        if (!NonBlocking_ || !ImmediateWritesEnabled_ || ImmediateWrites_ >= ImmediateIoBudget)
        {
            ImmediateWrites_ = 0;
            return std::nullopt;
        }
        boost::system::error_code Error;
        const auto Bytes = Socket_.write_some(Net::buffer(Buffer.data(), Buffer.size()), Error);
        if (!Error)
            ++ImmediateWrites_;
        if (Bytes != 0 || !NeedsAsyncIo(Error))
            return Prism::IoResult{Bytes, Prism::Fault::FromNative(static_cast<std::error_code>(Error))};
        ImmediateWritesEnabled_ = false;
        ImmediateWrites_ = 0;
        return std::nullopt;
    }
} // namespace Prism::Transport
