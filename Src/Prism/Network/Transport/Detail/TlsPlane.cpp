/**
 * @file TlsPlane.cpp
 * @brief relay 独占期 TLS 密文 I/O 同步驱动的读写与半关闭实现。
 */
#include <Prism/Network/Transport/Detail/Tls/Direct.hpp>
#include <Prism/Network/Transport/Detail/Tls/Input.hpp>
#include <Prism/Network/Transport/Detail/TlsPlane.hpp>

#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <chrono>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <new>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace Prism::Transport::Detail
{
    namespace
    {
        namespace Net = boost::asio;

        /**
         * @brief 判断叶 socket 的即时操作是否需要异步等待。
         * @param Error 即时操作返回的原生错误。
         * @return would_block、try_again 或 interrupted 时为 true，否则为 false。
         */
        [[nodiscard]] auto NeedsAsyncWait(const boost::system::error_code& Error) noexcept
            -> bool
        {
            return Error == Net::error::would_block || Error == Net::error::try_again ||
                Error == Net::error::interrupted;
        }

        // foreign-abi: BoringSSL BIO_meth_set_ctrl 固定四参 C 回调签名。
        extern "C" auto DirectBioCtrlBridge(BIO* Bio, const int Cmd, long, void*) noexcept
            -> long
        {
            TlsPlane* Plane = nullptr;
            if (Bio != nullptr)
            {
                Plane = static_cast<TlsPlane*>(::BIO_get_data(Bio));
            }
            if (Plane != nullptr)
            {
                return Plane->HandleBioCtrl(Cmd);
            }
            if (Cmd == BIO_CTRL_FLUSH || Cmd == BIO_CTRL_SET_CLOSE)
            {
                return 1;
            }
            return 0;
        }

        [[nodiscard]] auto MapSslFailure(const int SslError, const unsigned long SysError,
            const Prism::Fault::Code Fallback) noexcept -> Prism::Fault::Failure
        {
            if (SslError == SSL_ERROR_SSL)
                return Prism::Fault::FromNative(static_cast<std::error_code>(
                    boost::system::error_code(static_cast<int>(SysError), boost::asio::error::get_ssl_category())));
            if (SslError == SSL_ERROR_SYSCALL)
            {
                boost::system::error_code Code;
                if (SysError == 0)
                {
                    Code = boost::system::error_code(boost::asio::ssl::error::unspecified_system_error);
                }
                else
                {
                    Code = boost::system::error_code(static_cast<int>(SysError),
                        boost::asio::error::get_ssl_category());
                }
                return Prism::Fault::FromNative(static_cast<std::error_code>(Code));
            }
            return {Fallback};
        }
    } // namespace

    TlsPlane::TlsPlane(Input Value)
        : Engine_(Value.Engine), Owner_(std::move(Value.Owner)), Activity_(std::move(Value.Activity)),
          Leaf_(std::move(Value.Leaf)), Executor_(std::move(Value.Executor)), Lease_(std::move(Value.Lease)),
          DirectView_(dynamic_cast<TlsDirect*>(Lease_.get())), Scratch_(Value.Scratch)
    {
        if (!Owner_ || !Activity_)
            throw std::invalid_argument("TLS data plane requires an activity owner");
        const auto ScratchBytes = Scratch_[0].size() + Scratch_[1].size();
        if (Scratch_[0].size() == 0 || Scratch_[1].size() == 0 || ScratchBytes >= ReadCapacity)
            throw std::invalid_argument("invalid TLS scratch buffers");
        InputTailCapacity_ = ReadCapacity - ScratchBytes;
        if (Value.PendingInput.size() > InputTailCapacity_)
            throw std::invalid_argument("TLS pending input exceeds scratch tail");
        auto* Ssl = Engine_.native_handle();
        std::size_t OldPending = 0;
        if (Ssl)
        {
            std::array<std::byte, 4096> DrainScratch{};
            for (;;)
            {
                const auto Drained = Engine_.get_output(Net::buffer(DrainScratch));
                if (Drained.size() == 0)
                    break;
                if (!EnsureAggregate(AggregateUsed_ + Drained.size()))
                    break;
                const auto Space = AggregateCapacity_ - AggregateUsed_;
                const auto Copy = (std::min)(Space, Drained.size());
                std::memcpy(Aggregate_.get() + AggregateUsed_, DrainScratch.data(), Copy);
                AggregateUsed_ += Copy;
            }
            if (auto* OldRbio = ::SSL_get_rbio(Ssl))
                OldPending = ::BIO_ctrl_pending(OldRbio);
        }
        const auto TotalPending = OldPending + Value.PendingInput.size();
        if (TotalPending > 0)
        {
            InputStage_.resize(TotalPending);
            std::size_t Written = 0;
            if (OldPending > 0 && Ssl)
            {
                auto* OldRbio = ::SSL_get_rbio(Ssl);
                while (Written < OldPending)
                {
                    const auto Read = ::BIO_read(OldRbio,
                        reinterpret_cast<char*>(InputStage_.data() + Written),
                        static_cast<int>((std::min)(OldPending - Written, static_cast<std::size_t>(INT_MAX))));
                    if (Read <= 0)
                        break;
                    Written += static_cast<std::size_t>(Read);
                }
            }
            if (!Value.PendingInput.empty())
            {
                std::memcpy(InputStage_.data() + Written, Value.PendingInput.data(), Value.PendingInput.size());
                Written += Value.PendingInput.size();
            }
            InputStage_.resize(Written);
            InputOffset_ = 0;
            InputEnd_ = Written;
            PendingInput_ = Written > 0;
        }
        if (Ssl)
        {
            if (auto* Bio = ::BIO_new(DirectBioMethod()))
            {
                ::BIO_set_data(Bio, this);
                ::BIO_set_init(Bio, 1);
                ::SSL_set_bio(Ssl, Bio, Bio);
                DirectBio_ = Bio;
            }
        }
    }

    TlsPlane::~TlsPlane()
    {
        if (DirectBio_)
        {
            ::BIO_set_data(DirectBio_, nullptr);
            DirectBio_ = nullptr;
        }
    }

    auto TlsPlane::TuneBulkBuffers() noexcept
        -> void
    {
        if (BulkBuffersTuned_ || !Leaf_)
            return;
        BulkBuffersTuned_ = true;
        auto& Socket = Leaf_->NativeSocket();
#ifdef _WIN32
        boost::system::error_code PeerError;
        const auto Remote = Socket.remote_endpoint(PeerError);
        // Windows 回环保持默认 64 KiB 驻留 L3 缓存；非回环公网链路扩大至 512 KiB 解除高 RTT 带宽瓶颈。
        if (PeerError || Remote.address().is_loopback())
        {
            return;
        }
        boost::system::error_code Ignore;
        constexpr int WanBulkSocketBufferBytes = 512 * 1024;
        Socket.set_option(Net::socket_base::receive_buffer_size(WanBulkSocketBufferBytes), Ignore);
        Socket.set_option(Net::socket_base::send_buffer_size(WanBulkSocketBufferBytes), Ignore);
#else
        (void)Socket;
#endif
    }

    auto TlsPlane::DirectBioMethod() noexcept
        -> const BIO_METHOD*
    {
        static const BIO_METHOD* Method = []() noexcept -> const BIO_METHOD*
        {
            auto* Created = ::BIO_meth_new(BIO_TYPE_SOURCE_SINK | ::BIO_get_new_index(), "prism_tls_direct");
            if (!Created)
                return nullptr;
            ::BIO_meth_set_read(Created, &TlsPlane::DirectBioRead);
            ::BIO_meth_set_write(Created, &TlsPlane::DirectBioWrite);
            ::BIO_meth_set_ctrl(Created, &DirectBioCtrlBridge);
            return Created;
        }();
        return Method;
    }

    auto TlsPlane::DirectBioRead(BIO* Bio, char* Out, const int OutLen) noexcept
        -> int
    {
        if (!Bio || !Out || OutLen <= 0)
            return 0;
        auto* Plane = static_cast<TlsPlane*>(::BIO_get_data(Bio));
        if (!Plane)
            return 0;
        ::BIO_clear_retry_flags(Bio);
        if (Plane->InputOffset_ >= Plane->InputEnd_)
        {
            Plane->PendingInput_ = false;
            ::BIO_set_retry_read(Bio);
            return -1;
        }
        std::size_t Copied = 0;
        const auto Wanted = static_cast<std::size_t>(OutLen);
        while (Copied < Wanted && Plane->InputOffset_ < Plane->InputEnd_)
        {
            const auto Staged = Plane->StagedInput();
            const auto Count = (std::min)(Wanted - Copied, Staged.size());
            if (Count == 0)
                break;
            std::memcpy(Out + Copied, Staged.data(), Count);
            Copied += Count;
            Plane->InputOffset_ += Count;
            if (Plane->InputOffset_ == Plane->InputEnd_)
                Plane->PendingInput_ = false;
        }
        if (Copied == 0)
        {
            ::BIO_set_retry_read(Bio);
            return -1;
        }
        return static_cast<int>(Copied);
    }

    auto TlsPlane::DirectBioWrite(BIO* Bio, const char* In, const int InLen) noexcept
        -> int
    {
        if (!Bio || !In || InLen <= 0)
            return 0;
        auto* Plane = static_cast<TlsPlane*>(::BIO_get_data(Bio));
        if (!Plane)
            return 0;
        ::BIO_clear_retry_flags(Bio);
        if (Plane->FlushActive_)
        {
            ::BIO_set_retry_write(Bio);
            return -1;
        }
        const auto Need = static_cast<std::size_t>(InLen);
        if (!Plane->Aggregate_ && !Plane->EnsureAggregate((std::max)(Need, SmallAggregateSize)))
        {
            Plane->BioAllocFailed_ = true;
            return -1;
        }
        if (Plane->AggregateUsed_ == 0 && Need > Plane->AggregateCapacity_)
            (void)Plane->EnsureAggregate(Need);
        const auto Available = Plane->AggregateCapacity_ - Plane->AggregateUsed_;
        if (Available < Need && Plane->AggregateUsed_ > 0)
        {
            ::BIO_set_retry_write(Bio);
            return -1;
        }
        const auto Count = (std::min)(Need, Available);
        if (Count == 0)
        {
            Plane->BioAllocFailed_ = true;
            return -1;
        }
        std::memcpy(Plane->Aggregate_.get() + Plane->AggregateUsed_, In, Count);
        Plane->AggregateUsed_ += Count;
        return static_cast<int>(Count);
    }

    auto TlsPlane::HandleBioCtrl(const int Cmd) const noexcept
        -> long
    {
        switch (Cmd)
        {
        case BIO_CTRL_FLUSH:
            return 1;
        case BIO_CTRL_PENDING:
            return static_cast<long>(InputEnd_ - InputOffset_);
        case BIO_CTRL_WPENDING:
            return static_cast<long>(AggregateUsed_ - AggregateSent_);
        case BIO_CTRL_GET_CLOSE:
            return 0;
        case BIO_CTRL_SET_CLOSE:
            return 1;
        default:
            return 0;
        }
    }

    auto TlsPlane::Executor() const
        -> boost::asio::any_io_executor
    {
        return Executor_;
    }

    auto TlsPlane::TryReadSomeSync(std::span<std::byte> Buffer) noexcept
        -> std::optional<Prism::IoResult>
    {
        if (Buffer.empty())
            return Prism::IoResult{};
        if (SslReadTerminal_.Failed())
            return Prism::IoResult{0, SslReadTerminal_};
        if (!DirectView_ || !DirectView_->IsDuplexValid() || !DirectBio_ || FlushActive_ ||
            WriteInFlight_ || AggregateUsed_ > AggregateSent_)
            return std::nullopt;
        try
        {
            auto* Ssl = Engine_.native_handle();
            std::size_t Total = 0;
            bool TriedSocketFill = false;
            while (true)
            {
                const auto Chunk = (std::min)(Buffer.size() - Total, static_cast<std::size_t>(INT_MAX));
                ::ERR_clear_error();
                const int Decrypted = ::SSL_read(Ssl, Buffer.data() + Total, static_cast<int>(Chunk));
                if (Decrypted > 0)
                {
                    Total += static_cast<std::size_t>(Decrypted);
                    TotalTransferred_ += static_cast<std::size_t>(Decrypted);
                    if (!BulkBuffersTuned_ && TotalTransferred_ >= 65536U)
                        TuneBulkBuffers();
                    if (Total >= Buffer.size())
                        return Prism::IoResult{Total, {}};
                    continue;
                }
                const int SslError = ::SSL_get_error(Ssl, Decrypted);
                const auto SysError = static_cast<unsigned long>(::ERR_get_error());
                if (BioAllocFailed_)
                {
                    SslReadTerminal_ = {Prism::Fault::Code::ResourceUnavailable};
                    ReleaseInputStageIfEmpty();
                    if (Total != 0U)
                        return Prism::IoResult{Total, {}};
                    return Prism::IoResult{0, SslReadTerminal_};
                }
                if (AggregateUsed_ > AggregateSent_)
                {
                    Prism::IoResult Flushed;
                    if (!TryFlushAggregateSync(Leaf_->NativeSocket(), Flushed))
                    {
                        if (Total != 0U)
                            return Prism::IoResult{Total, {}};
                        return std::nullopt;
                    }
                    if (Flushed.Failure.Failed())
                        return Prism::IoResult{Total, Flushed.Failure};
                }
                if (SslError == SSL_ERROR_WANT_WRITE)
                {
                    Prism::IoResult Flushed;
                    if (!TryFlushAggregateSync(Leaf_->NativeSocket(), Flushed))
                    {
                        if (Total != 0U)
                            return Prism::IoResult{Total, {}};
                        return std::nullopt;
                    }
                    if (Flushed.Failure.Failed())
                        return Prism::IoResult{Total, Flushed.Failure};
                    continue;
                }
                if (SslError == SSL_ERROR_ZERO_RETURN)
                {
                    SslReadTerminal_ = {Prism::Fault::Code::Eof};
                    ReleaseInputStageIfEmpty();
                    if (Total != 0U)
                        return Prism::IoResult{Total, {}};
                    return Prism::IoResult{0, SslReadTerminal_};
                }
                if (SslError == SSL_ERROR_WANT_READ)
                {
                    if (Total != 0U)
                    {
                        if (Buffer.size() - Total >= RecordLimit && !ReadTerminal_.Failed())
                        {
                            const auto Extra = FillInput();
                            if (Extra.Bytes > 0U)
                                continue;
                            if (Extra.Failure.Failed() && Extra.Failure.Code != Prism::Fault::Code::Canceled)
                                ReadTerminal_ = Extra.Failure;
                        }
                        return Prism::IoResult{Total, {}};
                    }
                    if (ReadTerminal_.Failed())
                        return Prism::IoResult{0, ReadTerminal_};
                    if (TriedSocketFill)
                        return std::nullopt;
                    TriedSocketFill = true;
                    const auto Filled = FillInput();
                    if (Filled.Bytes > 0U)
                        continue;
                    if (Filled.Failure.Code == Prism::Fault::Code::Canceled)
                        return Prism::IoResult{0, Filled.Failure};
                    if (Filled.Failure.Failed())
                    {
                        ReadTerminal_ = Filled.Failure;
                        continue;
                    }
                    return std::nullopt;
                }
                const auto Mapped = MapSslFailure(SslError, SysError, Prism::Fault::Code::IoError);
                SslReadTerminal_ = Mapped;
                ReleaseInputStageIfEmpty();
                if (Total != 0U)
                    return Prism::IoResult{Total, {}};
                return Prism::IoResult{0, Mapped};
            }
        }
        catch (...)
        {
            return std::nullopt;
        }
    }

    auto TlsPlane::ReserveOperation()
        -> ReservationResult
    {
        if (!DirectView_ || !DirectView_->TryBeginDuplexOperation())
        {
            if (Leaf_ && Leaf_->IsOpen())
            {
                return std::unexpected(Fault::Failure{Fault::Code::Blocked});
            }
            return std::unexpected(Fault::Failure{Fault::Code::Canceled});
        }
        auto Reservation = Activity_->TryAcquire(Owner_);
        if (!Reservation)
        {
            DirectView_->EndDuplexOperation();
            return std::unexpected(Reservation.error());
        }
        return OperationLease{Leaf_, DirectView_, std::move(*Reservation)};
    }

    auto TlsPlane::CanRetryReservation(const Fault::Failure Failure) const noexcept
        -> bool
    {
        return (Failure.Code == Fault::Code::Blocked || Failure.Code == Fault::Code::ResourceUnavailable) &&
            Activity_->CanReclaimReturned();
    }

    auto TlsPlane::RetryReservation(ReservationResult& Result)
        -> boost::asio::awaitable<void>
    {
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        // 已返回的原域任务仍保有父子预约。先让出当前 completion 栈，不能原地释放它们。
        co_await Net::post(Executor_, Net::use_awaitable);
        if (!!Cancellation.cancelled() || !DirectView_ || !DirectView_->IsDuplexValid())
        {
            Result.error() = {Fault::Code::Canceled};
            co_return;
        }
        auto Retry = ReserveOperation();
        if (Retry)
            Result.emplace(std::move(*Retry));
        else
            Result.error() = Retry.error();
    }

    auto TlsPlane::AcquireWriteTurn(const Net::cancellation_state Cancellation)
        -> boost::asio::awaitable<Prism::Fault::Failure>
    {
        while (WriteInFlight_)
        {
            if (!!Cancellation.cancelled() || !DirectView_ || !DirectView_->IsDuplexValid())
            {
                co_return Prism::Fault::Failure{Prism::Fault::Code::Canceled};
            }
            if (!WriteWaiters_)
            {
                WriteWaiters_.emplace(Executor_, 1U);
            }
            boost::system::error_code WaitError;
            co_await WriteWaiters_->async_receive(Net::redirect_error(Net::use_awaitable, WaitError));
        }
        if (!!Cancellation.cancelled() || !DirectView_ || !DirectView_->IsDuplexValid())
        {
            co_return Prism::Fault::Failure{Prism::Fault::Code::Canceled};
        }
        WriteInFlight_ = true;
        co_return Prism::Fault::Failure{};
    }

    auto TlsPlane::ReadDirectLoop(std::span<std::byte> Buffer, const Net::cancellation_state Cancellation,
        bool SkipInitialFill)
        -> boost::asio::awaitable<Prism::IoResult>
    {
        if (SslReadTerminal_.Failed())
            co_return Prism::IoResult{0, SslReadTerminal_};
        auto* Ssl = Engine_.native_handle();
        std::size_t Total = 0;
        while (true)
        {
            if (!!Cancellation.cancelled() || !DirectView_ || !DirectView_->IsDuplexValid())
                co_return Prism::IoResult{Total, {Prism::Fault::Code::Canceled}};
            const auto Chunk = (std::min)(Buffer.size() - Total, static_cast<std::size_t>(INT_MAX));
            ::ERR_clear_error();
            const int Decrypted = ::SSL_read(Ssl, Buffer.data() + Total, static_cast<int>(Chunk));
            if (Decrypted > 0)
            {
                Total += static_cast<std::size_t>(Decrypted);
                TotalTransferred_ += static_cast<std::size_t>(Decrypted);
                if (!BulkBuffersTuned_ && TotalTransferred_ >= 65536U)
                    TuneBulkBuffers();
                if (Total >= Buffer.size())
                    co_return Prism::IoResult{Total, {}};
                continue;
            }
            const int SslError = ::SSL_get_error(Ssl, Decrypted);
            const auto SysError = static_cast<unsigned long>(::ERR_get_error());
            if (BioAllocFailed_)
            {
                SslReadTerminal_ = {Prism::Fault::Code::ResourceUnavailable};
                ReleaseInputStageIfEmpty();
                if (Total != 0)
                    co_return Prism::IoResult{Total, {}};
                co_return Prism::IoResult{0, SslReadTerminal_};
            }
            if (AggregateUsed_ > AggregateSent_ && !FlushActive_)
            {
                Prism::IoResult Flushed;
                if (!TryFlushAggregateSync(Leaf_->NativeSocket(), Flushed))
                    Flushed = co_await FlushAggregateWith(Leaf_->NativeSocket());
                if (Flushed.Failure.Failed())
                    co_return Prism::IoResult{Total, Flushed.Failure};
            }
            if (SslError == SSL_ERROR_WANT_WRITE)
            {
                const auto Flushed = co_await FlushAggregateWith(Leaf_->NativeSocket());
                if (Flushed.Failure.Failed())
                    co_return Prism::IoResult{Total, Flushed.Failure};
                continue;
            }
            if (SslError == SSL_ERROR_ZERO_RETURN)
            {
                SslReadTerminal_ = {Prism::Fault::Code::Eof};
                ReleaseInputStageIfEmpty();
                if (Total != 0)
                    co_return Prism::IoResult{Total, {}};
                co_return Prism::IoResult{0, SslReadTerminal_};
            }
            if (SslError == SSL_ERROR_WANT_READ)
            {
                if (Total != 0)
                {
                    if (Buffer.size() - Total >= RecordLimit && !ReadTerminal_.Failed() && !Cancellation.cancelled())
                    {
                        const auto Extra = FillInput();
                        if (Extra.Bytes > 0)
                            continue;
                        if (Extra.Failure.Failed() && Extra.Failure.Code != Prism::Fault::Code::Canceled)
                            ReadTerminal_ = Extra.Failure;
                    }
                    co_return Prism::IoResult{Total, {}};
                }
                if (ReadTerminal_.Failed())
                    co_return Prism::IoResult{0, ReadTerminal_};
                if (!!Cancellation.cancelled())
                    co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
                Prism::IoResult Filled;
                if (SkipInitialFill)
                {
                    SkipInitialFill = false;
                }
                else
                {
                    Filled = FillInput();
                }
                if (Filled.Bytes == 0 && !Filled.Failure.Failed())
                    Filled = co_await WaitAndFillInput();
                if (Filled.Failure.Code == Prism::Fault::Code::Canceled)
                    co_return Prism::IoResult{0, Filled.Failure};
                if (Filled.Failure.Failed())
                    ReadTerminal_ = Filled.Failure;
                continue;
            }
            const auto Mapped = MapSslFailure(SslError, SysError, Prism::Fault::Code::IoError);
            SslReadTerminal_ = Mapped;
            ReleaseInputStageIfEmpty();
            if (Total != 0)
                co_return Prism::IoResult{Total, {}};
            co_return Prism::IoResult{0, Mapped};
        }
    }

    auto TlsPlane::ReadSome(std::span<std::byte> Buffer)
        -> boost::asio::awaitable<Prism::IoResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (!!Cancellation.cancelled())
            co_return Prism::IoResult{0, {Fault::Code::Canceled}};
        if (Buffer.empty())
            co_return Prism::IoResult{};
        auto Reservation = ReserveOperation();
        if (!Reservation && CanRetryReservation(Reservation.error()))
            co_await RetryReservation(Reservation);
        if (!Reservation)
            co_return Prism::IoResult{0, Reservation.error()};
        Prism::IoResult Result;
        try
        {
            if (!DirectView_ || !DirectView_->IsDuplexValid() || !DirectBio_)
            {
                Result = Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
            }
            else if (const bool CanSync = !FlushActive_ && !WriteInFlight_ && AggregateUsed_ == AggregateSent_;
                CanSync)
            {
                if (const auto Sync = TryReadSomeSync(Buffer))
                {
                    Result = *Sync;
                }
                else
                {
                    const bool SkipFill = InputOffset_ == InputEnd_ && !ReadTerminal_.Failed() &&
                        AggregateUsed_ == AggregateSent_;
                    Result = co_await ReadDirectLoop(Buffer, Cancellation, SkipFill);
                }
            }
            else
            {
                Result = co_await ReadDirectLoop(Buffer, Cancellation, false);
            }
        }
        catch (const boost::system::system_error& Error)
        {
            Result.Failure = Fault::FromNative(static_cast<std::error_code>(Error.code()));
        }
        catch (...)
        {
            Result.Failure = {Fault::Code::IoError};
        }
        Reservation->Returned();
        co_return Result;
    }

    auto TlsPlane::TryWriteDirectSync(std::span<const std::byte> Buffer, std::size_t& Accepted,
        Prism::IoResult& Result) noexcept
        -> bool
    {
        auto* Ssl = Engine_.native_handle();
        while (Accepted < Buffer.size())
        {
            if (!DirectView_ || !DirectView_->IsDuplexValid())
            {
                Result = Prism::IoResult{Accepted, {Prism::Fault::Code::Canceled}};
                return true;
            }
            const auto Chunk = (std::min)(RecordLimit, Buffer.size() - Accepted);
            ::ERR_clear_error();
            const int Encrypted = ::SSL_write(Ssl, Buffer.data() + Accepted, static_cast<int>(Chunk));
            if (Encrypted > 0)
            {
                Accepted += static_cast<std::size_t>(Encrypted);
                TotalTransferred_ += static_cast<std::size_t>(Encrypted);
                if (!BulkBuffersTuned_ && TotalTransferred_ >= 65536U)
                    TuneBulkBuffers();
                if (Accepted < Buffer.size() &&
                    (AggregateUsed_ >= 112U * 1024U ||
                        AggregateCapacity_ - AggregateUsed_ < RecordLimit + RecordOverheadAllowance))
                {
                    Prism::IoResult Flushed;
                    if (!TryFlushAggregateSync(Leaf_->NativeSocket(), Flushed))
                        return false;
                    if (Flushed.Failure.Failed())
                    {
                        Failed_ = true;
                        Result = Prism::IoResult{Accepted, Flushed.Failure};
                        return true;
                    }
                }
                continue;
            }
            const int SslError = ::SSL_get_error(Ssl, Encrypted);
            const auto SysError = static_cast<unsigned long>(::ERR_get_error());
            if (BioAllocFailed_)
            {
                Failed_ = true;
                Result = Prism::IoResult{Accepted, {Prism::Fault::Code::ResourceUnavailable}};
                return true;
            }
            if (SslError == SSL_ERROR_WANT_WRITE)
            {
                Prism::IoResult Flushed;
                if (!TryFlushAggregateSync(Leaf_->NativeSocket(), Flushed))
                    return false;
                if (Flushed.Failure.Failed())
                {
                    Failed_ = true;
                    Result = Prism::IoResult{Accepted, Flushed.Failure};
                    return true;
                }
                continue;
            }
            Failed_ = true;
            Result = Prism::IoResult{Accepted, MapSslFailure(SslError, SysError, Prism::Fault::Code::Blocked)};
            return true;
        }
        Prism::IoResult Flushed;
        if (!TryFlushAggregateSync(Leaf_->NativeSocket(), Flushed))
            return false;
        if (Flushed.Failure.Failed())
        {
            Failed_ = true;
            Result = Prism::IoResult{Accepted, Flushed.Failure};
            return true;
        }
        Result = Prism::IoResult{Accepted, {}};
        return true;
    }

    auto TlsPlane::WriteDirectLoop(std::span<const std::byte> Buffer, const Net::cancellation_state Cancellation)
        -> boost::asio::awaitable<Prism::IoResult>
    {
        auto* Ssl = Engine_.native_handle();
        std::size_t Accepted = 0;
        while (Accepted < Buffer.size())
        {
            if (!!Cancellation.cancelled() || !DirectView_ || !DirectView_->IsDuplexValid())
                co_return Prism::IoResult{Accepted, {Prism::Fault::Code::Canceled}};
            const auto Chunk = (std::min)(RecordLimit, Buffer.size() - Accepted);
            ::ERR_clear_error();
            const int Encrypted = ::SSL_write(Ssl, Buffer.data() + Accepted, static_cast<int>(Chunk));
            if (Encrypted > 0)
            {
                Accepted += static_cast<std::size_t>(Encrypted);
                TotalTransferred_ += static_cast<std::size_t>(Encrypted);
                if (!BulkBuffersTuned_ && TotalTransferred_ >= 65536U)
                    TuneBulkBuffers();
                if (Accepted < Buffer.size() &&
                    (AggregateUsed_ >= 112U * 1024U ||
                        AggregateCapacity_ - AggregateUsed_ < RecordLimit + RecordOverheadAllowance))
                {
                    Prism::IoResult Flushed;
                    if (!TryFlushAggregateSync(Leaf_->NativeSocket(), Flushed))
                        Flushed = co_await FlushAggregateWith(Leaf_->NativeSocket());
                    if (Flushed.Failure.Failed())
                    {
                        Failed_ = true;
                        co_return Prism::IoResult{Accepted, Flushed.Failure};
                    }
                }
                continue;
            }
            const int SslError = ::SSL_get_error(Ssl, Encrypted);
            const auto SysError = static_cast<unsigned long>(::ERR_get_error());
            if (BioAllocFailed_)
            {
                Failed_ = true;
                co_return Prism::IoResult{Accepted, {Prism::Fault::Code::ResourceUnavailable}};
            }
            if (SslError == SSL_ERROR_WANT_WRITE)
            {
                Prism::IoResult Flushed;
                if (!TryFlushAggregateSync(Leaf_->NativeSocket(), Flushed))
                    Flushed = co_await FlushAggregateWith(Leaf_->NativeSocket());
                if (Flushed.Failure.Failed())
                {
                    Failed_ = true;
                    co_return Prism::IoResult{Accepted, Flushed.Failure};
                }
                continue;
            }
            Failed_ = true;
            co_return Prism::IoResult{Accepted, MapSslFailure(SslError, SysError, Prism::Fault::Code::Blocked)};
        }
        Prism::IoResult Flushed;
        if (!TryFlushAggregateSync(Leaf_->NativeSocket(), Flushed))
            Flushed = co_await FlushAggregateWith(Leaf_->NativeSocket());
        if (Flushed.Failure.Failed())
        {
            Failed_ = true;
            co_return Prism::IoResult{Accepted, Flushed.Failure};
        }
        co_return Prism::IoResult{Accepted, {}};
    }

    auto TlsPlane::WriteSome(std::span<const std::byte> Buffer)
        -> boost::asio::awaitable<Prism::IoResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (!!Cancellation.cancelled())
            co_return Prism::IoResult{0, {Fault::Code::Canceled}};
        if (Buffer.empty())
            co_return Prism::IoResult{};
        auto Reservation = ReserveOperation();
        if (!Reservation && CanRetryReservation(Reservation.error()))
            co_await RetryReservation(Reservation);
        if (!Reservation)
            co_return Prism::IoResult{0, Reservation.error()};
        Prism::IoResult Result;
        ++OutputUsers_;
        try
        {
            Prism::Fault::Failure TurnFailure;
            if (WriteInFlight_)
            {
                TurnFailure = co_await AcquireWriteTurn(Cancellation);
            }
            else if (!DirectView_ || !DirectView_->IsDuplexValid())
            {
                TurnFailure = {Prism::Fault::Code::Canceled};
            }
            else
            {
                WriteInFlight_ = true;
            }
            if (TurnFailure.Failed())
            {
                Result = Prism::IoResult{0, TurnFailure};
            }
            else
            {
                struct WriteTurnRelease final
                {
                    bool& Active;
                    std::optional<Net::experimental::channel<void(boost::system::error_code)>>& Waiters;

                    ~WriteTurnRelease() noexcept
                    {
                        Active = false;
                        if (Waiters)
                        {
                            (void)Waiters->try_send(boost::system::error_code{});
                        }
                    }
                } WriteGuard{WriteInFlight_, WriteWaiters_};

                const auto Records = (Buffer.size() + RecordLimit - 1U) / RecordLimit;
                const auto Required =
                    (std::min)(AggregateSize, Buffer.size() + Records * RecordOverheadAllowance);
                if (WriteShutdown_ || Failed_)
                {
                    Result = Prism::IoResult{0, {Prism::Fault::Code::IoError}};
                }
                else if (!DirectView_ || !DirectView_->IsDuplexValid() || !DirectBio_)
                {
                    Result = Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
                }
                else if (!EnsureAggregate(Required))
                {
                    Result = Prism::IoResult{0, {Prism::Fault::Code::ResourceUnavailable}};
                }
                else
                {
                    std::size_t Accepted = 0U;
                    if (!TryWriteDirectSync(Buffer, Accepted, Result))
                    {
                        const auto Flushed = co_await FlushAggregateWith(Leaf_->NativeSocket());
                        if (Flushed.Failure.Failed())
                        {
                            Failed_ = true;
                            Result = Prism::IoResult{Accepted, Flushed.Failure};
                        }
                        else if (Accepted < Buffer.size())
                        {
                            const auto Rest =
                                co_await WriteDirectLoop(Buffer.subspan(Accepted), Cancellation);
                            Result = Prism::IoResult{Accepted + Rest.Bytes, Rest.Failure};
                        }
                        else
                        {
                            Result = Prism::IoResult{Accepted, {}};
                        }
                    }
                }
            }
        }
        catch (const boost::system::system_error& Error)
        {
            Result.Failure = Fault::FromNative(static_cast<std::error_code>(Error.code()));
        }
        catch (...)
        {
            Result.Failure = {Fault::Code::IoError};
        }
        --OutputUsers_;
        Reservation->Returned();
        co_return Result;
    }

    auto TlsPlane::ShutdownWrite()
        -> boost::asio::awaitable<ControlResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (!!Cancellation.cancelled())
            co_return std::unexpected(Fault::Failure{Fault::Code::Canceled});
        if (WriteShutdown_)
            co_return ControlResult{};
        auto Reservation = ReserveOperation();
        if (!Reservation && CanRetryReservation(Reservation.error()))
            co_await RetryReservation(Reservation);
        if (!Reservation)
            co_return std::unexpected(Reservation.error());
        ControlResult Result;
        ++OutputUsers_;
        try
        {
            const auto TurnFailure = co_await AcquireWriteTurn(Cancellation);
            if (TurnFailure.Failed())
            {
                Result = std::unexpected(TurnFailure);
            }
            else
            {
                struct WriteTurnRelease final
                {
                    bool& Active;
                    std::optional<Net::experimental::channel<void(boost::system::error_code)>>& Waiters;

                    ~WriteTurnRelease() noexcept
                    {
                        Active = false;
                        if (Waiters)
                        {
                            (void)Waiters->try_send(boost::system::error_code{});
                        }
                    }
                } WriteGuard{WriteInFlight_, WriteWaiters_};

                Result = co_await ShutdownCore();
            }
        }
        catch (const boost::system::system_error& Error)
        {
            Result = std::unexpected(Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (...)
        {
            Result = std::unexpected(Fault::Failure{Fault::Code::IoError});
        }
        --OutputUsers_;
        Reservation->Returned();
        co_return Result;
    }

    auto TlsPlane::ReleaseAggregateIfIdle() noexcept
        -> void
    {
        if (!FlushActive_ && AggregateUsed_ == AggregateSent_)
        {
            Aggregate_.reset();
            AggregateCapacity_ = 0;
            AggregateUsed_ = 0;
            AggregateSent_ = 0;
        }
    }

    auto TlsPlane::ReleaseInputStageIfEmpty() noexcept
        -> void
    {
        if (InputOffset_ == InputEnd_)
        {
            std::vector<std::byte>{}.swap(InputStage_);
            InputOffset_ = 0;
            InputEnd_ = 0;
            PendingInput_ = false;
            UseInputTail_ = false;
        }
    }

    auto TlsPlane::EnsureAggregate(const std::size_t Required) noexcept
        -> bool
    {
        const auto Desired = (std::min)(AggregateSize, (std::max)(SmallAggregateSize, Required));
        if (Desired > AggregateCapacity_ && !FlushActive_)
        {
            std::unique_ptr<std::byte[]> Storage(new (std::nothrow) std::byte[Desired]);
            if (Storage)
            {
                if (Aggregate_ && AggregateUsed_ > AggregateSent_)
                {
                    const auto Remaining = AggregateUsed_ - AggregateSent_;
                    std::memcpy(Storage.get(), Aggregate_.get() + AggregateSent_, Remaining);
                    AggregateSent_ = 0;
                    AggregateUsed_ = Remaining;
                }
                else
                {
                    AggregateSent_ = 0;
                    AggregateUsed_ = 0;
                }
                Aggregate_ = std::move(Storage);
                AggregateCapacity_ = Desired;
            }
        }
        return static_cast<bool>(Aggregate_);
    }

    auto TlsPlane::StagedInput() const noexcept
        -> boost::asio::const_buffer
    {
        const auto Remaining = InputEnd_ - InputOffset_;
        if (PendingInput_)
            return Net::buffer(InputStage_.data() + InputOffset_, Remaining);
        auto Offset = InputOffset_;
        for (const auto Buffer : Scratch_)
        {
            if (Offset < Buffer.size())
            {
                const auto Count = (std::min)(Remaining, Buffer.size() - Offset);
                return Net::buffer(static_cast<const std::byte*>(Buffer.data()) + Offset, Count);
            }
            Offset -= Buffer.size();
        }
        return Net::buffer(InputStage_.data() + Offset, Remaining);
    }

    auto TlsPlane::FillInput()
        -> Prism::IoResult
    {
        // 短读只使用旧 core 的两个空闲缓冲；填满后再启用尾段扩大后续读取。
        // 新读只在上一次余量全部喂入 BIO 后发生，故各段可安全复用。
        const auto ScratchCapacity = Scratch_[0].size() + Scratch_[1].size();
        if (UseInputTail_)
        {
            if (InputStage_.size() < InputTailCapacity_)
                InputStage_.resize(InputTailCapacity_);
        }
        std::size_t TailSize = 0;
        if (UseInputTail_)
        {
            TailSize = InputTailCapacity_;
        }
        const std::array<Net::mutable_buffer, 3> Buffers{Scratch_[0], Scratch_[1],
            Net::buffer(InputStage_.data(), TailSize)};
        boost::system::error_code Error;
        const auto Count = Leaf_->NativeSocket().read_some(Buffers, Error);
        if (NeedsAsyncWait(Error))
            return {0, {}};
        if (Error || Count == 0)
        {
            auto Terminal = Error;
            if (!Error && Count == 0)
                Terminal = boost::asio::error::eof;
            if (Terminal == boost::asio::error::eof)
            {
                auto* Ssl = Engine_.native_handle();
                if (Ssl && (::SSL_get_shutdown(Ssl) & SSL_RECEIVED_SHUTDOWN) == 0)
                    Terminal = boost::system::error_code(boost::asio::ssl::error::stream_truncated,
                        boost::asio::ssl::error::get_stream_category());
            }
            return {0, Prism::Fault::FromNative(static_cast<std::error_code>(Terminal))};
        }
        InputOffset_ = 0;
        InputEnd_ = Count;
        PendingInput_ = false;
        UseInputTail_ = Count >= ScratchCapacity;
        return {Count, {}};
    }

    auto TlsPlane::WaitAndFillInput()
        -> boost::asio::awaitable<Prism::IoResult>
    {
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (InputOffset_ == InputEnd_)
        {
            InputOffset_ = 0;
            InputEnd_ = 0;
        }
#ifdef _WIN32
        const auto ScratchCapacity = Scratch_[0].size() + Scratch_[1].size();
        if (UseInputTail_)
        {
            if (InputStage_.size() < InputTailCapacity_)
                InputStage_.resize(InputTailCapacity_);
        }
        std::size_t TailSize = 0;
        if (UseInputTail_)
        {
            TailSize = InputTailCapacity_;
        }
        const std::array<Net::mutable_buffer, 3> Buffers{Scratch_[0], Scratch_[1],
            Net::buffer(InputStage_.data(), TailSize)};
        boost::system::error_code ReadError;
        const auto Count = co_await Leaf_->NativeSocket().async_read_some(Buffers,
            Net::redirect_error(Net::use_awaitable, ReadError));
        if (!!Cancellation.cancelled() || !DirectView_ || !DirectView_->IsDuplexValid())
            co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
        if (ReadError || Count == 0)
        {
            auto Terminal = ReadError;
            if (!ReadError && Count == 0)
                Terminal = boost::asio::error::eof;
            if (Terminal == boost::asio::error::eof)
            {
                auto* Ssl = Engine_.native_handle();
                if (Ssl && (::SSL_get_shutdown(Ssl) & SSL_RECEIVED_SHUTDOWN) == 0)
                    Terminal = boost::system::error_code(boost::asio::ssl::error::stream_truncated,
                        boost::asio::ssl::error::get_stream_category());
            }
            co_return Prism::IoResult{0, Prism::Fault::FromNative(static_cast<std::error_code>(Terminal))};
        }
        InputOffset_ = 0;
        InputEnd_ = Count;
        PendingInput_ = false;
        UseInputTail_ = Count >= ScratchCapacity;
        co_return Prism::IoResult{Count, {}};
#else
        boost::system::error_code WaitError;
        co_await Leaf_->NativeSocket().async_wait(Net::socket_base::wait_read,
            Net::redirect_error(Net::use_awaitable, WaitError));
        if (WaitError)
        {
            co_return Prism::IoResult{0, Prism::Fault::FromNative(static_cast<std::error_code>(WaitError))};
        }
        if (!!Cancellation.cancelled() || !DirectView_ || !DirectView_->IsDuplexValid())
            co_return Prism::IoResult{0, {Prism::Fault::Code::Canceled}};
        co_return FillInput();
#endif
    }

    auto TlsPlane::DrainAvailableOutput()
        -> bool
    {
        if (DirectBio_)
            return true;
        while (AggregateUsed_ < AggregateCapacity_)
        {
            const auto Target =
                Net::buffer(Aggregate_.get() + AggregateUsed_, AggregateCapacity_ - AggregateUsed_);
            const auto Drained = Engine_.get_output(Target);
            if (Drained.size() == 0)
                return true;
            AggregateUsed_ += Drained.size();
        }
        return false;
    }

    auto TlsPlane::DrainEngineOutput()
        -> boost::asio::awaitable<Prism::IoResult>
    {
        if (!EnsureAggregate(SmallAggregateSize))
            co_return Prism::IoResult{0, {Prism::Fault::Code::ResourceUnavailable}};
        std::size_t Delivered = 0;
        while (!DrainAvailableOutput())
        {
            const auto Flushed = co_await FlushAggregateWith(Leaf_->NativeSocket());
            Delivered += Flushed.Bytes;
            if (Flushed.Failure.Failed())
                co_return Prism::IoResult{Delivered, Flushed.Failure};
        }
        co_return Prism::IoResult{Delivered, {}};
    }

    auto TlsPlane::GenerateShutdown()
        -> ControlResult
    {
        auto* Ssl = Engine_.native_handle();
        if (::SSL_get_quiet_shutdown(Ssl))
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported});
        ::ERR_clear_error();
        const auto Result = ::SSL_shutdown(Ssl);
        auto Reason = SSL_ERROR_NONE;
        if (Result < 0)
        {
            Reason = ::SSL_get_error(Ssl, Result);
        }
        unsigned long NativeError = 0;
        if (Reason != SSL_ERROR_NONE && Reason != SSL_ERROR_WANT_READ && Reason != SSL_ERROR_WANT_WRITE)
        {
            NativeError = ::ERR_get_error();
        }
        const auto State = ::SSL_get_shutdown(Ssl);
        if (BioAllocFailed_)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        if (Reason != SSL_ERROR_NONE && Reason != SSL_ERROR_WANT_READ && Reason != SSL_ERROR_WANT_WRITE)
        {
            if (NativeError == 0)
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
            return std::unexpected(Prism::Fault::FromNative(
                std::error_code(static_cast<int>(NativeError), boost::asio::error::get_ssl_category())));
        }
        ShutdownGenerated_ = (State & SSL_SENT_SHUTDOWN) != 0 && Reason != SSL_ERROR_WANT_WRITE;
        if (!ShutdownGenerated_ && Reason != SSL_ERROR_WANT_WRITE)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        return {};
    }

    auto TlsPlane::ShutdownCore()
        -> boost::asio::awaitable<ControlResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (!!Cancellation.cancelled())
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        if (WriteShutdown_)
            co_return ControlResult{};
        if (!DirectView_ || !DirectView_->IsDuplexValid())
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        if (!EnsureAggregate(SmallAggregateSize))
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});

        for (;;)
        {
            if (!!Cancellation.cancelled())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            if (!ShutdownGenerated_)
            {
                const auto Generated = GenerateShutdown();
                if (!Generated)
                    co_return std::unexpected(Generated.error());
            }
            const auto Drained = co_await DrainEngineOutput();
            if (Drained.Failure.Failed())
                co_return std::unexpected(Drained.Failure);
            const auto Flushed = co_await FlushAggregateWith(Leaf_->NativeSocket());
            if (Flushed.Failure.Failed())
                co_return std::unexpected(Flushed.Failure);
            if (ShutdownGenerated_)
            {
                WriteShutdown_ = true;
                ReleaseAggregateIfIdle();
                co_return ControlResult{};
            }
            if (Drained.Bytes == 0 && Flushed.Bytes == 0)
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
        }
    }
} // namespace Prism::Transport::Detail
