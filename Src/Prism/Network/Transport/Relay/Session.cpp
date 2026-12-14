/** @file Session.cpp @brief 独占中继的 TCP socket 数据面。 */
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Lifecycle/DrainFence.hpp>
#include <Prism/Network/Transport/Activity/ConnLifetime.hpp>
#include <Prism/Network/Transport/Encrypted.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Network/Transport/Relay/Session.hpp>
#include <Prism/Network/Transport/Stream/PrefixIo.hpp>
#include <Prism/Network/Transport/Stream/TcpStream.hpp>
#include <Prism/Network/Transport/TlsStream.hpp>

#include <boost/asio/as_tuple.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/experimental/parallel_group.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <exception>
#include <limits>
#include <new>
#include <stdexcept>
#include <system_error>
#include <type_traits>
#include <utility>

namespace Prism::Transport
{
    namespace
    {
        /**
         * @brief 对不可用的写入口报告描述符错误。
         * @param[out] Error 接收 bad_descriptor 的错误对象，须保持有效至等待结束。
         * @return 等待结束后返回零字节。
         */
        auto InvalidWrite(boost::system::error_code& Error)
            -> Net::awaitable<std::size_t>
        {
            Error = Net::error::bad_descriptor;
            co_return 0;
        }

        /**
         * @brief 将退休过程捕获的异常转换为领域失败。
         * @param Error 待转换的异常；空异常指针映射为 Blocked。
         * @return 内存、原生系统或其他异常对应的失败。
         */
        [[nodiscard]] auto RetirementFailure(const std::exception_ptr& Error) noexcept
            -> Fault::Failure
        {
            return Fault::FromException(Error, Fault::Code::IoError, Fault::Code::Blocked);
        }

        /**
         * @brief 转换读取终态与前缀的交付顺序。
         * @param Delivery 载体记录的终态交付方式。
         * @return TCP 读取分段使用的对应交付方式。
         */
        [[nodiscard]] auto SegmentDelivery(const IoTransport::TransferTerminalDelivery Delivery) noexcept
            -> TcpReadTerminalDelivery
        {
            if (Delivery == IoTransport::TransferTerminalDelivery::AfterPrefix)
            {
                return TcpReadTerminalDelivery::AfterPrefix;
            }
            return TcpReadTerminalDelivery::WithLastPrefix;
        }

    } // namespace

    /** @brief 保存准备移交的预读、生命周期和流资源。 */
    struct RelaySession::PreparedStream final
    {
        /** @brief 释放尚未用于构造 TCP 流的预分配存储。 */
        ~PreparedStream()
        {
            ::operator delete(Storage);
        }

        /** @brief 待移交给 TCP 流的预读分段。 */
        std::vector<TcpReadSegment> ReadSegments;
        /** @brief 移交后共享的连接生命周期。 */
        std::shared_ptr<ConnLifetime> Lifetime;
        /** @brief 移交后的 TCP 流退休对象。 */
        std::shared_ptr<TcpStreamRetirement> Retirement;
        /** @brief 已附加且可直接移交的字节流。 */
        std::unique_ptr<ByteStream> Attached;
        /** @brief 尚未用于构造 TCP 流的原始存储。 */
        void* Storage{nullptr};
        /** @brief 准备快照时的预读分段起始索引。 */
        std::size_t StartIndex{0};
    };

    RelaySession::RelaySession() = default;

    auto RelaySession::Open(SharedIoTransport Root, Net::any_io_executor Executor)
        -> Net::awaitable<std::unique_ptr<RelaySession>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        if (!Root || !Prism::Executor::RunningInThisThread(Executor))
            co_return nullptr;

        std::array<SharedIoTransport, MaxLayers> Layers{};
        auto Current = Root;
        std::size_t Count = 0;
        Reliable* Socket = nullptr;
        std::optional<std::size_t> TlsIndex;
        std::shared_ptr<Encrypted> TlsOwner;
        bool BelowTls = false;
        while (Current && Count < Layers.size())
        {
            if (!BelowTls && !dynamic_cast<Encrypted*>(Current.get()) && Current->Executor() != Executor)
                co_return nullptr;
            if (!Current->IoIdle())
            {
                // 握手协程可能仍在旧 I/O 完成回调栈上，先让回调返回再等待退休。
                co_await Net::post(Executor, Net::use_awaitable);
                if (!Current->IoIdle() && !(co_await Current->Activity_->WaitReturned()))
                    co_return nullptr;
            }
            if (!Current->IoIdle())
                co_return nullptr;
            if (auto* Candidate = dynamic_cast<Reliable*>(Current.get());
                Candidate && Candidate->HasActiveDirectOperation())
            {
                co_await Net::post(Executor, Net::use_awaitable);
                if (Candidate->HasActiveDirectOperation())
                    co_return nullptr;
            }
            for (std::size_t Index = 0; Index < Count; ++Index)
                if (Layers[Index] == Current)
                    co_return nullptr;
            Layers[Count++] = Current;
            Socket = dynamic_cast<Reliable*>(Current.get());
            if (Socket)
                break;
            if (!BelowTls)
            {
                if (auto* Tls = dynamic_cast<Encrypted*>(Current.get()))
                {
                    auto* Next = Tls->NextLayer();
                    if (!Next)
                        co_return nullptr;
                    TlsOwner = std::static_pointer_cast<Encrypted>(Current);
                    TlsIndex = Count - 1U;
                    BelowTls = true;
                    Current = Next->shared_from_this();
                    continue;
                }
                if (!Current->SnapshotTransferRead())
                    co_return nullptr;
            }
            Current = Current->AcquireTransferNext();
        }
        if (!Socket || !Socket->Socket_ || !Socket->Socket_->is_open() || Socket->Timeout_.count() > 0 ||
            Socket->RelayReserved_ || Socket->RelayBorrowed_ || Socket->RelayLifetime_ ||
            Socket->HasActiveDirectOperation())
            co_return nullptr;

        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (!!Cancellation.cancelled())
            co_return nullptr;

        auto Session = std::unique_ptr<RelaySession>(new RelaySession);
        Session->TlsOwner_ = std::move(TlsOwner);
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            if (!TlsIndex || Index < *TlsIndex)
            {
                auto Reservation = Layers[Index]->Activity_->TryAcquire(Layers[Index]);
                if (!Reservation)
                {
                    co_return nullptr;
                }
                Session->Reservations_[Index].emplace(std::move(*Reservation));
            }
            const auto PrefixLayers = TlsIndex.value_or(Count - 1U);
            if (Index < PrefixLayers)
                Session->Prefixes_[Session->PrefixCount_++] = Layers[Index].get();
        }
        Session->Socket_ = std::static_pointer_cast<Reliable>(std::move(Current));
        Session->Socket_->RelayReserved_ = true;
#ifdef _WIN32
        auto& Native = Session->Socket_->NativeSocket();
        Session->NonBlocking_ = Native.non_blocking();
        if (!Session->NonBlocking_)
        {
            Session->OriginalNativeNonBlocking_ = Native.native_non_blocking();
            boost::system::error_code NonBlockingError;
            Native.non_blocking(true, NonBlockingError);
            Session->NonBlocking_ = !NonBlockingError;
            Session->RestoreNonBlocking_ = Session->NonBlocking_;
        }
#endif
        Session->Active_ = true;
        co_return std::move(Session);
    }

    RelaySession::~RelaySession()
    {
        TlsPlane_.reset();
        if (!Active_)
            (void)Finish();
    }

    auto RelaySession::Read(std::span<std::byte> Buffer)
        -> Net::awaitable<Prism::IoResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (!!Cancellation.cancelled())
            co_return Prism::IoResult{0, {Fault::Code::Canceled}};
        if (Transferred_ || !Socket_ || !Socket_->Socket_)
        {
            const boost::system::error_code Error = Net::error::bad_descriptor;
            co_return Prism::IoResult{0, Fault::FromNative(static_cast<std::error_code>(Error))};
        }
        if (const auto Part = ReadPrefix(Buffer))
            co_return *Part;
        boost::system::error_code Error;
        const auto Count = co_await Socket_->NativeSocket().async_read_some(
            Net::buffer(Buffer.data(), Buffer.size()), Net::redirect_error(Net::use_awaitable, Error));
        co_return Prism::IoResult{Count, Fault::FromNative(static_cast<std::error_code>(Error))};
    }

    auto RelaySession::Write(std::span<const std::byte> Buffer, boost::system::error_code& Error)
        -> Net::awaitable<std::size_t>
    {
        if (Transferred_ || !Socket_ || !Socket_->Socket_)
            return InvalidWrite(Error);
        return Socket_->NativeSocket().async_write_some(Net::buffer(Buffer.data(), Buffer.size()),
            Net::redirect_error(Net::use_awaitable, Error));
    }

    auto RelaySession::TryRead(std::span<std::byte> Buffer)
        -> std::optional<Prism::IoResult>
    {
        if (Transferred_ || !Socket_ || !Socket_->Socket_)
            return Prism::IoResult{0, {Fault::Code::InvalidArgument}};
        if (const auto Part = ReadPrefix(Buffer))
            return *Part;
        if (!NonBlocking_)
            return std::nullopt;
        boost::system::error_code Error;
        const auto Count =
            Socket_->NativeSocket().read_some(Net::buffer(Buffer.data(), Buffer.size()), Error);
        if (Error == Net::error::would_block || Error == Net::error::try_again)
            return std::nullopt;
        return Prism::IoResult{Count, Fault::FromNative(static_cast<std::error_code>(Error))};
    }

    auto RelaySession::TryWrite(std::span<const std::byte> Buffer)
        -> std::optional<Prism::IoResult>
    {
        if (Transferred_ || !Socket_ || !Socket_->Socket_)
            return Prism::IoResult{0, {Fault::Code::InvalidArgument}};
        if (!NonBlocking_)
            return std::nullopt;
        boost::system::error_code Error;
        const auto Count =
            Socket_->NativeSocket().write_some(Net::buffer(Buffer.data(), Buffer.size()), Error);
        if (Error == Net::error::would_block || Error == Net::error::try_again)
            return std::nullopt;
        return Prism::IoResult{Count, Fault::FromNative(static_cast<std::error_code>(Error))};
    }

    auto RelaySession::ShutdownSend()
        -> Prism::IoTransport::ControlResult
    {
        if (Transferred_ || !Socket_ || !Socket_->Socket_)
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        if (Socket_->RelayFailure_.Failed())
            return std::unexpected(Socket_->RelayFailure_);
        boost::system::error_code Error;
        Socket_->NativeSocket().shutdown(Net::ip::tcp::socket::shutdown_send, Error);
        if (Error)
            return std::unexpected(Fault::FromNative(static_cast<std::error_code>(Error)));
        return {};
    }

    auto RelaySession::HasBufferedInput() const noexcept
        -> bool
    {
        if (Transferred_ || !Socket_ || !Socket_->Socket_)
            return false;
        if (HasPendingRead())
            return true;
        boost::system::error_code Error;
        const auto Available = Socket_->NativeSocket().available(Error);
        return !Error && Available != 0;
    }

    auto RelaySession::WaitReadable(const std::chrono::milliseconds IdleAfter)
        -> Net::awaitable<RelayWaitResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (!!Cancellation.cancelled())
            co_return RelayWaitResult{{Fault::Code::Canceled}, false};
        if (Transferred_ || !Socket_ || !Socket_->Socket_)
            co_return RelayWaitResult{{Fault::Code::InvalidArgument}, false};
        if (HasPendingRead())
            co_return RelayWaitResult{{}, false};

        auto& Socket = Socket_->NativeSocket();
        if (IdleAfter.count() <= 0)
        {
            boost::system::error_code Error;
            co_await Socket.async_wait(Net::socket_base::wait_read,
                Net::redirect_error(Net::use_awaitable, Error));
            co_return RelayWaitResult{Fault::FromNative(static_cast<std::error_code>(Error)), false};
        }
        Net::steady_timer Timer(Socket_->Executor());
        Timer.expires_after(IdleAfter);
        auto [Order, ReadError, TimerError] = co_await Net::experimental::make_parallel_group(
            Socket.async_wait(Net::socket_base::wait_read, Net::deferred), Timer.async_wait(Net::deferred))
                                                  .async_wait(Net::experimental::wait_for_one(),
                                                      Net::as_tuple(Net::use_awaitable));
        if (Order[0] == 1U && !TimerError)
            co_return RelayWaitResult{{}, true};
        co_return RelayWaitResult{Fault::FromNative(static_cast<std::error_code>(ReadError)), false};
    }

    auto RelaySession::OnWorker() const noexcept
        -> bool
    {
        if (!Socket_)
            return false;
        return Prism::Executor::RunningInThisThread(Socket_->Executor());
    }

    auto RelaySession::PrepareTransferRead(PreparedStream& Prepared)
        -> std::expected<void, Prism::Fault::Failure>
    {
        std::size_t Total = 0;
        Prepared.StartIndex = PrefixIndex_;
        Prepared.ReadSegments.reserve(PrefixCount_ - PrefixIndex_);
        for (std::size_t Index = PrefixIndex_; Index < PrefixCount_; ++Index)
        {
            const auto State = Prefixes_[Index]->SnapshotTransferRead();
            if (!State)
                return std::unexpected(Fault::Failure{Fault::Code::NotSupported});
            if (State->Prefix.size() > (std::numeric_limits<std::size_t>::max)() - Total)
                return std::unexpected(Fault::Failure{Fault::Code::OversizedMsg});
            Total += State->Prefix.size();
            TcpReadSegment Segment;
            if (!State->Prefix.empty())
                Segment.Bytes.assign(State->Prefix.begin(), State->Prefix.end());
            Segment.Terminal = State->Terminal;
            Segment.Delivery = SegmentDelivery(State->Delivery);
            Prepared.ReadSegments.push_back(std::move(Segment));
        }
        return {};
    }

    auto RelaySession::MatchesTransferRead(const PreparedStream& Prepared) const noexcept
        -> bool
    {
        if (PrefixIndex_ != Prepared.StartIndex)
            return false;
        if (Prepared.ReadSegments.size() != PrefixCount_ - PrefixIndex_)
            return false;
        for (std::size_t Index = PrefixIndex_; Index < PrefixCount_; ++Index)
        {
            const auto State = Prefixes_[Index]->SnapshotTransferRead();
            const auto& Segment = Prepared.ReadSegments[Index - PrefixIndex_];
            if (!State || State->Prefix.size() != Segment.Bytes.size() ||
                State->Terminal.Code != Segment.Terminal.Code ||
                State->Terminal.Native != Segment.Terminal.Native ||
                SegmentDelivery(State->Delivery) != Segment.Delivery)
                return false;
            if (!State->Prefix.empty() &&
                !std::equal(State->Prefix.begin(), State->Prefix.end(), Segment.Bytes.begin()))
                return false;
        }
        return true;
    }

    auto RelaySession::PrepareStream(std::shared_ptr<ConnLifetime> Lifetime)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!Active_ || !OnWorker() || !Lifetime || Prepared_ || Transferred_)
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        if (TlsOwner_ && !TlsPlane_)
            return std::unexpected(Fault::Failure{Fault::Code::Blocked});
        if (Socket_->RelayFailure_.Failed())
            return std::unexpected(Socket_->RelayFailure_);
        if (!Socket_->Socket_)
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        if (Lifetime->IsCanceled() && Lifetime->CancellationFailure().Failed())
            return std::unexpected(Lifetime->CancellationFailure());
        if (!Socket_->Socket_->is_open() || Lifetime->IsCanceled())
            return std::unexpected(Fault::Failure{Fault::Code::Canceled});
        if (Lifetime->Executor() != Socket_->Executor() ||
            Lifetime->Executor() != Socket_->Socket_->get_executor())
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});

        try
        {
            auto Prepared = std::make_unique<PreparedStream>();
            const auto Snapshot = PrepareTransferRead(*Prepared);
            if (!Snapshot)
                return std::unexpected(Snapshot.error());
            Prepared->Retirement = std::make_shared<TcpStreamRetirement>(Lifetime->Executor());
            if (TlsOwner_)
            {
                Prepared->Attached = std::make_unique<PrefixIo>(TlsPlane_, Prepared->ReadSegments);
                TlsPlane_.reset();
            }
            else
            {
                Prepared->Storage = ::operator new(sizeof(TcpStream));
            }
            Prepared->Lifetime = std::move(Lifetime);
            Socket_->RelayRetirement_ = Prepared->Retirement;
            Prepared_ = std::move(Prepared);
            return {};
        }
        catch (const std::bad_alloc&)
        {
            return std::unexpected(Fault::Failure{Fault::Code::ResourceUnavailable});
        }
        catch (const std::length_error&)
        {
            return std::unexpected(Fault::Failure{Fault::Code::OversizedMsg});
        }
    }

    auto RelaySession::ActivateTls()
        -> Net::awaitable<Prism::IoTransport::ControlResult>
    {
        if (!Active_ || !OnWorker() || Prepared_ || Transferred_)
            co_return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        if (!TlsOwner_)
            co_return Prism::IoTransport::ControlResult{};
        auto Activated = co_await Encrypted::Activate(TlsOwner_);
        if (!Activated)
            co_return std::unexpected(Activated.error());
        TlsPlane_ = std::move(*Activated);
        co_return Prism::IoTransport::ControlResult{};
    }

    auto RelaySession::CommitStream()
        -> std::expected<std::unique_ptr<ByteStream>, Prism::Fault::Failure>
    {
        static_assert(alignof(TcpStream) <= alignof(std::max_align_t));
        static_assert(std::is_nothrow_move_constructible_v<Reliable::SocketType>);
        static_assert(std::is_nothrow_constructible_v<TcpStream, TcpStreamInput>);
        static_assert(
            std::is_nothrow_constructible_v<std::expected<std::unique_ptr<ByteStream>, Fault::Failure>,
                std::unique_ptr<ByteStream>>);
        if (!Active_ || !OnWorker() || !Prepared_ || Transferred_)
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        if (Socket_->RelayFailure_.Failed())
            return std::unexpected(Socket_->RelayFailure_);
        if (!Socket_->Socket_)
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        if (Prepared_->Lifetime->IsCanceled() && Prepared_->Lifetime->CancellationFailure().Failed())
            return std::unexpected(Prepared_->Lifetime->CancellationFailure());
        if (!Socket_->Socket_->is_open() || Prepared_->Lifetime->IsCanceled())
            return std::unexpected(Fault::Failure{Fault::Code::Canceled});
        if (!MatchesTransferRead(*Prepared_))
            return std::unexpected(Fault::Failure{Fault::Code::Blocked});
        for (std::size_t Index = PrefixIndex_; Index < PrefixCount_; ++Index)
            Prefixes_[Index]->CommitTransferRead();
        Socket_->RelayLifetime_ = Prepared_->Lifetime;
        Socket_->RelayRetirement_ = Prepared_->Retirement;
        if (Prepared_->Attached)
        {
            std::vector<TcpReadSegment>().swap(Prepared_->ReadSegments);
            Transferred_ = true;
            return std::move(Prepared_->Attached);
        }
        // 移交后由 TcpStream 最终关闭；仅未移交的 socket 需要恢复原模式。
        auto Native = std::move(*Socket_->Socket_);
        Socket_->Socket_.reset();
        RestoreNonBlocking_ = false;
        auto* Storage = Prepared_->Storage;
        Prepared_->Storage = nullptr;
        auto* Stream = ::new (Storage) TcpStream(
            TcpStreamInput{std::move(Native), std::move(Prepared_->ReadSegments), Prepared_->Retirement});
        Transferred_ = true;
        return std::unique_ptr<ByteStream>(Stream);
    }

    auto RelaySession::AbortUncommitted()
        -> Net::awaitable<Prism::IoTransport::ControlResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (!Active_ || !OnWorker() || Transferred_ || Finishing_)
            co_return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        Finishing_ = true;

        /** @brief 在作用域退出时复位操作状态。 */
        struct FinishScope final
        {
            /** @brief 当前结束操作的占用标记。 */
            bool& Value;

            /** @brief 离开作用域时清除结束操作占用。 */
            ~FinishScope()
            {
                Value = false;
            }
        } Scope{Finishing_};

        try
        {
            if (!Socket_->RelayRetirement_ && Socket_->Socket_ && Socket_->Socket_->is_open())
                Socket_->RelayRetirement_ = std::make_shared<TcpStreamRetirement>(Socket_->Executor());
            const auto Closed = Socket_->Close();
            Fault::Failure ControlFailure;
            if (!Closed)
                ControlFailure = Closed.error();
            if (Closed)
            {
                const auto Delivered = co_await Socket_->AwaitCloseDispatch();
                if (!Delivered)
                    ControlFailure = Delivered.error();
            }
            if (ControlFailure.Failed() &&
                (!Socket_->RelayRetirement_ || !Socket_->RelayRetirement_->IsClosed()))
                co_return std::unexpected(ControlFailure);
            if (Socket_->Socket_ && Socket_->Socket_->is_open())
                co_return std::unexpected(Fault::Failure{Fault::Code::Blocked});
            if (Socket_->RelayRetirement_ && !Socket_->RelayRetirement_->IsClosed())
                co_return std::unexpected(Fault::Failure{Fault::Code::Blocked});
            const auto Finished = Finish();
            if (ControlFailure.Failed())
                co_return std::unexpected(ControlFailure);
            co_return Finished;
        }
        catch (const std::bad_alloc&)
        {
            co_return std::unexpected(Fault::Failure{Fault::Code::ResourceUnavailable});
        }
        catch (const boost::system::system_error& Error)
        {
            co_return std::unexpected(Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (const std::system_error& Error)
        {
            co_return std::unexpected(Fault::FromNative(Error.code()));
        }
    }

    auto RelaySession::FinishTransferredSync() noexcept
        -> Prism::IoTransport::ControlResult
    {
        if (!Active_ || !OnWorker() || !Transferred_ || !Prepared_ || Finishing_)
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        if (TlsOwner_ && Socket_ && Socket_->HasActiveDirectOperation())
            return std::unexpected(Fault::Failure{Fault::Code::Blocked});
        Finishing_ = true;

        struct FinishScope final
        {
            bool& Value;
            ~FinishScope()
            {
                Value = false;
            }
        } Scope{Finishing_};

        try
        {
            const auto CancellationFailure = Prepared_->Lifetime->CancellationFailure();
            if (TlsOwner_ && Socket_->Socket_)
            {
                if (Socket_->Socket_->is_open())
                    Prepared_->Retirement->TakeSocket(std::move(*Socket_->Socket_));
                Socket_->Socket_.reset();
            }
            if (TlsOwner_)
                Prepared_->Retirement->Retired();
            const auto Closed = Prepared_->Retirement->Close();
            if (!Closed)
            {
                if (CancellationFailure.Failed())
                {
                    return std::unexpected(CancellationFailure);
                }
                return std::unexpected(Closed.error());
            }
            const auto CloseFailure = Prepared_->Retirement->CloseFailure();
            TransferDrained_ = true;
            const auto Finished = Finish();
            if (!Finished)
                return std::unexpected(Finished.error());
            if (CancellationFailure.Failed())
                return std::unexpected(CancellationFailure);
            if (CloseFailure.Failed())
                return std::unexpected(CloseFailure);
            return Prism::IoTransport::ControlResult{};
        }
        catch (const std::bad_alloc&)
        {
            return std::unexpected(Fault::Failure{Fault::Code::ResourceUnavailable});
        }
        catch (const boost::system::system_error& Error)
        {
            return std::unexpected(Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (const std::system_error& Error)
        {
            return std::unexpected(Fault::FromNative(Error.code()));
        }
    }

    auto RelaySession::FinishTransferred()
        -> Net::awaitable<Prism::IoTransport::ControlResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        co_return FinishTransferredSync();
    }

    auto RelaySession::RequiresNonBlockingRestore() const noexcept
        -> bool
    {
        return Active_ && RestoreNonBlocking_ && Socket_ && Socket_->Socket_ &&
            Socket_->NativeSocket().is_open();
    }

    auto RelaySession::ReadPrefix(std::span<std::byte> Buffer) noexcept
        -> std::optional<Prism::IoResult>
    {
        if (Buffer.empty())
            return Prism::IoResult{};
        while (PrefixIndex_ < PrefixCount_)
        {
            auto* Layer = Prefixes_[PrefixIndex_];
            const auto State = Layer->SnapshotTransferRead();
            if (!State)
                return Prism::IoResult{0, {Fault::Code::NotSupported}};
            const auto Size = State->Prefix.size();
            const auto Terminal = State->Terminal;
            const auto Delivery = State->Delivery;
            if (Size == 0)
            {
                if (Terminal.Failed())
                    return Prism::IoResult{0, Terminal};
                ++PrefixIndex_;
                continue;
            }
            const auto Count = Layer->ReadForwardingPrefix(Buffer);
            if (Count == 0 || Count > Size || Count > Buffer.size())
                return Prism::IoResult{0, {Fault::Code::IoError}};
            if (Count == Size && !Terminal.Failed())
                ++PrefixIndex_;
            const bool WithTerminal = Count == Size && Terminal.Failed() &&
                Delivery == IoTransport::TransferTerminalDelivery::WithLastPrefix;
            if (WithTerminal)
            {
                return Prism::IoResult{Count, Terminal};
            }
            return Prism::IoResult{Count, Fault::Failure{}};
        }
        return std::nullopt;
    }

    auto RelaySession::HasPendingRead() const noexcept
        -> bool
    {
        for (std::size_t Index = PrefixIndex_; Index < PrefixCount_; ++Index)
        {
            const auto State = Prefixes_[Index]->SnapshotTransferRead();
            if (!State || !State->Prefix.empty() || State->Terminal.Failed())
                return true;
        }
        return false;
    }

    auto RelaySession::Finish() noexcept
        -> Prism::IoTransport::ControlResult
    {
        if (Transferred_ && !TransferDrained_)
            return std::unexpected(Fault::Failure{Fault::Code::Blocked});
        if (!Transferred_ && Socket_ && Socket_->RelayRetirement_ && !Socket_->Socket_ &&
            !Socket_->RelayRetirement_->IsClosed())
            return std::unexpected(Fault::Failure{Fault::Code::Blocked});
        Fault::Failure CloseFailure{};
        if (!Transferred_ && Socket_ && Socket_->RelayRetirement_)
        {
            CloseFailure = Socket_->RelayRetirement_->CloseFailure();
        }
        boost::system::error_code Error;
#ifdef _WIN32
        if (RequiresNonBlockingRestore())
        {
            auto& Native = Socket_->NativeSocket();
            Native.non_blocking(false, Error);
            if (!Error)
            {
                if (OriginalNativeNonBlocking_)
                    Native.native_non_blocking(true, Error);
            }
        }
#endif
        Active_ = false;
        PrefixCount_ = 0;
        PrefixIndex_ = 0;
        for (auto& Reservation : Reservations_)
        {
            if (!Reservation)
                continue;
            Reservation->Returned();
            Reservation.reset();
        }
        if (Socket_)
        {
            Socket_->RelayReserved_ = false;
            Socket_->RelayLifetime_.reset();
            Socket_->RelayRetirement_.reset();
            Socket_->RelayFailure_ = {};
        }
        Socket_.reset();
        TlsPlane_.reset();
        TlsOwner_.reset();
        Prepared_.reset();
        if (Error)
            return std::unexpected(Fault::FromNative(static_cast<std::error_code>(Error)));
        if (CloseFailure.Failed())
            return std::unexpected(CloseFailure);
        return {};
    }

    /** @brief 跟踪一次中继会话退休尝试及其等待者。 */
    class RelaySessionRetirementAttempt final
        : public std::enable_shared_from_this<RelaySessionRetirementAttempt>
    {
        using Signal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

        /** @brief 为退休尝试提供完成通知通道。 */
        class Notification final
        {
        public:
            /**
             * @brief 创建退休完成通知及其执行域可用状态。
             * @param Executor 等待通知使用的执行器。
             */
            explicit Notification(const Net::any_io_executor& Executor)
                : Signal_(Executor, 1U), Available_(Prism::Lifecycle::BindDrainNotification(Executor))
            {
            }

            /** @brief 在执行域可用时通知等待方；通知异常时尝试取消通道。 */
            auto Notify() noexcept
                -> void
            {
                if (!Available_->load(std::memory_order_acquire))
                    return;
                try
                {
                    (void)Signal_.try_send(boost::system::error_code{});
                }
                catch (...)
                {
                    try
                    {
                        Signal_.cancel();
                    }
                    catch (...)
                    {
                    }
                }
            }

            /**
             * @brief 获取退休完成通知通道。
             * @return 本对象持有的通道引用，有效期不超过本对象。
             */
            [[nodiscard]] auto Channel() noexcept
                -> Signal&
            {
                return Signal_;
            }

        private:
            /** @brief 等待退休完成的通知通道。 */
            Signal Signal_;
            /** @brief 通知执行域是否仍可交付的共享状态。 */
            std::shared_ptr<const std::atomic<bool>> Available_;
        };

        /** @brief 保存退休尝试的等待通知与后继节点。 */
        struct Waiter final
        {
            /** @brief 等待方持有的通知对象的弱引用。 */
            std::weak_ptr<Notification> Value;
            /** @brief 等待方执行域所有者的弱引用。 */
            std::weak_ptr<Prism::Executor::IoContextOwner> Context;
            /** @brief 等待者链表的后继节点。 */
            std::atomic<std::shared_ptr<Waiter>> Next;
        };

        /** @brief 在等待结束时注销退休尝试的等待节点。 */
        struct WaitGuard final
        {
            /** @brief 等待期间保活的退休尝试。 */
            std::shared_ptr<RelaySessionRetirementAttempt> Owner;
            /** @brief 等待结束时需要注销的节点。 */
            std::shared_ptr<Waiter> Entry;

            /** @brief 从退休尝试中注销等待节点。 */
            ~WaitGuard()
            {
                Owner->Forget(Entry);
            }
        };

    public:
        /**
         * @brief 查询退休尝试是否已交付结果。
         * @return 结果已发布时为 true，否则为 false。
         */
        [[nodiscard]] auto IsCompleted() const noexcept
            -> bool
        {
            return Completed_.load(std::memory_order_acquire);
        }

        /** @brief 记录退休尝试已开始执行。 */
        auto MarkStarted() noexcept
            -> void
        {
            Started_.store(true, std::memory_order_release);
        }

        /**
         * @brief 尝试取得本次退休操作的执行权。
         * @return 首次取得执行权时为 true，已有执行者时为 false。
         * @note 原 worker 和已投递动作共用这一执行权。
         */
        [[nodiscard]] auto TryClaimExecution() noexcept
            -> bool
        {
            return !ExecutionClaimed_.exchange(true, std::memory_order_acq_rel);
        }

        /**
         * @brief 查询退休尝试是否已开始执行。
         * @return 已开始时为 true，否则为 false。
         */
        [[nodiscard]] auto HasStarted() const noexcept
            -> bool
        {
            return Started_.load(std::memory_order_acquire);
        }

        /** @brief 记录异步完成处理器被丢弃。 */
        auto MarkDropped() noexcept
            -> void
        {
            Dropped_.store(true);
        }

        /**
         * @brief 查询异步提交是否已受理。
         * @return 已标记受理时为 true，否则为 false。
         */
        [[nodiscard]] auto SubmissionAccepted() const noexcept
            -> bool
        {
            return Accepted_.load();
        }

        /**
         * @brief 标记异步提交已受理并检查处理器是否已丢弃。
         * @return 已观察到处理器丢弃时为 true，否则为 false。
         */
        [[nodiscard]] auto AcceptSubmission() noexcept
            -> bool
        {
            Accepted_.store(true);
            return Dropped_.load();
        }

        /**
         * @brief 尝试取得本次退休结果的发布权。
         * @return 首次取得发布权时为 true，已有发布者时为 false。
         */
        [[nodiscard]] auto TryClaim() noexcept
            -> bool
        {
            return !Claimed_.exchange(true, std::memory_order_acq_rel);
        }

        /**
         * @brief 发布已取得发布权的退休结果并通知等待者。
         * @param Result 本次尝试的失败及退休状态。
         */
        auto CompleteClaimed(const RelaySessionRetirementResult Result) noexcept
            -> void
        {
            Result_ = Result;
            Completed_.store(true, std::memory_order_release);
            auto Current = Waiters_.exchange({}, std::memory_order_acq_rel);
            while (Current)
            {
                // 先取得执行域，再锁通知；若域已开始销毁，不保活其 channel。
                if (const auto Context = Current->Context.lock())
                    if (const auto Value = Current->Value.lock())
                        Value->Notify();
                Current = Current->Next.load(std::memory_order_acquire);
            }
        }

        /**
         * @brief 等待本次退休尝试的结果。
         * @return 等待结束后交付失败和退休状态；取消或无法等待时交付相应失败。
         */
        [[nodiscard]] auto Wait()
            -> Net::awaitable<RelaySessionRetirementResult>
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (Cancellation.cancelled() != Net::cancellation_type::none)
                co_return RelaySessionRetirementResult{{Fault::Code::Canceled}, false};
            if (IsCompleted())
                co_return Result_;
            const auto Executor = co_await Net::this_coro::executor;
            auto Context = Prism::Executor::IoContextOwner::Find(Executor);
            if (!Context)
            {
                if (Cancellation.cancelled() != Net::cancellation_type::none)
                    co_return RelaySessionRetirementResult{{Fault::Code::Canceled}, false};
                if (IsCompleted())
                    co_return Result_;
                co_return RelaySessionRetirementResult{{Fault::Code::Blocked}, false};
            }
            auto Relay = std::make_shared<Notification>(Executor);
            auto Entry = std::make_shared<Waiter>();
            Entry->Value = Relay;
            Entry->Context = Context;
            auto Current = Waiters_.load(std::memory_order_acquire);
            do
            {
                Entry->Next.store(Current, std::memory_order_relaxed);
            }
            while (!Waiters_.compare_exchange_weak(Current, Entry, std::memory_order_acq_rel,
                std::memory_order_acquire));
            const WaitGuard Guard{shared_from_this(), Entry};
            Context.reset();
            if (Cancellation.cancelled() != Net::cancellation_type::none)
                co_return RelaySessionRetirementResult{{Fault::Code::Canceled}, false};
            if (!IsCompleted())
            {
                boost::system::error_code Error;
                co_await Relay->Channel().async_receive(Net::redirect_error(Net::use_awaitable, Error));
                if (Cancellation.cancelled() != Net::cancellation_type::none)
                    co_return RelaySessionRetirementResult{{Fault::Code::Canceled}, false};
                if (Error && !IsCompleted())
                    co_return RelaySessionRetirementResult{
                        Fault::FromNative(static_cast<std::error_code>(Error)), false};
            }
            if (!IsCompleted())
                co_return RelaySessionRetirementResult{{Fault::Code::Blocked}, false};
            co_return Result_;
        }

    private:
        /**
         * @brief 从等待者链表移除指定节点。
         * @param Entry 等待结束后应注销的节点。
         */
        auto Forget(const std::shared_ptr<Waiter>& Entry) noexcept
            -> void
        {
            for (;;)
            {
                std::shared_ptr<Waiter> Previous;
                auto Current = Waiters_.load(std::memory_order_acquire);
                while (Current && Current != Entry)
                {
                    Previous = Current;
                    Current = Current->Next.load(std::memory_order_acquire);
                }
                if (!Current)
                    return;
                const auto Next = Current->Next.load(std::memory_order_acquire);
                if (Previous)
                    (void)Previous->Next.compare_exchange_strong(Current, Next, std::memory_order_acq_rel);
                else
                    (void)Waiters_.compare_exchange_strong(Current, Next, std::memory_order_acq_rel);
            }
        }

        /** @brief 已登记的等待者链表。 */
        std::atomic<std::shared_ptr<Waiter>> Waiters_;
        /** @brief 是否已有结果发布者。 */
        std::atomic<bool> Claimed_{false};
        /** @brief 退休结果是否已经发布。 */
        std::atomic<bool> Completed_{false};
        /** @brief 是否已有退休操作执行者。 */
        std::atomic<bool> ExecutionClaimed_{false};
        /** @brief 退休操作是否已经开始。 */
        std::atomic<bool> Started_{false};
        /** @brief 异步提交是否已受理。 */
        std::atomic<bool> Accepted_{false};
        /** @brief 异步完成处理器是否被丢弃。 */
        std::atomic<bool> Dropped_{false};
        /** @brief 发布给等待者的退休尝试结果。 */
        RelaySessionRetirementResult Result_{};
    };

    /** @brief 持有退休尝试及其所属会话退休对象。 */
    struct RelaySessionRetirement::AttemptLease final
    {
        /** @brief 退休尝试所属的会话退休对象。 */
        std::shared_ptr<RelaySessionRetirement> Owner;
        /** @brief 本次退休尝试的回执。 */
        std::shared_ptr<RelaySessionRetirementAttempt> Receipt;
        /** @brief 尝试是否已正常完成。 */
        bool Completed{false};

        /** @brief 尝试未完成时记录不可交付，并保留已启动状态。 */
        ~AttemptLease()
        {
            if (!Completed)
                Owner->FailedDelivery(Receipt, {Fault::Code::Blocked}, Receipt->HasStarted());
        }
    };

    /** @brief 在执行域交付退休重试并处理未交付情形。 */
    struct RelaySessionRetirement::RetryDelivery final
    {
        /**
         * @brief 保存待交付的退休重试。
         * @param Value 共享持有的会话退休对象。
         * @param Attempt 共享持有的本次尝试回执。
         */
        RetryDelivery(std::shared_ptr<RelaySessionRetirement> Value,
            std::shared_ptr<RelaySessionRetirementAttempt> Attempt) noexcept
            : Owner(std::move(Value)), Receipt(std::move(Attempt))
        {
        }

        /**
         * @brief 禁止复制重试交付动作。
         * @param 1 不可复制的源动作。
         */
        RetryDelivery(const RetryDelivery&) = delete;

        /**
         * @brief 移交重试对象和回执。
         * @param Other 被移动的源动作。
         */
        RetryDelivery(RetryDelivery&& Other) noexcept
            : Owner(std::move(Other.Owner)), Receipt(std::move(Other.Receipt))
        {
        }

        /** @brief 交付动作未执行时尝试记录不可交付。 */
        ~RetryDelivery()
        {
            OnQuarantine();
        }

        /** @brief 将本次重试交给会话退休对象启动。 */
        auto operator()() noexcept
            -> void
        {
            auto Value = std::move(Owner);
            if (Value)
                Value->StartClaimed(std::move(Receipt));
        }

        /** @brief 未交付时争取执行权并将尝试标记为 Blocked。 */
        auto OnQuarantine() noexcept
            -> void
        {
            auto Value = std::move(Owner);
            if (Value && Receipt->TryClaimExecution())
                Value->FailedDelivery(Receipt, {Fault::Code::Blocked}, false);
        }

        /** @brief 待交付重试所属的会话退休对象。 */
        std::shared_ptr<RelaySessionRetirement> Owner;
        /** @brief 待交付的退休尝试回执。 */
        std::shared_ptr<RelaySessionRetirementAttempt> Receipt;
    };

    /** @brief 接收退休重试的异步完成结果。 */
    struct RelaySessionRetirement::RetryCompletion final
    {
        /**
         * @brief 保存退休重试的完成回调状态。
         * @param Value 共享持有的会话退休对象。
         * @param Attempt 共享持有的本次尝试回执。
         */
        RetryCompletion(std::shared_ptr<RelaySessionRetirement> Value,
            std::shared_ptr<RelaySessionRetirementAttempt> Attempt) noexcept
            : Owner(std::move(Value)), Receipt(std::move(Attempt))
        {
        }

        /**
         * @brief 禁止复制退休重试的完成处理器。
         * @param 1 不可复制的源处理器。
         */
        RetryCompletion(const RetryCompletion&) = delete;

        /**
         * @brief 移交完成处理器的对象、回执和调用状态。
         * @param Other 被移动的源处理器。
         */
        RetryCompletion(RetryCompletion&& Other) noexcept
            : Owner(std::move(Other.Owner)), Receipt(std::move(Other.Receipt)), Invoked(Other.Invoked)
        {
        }

        /** @brief 回调被丢弃且提交已受理时记录不可交付。 */
        ~RetryCompletion()
        {
            if (Owner && !Invoked)
            {
                Receipt->MarkDropped();
                if (Receipt->SubmissionAccepted())
                    Owner->FailedDelivery(Receipt, {Fault::Code::Blocked}, Receipt->HasStarted());
            }
        }

        /**
         * @brief 交付退休重试的异常或结果。
         * @param Error 协程交付的异常；无异常时为空。
         * @param Result 协程返回的退休结果。
         */
        auto operator()(std::exception_ptr Error, RelaySessionRetirementResult Result) noexcept
            -> void
        {
            Invoked = true;
            if (Error)
                Owner->FailedDelivery(Receipt, RetirementFailure(Error), true);
            else
                Owner->CompleteAttempt(Receipt, Result);
        }

        /** @brief 接收本次完成结果的会话退休对象。 */
        std::shared_ptr<RelaySessionRetirement> Owner;
        /** @brief 本次退休尝试的回执。 */
        std::shared_ptr<RelaySessionRetirementAttempt> Receipt;
        /** @brief 完成处理器是否已经执行。 */
        bool Invoked{false};
    };

    /** @brief 将会话退休对象与关闭存储关联。 */
    struct RelaySessionRetirement::StorageAnchor final : Prism::Executor::ClosingResource
    {
        /**
         * @brief 关联会话退休对象和其关闭存储。
         * @param Value 按值持有的关闭存储。
         * @param Owner 会话退休对象的弱引用。
         */
        StorageAnchor(std::shared_ptr<Prism::Executor::CloseStore> Value,
            std::weak_ptr<RelaySessionRetirement> Owner) noexcept
            : Storage(std::move(Value)), Retirement(std::move(Owner))
        {
        }

        /** @brief 请求关闭存储重试；发生异常时记录到会话退休对象。 */
        auto RequestRetirement()
            -> void override
        {
            try
            {
                Storage->Retry();
            }
            catch (...)
            {
                if (const auto Owner = Retirement.lock())
                    Owner->Record(RetirementFailure(std::current_exception()));
            }
        }

        /**
         * @brief 查询关联的会话退休对象是否已退休。
         * @return 对象不存在或已退休时为 true，否则为 false。
         */
        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            const auto Owner = Retirement.lock();
            return !Owner || Owner->IsRetired();
        }

        /**
         * @brief 查询关联对象是否无法派发退休工作。
         * @return 对象存在且派发不可用时为 true，否则为 false。
         */
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override
        {
            const auto Owner = Retirement.lock();
            return Owner && Owner->IsDispatchUnavailable();
        }

        [[nodiscard]] auto SupportsDependentRetry() const noexcept
            -> bool override
        {
            return false;
        }

        /** @brief 持有并驱动重试的关闭存储。 */
        std::shared_ptr<Prism::Executor::CloseStore> Storage;
        /** @brief 避免形成所有权环的会话退休对象弱引用。 */
        std::weak_ptr<RelaySessionRetirement> Retirement;
    };

    RelaySessionRetirement::RelaySessionRetirement(std::shared_ptr<Prism::Executor::IoContextOwner> Context,
        std::weak_ptr<Prism::Executor::CloseStore> Storage,
        std::shared_ptr<Prism::Executor::ExecutorReaper> Reclaimer) noexcept
        : Context_(std::move(Context)), Storage_(std::move(Storage)), Reclaimer_(std::move(Reclaimer))
    {
    }

    auto RelaySessionRetirement::Create(std::unique_ptr<RelaySession>& Session)
        -> std::expected<std::shared_ptr<RelaySessionRetirement>, Prism::Fault::Failure>
    {
        if (!Session || !Session->Active_ || Session->Transferred_ || !Session->OnWorker())
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        try
        {
            const auto Executor = Session->Socket_->Executor();
            auto Storage = Prism::Executor::IoContextOwner::Storage(Executor);
            auto ProcessStorage = Prism::Executor::CloseStore::ProcessStorage();
            auto Context = Prism::Executor::IoContextOwner::Find(Executor);
            auto Reclaimer = Prism::Executor::ExecutorReaper::Create(Executor);
            if (!Reclaimer->CanDispatch())
                return std::unexpected(Fault::Failure{Fault::Code::Blocked});
            auto Owner = std::shared_ptr<RelaySessionRetirement>(
                new RelaySessionRetirement(std::move(Context), Storage, std::move(Reclaimer)));
            Owner->ProcessStorage_ = ProcessStorage;
            Owner->Session_ = std::move(Session);
            return Owner;
        }
        catch (...)
        {
            return std::unexpected(RetirementFailure(std::current_exception()));
        }
    }

    auto RelaySessionRetirement::ReleaseUncommitted() noexcept
        -> Prism::IoTransport::ControlResult
    {
        if (Retired_.load(std::memory_order_acquire))
        {
            const auto Failure = Failure_.Load();
            if (Failure.Failed())
                return std::unexpected(Failure);
            return {};
        }
        if (!Session_ || !Session_->OnWorker() || Session_->Transferred_ || Session_->HasTls() ||
            Armed_.load(std::memory_order_acquire) || CurrentAttempt_.load(std::memory_order_acquire) ||
            Unknown_.load(std::memory_order_acquire))
            return std::unexpected(Fault::Failure{Fault::Code::Blocked});
        const auto Finished = Session_->Finish();
        if (!Finished)
            Record(Finished.error());
        if (!Session_->HasPendingRetirement())
        {
            Session_.reset();
            Retired_.store(true, std::memory_order_release);
            Collect();
        }
        return Finished;
    }

    auto RelaySessionRetirement::Arm() noexcept
        -> bool
    {
        if (Retired_.load(std::memory_order_acquire))
            return true;
        if (!Session_ || !Session_->OnWorker())
            return false;
        Armed_.store(true, std::memory_order_release);
        return true;
    }

    auto RelaySessionRetirement::Retire()
        -> Net::awaitable<RelaySessionRetirementResult>
    {
        auto Owner = shared_from_this();
        try
        {
            return RetireOwned(Owner);
        }
        catch (...)
        {
            Owner->Record(RetirementFailure(std::current_exception()));
            throw;
        }
    }

    auto RelaySessionRetirement::RetireOwned(std::shared_ptr<RelaySessionRetirement> Owner)
        -> Net::awaitable<RelaySessionRetirementResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (Cancellation.cancelled() != Net::cancellation_type::none)
            co_return RelaySessionRetirementResult{{Fault::Code::Canceled}, false};
        if (Owner->IsRetired())
            co_return RelaySessionRetirementResult{Owner->Failure(), true};
        if (!Owner->Arm())
            co_return RelaySessionRetirementResult{{Fault::Code::InvalidArgument}, false};
        // 快速路径：已移交且位于原 worker 时同步退休，跳过 Attempt/AwaitRetirement 协程与 CloseStore 争用。
        if (!Owner->Unknown_.load(std::memory_order_acquire) &&
            !Owner->CurrentAttempt_.load(std::memory_order_acquire) && Owner->Session_ &&
            Owner->Session_->Transferred_ && Owner->Session_->OnWorker())
        {
            const auto SyncResult = Owner->Session_->FinishTransferredSync();
            if (!SyncResult)
                Owner->Record(SyncResult.error());
            const bool Finished = !Owner->Session_->HasPendingRetirement();
            if (Finished)
            {
                Owner->Session_.reset();
                Owner->Retired_.store(true, std::memory_order_release);
                Owner->Collect();
                if (const auto Storage = Owner->Storage_.lock())
                {
                    try
                    {
                        Storage->RetryDependents();
                    }
                    catch (...)
                    {
                        Owner->Record(RetirementFailure(std::current_exception()));
                    }
                }
                co_return RelaySessionRetirementResult{Owner->Failure_.Load(), true};
            }
            if (Owner->Failure_.Load().Succeeded())
                Owner->Record({Fault::Code::Blocked});
            co_return RelaySessionRetirementResult{Owner->Failure_.Load(), false};
        }
        Owner->EnsureRetained();
        const auto Claim = Owner->ClaimAttempt();
        if (!Claim)
            co_return RelaySessionRetirementResult{Claim.error(), false};
        const auto Receipt = Claim->Receipt;
        if (!Receipt->IsCompleted() && Receipt->TryClaimExecution())
        {
            AttemptLease Lease{Owner, Receipt};
            try
            {
                const auto Result = co_await Attempt(Owner, Receipt);
                Lease.Completed = true;
                Owner->CompleteAttempt(Receipt, Result);
            }
            catch (...)
            {
                Lease.Completed = true;
                Owner->FailedDelivery(Receipt, RetirementFailure(std::current_exception()),
                    Receipt->HasStarted());
            }
        }
        try
        {
            co_return co_await AwaitRetirement(Receipt);
        }
        catch (...)
        {
            co_return RelaySessionRetirementResult{RetirementFailure(std::current_exception()), false};
        }
    }

    auto RelaySessionRetirement::AwaitRetirement(std::shared_ptr<RelaySessionRetirementAttempt> Receipt)
        -> Net::awaitable<RelaySessionRetirementResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        if (!Receipt)
            co_return RelaySessionRetirementResult{{Fault::Code::Blocked}, false};
        try
        {
            co_return co_await Receipt->Wait();
        }
        catch (...)
        {
            co_return RelaySessionRetirementResult{RetirementFailure(std::current_exception()), false};
        }
    }

    auto RelaySessionRetirement::Attempt(std::shared_ptr<RelaySessionRetirement> Owner,
        std::shared_ptr<RelaySessionRetirementAttempt> Receipt)
        -> Net::awaitable<RelaySessionRetirementResult>
    {
        Receipt->MarkStarted();
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (Owner->Retired_.load(std::memory_order_acquire))
            co_return RelaySessionRetirementResult{Owner->Failure_.Load(), true};
        if (Owner->Unknown_.load(std::memory_order_acquire))
        {
            const auto Failure = Owner->Failure_.Load();
            if (Failure.Failed())
            {
                co_return RelaySessionRetirementResult{Failure, false};
            }
            co_return RelaySessionRetirementResult{{Fault::Code::Blocked}, false};
        }
        if (!Owner->Session_ || !Owner->Session_->OnWorker())
        {
            Owner->Unknown_.store(true, std::memory_order_release);
            co_return RelaySessionRetirementResult{{Fault::Code::InvalidArgument}, false};
        }
        AttemptLease Lease{Owner, Receipt};
        try
        {
            Prism::IoTransport::ControlResult Result;
            if (Owner->Session_->Transferred_)
            {
                Result = co_await Owner->Session_->FinishTransferred();
            }
            else
            {
                Result = co_await Owner->Session_->AbortUncommitted();
            }
            if (!Result)
                Owner->Record(Result.error());
        }
        catch (...)
        {
            Owner->Unknown_.store(true, std::memory_order_release);
            Owner->Record(RetirementFailure(std::current_exception()));
        }
        const bool Finished = !Owner->Session_->HasPendingRetirement();
        if (Finished)
        {
            Owner->Session_.reset();
        }
        else if (Owner->Failure_.Load().Succeeded())
            Owner->Record({Fault::Code::Blocked});
        Lease.Completed = true;
        co_return RelaySessionRetirementResult{Owner->Failure_.Load(), Finished};
    }

    auto RelaySessionRetirement::RequestRetirement()
        -> void
    {
        (void)RequestRetirementReceipt();
    }

    auto RelaySessionRetirement::RequestRetirementReceipt() noexcept
        -> std::expected<std::shared_ptr<RelaySessionRetirementAttempt>, Prism::Fault::Failure>
    {
        EnsureRetained();
        const auto Claim = ClaimAttempt();
        if (!Claim)
            return std::unexpected(Claim.error());
        if (!Claim->Start)
            return Claim->Receipt;
        const auto Receipt = Claim->Receipt;
        try
        {
            const auto Posted = Reclaimer_->Post(RetryDelivery(shared_from_this(), Receipt));
            if (!Posted && Receipt->TryClaimExecution())
                FailedDelivery(Receipt, Posted.error(), false);
            return Receipt;
        }
        catch (...)
        {
            const auto Failure = RetirementFailure(std::current_exception());
            if (Receipt->TryClaimExecution())
            {
                FailedDelivery(Receipt, Failure, false);
                return std::unexpected(Failure);
            }
            return Receipt;
        }
    }

    auto RelaySessionRetirement::ClaimAttempt() noexcept
        -> std::expected<AttemptClaim, Prism::Fault::Failure>
    {
        try
        {
            auto Current = CurrentAttempt_.load(std::memory_order_acquire);
            for (;;)
            {
                if (Current && !Current->IsCompleted())
                    return AttemptClaim{Current, false};
                if (Unknown_.load(std::memory_order_acquire))
                {
                    if (Failure_.Load().Failed())
                    {
                        return std::unexpected(Failure_.Load());
                    }
                    return std::unexpected(Fault::Failure{Fault::Code::Blocked});
                }
                if (!Retired_.load(std::memory_order_acquire) && !Armed_.load(std::memory_order_acquire))
                    return std::unexpected(Fault::Failure{Fault::Code::Blocked});
                auto Receipt = std::make_shared<RelaySessionRetirementAttempt>();
                if (!CurrentAttempt_.compare_exchange_weak(Current, Receipt, std::memory_order_acq_rel,
                        std::memory_order_acquire))
                    continue;
                if (Retired_.load(std::memory_order_acquire))
                {
                    CompleteAttempt(Receipt, {Failure_.Load(), true});
                    return AttemptClaim{std::move(Receipt), false};
                }
                return AttemptClaim{std::move(Receipt), true};
            }
        }
        catch (...)
        {
            const auto Failure = RetirementFailure(std::current_exception());
            Record(Failure);
            return std::unexpected(Failure);
        }
    }

    auto RelaySessionRetirement::StartClaimed(std::shared_ptr<RelaySessionRetirementAttempt> Receipt) noexcept
        -> void
    {
        if (!Receipt->TryClaimExecution())
            return;
        try
        {
            auto Self = shared_from_this();
            auto Task = Attempt(Self, Receipt);
            Net::co_spawn(Reclaimer_->Executor(), std::move(Task), RetryCompletion(std::move(Self), Receipt));
            if (Receipt->AcceptSubmission())
                FailedDelivery(Receipt, {Fault::Code::Blocked}, Receipt->HasStarted());
        }
        catch (...)
        {
            FailedDelivery(Receipt, RetirementFailure(std::current_exception()), false);
        }
    }

    auto RelaySessionRetirement::FailedDelivery(const std::shared_ptr<RelaySessionRetirementAttempt>& Receipt,
        const Prism::Fault::Failure Error, const bool Unknown) noexcept
        -> void
    {
        if (!Receipt || !Receipt->TryClaim())
            return;
        if (Unknown)
            Unknown_.store(true, std::memory_order_release);
        Record(Error);
        Receipt->CompleteClaimed({Failure_.Load(), false});
    }

    auto RelaySessionRetirement::CompleteAttempt(
        const std::shared_ptr<RelaySessionRetirementAttempt>& Receipt,
        RelaySessionRetirementResult Result) noexcept
        -> void
    {
        if (!Receipt || !Receipt->TryClaim())
            return;
        if (Result.Failure.Failed())
            Record(Result.Failure);
        const auto First = Failure_.Load();
        if (First.Failed())
            Result.Failure = First;
        if (Result.Retired)
            Retired_.store(true, std::memory_order_release);
        Receipt->CompleteClaimed(Result);
        if (Result.Retired)
        {
            const auto Storage = Storage_.lock();
            Collect();
            try
            {
                if (Storage)
                    Storage->RetryDependents();
            }
            catch (...)
            {
                Record(RetirementFailure(std::current_exception()));
            }
        }
    }

    auto RelaySessionRetirement::EnsureRetained() noexcept
        -> void
    {
        if (const auto Storage = Storage_.lock())
        {
            Storage->Retain(shared_from_this());
            if (const auto ProcessStorage = ProcessStorage_.lock(); ProcessStorage && Storage != ProcessStorage)
            {
                std::shared_ptr<Prism::Executor::ClosingResource> Anchor;
                {
                    std::scoped_lock Lock(AnchorGate_);
                    Anchor = Anchor_.lock();
                }
                if (!Anchor)
                {
                    try
                    {
                        auto Created = std::make_shared<StorageAnchor>(Storage, weak_from_this());
                        {
                            std::scoped_lock Lock(AnchorGate_);
                            if (auto Existing = Anchor_.lock())
                            {
                                Anchor = std::move(Existing);
                            }
                            else
                            {
                                Anchor_ = Created;
                                Anchor = std::move(Created);
                            }
                        }
                        ProcessStorage->Retain(std::move(Anchor));
                    }
                    catch (...)
                    {
                    }
                }
                else
                {
                    ProcessStorage->Retain(std::move(Anchor));
                }
            }
        }
    }

    auto RelaySessionRetirement::Record(const Prism::Fault::Failure Error) noexcept
        -> void
    {
        Failure_.Record(Error);
        EnsureRetained();
    }

    auto RelaySessionRetirement::Collect() noexcept
        -> void
    {
        if (const auto Storage = Storage_.lock())
            Storage->Unretain(this);
        std::shared_ptr<Prism::Executor::ClosingResource> Anchor;
        {
            std::scoped_lock Lock(AnchorGate_);
            Anchor = Anchor_.lock();
        }
        if (Anchor)
        {
            if (const auto ProcessStorage = ProcessStorage_.lock())
                ProcessStorage->Unretain(Anchor.get());
        }
    }

    auto RelaySessionRetirement::IsRetired() const noexcept
        -> bool
    {
        return Retired_.load(std::memory_order_acquire);
    }

    auto RelaySessionRetirement::IsDispatchUnavailable() const noexcept
        -> bool
    {
        return Unknown_.load(std::memory_order_acquire) || !Reclaimer_->CanDispatch();
    }
} // namespace Prism::Transport
