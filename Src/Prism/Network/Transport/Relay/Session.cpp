/**
 * @file Session.cpp
 * @brief 独占中继的 TCP socket 数据面。
 */
#include <Prism/Network/Transport/Relay/Session.hpp>

#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Network/Transport/Activity/ConnLifetime.hpp>
#include <Prism/Network/Transport/Encrypted.hpp>
#include <Prism/Network/Transport/Stream/PrefixIo.hpp>
#include <Prism/Network/Transport/Stream/TcpStream.hpp>
#include <Prism/Network/Transport/TlsStream.hpp>

#include <boost/asio/as_tuple.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/experimental/parallel_group.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <array>
#include <limits>
#include <new>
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
} // namespace Prism::Transport
