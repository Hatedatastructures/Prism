/** @file RelaySession.cpp @brief 独占中继的 TCP socket 数据面。 */
#include <Prism/Foundation/Executor/ContextOwner.hpp>
#include <Prism/Foundation/Executor/ExecutorReclaimer.hpp>
#include <Prism/Transport/ConnectionLifetime.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/RelaySession.hpp>
#include <Prism/Transport/TcpStream.hpp>
#include <Prism/Transport/TlsStream.hpp>

#include <boost/asio/as_tuple.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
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
        auto InvalidWrite(boost::system::error_code& Error) -> Net::awaitable<std::size_t>
        {
            Error = Net::error::bad_descriptor;
            co_return 0;
        }

        [[nodiscard]] auto RetirementFailure(const std::exception_ptr& Error) noexcept -> Fault::Failure
        {
            try
            {
                if (Error)
                    std::rethrow_exception(Error);
            }
            catch (const std::bad_alloc&)
            {
                return {Fault::Code::ResourceUnavailable};
            }
            catch (const boost::system::system_error& Value)
            {
                return Fault::FromNative(static_cast<std::error_code>(Value.code()));
            }
            catch (const std::system_error& Value)
            {
                return Fault::FromNative(Value.code());
            }
            catch (...)
            {
                return {Fault::Code::IoError};
            }
            return {Fault::Code::Blocked};
        }

        [[nodiscard]] auto SegmentDelivery(const Transmission::TransferTerminalDelivery Delivery) noexcept
            -> TcpReadTerminalDelivery
        {
            return Delivery == Transmission::TransferTerminalDelivery::AfterPrefix
                ? TcpReadTerminalDelivery::AfterPrefix
                : TcpReadTerminalDelivery::WithLastPrefix;
        }

        /**
         * @brief 将已握手 TLS facade 直接适配为 RelayLane 的有序字节流。
         * @details TLS engine 继续拥有底层 Connector；本适配器只约束每方向最多一项操作并保留
         * relay 的 buffer 借用期。RelaySession 在 lane 返回后关闭底层 socket。
         */
        class AttachedTlsByteStream final : public IByteStream
        {
        public:
            AttachedTlsByteStream(std::shared_ptr<TlsStream> Stream, std::unique_ptr<IByteStream> DataPlane,
                Net::any_io_executor Executor)
                : Stream_(std::move(Stream)), DataPlane_(std::move(DataPlane)), Executor_(std::move(Executor))
            {
            }
            ~AttachedTlsByteStream() override
            {
                if (DataPlane_)
                {
                    DataPlane_.reset();
                    Stream_->ReleaseDataPlane();
                }
            }

            auto AttachReadSegments(std::vector<TcpReadSegment> Segments) noexcept -> void
            {
                ReadSegments_ = std::move(Segments);
            }

            auto AttachDataPlane(std::unique_ptr<IByteStream> Plane) noexcept -> void
            {
                DataPlane_ = std::move(Plane);
            }

            auto ReadSome(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override
            {
                co_await Net::this_coro::throw_if_cancelled(false);
                const auto Cancellation = co_await Net::this_coro::cancellation_state;
                if (!!Cancellation.cancelled())
                    co_return Prism::IoResult{0, {Fault::Code::Canceled}};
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
                            co_return Prism::IoResult{Count,
                                Segment.Delivery == TcpReadTerminalDelivery::WithLastPrefix
                                    ? Segment.Terminal
                                    : Fault::Failure{}};
                        ++SegmentIndex_;
                        co_return Prism::IoResult{Count, {}};
                    }
                    if (Segment.Terminal.Failed())
                        co_return Prism::IoResult{0, Segment.Terminal};
                    ++SegmentIndex_;
                }
                if (DataPlane_)
                    co_return co_await DataPlane_->ReadSome(Buffer);
                co_return co_await Stream_->ReadRelay(Buffer);
            }

            auto WriteSome(std::span<const std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override
            {
                co_await Net::this_coro::throw_if_cancelled(false);
                const auto Cancellation = co_await Net::this_coro::cancellation_state;
                if (!!Cancellation.cancelled())
                    co_return Prism::IoResult{0, {Fault::Code::Canceled}};
                if (DataPlane_)
                    co_return co_await DataPlane_->WriteSome(Buffer);
                co_return co_await Stream_->WriteRelay(Buffer);
            }

            auto ShutdownWrite() -> Net::awaitable<ControlResult> override
            {
                co_await Net::this_coro::throw_if_cancelled(false);
                const auto Cancellation = co_await Net::this_coro::cancellation_state;
                if (!!Cancellation.cancelled())
                    co_return std::unexpected(Fault::Failure{Fault::Code::Canceled});
                if (DataPlane_)
                    co_return co_await DataPlane_->ShutdownWrite();
                if (WriteShutdown_)
                    co_return ControlResult{};
                boost::system::error_code Error;
                co_await Stream_->AsyncWriteShutdown(Net::redirect_error(Net::use_awaitable, Error));
                if (Error)
                    co_return std::unexpected(Fault::FromNative(static_cast<std::error_code>(Error)));
                WriteShutdown_ = true;
                co_return ControlResult{};
            }

            auto Executor() const -> Net::any_io_executor override
            {
                return Executor_;
            }

        private:
            std::shared_ptr<TlsStream> Stream_;
            std::unique_ptr<IByteStream> DataPlane_;
            Net::any_io_executor Executor_;
            std::vector<TcpReadSegment> ReadSegments_;
            std::size_t SegmentIndex_{0};
            std::size_t PrefixOffset_{0};
            bool WriteShutdown_{false};
        };
    } // namespace

    struct RelaySession::PreparedStream final
    {
        ~PreparedStream()
        {
            ::operator delete(Storage);
        }
        std::vector<TcpReadSegment> ReadSegments;
        std::shared_ptr<ConnectionLifetime> Lifetime;
        std::shared_ptr<TcpStreamRetirement> Retirement;
        std::unique_ptr<IByteStream> Attached;
        void* Storage{nullptr};
        std::size_t StartIndex{0};
        bool Tls{false};
    };

    RelaySession::RelaySession() = default;

    auto RelaySession::Open(SharedTransmission Root, Net::any_io_executor Executor)
        -> Net::awaitable<std::unique_ptr<RelaySession>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto* Strand = Executor.target<Net::strand<Net::any_io_executor>>();
        if (!Root || !Strand || !Strand->running_in_this_thread())
            co_return nullptr;

        std::array<SharedTransmission, MaxLayers> Layers{};
        auto Current = Root;
        std::size_t Count = 0;
        Reliable* Socket = nullptr;
        std::optional<std::size_t> TlsIndex;
        std::shared_ptr<TlsStream> TlsStreamOwner;
        bool BelowTls = false;
        while (Current && Count < Layers.size())
        {
            if (Current->Executor() != Executor)
                co_return nullptr;
            if (auto* Candidate = dynamic_cast<Reliable*>(Current.get());
                Candidate && Candidate->HasActiveDirectOperation())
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
                    auto Stream = Tls->StreamOwner();
                    auto* Next = Tls->NextLayer();
                    if (!Stream || !Next)
                        co_return nullptr;
                    TlsStreamOwner = std::move(Stream);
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
        if (TlsIndex)
        {
            Session->Tls_ = TlsStreamOwner;
            auto Leaf = std::static_pointer_cast<Reliable>(Current);
            Session->TlsPlane_ = Session->Tls_->AcquirePreparedDataPlane(std::move(Leaf), Executor);
            Session->TlsPlanePrepared_ = Session->TlsPlane_ != nullptr;
        }
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            if (!Session->TlsPlanePrepared_ || Index <= *TlsIndex)
            {
                auto Reservation = Layers[Index]->Activity_->TryAcquire(Layers[Index]);
                if (!Reservation)
                    co_return nullptr;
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
        if (TlsPlane_)
        {
            TlsPlane_.reset();
            Tls_->ReleaseDataPlane();
        }
        if (!Active_)
            (void)Finish();
    }

    auto RelaySession::Read(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult>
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

    auto RelaySession::TryRead(std::span<std::byte> Buffer) -> std::optional<Prism::IoResult>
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

    auto RelaySession::TryWrite(std::span<const std::byte> Buffer) -> std::optional<Prism::IoResult>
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

    auto RelaySession::ShutdownSend() -> Prism::Transmission::ControlResult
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

    auto RelaySession::HasBufferedInput() const noexcept -> bool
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

    auto RelaySession::OnWorker() const noexcept -> bool
    {
        if (!Socket_)
            return false;
        const auto Executor = Socket_->Executor();
        const auto* Strand = Executor.target<Net::strand<Net::any_io_executor>>();
        return Strand && Strand->running_in_this_thread();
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

    auto RelaySession::MatchesTransferRead(const PreparedStream& Prepared) const noexcept -> bool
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

    auto RelaySession::PrepareStream(std::shared_ptr<ConnectionLifetime> Lifetime)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (!Active_ || !OnWorker() || !Lifetime || Prepared_ || Transferred_)
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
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
            Prepared->Tls = Tls_ != nullptr;
            if (Prepared->Tls)
            {
                auto Attached = std::make_unique<AttachedTlsByteStream>(Tls_, nullptr, Lifetime->Executor());
                Attached->AttachDataPlane(std::move(TlsPlane_));
                Prepared->Attached = std::move(Attached);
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

    auto RelaySession::CommitStream() -> std::expected<std::unique_ptr<IByteStream>, Prism::Fault::Failure>
    {
        static_assert(alignof(TcpStream) <= alignof(std::max_align_t));
        static_assert(std::is_nothrow_move_constructible_v<Reliable::SocketType>);
        static_assert(std::is_nothrow_constructible_v<TcpStream, TcpStreamInput>);
        static_assert(
            std::is_nothrow_constructible_v<std::expected<std::unique_ptr<IByteStream>, Fault::Failure>,
                std::unique_ptr<IByteStream>>);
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
        if (Prepared_->Tls)
        {
            auto* Attached = dynamic_cast<AttachedTlsByteStream*>(Prepared_->Attached.get());
            if (!Attached)
                return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
            if (TlsPlanePrepared_)
                Tls_->CommitPreparedDataPlane();
            Attached->AttachReadSegments(std::move(Prepared_->ReadSegments));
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
        return std::unique_ptr<IByteStream>(Stream);
    }

    auto RelaySession::AbortUncommitted() -> Net::awaitable<Prism::Transmission::ControlResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (!Active_ || !OnWorker() || Transferred_ || Finishing_)
            co_return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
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

    auto RelaySession::FinishTransferred() -> Net::awaitable<Prism::Transmission::ControlResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (!Active_ || !OnWorker() || !Transferred_ || !Prepared_ || Finishing_)
            co_return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        if (Prepared_->Tls && Socket_ && Socket_->HasActiveDirectOperation())
            co_return std::unexpected(Fault::Failure{Fault::Code::Blocked});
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
            if (Prepared_->Tls && Socket_->Socket_)
            {
                if (Socket_->Socket_->is_open())
                    Prepared_->Retirement->TakeSocket(std::move(*Socket_->Socket_));
                Socket_->Socket_.reset();
            }
            if (Prepared_->Tls)
                Prepared_->Retirement->Retired();
            const auto Closed = Prepared_->Retirement->Close();
            if (!Closed)
                co_return std::unexpected(
                    CancellationFailure.Failed() ? CancellationFailure : Closed.error());
            const auto CloseFailure = Prepared_->Retirement->CloseFailure();
            TransferDrained_ = true;
            const auto Finished = Finish();
            if (!Finished)
                co_return std::unexpected(Finished.error());
            if (CancellationFailure.Failed())
                co_return std::unexpected(CancellationFailure);
            if (CloseFailure.Failed())
                co_return std::unexpected(CloseFailure);
            co_return Prism::Transmission::ControlResult{};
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

    auto RelaySession::RequiresNonBlockingRestore() const noexcept -> bool
    {
        return Active_ && RestoreNonBlocking_ && Socket_ && Socket_->Socket_ &&
            Socket_->NativeSocket().is_open();
    }

    auto RelaySession::ReadPrefix(std::span<std::byte> Buffer) noexcept -> std::optional<Prism::IoResult>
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
                Delivery == Transmission::TransferTerminalDelivery::WithLastPrefix;
            return Prism::IoResult{Count, WithTerminal ? Terminal : Fault::Failure{}};
        }
        return std::nullopt;
    }

    auto RelaySession::HasPendingRead() const noexcept -> bool
    {
        for (std::size_t Index = PrefixIndex_; Index < PrefixCount_; ++Index)
        {
            const auto State = Prefixes_[Index]->SnapshotTransferRead();
            if (!State || !State->Prefix.empty() || State->Terminal.Failed())
                return true;
        }
        return false;
    }

    auto RelaySession::Finish() noexcept -> Prism::Transmission::ControlResult
    {
        if (Transferred_ && !TransferDrained_)
            return std::unexpected(Fault::Failure{Fault::Code::Blocked});
        if (!Transferred_ && Socket_ && Socket_->RelayRetirement_ && !Socket_->Socket_ &&
            !Socket_->RelayRetirement_->IsClosed())
            return std::unexpected(Fault::Failure{Fault::Code::Blocked});
        const auto CloseFailure = !Transferred_ && Socket_ && Socket_->RelayRetirement_
            ? Socket_->RelayRetirement_->CloseFailure()
            : Fault::Failure{};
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
        if (TlsPlane_)
        {
            TlsPlane_.reset();
            Tls_->ReleaseDataPlane();
        }
        Tls_.reset();
        Prepared_.reset();
        if (Error)
            return std::unexpected(Fault::FromNative(static_cast<std::error_code>(Error)));
        if (CloseFailure.Failed())
            return std::unexpected(CloseFailure);
        return {};
    }

    struct RelaySessionRetirement::AttemptLease final
    {
        std::shared_ptr<RelaySessionRetirement> Owner;
        bool Completed{false};
        ~AttemptLease()
        {
            if (!Completed)
                Owner->FailedDelivery({Fault::Code::Blocked}, true);
        }
    };

    struct RelaySessionRetirement::RetryDelivery final
    {
        explicit RetryDelivery(std::shared_ptr<RelaySessionRetirement> Value) noexcept
            : Owner(std::move(Value))
        {
        }
        RetryDelivery(const RetryDelivery&) = delete;
        RetryDelivery(RetryDelivery&& Other) noexcept : Owner(std::move(Other.Owner))
        {
        }
        ~RetryDelivery()
        {
            OnQuarantine();
        }
        auto operator()() noexcept -> void
        {
            auto Value = std::move(Owner);
            if (Value)
                Value->StartClaimed();
        }
        auto OnQuarantine() noexcept -> void
        {
            auto Value = std::move(Owner);
            if (Value)
                Value->FailedDelivery({Fault::Code::Blocked}, false);
        }
        std::shared_ptr<RelaySessionRetirement> Owner;
    };

    struct RelaySessionRetirement::RetryCompletion final
    {
        explicit RetryCompletion(std::shared_ptr<RelaySessionRetirement> Value) noexcept
            : Owner(std::move(Value))
        {
        }
        RetryCompletion(const RetryCompletion&) = delete;
        RetryCompletion(RetryCompletion&& Other) noexcept
            : Owner(std::move(Other.Owner)), Invoked(Other.Invoked)
        {
        }
        ~RetryCompletion()
        {
            if (Owner && !Invoked && Owner->Running_.load(std::memory_order_acquire))
                Owner->FailedDelivery({Fault::Code::Blocked}, true);
        }
        auto operator()(std::exception_ptr Error, RelaySessionRetirementResult) noexcept -> void
        {
            Invoked = true;
            if (Error)
                Owner->FailedDelivery(RetirementFailure(Error), true);
        }
        std::shared_ptr<RelaySessionRetirement> Owner;
        bool Invoked{false};
    };

    struct RelaySessionRetirement::StorageAnchor final : Prism::Executor::ClosingResource
    {
        StorageAnchor(std::shared_ptr<Prism::Executor::ClosingStorage> Value,
            std::weak_ptr<RelaySessionRetirement> Owner) noexcept
            : Storage(std::move(Value)), Retirement(std::move(Owner))
        {
        }
        auto RequestRetirement() -> void override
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
        [[nodiscard]] auto IsRetired() const noexcept -> bool override
        {
            const auto Owner = Retirement.lock();
            return !Owner || Owner->IsRetired();
        }
        [[nodiscard]] auto IsDispatchUnavailable() const noexcept -> bool override
        {
            const auto Owner = Retirement.lock();
            return Owner && Owner->IsDispatchUnavailable();
        }
        std::shared_ptr<Prism::Executor::ClosingStorage> Storage;
        std::weak_ptr<RelaySessionRetirement> Retirement;
    };

    RelaySessionRetirement::RelaySessionRetirement(std::shared_ptr<Prism::Executor::ContextOwner> Context,
        std::weak_ptr<Prism::Executor::ClosingStorage> Storage,
        std::shared_ptr<Prism::Executor::ExecutorReclaimer> Reclaimer) noexcept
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
            auto Storage = Prism::Executor::ContextOwner::Storage(Executor);
            auto ProcessStorage = Prism::Executor::ClosingStorage::ProcessStorage();
            auto Context = Prism::Executor::ContextOwner::Find(Executor);
            auto Reclaimer = Prism::Executor::ExecutorReclaimer::Create(Executor);
            if (!Reclaimer->CanDispatch())
                return std::unexpected(Fault::Failure{Fault::Code::Blocked});
            auto Owner = std::shared_ptr<RelaySessionRetirement>(
                new RelaySessionRetirement(std::move(Context), Storage, std::move(Reclaimer)));
            std::shared_ptr<StorageAnchor> Anchor;
            if (Storage != ProcessStorage)
                Anchor = std::make_shared<StorageAnchor>(Storage, Owner);
            Owner->ProcessStorage_ = ProcessStorage;
            Owner->Anchor_ = Anchor;
            Owner->Session_ = std::move(Session);
            Storage->Retain(Owner);
            if (Anchor)
                ProcessStorage->Retain(Anchor);
            return Owner;
        }
        catch (...)
        {
            return std::unexpected(RetirementFailure(std::current_exception()));
        }
    }

    auto RelaySessionRetirement::Arm() noexcept -> bool
    {
        if (Retired_.load(std::memory_order_acquire))
            return true;
        if (!Session_ || !Session_->OnWorker())
            return false;
        Armed_.store(true, std::memory_order_release);
        return true;
    }

    auto RelaySessionRetirement::ReleaseUncommitted() noexcept -> Prism::Transmission::ControlResult
    {
        if (!Session_ || !Session_->OnWorker() || Session_->Transferred_)
            return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
        const auto Result = Session_->Finish();
        if (!Session_->HasPendingRetirement())
        {
            Session_.reset();
            Retired_.store(true, std::memory_order_release);
            Collect();
        }
        return Result;
    }

    auto RelaySessionRetirement::Retire() -> Net::awaitable<RelaySessionRetirementResult>
    {
        (void)Arm();
        try
        {
            return Attempt(shared_from_this(), false);
        }
        catch (...)
        {
            Record(RetirementFailure(std::current_exception()));
            throw;
        }
    }

    auto RelaySessionRetirement::Attempt(std::shared_ptr<RelaySessionRetirement> Owner, const bool Claimed)
        -> Net::awaitable<RelaySessionRetirementResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        if (Owner->Retired_.load(std::memory_order_acquire))
            co_return RelaySessionRetirementResult{Owner->Failure_.Load(), true};
        if (Owner->Unknown_.load(std::memory_order_acquire))
        {
            if (Claimed)
                Owner->Running_.store(false, std::memory_order_release);
            const auto Failure = Owner->Failure_.Load();
            co_return RelaySessionRetirementResult{
                Failure.Failed() ? Failure : Fault::Failure{Fault::Code::Blocked}, false};
        }
        if (!Owner->Session_ || !Owner->Session_->OnWorker())
        {
            if (Claimed)
                Owner->FailedDelivery({Fault::Code::InvalidArgument}, true);
            co_return RelaySessionRetirementResult{{Fault::Code::InvalidArgument}, false};
        }
        if (!Claimed && Owner->Running_.exchange(true, std::memory_order_acq_rel))
            co_return RelaySessionRetirementResult{{Fault::Code::Blocked}, false};
        AttemptLease Lease{Owner};
        try
        {
            const auto Result = Owner->Session_->Transferred_ ? co_await Owner->Session_->FinishTransferred()
                                                              : co_await Owner->Session_->AbortUncommitted();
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
            Owner->Retired_.store(true, std::memory_order_release);
        }
        else if (Owner->Failure_.Load().Succeeded())
            Owner->Record({Fault::Code::Blocked});
        Lease.Completed = true;
        Owner->Running_.store(false, std::memory_order_release);
        if (Finished)
            Owner->Collect();
        co_return RelaySessionRetirementResult{Owner->Failure_.Load(), Finished};
    }

    auto RelaySessionRetirement::RequestRetirement() -> void
    {
        if (Retired_.load(std::memory_order_acquire) || Unknown_.load(std::memory_order_acquire))
            return;
        if (!Armed_.load(std::memory_order_acquire))
            return;
        if (Running_.exchange(true, std::memory_order_acq_rel))
            return;
        const auto Posted = Reclaimer_->Post(RetryDelivery(shared_from_this()));
        if (!Posted)
            FailedDelivery(Posted.error(), false);
    }

    auto RelaySessionRetirement::StartClaimed() noexcept -> void
    {
        try
        {
            auto Self = shared_from_this();
            auto Task = Attempt(Self, true);
            Net::co_spawn(Reclaimer_->Executor(), std::move(Task), RetryCompletion(std::move(Self)));
        }
        catch (...)
        {
            FailedDelivery(RetirementFailure(std::current_exception()), false);
        }
    }

    auto RelaySessionRetirement::FailedDelivery(const Prism::Fault::Failure Error,
        const bool Unknown) noexcept -> void
    {
        if (Unknown)
            Unknown_.store(true, std::memory_order_release);
        Record(Error);
        Running_.store(false, std::memory_order_release);
    }

    auto RelaySessionRetirement::Record(const Prism::Fault::Failure Error) noexcept -> void
    {
        Failure_.Record(Error);
        if (const auto Storage = Storage_.lock())
            Storage->Retain(shared_from_this());
        if (const auto Anchor = Anchor_.lock())
            if (const auto ProcessStorage = ProcessStorage_.lock())
                ProcessStorage->Retain(Anchor);
    }

    auto RelaySessionRetirement::Collect() noexcept -> void
    {
        if (const auto Storage = Storage_.lock())
            Storage->Collect();
        if (const auto ProcessStorage = ProcessStorage_.lock())
            ProcessStorage->Collect();
    }

    auto RelaySessionRetirement::IsRetired() const noexcept -> bool
    {
        return Retired_.load(std::memory_order_acquire);
    }

    auto RelaySessionRetirement::IsDispatchUnavailable() const noexcept -> bool
    {
        return Unknown_.load(std::memory_order_acquire) || !Reclaimer_->CanDispatch();
    }
} // namespace Prism::Transport
