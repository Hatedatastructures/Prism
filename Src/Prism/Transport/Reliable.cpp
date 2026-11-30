/** @file Reliable.cpp @brief TCP socket ownership、deadline I/O 与 half-close 实现。 */
#include <Prism/Transport/ConnectionLifetime.hpp>
#include <Prism/Transport/Detail/DirectTlsByteStream.hpp>
#include <Prism/Transport/Detail/RevocableIoLease.hpp>
#include <Prism/Transport/IByteStream.hpp>
#include <Prism/Transport/Io/Completion.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TcpStream.hpp>

#include <boost/asio/as_tuple.hpp>
#include <boost/asio/associated_executor.hpp>
#include <boost/asio/async_result.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/co_composed.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/experimental/parallel_group.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <array>
#include <chrono>
#include <expected>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <system_error>
#include <tuple>
#include <utility>

namespace Prism::Transport
{
    namespace
    {
        /** @brief 判断当前线程是否运行在给定叶 executor 的串行域。 */
        [[nodiscard]] auto IsRelayWorker(const Net::any_io_executor& Executor) noexcept -> bool
        {
            if (const auto* Strand = Executor.target<Net::strand<Net::any_io_executor>>())
                return Strand->running_in_this_thread();
            if (const auto* Strand = Executor.target<Net::strand<Net::io_context::executor_type>>())
                return Strand->running_in_this_thread();
            if (const auto* Io = Executor.target<Net::io_context::executor_type>())
                return Io->running_in_this_thread();
            return false;
        }

        [[nodiscard]] auto RelayNeedsAsyncIo(const boost::system::error_code& Error) noexcept -> bool
        {
            return Error == Net::error::would_block || Error == Net::error::try_again ||
                Error == Net::error::interrupted;
        }
    } // namespace

    class Reliable::RelayLease final : public Detail::RevocableIoLease<Transmission::IoSequence>
    {
    public:
        using Base = Detail::RevocableIoLease<Transmission::IoSequence>;
        using Base::Base;
    };

    /**
     * @brief Reliable 原 worker 上的借用式 socket 数据面。
     * @details 适配器持有 owner 与一个整连接可撤销活动预约，每方向串行一项操作。Close 到达时撤销
     *          空闲预约，在途方向真实退出后释放活动槽。它不取得最终关闭权，不转移 socket，也不改变
     *          ConnectionLifetime；读超时存在时 AcquireRelayStream 拒绝借用，保持原 deadline 语义。
     */
    class Reliable::RelayStream final : public IByteStream, public Detail::DirectTlsByteStream
    {
    public:
        RelayStream(std::shared_ptr<Reliable> Owner, std::shared_ptr<RelayLease> Lease)
            : Owner_(std::move(Owner)), Lease_(std::move(Lease))
        {
            auto& Socket = *Owner_->Socket_;
            OriginalNonBlocking_ = Socket.non_blocking();
            OriginalNativeNonBlocking_ = Socket.native_non_blocking();
            NonBlocking_ = OriginalNonBlocking_;
            if (!OriginalNonBlocking_)
            {
                boost::system::error_code Error;
                Socket.non_blocking(true, Error);
                NonBlocking_ = !Error;
                NonBlockingChanged_ = NonBlocking_;
            }
        }

        ~RelayStream() override
        {
            Owner_->RelayLease_.reset();
            if (Owner_->Socket_ && NonBlockingChanged_)
            {
                boost::system::error_code Error;
                Owner_->Socket_->non_blocking(OriginalNonBlocking_, Error);
                if (!Error && OriginalNativeNonBlocking_ && !OriginalNonBlocking_)
                    Owner_->Socket_->native_non_blocking(true, Error);
            }
            Owner_->DirectWriteBorrowed_ = false;
            Owner_->RelayBorrowed_ = false;
        }

        [[nodiscard]] auto ReadSome(std::span<std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
            {
                if (!ReadFailure_)
                    ReadFailure_ = Fault::Failure{Fault::Code::Canceled};
                co_return Prism::IoResult{0, *ReadFailure_};
            }
            if (Lease_->IsRevoked())
                co_return Prism::IoResult{0, {Fault::Code::Canceled}};
            if (ReadFailure_)
                co_return Prism::IoResult{0, *ReadFailure_};
            if (!Owner_->Socket_)
                co_return Prism::IoResult{0, {Fault::Code::InvalidArgument}};
            if (ReadActive_)
                co_return Prism::IoResult{0, {Fault::Code::WouldBlock}};
            ReadActive_ = true;
            Lease_->Begin();
            BusyReset Reset{ReadActive_, *Lease_};
            if (Buffer.empty())
                co_return Prism::IoResult{};

            boost::system::error_code Error;
            const bool CanAttemptRead = NonBlocking_ && ImmediateReadsEnabled_ && !AsyncWritePending_ &&
                ImmediateReads_ < ImmediateIoBudget;
            if (CanAttemptRead)
            {
                const auto Bytes =
                    Owner_->Socket_->read_some(Net::buffer(Buffer.data(), Buffer.size()), Error);
                if (!Error)
                    ++ImmediateReads_;
                if (Bytes != 0 || !RelayNeedsAsyncIo(Error))
                    co_return CompleteRead({Bytes, Fault::FromNative(static_cast<std::error_code>(Error))});
                ImmediateReadsEnabled_ = false;
            }
            ImmediateReads_ = 0;
            AsyncReadPending_ = true;
            const auto Bytes = co_await Owner_->Socket_->async_read_some(
                Net::buffer(Buffer.data(), Buffer.size()), Net::redirect_error(Net::use_awaitable, Error));
            AsyncReadPending_ = false;
            if (!Error && Bytes == Buffer.size())
                ImmediateReadsEnabled_ = true;
            co_return CompleteRead({Bytes, Fault::FromNative(static_cast<std::error_code>(Error))});
        }

        [[nodiscard]] auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
            {
                if (!WriteFailure_)
                    WriteFailure_ = Fault::Failure{Fault::Code::Canceled};
                co_return Prism::IoResult{0, *WriteFailure_};
            }
            if (Lease_->IsRevoked())
                co_return Prism::IoResult{0, {Fault::Code::Canceled}};
            if (WriteFailure_)
                co_return Prism::IoResult{0, *WriteFailure_};
            if (!Owner_->Socket_)
                co_return Prism::IoResult{0, {Fault::Code::InvalidArgument}};
            if (WriteActive_ || WriteClosed_)
                co_return Prism::IoResult{0, {Fault::Code::WouldBlock}};
            WriteActive_ = true;
            Lease_->Begin();
            BusyReset Reset{WriteActive_, *Lease_};
            if (Buffer.empty())
                co_return Prism::IoResult{};

            boost::system::error_code Error;
            const bool CanAttemptWrite =
                NonBlocking_ && ImmediateWritesEnabled_ && ImmediateWrites_ < ImmediateIoBudget;
            if (CanAttemptWrite)
            {
                const auto Bytes =
                    Owner_->Socket_->write_some(Net::buffer(Buffer.data(), Buffer.size()), Error);
                if (!Error)
                    ++ImmediateWrites_;
                if (Bytes != 0 || !RelayNeedsAsyncIo(Error))
                    co_return CompleteWrite({Bytes, Fault::FromNative(static_cast<std::error_code>(Error))});
                ImmediateWritesEnabled_ = false;
            }
            ImmediateWrites_ = 0;
            AsyncWritePending_ = true;
            const auto Bytes = co_await Owner_->Socket_->async_write_some(
                Net::buffer(Buffer.data(), Buffer.size()), Net::redirect_error(Net::use_awaitable, Error));
            AsyncWritePending_ = false;
            if (!Error && Bytes == Buffer.size())
                ImmediateWritesEnabled_ = true;
            co_return CompleteWrite({Bytes, Fault::FromNative(static_cast<std::error_code>(Error))});
        }

        [[nodiscard]] auto ShutdownWrite() -> Net::awaitable<ControlResult> override
        {
            co_await Net::this_coro::throw_if_cancelled(false);
            const auto Cancellation = co_await Net::this_coro::cancellation_state;
            if (!!Cancellation.cancelled())
            {
                if (!WriteFailure_)
                    WriteFailure_ = Fault::Failure{Fault::Code::Canceled};
                co_return std::unexpected(*WriteFailure_);
            }
            if (Lease_->IsRevoked())
                co_return std::unexpected(Fault::Failure{Fault::Code::Canceled});
            if (WriteFailure_)
                co_return std::unexpected(*WriteFailure_);
            if (!Owner_->Socket_)
                co_return std::unexpected(Fault::Failure{Fault::Code::InvalidArgument});
            if (WriteActive_)
                co_return std::unexpected(Fault::Failure{Fault::Code::WouldBlock});
            if (WriteClosed_)
                co_return ControlResult{};
            WriteActive_ = true;
            Lease_->Begin();
            BusyReset Reset{WriteActive_, *Lease_};
            boost::system::error_code Error;
            Owner_->Socket_->shutdown(Net::ip::tcp::socket::shutdown_send, Error);
            if (Error)
            {
                WriteFailure_ = Fault::FromNative(static_cast<std::error_code>(Error));
                co_return std::unexpected(*WriteFailure_);
            }
            WriteClosed_ = true;
            co_return ControlResult{};
        }

        [[nodiscard]] auto Executor() const -> Net::any_io_executor override
        {
            return Owner_->Executor();
        }
        [[nodiscard]] auto Leaf() noexcept -> Reliable* override
        {
            return Owner_.get();
        }
        [[nodiscard]] auto PrepareWriteOnlyLease() noexcept -> bool override
        {
            if (!Owner_->Socket_ || Lease_->IsRevoked())
                return false;
            if (NonBlocking_ && !OriginalNonBlocking_)
            {
                boost::system::error_code Error;
                Owner_->Socket_->non_blocking(OriginalNonBlocking_, Error);
                if (Error)
                    return false;
                if (OriginalNativeNonBlocking_ && !OriginalNonBlocking_)
                {
                    Owner_->Socket_->native_non_blocking(true, Error);
                    if (Error) return false;
                }
                NonBlocking_ = OriginalNonBlocking_;
                NonBlockingChanged_ = false;
            }
            ImmediateReads_ = 0;
            ImmediateWrites_ = 0;
            ImmediateReadsEnabled_ = false;
            ImmediateWritesEnabled_ = false;
            Lease_->ReleaseReservation();
            Owner_->DirectWriteBorrowed_ = true;
            Owner_->RelayBorrowed_ = false;
            return true;
        }
        [[nodiscard]] auto TryUpgradeToDuplex() noexcept -> bool override
        {
            try
            {
                if (!Owner_->DirectWriteBorrowed_ || Owner_->RelayBorrowed_ || !Owner_->IoIdle() ||
                    Owner_->HasActiveDirectOperation() || Owner_->Timeout_.count() > 0 ||
                    !Owner_->Socket_ || !Owner_->Socket_->is_open() || !Lease_->CanRestoreReservation())
                    return false;
                auto Reservation = Owner_->AcquireIoSequence();
                if (!Reservation) return false;
                if (!NonBlocking_)
                {
                    boost::system::error_code Error;
                    Owner_->Socket_->non_blocking(true, Error);
                    if (Error) return false;
                    NonBlocking_ = true;
                    NonBlockingChanged_ = !OriginalNonBlocking_;
                }
                DuplexPinned_ = true;
                Owner_->DirectWriteBorrowed_ = false;
                Owner_->RelayBorrowed_ = true;
                return true;
            }
            catch (...) { return false; }
        }
        [[nodiscard]] auto IsDuplexValid() const noexcept -> bool override
        {
            return DuplexPinned_ && !Lease_->IsRevoked() && Owner_->Socket_ && Owner_->Socket_->is_open();
        }
        [[nodiscard]] auto AcquireOperationLease() -> std::shared_ptr<void> override
        {
            if (Lease_->IsRevoked() || !Owner_->Socket_ || !Owner_->Socket_->is_open())
                return {};
            return Owner_->AcquireDirectOperation();
        }

    private:
        struct BusyReset final
        {
            bool& Active;
            RelayLease& Lease;
            ~BusyReset()
            {
                Active = false;
                Lease.End();
            }
        };

        [[nodiscard]] auto CompleteRead(Prism::IoResult Result) -> Prism::IoResult
        {
            if (Result.Bytes == 0 && !Result.Failure.Failed())
                Result.Failure = {Fault::Code::Eof};
            if (Result.Failure.Failed() && !ReadFailure_)
                ReadFailure_ = Result.Failure;
            return Result;
        }

        [[nodiscard]] auto CompleteWrite(Prism::IoResult Result) -> Prism::IoResult
        {
            if (Result.Failure.Failed() && !WriteFailure_)
                WriteFailure_ = Result.Failure;
            return Result;
        }

        static constexpr std::size_t ImmediateIoBudget = 32;
        std::shared_ptr<Reliable> Owner_;
        std::shared_ptr<RelayLease> Lease_;
        std::size_t ImmediateReads_{0};
        std::size_t ImmediateWrites_{0};
        bool ImmediateReadsEnabled_{true};
        bool ImmediateWritesEnabled_{true};
        bool NonBlocking_{false};
        bool OriginalNonBlocking_{false};
        bool OriginalNativeNonBlocking_{false};
        bool NonBlockingChanged_{false};
        bool DuplexPinned_{false};
        bool AsyncReadPending_{false};
        bool AsyncWritePending_{false};
        bool ReadActive_{false};
        bool WriteActive_{false};
        bool WriteClosed_{false};
        std::optional<Fault::Failure> ReadFailure_{};
        std::optional<Fault::Failure> WriteFailure_{};
    };

    struct Reliable::ConnectOptions final
    {
        Net::ip::tcp::endpoint Endpoint;
        std::chrono::milliseconds Timeout;
    };

    struct Reliable::ConnectInput final
    {
        std::shared_ptr<Reliable> Owner;
        ConnectOptions Options;
    };

    struct Reliable::ConnectOperation final
    {
        template <class State>
        auto operator()(State Operation, ConnectInput Input) const -> void
        {
            Prism::Transmission::ConfigureIo(Operation);
            if (!Input.Owner->Socket_)
                co_return std::tuple{IoResult{0, {Fault::Code::InvalidArgument}}};
            Net::steady_timer Timer(Input.Owner->Executor());
            if (Input.Options.Timeout.count() <= 0)
                Timer.expires_at((Net::steady_timer::time_point::max)());
            else
                Timer.expires_after(Input.Options.Timeout);
            auto [Order, Error, TimerError] =
                co_await Net::experimental::make_parallel_group(
                    Input.Owner->Socket_->async_connect(Input.Options.Endpoint, Net::deferred),
                    Timer.async_wait(Net::deferred))
                    .async_wait(Net::experimental::wait_for_one(), Net::deferred);
            auto Failure = Fault::FromNative(static_cast<std::error_code>(Error));
            if (Order[0] == 1 && !TimerError)
                Failure.Code = Fault::Code::Timeout;
            if (Failure.Failed())
            {
                boost::system::error_code CloseError;
                Input.Owner->Socket_->close(CloseError);
            }
            co_return std::tuple{IoResult{0, Failure}};
        }
    };

    struct Reliable::ConnectWork final
    {
        ConnectInput Input;
        auto operator()(Completion Handler) -> void
        {
            const auto Executor = Input.Owner->Executor();
            Completion Routed(Detail::OriginalCompletion(Executor, std::move(Handler)));
            Net::async_initiate<Completion, void(IoResult)>(
                Net::co_composed<void(IoResult)>(ConnectOperation{}, Executor), Routed, std::move(Input));
        }
    };

    struct Reliable::ConnectInitiation final
    {
        std::shared_ptr<Reliable> Owner;
        ConnectOptions Options;
        ExecutorType Executor;
        template <class Handler>
        auto operator()(Handler&& Callback) -> void
        {
            const auto Domain = Net::get_associated_executor(Callback, Executor);
            Completion Bound(Net::bind_executor(Domain, std::forward<Handler>(Callback)));
            if (!Owner)
            {
                Prism::Transmission::PostResult(Executor, std::move(Bound),
                    {0, {Fault::Code::InvalidArgument}});
                return;
            }
            Owner->StartOwned(ConnectWork{{Owner, Options}}, std::move(Bound));
        }
    };

    auto Reliable::AwaitConnect(ConnectInitiation Initiation) -> Net::awaitable<ControlResult>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (!!Cancellation.cancelled())
            co_return std::unexpected(Fault::Failure{Fault::Code::Canceled});
        auto Token = Net::use_awaitable;
        const auto Result =
            co_await Net::async_initiate<decltype(Token), void(IoResult)>(std::move(Initiation), Token);
        if (Result.Failure.Failed())
            co_return std::unexpected(Result.Failure);
        co_return ControlResult{};
    }

    class Reliable::TimedRead final : public Detail::AssociatedCompletion<Completion>
    {
    public:
        TimedRead(std::shared_ptr<Net::steady_timer> Timer, Completion Handler)
            : AssociatedCompletion(std::move(Handler)), Timer_(std::move(Timer))
        {
        }
        auto operator()(std::tuple<std::array<std::size_t, 2>, boost::system::error_code, std::size_t,
            boost::system::error_code>
                Result) -> void
        {
            auto [Order, Error, Bytes, TimerError] = Result;
            auto Failure = Fault::FromNative(static_cast<std::error_code>(Error));
            if (Order[0] == 1 && !TimerError)
                Failure.Code = Fault::Code::Timeout;
            std::move(Handler_)(IoResult{Bytes, Failure});
        }

    private:
        std::shared_ptr<Net::steady_timer> Timer_;
    };

    /** @brief 一次 TLS 操作的叶活动 token；最后一个 token 在关闭已请求时完成物理关闭。 */
    class Reliable::DirectLeaseState final
    {
    public:
        DirectLeaseState(std::shared_ptr<Reliable> Owner, Transmission::IoSequence Operation)
            : Owner_(std::move(Owner)), Operation_(std::move(Operation))
        {
        }

        ~DirectLeaseState() noexcept
        {
            Operation_.reset();
            if (Owner_->EndDirectOperation())
                Owner_->RequestCloseAfterDirectRelease();
        }

    private:
        std::shared_ptr<Reliable> Owner_;
        std::optional<Transmission::IoSequence> Operation_;
    };

    Reliable::Reliable(Net::any_io_executor Executor) : Transmission(Executor), Socket_(Executor)
    {
    }

    Reliable::Reliable(SocketType Socket) : Transmission(Socket.get_executor()), Socket_(std::move(Socket))
    {
    }

    auto Reliable::Connect(const Net::ip::tcp::endpoint& Endpoint, std::chrono::milliseconds Timeout)
        -> Net::awaitable<ControlResult>
    {
        return AwaitConnect(ConnectInitiation{std::static_pointer_cast<Reliable>(weak_from_this().lock()),
            {Endpoint, Timeout}, Executor()});
    }

    auto Reliable::ReleaseSocket() noexcept -> std::optional<SocketType>
    {
        if (RelayReserved_ || RelayBorrowed_ || DirectWriteBorrowed_ || HasDirectState())
        {
            return std::nullopt;
        }
        auto Result = std::move(Socket_);
        Socket_.reset();
        return Result;
    }

    auto Reliable::DataPlaneLeaf() noexcept -> std::shared_ptr<Reliable>
    {
        return std::static_pointer_cast<Reliable>(weak_from_this().lock());
    }

    auto Reliable::AcquireRelayStream() -> std::unique_ptr<IByteStream>
    {
        try
        {
            if (!IsRelayWorker(Executor()) || RelayReserved_ || RelayBorrowed_ || DirectWriteBorrowed_ ||
                HasDirectState() || Timeout_.count() > 0 || !Socket_ || !Socket_->is_open() || !IoIdle())
            {
                return {};
            }
            auto Owner = std::static_pointer_cast<Reliable>(weak_from_this().lock());
            if (!Owner)
                return {};
            auto Sequence = AcquireIoSequence();
            if (!Sequence)
                return {};
            auto Lease = std::make_shared<RelayLease>(std::move(*Sequence));
            auto Stream = std::make_unique<RelayStream>(std::move(Owner), Lease);
            RelayLease_ = Lease;
            RelayBorrowed_ = true;
            return Stream;
        }
        catch (...)
        {
            return {};
        }
    }

    auto Reliable::TryBeginDirectOperation() noexcept -> bool
    {
        auto Current = DirectState_.load(std::memory_order_acquire);
        for (;;)
        {
            if ((Current & DirectClosingFlag) != 0)
                return false;
            if (DirectState_.compare_exchange_weak(Current, Current + 1, std::memory_order_acq_rel,
                    std::memory_order_acquire))
                return true;
        }
    }

    auto Reliable::EndDirectOperation() noexcept -> bool
    {
        auto Current = DirectState_.load(std::memory_order_acquire);
        for (;;)
        {
            if ((Current & DirectOperationMask) == 0)
                return false;
            const auto Next = Current - 1;
            if (DirectState_.compare_exchange_weak(Current, Next, std::memory_order_acq_rel,
                    std::memory_order_acquire))
                return (Next & DirectClosingFlag) != 0 && (Next & DirectOperationMask) == 0;
        }
    }

    auto Reliable::AcquireDirectOperation() -> std::shared_ptr<void>
    {
        if (!IsRelayWorker(Executor()) || !Socket_ || !Socket_->is_open() || !TryBeginDirectOperation())
            return {};
        try
        {
            auto Owner = std::static_pointer_cast<Reliable>(weak_from_this().lock());
            if (!Owner)
            {
                ReleaseDirectOperation();
                return {};
            }
            auto Operation = AcquireIoSequence();
            if (!Operation)
            {
                ReleaseDirectOperation();
                return {};
            }
            return std::make_shared<DirectLeaseState>(std::move(Owner), std::move(*Operation));
        }
        catch (...)
        {
            ReleaseDirectOperation();
            return {};
        }
    }

    auto Reliable::ReleaseDirectOperation() noexcept -> void
    {
        if (EndDirectOperation())
            RequestCloseAfterDirectRelease();
    }

    auto Reliable::RequestCloseAfterDirectRelease() noexcept -> void
    {
        try
        {
            const auto Result = Close();
            if (!Result)
                DirectWakeFailure_.Record(Result.error());
        }
        catch (const std::bad_alloc&)
        {
            DirectWakeFailure_.Record(Fault::Failure{Fault::Code::ResourceUnavailable});
        }
        catch (const boost::system::system_error& Error)
        {
            DirectWakeFailure_.Record(Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (const std::system_error& Error)
        {
            DirectWakeFailure_.Record(Fault::FromNative(Error.code()));
        }
        catch (...)
        {
            DirectWakeFailure_.Record(Fault::Failure{Fault::Code::Blocked});
        }
    }

    auto Reliable::HasDirectState() const noexcept -> bool
    {
        return DirectState_.load(std::memory_order_acquire) != 0;
    }

    auto Reliable::HasActiveDirectOperation() const noexcept -> bool
    {
        return (DirectState_.load(std::memory_order_acquire) & DirectOperationMask) != 0;
    }

    auto Reliable::FinishClose() -> ControlResult
    {
        if (CloseFinished_)
            return {};
        if ((DirectState_.load(std::memory_order_acquire) & DirectOperationMask) != 0)
            return std::unexpected(Fault::Failure{Fault::Code::WouldBlock});
        if (RelayLifetime_)
        {
            RelayLifetime_->Cancel();
            const auto Failure = RelayLifetime_->CancellationFailure();
            if (Failure.Failed())
                return std::unexpected(Failure);
            // RelayLifetime_ 的物理关闭由 RelaySession/FinishTransferred 负责。
            return {};
        }
        if (RelayReserved_ && RelayRetirement_)
        {
            if (Socket_)
            {
                RelayRetirement_->TakeSocket(std::move(*Socket_));
                Socket_.reset();
                RelayRetirement_->Retired();
            }
            const auto Closed = RelayRetirement_->Close();
            if (RelayFailure_.Succeeded())
                RelayFailure_ = Closed ? Fault::Failure{Fault::Code::Canceled} : Closed.error();
            if (!Closed)
                return Closed;
            CloseFinished_ = true;
            return {};
        }
        boost::system::error_code Error;
        if (Socket_ && Socket_->is_open())
            Socket_->close(Error);
        const auto Failure = Fault::FromNative(static_cast<std::error_code>(Error));
        if ((RelayReserved_ || RelayBorrowed_ || DirectWriteBorrowed_) && RelayFailure_.Succeeded())
            RelayFailure_ = Failure.Failed() ? Failure : Fault::Failure{Fault::Code::Canceled};
        if (Failure.Failed())
            return std::unexpected(Failure);
        CloseFinished_ = true;
        return {};
    }

    auto Reliable::StartRead(std::span<std::byte> Buffer, Completion Handler) -> void
    {
        if (RelayBorrowed_)
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler), {0, {Fault::Code::WouldBlock}});
            return;
        }
        if (!Socket_)
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        if (Timeout_.count() <= 0)
        {
            Socket_->async_read_some(Net::buffer(Buffer.data(), Buffer.size()),
                Detail::NativeCompletion(std::move(Handler)));
            return;
        }
        auto Timer = std::make_shared<Net::steady_timer>(Executor());
        Timer->expires_after(Timeout_);
        Net::experimental::make_parallel_group(
            Socket_->async_read_some(Net::buffer(Buffer.data(), Buffer.size()), Net::deferred),
            Timer->async_wait(Net::deferred))
            .async_wait(Net::experimental::wait_for_one(),
                Net::as_tuple(TimedRead(std::move(Timer), std::move(Handler))));
    }

    auto Reliable::StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void
    {
        if (RelayBorrowed_ || DirectWriteBorrowed_)
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler), {0, {Fault::Code::WouldBlock}});
            return;
        }
        if (!Socket_)
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        Socket_->async_write_some(Net::buffer(Buffer.data(), Buffer.size()),
            Detail::NativeCompletion(std::move(Handler)));
    }

    auto Reliable::StartWriteShutdown(Completion Handler) -> void
    {
        if (RelayBorrowed_ || DirectWriteBorrowed_)
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler), {0, {Fault::Code::WouldBlock}});
            return;
        }
        boost::system::error_code Error;
        if (!Socket_)
        {
            Prism::Transmission::PostResult(Executor(), std::move(Handler),
                {0, {Fault::Code::InvalidArgument}});
            return;
        }
        Socket_->shutdown(SocketType::shutdown_send, Error);
        Prism::Transmission::PostResult(Executor(), std::move(Handler),
            {0, Fault::FromNative(static_cast<std::error_code>(Error))});
    }

    auto Reliable::OnClose() -> ControlResult
    {
        if (auto Lease = RelayLease_.lock())
            Lease->Revoke();
        const auto Previous = DirectState_.fetch_or(DirectClosingFlag, std::memory_order_acq_rel);
        if ((Previous & DirectOperationMask) == 0)
            return FinishClose();
        if (!Socket_ || !Socket_->is_open())
        {
            const auto Failure = Fault::Failure{Fault::Code::Blocked};
            DirectWakeFailure_.Record(Failure);
            return std::unexpected(Failure);
        }
        boost::system::error_code Error;
        Socket_->cancel(Error);
        if (Error)
        {
            const auto Failure = Fault::FromNative(static_cast<std::error_code>(Error));
            DirectWakeFailure_.Record(Failure);
            return std::unexpected(Failure);
        }
        return std::unexpected(Fault::Failure{Fault::Code::WouldBlock});
    }

    auto Reliable::OnCancel() -> ControlResult
    {
        if (RelayLifetime_)
        {
            RelayLifetime_->Cancel();
            const auto Failure = RelayLifetime_->CancellationFailure();
            if (Failure.Failed())
                return std::unexpected(Failure);
            return {};
        }
        boost::system::error_code Error;
        if (Socket_ && Socket_->is_open())
            Socket_->cancel(Error);
        const auto Failure = Fault::FromNative(static_cast<std::error_code>(Error));
        if ((RelayReserved_ || RelayBorrowed_ || DirectWriteBorrowed_) && RelayFailure_.Succeeded())
            RelayFailure_ = Failure.Failed() ? Failure : Fault::Failure{Fault::Code::Canceled};
        if (Failure.Failed())
            return std::unexpected(Failure);
        return {};
    }

    auto MakeReliable(const Net::any_io_executor& Executor) -> SharedTransmission
    {
        return std::make_shared<Reliable>(Executor);
    }

    auto MakeReliable(Net::ip::tcp::socket Socket) -> SharedTransmission
    {
        return std::make_shared<Reliable>(std::move(Socket));
    }
} // namespace Prism::Transport
