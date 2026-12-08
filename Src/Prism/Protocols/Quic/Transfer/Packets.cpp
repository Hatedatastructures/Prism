/**
 * @file Packets.cpp
 * @brief 实现原生 QUIC 包收发、发送重试和关闭。
 */
#include <Prism/Protocols/Quic/Session/Providers.hpp>
#include <Prism/Protocols/Quic/Session/Reservation.hpp>
#include <Prism/Protocols/Quic/Session/Types.hpp>
#include <Prism/Protocols/Quic/Transfer/Admission.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/system/system_error.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <system_error>
#include <vector>

namespace Prism::Quic::Detail
{
    class DatagramRetryTimer;

    /** @brief 单个发送的取消信号；节点只在连接执行器上链接。 */
    struct DatagramSendControl final
    {
        explicit DatagramSendControl(DatagramSendScope Value) noexcept : Scope(Value)
        {
        }

        auto ForwardCancellation(Net::cancellation_type Type)
            -> void;

        DatagramSendScope Scope;
        Net::cancellation_signal Signal;
        std::optional<Net::experimental::channel<void(boost::system::error_code)>> Completion;
        std::weak_ptr<DatagramRetryTimer> Retry;
        std::error_code Result;
        bool Completed{false};
        bool RetryTimedOut{false};
        std::atomic<bool> CancelRequested{false};
        DatagramSendControl* Previous{nullptr};
        DatagramSendControl* Next{nullptr};
        DatagramSendControl* RetryPrevious{nullptr};
        DatagramSendControl* RetryNext{nullptr};
        bool RetryLinked{false};
    };

    /** @brief 注册单次发送所需的状态、连接和取消归属。 */
    struct DatagramSendRegistrationInput final
    {
        std::shared_ptr<DatagramState> State;
        std::shared_ptr<QuicSession> Owner;
        Net::cancellation_slot Parent;
        DatagramSendScope Scope;
    };

    /** @brief 发送协程保有控制节点，退出时摘链并解除上游取消回调。 */
    class DatagramSendRegistration final
    {
    public:
        explicit DatagramSendRegistration(DatagramSendRegistrationInput Input)
            : State_(std::move(Input.State)), Control_(std::make_shared<DatagramSendControl>(Input.Scope)),
              Owner_(std::move(Input.Owner)), Parent_(Input.Parent),
              Generation_(State_->CancelGeneration.load(std::memory_order_acquire))
        {
            const std::weak_ptr<DatagramSendControl> WeakControl{Control_};
            if (Parent_.is_connected())
            {
                Parent_.assign(
                    [Executor = State_->Executor, WeakControl](Net::cancellation_type Type)
                    {
                        Net::dispatch(Executor,
                            [WeakControl, Type]
                            {
                                if (const auto Active = WeakControl.lock())
                                    Active->ForwardCancellation(Type);
                            });
                    });
            }
            Control_->Next = State_->ActiveSends;
            if (Control_->Next)
            {
                Control_->Next->Previous = Control_.get();
            }
            State_->ActiveSends = Control_.get();
        }

        ~DatagramSendRegistration() noexcept
        {
            SetRetry({});
            Parent_.clear();
            if (Control_->Previous)
            {
                Control_->Previous->Next = Control_->Next;
            }
            else
            {
                State_->ActiveSends = Control_->Next;
            }
            if (Control_->Next)
            {
                Control_->Next->Previous = Control_->Previous;
            }
        }

        DatagramSendRegistration(const DatagramSendRegistration&) = delete;

        auto operator=(const DatagramSendRegistration&) -> DatagramSendRegistration& = delete;

        [[nodiscard]] auto Slot() noexcept
            -> Net::cancellation_slot
        {
            return Control_->Signal.slot();
        }

        [[nodiscard]] auto Receipt() const noexcept
            -> std::weak_ptr<DatagramSendControl>
        {
            return Control_;
        }

        [[nodiscard]] auto CancellationRequested() const noexcept
            -> const std::atomic<bool>*
        {
            return &Control_->CancelRequested;
        }

        auto PrepareReceipt()
            -> void
        {
            if (!Control_->Completion)
                Control_->Completion.emplace(State_->Executor, 1);
        }

        auto SetRetry(const std::shared_ptr<DatagramRetryTimer>& Retry) noexcept
            -> void
        {
            if (Control_->RetryLinked)
            {
                if (Control_->RetryPrevious)
                    Control_->RetryPrevious->RetryNext = Control_->RetryNext;
                else
                    Owner_->DatagramRetryWaiters_ = Control_->RetryNext;
                if (Control_->RetryNext)
                    Control_->RetryNext->RetryPrevious = Control_->RetryPrevious;
                Control_->RetryPrevious = nullptr;
                Control_->RetryNext = nullptr;
                Control_->RetryLinked = false;
            }
            Control_->Retry = Retry;
            if (Retry)
            {
                Control_->RetryNext = Owner_->DatagramRetryWaiters_;
                if (Control_->RetryNext)
                    Control_->RetryNext->RetryPrevious = Control_.get();
                Owner_->DatagramRetryWaiters_ = Control_.get();
                Control_->RetryLinked = true;
            }
        }

        /** @brief 判断当前包回执是否已完成。 */
        [[nodiscard]] auto IsCompleted() const noexcept
            -> bool
        {
            return Control_->Completed;
        }

        [[nodiscard]] auto Result() const noexcept
            -> std::error_code
        {
            return Control_->Result;
        }

        [[nodiscard]] auto WaitForReceipt()
            -> Net::awaitable<boost::system::error_code>
        {
            if (Control_->Completed)
            {
                co_return boost::system::error_code{};
            }
            boost::system::error_code Error;
            co_await Control_->Completion->async_receive(
                Net::bind_cancellation_slot(Slot(), Net::redirect_error(Net::use_awaitable, Error)));
            co_return Error;
        }

        [[nodiscard]] auto Error(const Net::cancellation_state& Parent, const bool ConnectionClosed) const
            -> std::error_code
        {
            if (Control_->RetryTimedOut)
                return ToStdError(Prism::Error::IoError);
            if (State_->Closed || ConnectionClosed)
            {
                if (Owner_->SendFailure_.Failed())
                    return Prism::Fault::ToNative(Owner_->SendFailure_);
                return ToStdError(Prism::Error::BrokenPipe);
            }
            const bool ProviderCanceled = Control_->Scope == DatagramSendScope::ProviderOperation &&
                State_->CancelGeneration.load(std::memory_order_acquire) != Generation_;
            if (ProviderCanceled || Parent.cancelled() != Net::cancellation_type::none ||
                Control_->CancelRequested.load(std::memory_order_acquire))
            {
                return ToStdError(Prism::Error::Canceled);
            }
            return {};
        }

    private:
        std::shared_ptr<DatagramState> State_;
        std::shared_ptr<DatagramSendControl> Control_;
        std::shared_ptr<QuicSession> Owner_;
        Net::cancellation_slot Parent_;
        std::uint64_t Generation_;
    };

    /** @brief 异步等待不会内联完成，取消广播期间节点仍由各协程保有。 */
    static auto CancelDatagramSends(DatagramState& State, const bool Closing)
        -> void
    {
        for (auto* Control = State.ActiveSends; Control; Control = Control->Next)
        {
            if (Closing || Control->Scope == DatagramSendScope::ProviderOperation)
                Control->ForwardCancellation(Net::cancellation_type::all);
        }
    }

    /** @brief 等待发送进展或固定截止时间；进展和取消均可提前唤醒。 */
    class DatagramRetryTimer final : public std::enable_shared_from_this<DatagramRetryTimer>
    {
    public:
        explicit DatagramRetryTimer(const Net::any_io_executor& Executor)
            : Timer_(Executor), DeadlineTimer_(Executor),
              Deadline_(std::chrono::steady_clock::now() + std::chrono::seconds(1))
        {
        }

        auto Start(std::weak_ptr<DatagramSendControl> Control)
            -> void
        {
            DeadlineTimer_.expires_at(Deadline_);
            DeadlineTimer_.async_wait(
                [Timer = weak_from_this(), Control](const boost::system::error_code Error)
                { OnDeadline(Timer, Control, Error); });
        }

        auto Wait(Net::cancellation_slot Slot)
            -> Net::awaitable<boost::system::error_code>
        {
            boost::system::error_code Error;
            Timer_.expires_at(Deadline_);
            co_await Timer_.async_wait(
                Net::bind_cancellation_slot(Slot, Net::redirect_error(Net::use_awaitable, Error)));
            co_return Error;
        }

        /** @brief 判断本次重试的截止时间是否已到。 */
        [[nodiscard]] auto IsExpired() const noexcept
            -> bool
        {
            return std::chrono::steady_clock::now() >= Deadline_;
        }

        auto Wake() noexcept
            -> void
        {
            try
            {
                (void)Timer_.cancel_one();
            }
            catch (...)
            {
                // 提前唤醒失败时仍由已设置的到期时间兜底。
            }
        }

    private:
        /** @brief 固定截止时只唤醒仍有效且未取消的发送预约。 */
        static auto OnDeadline(const std::weak_ptr<DatagramRetryTimer>& Timer,
            const std::weak_ptr<DatagramSendControl>& Control, const boost::system::error_code Error)
            -> void
        {
            if (Error || Timer.expired())
                return;
            if (const auto Active = Control.lock();
                Active && !Active->CancelRequested.load(std::memory_order_acquire))
            {
                Active->RetryTimedOut = true;
                Active->ForwardCancellation(Net::cancellation_type::all);
            }
        }

        Net::steady_timer Timer_;
        Net::steady_timer DeadlineTimer_;
        std::chrono::steady_clock::time_point Deadline_;
    };

    auto DatagramSendControl::ForwardCancellation(const Net::cancellation_type Type)
        -> void
    {
        CancelRequested.store(true, std::memory_order_release);
        Signal.emit(Type);
        if (const auto Timer = Retry.lock())
            Timer->Wake();
    }

    auto QuicCore::WakeDatagramRetries() noexcept
        -> void
    {
        ++DatagramRetryEpoch_;
        for (auto* Control = DatagramRetryWaiters_; Control; Control = Control->RetryNext)
        {
            if (const auto Timer = Control->Retry.lock())
                Timer->Wake();
        }
    }

    auto QuicSession::DatagramProvider()
        -> SharedDatagramProvider
    {
        if (ClosedAtomic_.load(std::memory_order_acquire))
        {
            return nullptr;
        }
        auto State = DatagramHandle_.lock();
        if (!State)
            return nullptr;
        return std::make_shared<NativeDatagram>(weak_from_this(), std::move(State), ProtocolExecutor_);
    }

    auto QuicCore::CompleteDatagramReceipt(const std::weak_ptr<DatagramSendControl>& Receipt,
        const std::error_code Error)
        -> void
    {
        const auto Control = Receipt.lock();
        if (Control && !Control->Completed)
        {
            Control->Result = Error;
            Control->Completed = true;
            if (Control->Completion)
            {
                (void)Control->Completion->try_send_via_dispatch(boost::system::error_code{});
            }
        }
    }

    auto QuicCore::SubmitDatagramPacket(const std::span<const std::byte> Data,
        OutboundReservation& Reservation, std::weak_ptr<DatagramSendControl> Receipt)
        -> std::expected<bool, std::error_code>
    {
        auto& Packet = Reservation.Packet();
        ngtcp2_path_storage PathStorage{};
        auto Local = LocalEndpoint();
        auto* Path = MakePath(PathStorage, Local, Peer_);
        ngtcp2_pkt_info PacketInfo{};
        const auto Timestamp = Now();
        int Accepted = 0;
        const auto PacketLength = ngtcp2_conn_write_datagram(Conn_, Path, &PacketInfo,
            reinterpret_cast<std::uint8_t*>(Packet.Data.data()), Packet.Data.size(), &Accepted,
            NGTCP2_WRITE_DATAGRAM_FLAG_NONE, 0, reinterpret_cast<const std::uint8_t*>(Data.data()),
            Data.size(), Timestamp);
        if (Closed_ || !Conn_)
        {
            CloseOnExecutor();
            return std::unexpected(ToStdError(Prism::Error::BrokenPipe));
        }
        if (RandomFailed_)
        {
            const auto Error = ToStdError(Prism::Error::IoError);
            FailOutbound(Error);
            return std::unexpected(Error);
        }
        if (PacketLength < 0)
        {
            const auto NativeValue = static_cast<int>(PacketLength);
            const std::error_code Error{NativeValue, NgTcp2ErrorCategory()};
            if (ngtcp2_err_is_fatal(NativeValue))
                FailOutbound(Error);
            return std::unexpected(Error);
        }
        if (Accepted > 0 && PacketLength == 0)
        {
            return std::unexpected(ToStdError(Prism::Error::IoError));
        }
        if (PacketLength > 0)
        {
            if (Accepted > 0)
            {
                Packet.Receipt = std::move(Receipt);
            }
            const auto Queued = Reservation.Queue(static_cast<std::size_t>(PacketLength), *Path);
            if (!Queued)
            {
                const auto Error = ToStdError(Prism::Error::IoError);
                RecordBoundedFailure(Queued.error());
                FailOutbound(Error);
                return std::unexpected(Error);
            }
            if (Closed_ || !Conn_)
            {
                return std::unexpected(ToStdError(Prism::Error::BrokenPipe));
            }
            ngtcp2_conn_update_pkt_tx_time(Conn_, Timestamp);
        }
        RefreshPumpTimer();
        return Accepted > 0;
    }

    auto QuicCore::WaitForDatagramAdmission(DatagramSendRegistration& Registration,
        const Net::cancellation_state Cancellation)
        -> Net::awaitable<std::error_code>
    {
        if (const auto Error = Registration.Error(Cancellation, Closed_ || !Conn_))
            co_return Error;
        boost::system::error_code ReceiptPermitError;
        std::error_code InitiationError;
        try
        {
            const auto Acquired = ReceiptPermit_.try_receive(
                [&ReceiptPermitError](const boost::system::error_code Error) { ReceiptPermitError = Error; });
            if (!Acquired)
            {
                if (PendingReceiptWaiters_ >= QuicLimits::MaxPendingReceiptWaiters)
                {
                    co_return static_cast<std::error_code>(
                        Net::error::make_error_code(Net::error::no_buffer_space));
                }
                WaiterReservation Waiter{PendingReceiptWaiters_};
                co_await ReceiptPermit_.async_receive(Net::bind_cancellation_slot(Registration.Slot(),
                    Net::redirect_error(Net::use_awaitable, ReceiptPermitError)));
            }
        }
        catch (const boost::system::system_error& Error)
        {
            InitiationError = static_cast<std::error_code>(Error.code());
        }
        catch (const std::system_error& Error)
        {
            InitiationError = Error.code();
        }
        catch (const std::bad_alloc&)
        {
            InitiationError = std::make_error_code(std::errc::not_enough_memory);
        }
        catch (...)
        {
            Fatal_->Publish(std::current_exception());
            InitiationError = ToStdError(Prism::Error::IoError);
        }
        if (InitiationError)
            co_return InitiationError;
        if (!ReceiptPermitError)
        {
            const auto Error = Registration.Error(Cancellation, Closed_ || !Conn_);
            if (!Error)
                co_return std::error_code{};
            (void)ReceiptPermit_.try_send(boost::system::error_code{});
            co_return Error;
        }
        if (const auto Error = Registration.Error(Cancellation, Closed_ || !Conn_))
            co_return Error;
        co_return static_cast<std::error_code>(ReceiptPermitError);
    }

    auto QuicCore::QueueDatagram(const std::span<const std::byte> Data,
        DatagramSendRegistration& Registration, const Net::cancellation_state Cancellation)
        -> Net::awaitable<std::error_code>
    {
        if (const auto Error = Registration.Error(Cancellation, Closed_ || !Conn_))
            co_return Error;
        std::shared_ptr<DatagramRetryTimer> RetryTimer;
        std::size_t RetryCount = 0;
        while (!Closed_ && Conn_)
        {
            auto RegistrationError = Registration.Error(Cancellation, Closed_ || !Conn_);
            if (RegistrationError)
                co_return RegistrationError;
            const auto SpaceError =
                co_await WaitForOutboundSpace({}, Registration.Slot(), Registration.CancellationRequested());
            RegistrationError = Registration.Error(Cancellation, Closed_ || !Conn_);
            if (RegistrationError)
                co_return RegistrationError;
            if (SpaceError)
                co_return static_cast<std::error_code>(SpaceError);
            const auto PermitError = co_await WaitForWritePermit(Registration.Slot());
            if (PermitError)
            {
                const auto PermitRegistrationError = Registration.Error(Cancellation, Closed_ || !Conn_);
                if (PermitRegistrationError)
                {
                    co_return PermitRegistrationError;
                }
                co_return static_cast<std::error_code>(PermitError);
            }
            std::uint64_t RetryEpoch = 0U;
            {
                WritePermitRelease Permit{WritePermit_};
                RegistrationError = Registration.Error(Cancellation, Closed_ || !Conn_);
                if (RegistrationError)
                    co_return RegistrationError;
                if (!HasOutboundSpace())
                    continue;
                if (RetryTimer && RetryTimer->IsExpired())
                    co_return ToStdError(Prism::Error::IoError);
                RetryEpoch = DatagramRetryEpoch_;
                std::expected<bool, std::error_code> Submitted{false};
                {
                    OutboundReservation Reservation{Self(), false};
                    Submitted = SubmitDatagramPacket(Data, Reservation, Registration.Receipt());
                }
                if (!Submitted)
                {
                    const bool CompletedWithError = Registration.IsCompleted() && Registration.Result();
                    if (CompletedWithError)
                    {
                        co_return Registration.Result();
                    }
                    co_return Submitted.error();
                }
                if (*Submitted)
                {
                    co_return std::error_code{};
                }
            }
            if (++RetryCount >= 1000)
                co_return ToStdError(Prism::Error::IoError);
            if (!RetryTimer)
            {
                RetryTimer = std::make_shared<DatagramRetryTimer>(Executor_);
                RetryTimer->Start(Registration.Receipt());
            }
            if (RetryTimer->IsExpired())
                co_return ToStdError(Prism::Error::IoError);
            if (DatagramRetryEpoch_ != RetryEpoch)
                continue;
            Registration.SetRetry(RetryTimer);
            const auto TimerError = co_await RetryTimer->Wait(Registration.Slot());
            Registration.SetRetry({});
            RegistrationError = Registration.Error(Cancellation, Closed_ || !Conn_);
            if (RegistrationError)
            {
                co_return RegistrationError;
            }
            if (!TimerError)
            {
                co_return ToStdError(Prism::Error::IoError);
            }
            if (TimerError != Net::error::operation_aborted)
                co_return static_cast<std::error_code>(TimerError);
        }
        co_return ToStdError(Prism::Error::BrokenPipe);
    }

    /**
     * @brief 尝试无等待地提交包。
     * @param Data 调用期间借用的输入数据。
     * @param[out] ErrorCode 提交失败时接收错误。
     * @return 已提交返回 Accepted，暂不可提交返回 Unavailable，失败返回 Failed。
     */
    auto QuicCore::TryWriteDatagramFast(const std::span<const std::byte> Data, std::error_code& ErrorCode)
        -> FastDatagramWrite
    {
        if (NativeCallbackDepth_ != 0 || DatagramRetryWaiters_ != nullptr || !HasOutboundSpace())
        {
            return FastDatagramWrite::Unavailable;
        }
        boost::system::error_code ReceiptError;
        if (!ReceiptPermit_.try_receive(
                [&ReceiptError](const boost::system::error_code Error) { ReceiptError = Error; }))
        {
            return FastDatagramWrite::Unavailable;
        }
        WritePermitRelease ReceiptPermit{ReceiptPermit_};
        if (ReceiptError)
        {
            ErrorCode = static_cast<std::error_code>(ReceiptError);
            return FastDatagramWrite::Failed;
        }
        boost::system::error_code WriteError;
        if (!WritePermit_.try_receive(
                [&WriteError](const boost::system::error_code Error) { WriteError = Error; }))
        {
            return FastDatagramWrite::Unavailable;
        }
        WritePermitRelease WritePermit{WritePermit_};
        if (WriteError)
        {
            ErrorCode = static_cast<std::error_code>(WriteError);
            return FastDatagramWrite::Failed;
        }
        try
        {
            OutboundReservation Reservation{Self(), false};
            auto Submitted = SubmitDatagramPacket(Data, Reservation, {});
            if (!Submitted)
            {
                ErrorCode = Submitted.error();
                return FastDatagramWrite::Failed;
            }
            if (*Submitted)
            {
                return FastDatagramWrite::Accepted;
            }
            return FastDatagramWrite::Unavailable;
        }
        catch (const boost::system::system_error& Error)
        {
            ErrorCode = static_cast<std::error_code>(Error.code());
        }
        catch (const std::system_error& Error)
        {
            ErrorCode = Error.code();
        }
        catch (const std::bad_alloc&)
        {
            ErrorCode = std::make_error_code(std::errc::not_enough_memory);
        }
        catch (...)
        {
            Fatal_->Publish(std::current_exception());
            ErrorCode = ToStdError(Prism::Error::IoError);
        }
        return FastDatagramWrite::Failed;
    }

    auto QuicCore::ForwardDatagram(std::shared_ptr<QuicSession> Owner, const std::span<const std::byte> Data,
        std::error_code& ErrorCode)
        -> Net::awaitable<std::size_t>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        if (Cancellation.cancelled() != Net::cancellation_type::none)
        {
            ErrorCode = ToStdError(Prism::Error::Canceled);
            co_return 0;
        }
        try
        {
            co_return co_await Net::co_spawn(Owner->Executor_, Owner->WriteDatagram(Data, ErrorCode),
                Net::use_awaitable);
        }
        catch (const boost::system::system_error& Error)
        {
            if (Cancellation.cancelled() != Net::cancellation_type::none)
            {
                ErrorCode = ToStdError(Prism::Error::Canceled);
            }
            else
            {
                ErrorCode = static_cast<std::error_code>(Error.code());
            }
        }
        catch (const std::system_error& Error)
        {
            if (Cancellation.cancelled() != Net::cancellation_type::none)
            {
                ErrorCode = ToStdError(Prism::Error::Canceled);
            }
            else
            {
                ErrorCode = std::error_code{Error.code()};
            }
        }
        catch (const std::bad_alloc&)
        {
            ErrorCode = std::make_error_code(std::errc::not_enough_memory);
        }
        catch (...)
        {
            ErrorCode = ToStdError(Prism::Error::IoError);
        }
        co_return 0;
    }

    auto QuicSession::WriteDatagram(const std::span<const std::byte> Data, std::error_code& ErrorCode)
        -> Net::awaitable<std::size_t>
    {
        const auto Self = shared_from_this();
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        const auto Current = co_await Net::this_coro::executor;
        if (Current != Executor_)
        {
            co_return co_await ForwardDatagram(Self, Data, ErrorCode);
        }
        OperationReservation Activity{Self};
        if (!Activity)
        {
            ErrorCode = ToStdError(Prism::Error::BrokenPipe);
            co_return 0;
        }
        co_return co_await WriteDatagramOnExecutor(Data, ErrorCode, DatagramSendScope::ProviderOperation);
    }

    auto QuicSession::WriteDatagramOnExecutor(const std::span<const std::byte> Data,
        std::error_code& ErrorCode, const DatagramSendScope Scope)
        -> Net::awaitable<std::size_t>
    {
        const auto Self = shared_from_this();
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        ErrorCode.clear();
        if (Closed_ || !Conn_ || !Datagram_ || Datagram_->Closed || Data.empty())
        {
            if (Data.empty() && !Closed_ && Conn_ && Datagram_ && !Datagram_->Closed)
            {
                co_return 0;
            }
            ErrorCode = ToStdError(Prism::Error::BrokenPipe);
            co_return 0;
        }

        if (Cancellation.cancelled() != Net::cancellation_type::none)
        {
            ErrorCode = ToStdError(Prism::Error::Canceled);
            co_return 0;
        }

        auto State = Datagram_;
        if (const auto Fast = TryWriteDatagramFast(Data, ErrorCode); Fast == FastDatagramWrite::Accepted)
        {
            co_return Data.size();
        }
        else if (Fast == FastDatagramWrite::Failed)
        {
            co_return 0;
        }
        std::optional<DatagramSendRegistration> RegistrationStorage;
        try
        {
            RegistrationStorage.emplace(
                DatagramSendRegistrationInput{std::move(State), Self, Cancellation.slot(), Scope});
        }
        catch (const std::bad_alloc&)
        {
            ErrorCode = std::make_error_code(std::errc::not_enough_memory);
        }
        catch (...)
        {
            Fatal_->Publish(std::current_exception());
            ErrorCode = ToStdError(Prism::Error::IoError);
        }
        if (!RegistrationStorage)
            co_return 0;
        auto& Registration = *RegistrationStorage;
        ErrorCode = co_await WaitForDatagramAdmission(Registration, Cancellation);
        if (ErrorCode)
            co_return 0;
        WritePermitRelease ReceiptPermit{ReceiptPermit_};
        ErrorCode = Registration.Error(Cancellation, Closed_ || !Conn_);
        if (!ErrorCode)
        {
            try
            {
                ErrorCode = co_await QueueDatagram(Data, Registration, Cancellation);
            }
            catch (const boost::system::system_error& Error)
            {
                ErrorCode = Registration.Error(Cancellation, Closed_ || !Conn_);
                if (!ErrorCode)
                    ErrorCode = static_cast<std::error_code>(Error.code());
            }
            catch (const std::system_error& Error)
            {
                ErrorCode = Registration.Error(Cancellation, Closed_ || !Conn_);
                if (!ErrorCode)
                    ErrorCode = Error.code();
            }
            catch (const std::bad_alloc&)
            {
                ErrorCode = std::make_error_code(std::errc::not_enough_memory);
            }
            catch (...)
            {
                Fatal_->Publish(std::current_exception());
                ErrorCode = ToStdError(Prism::Error::IoError);
            }
        }
        if (ErrorCode)
        {
            co_return 0;
        }
        // ngtcp2 已接管该 datagram；发送队列和 UDP completion 由 SendLoop
        // 独立推进。调用者不得等待每个内核发送完成后才能构建下一包。
        co_return Data.size();
    }

    auto QuicSession::CloseDatagram(const std::shared_ptr<DatagramState>& State)
        -> void
    {
        if (State && !State->Closed)
        {
            State->Closed.Store(true, std::memory_order_seq_cst);
            State->Notify.cancel();
            if (State->ProtocolExecutor != State->Executor)
            {
                State->WakeCrossReceivers(CrossDatagramEventKind::Close);
            }
            if (State == Datagram_)
            {
                State->Outbound.cancel();
                ReceiptPermit_.cancel();
                WakeOutboundWriter(true);
            }
            CancelDatagramSends(*State, true);
        }
    }

    auto QuicSession::CancelDatagram(const std::shared_ptr<DatagramState>& State)
        -> void
    {
        if (State && !State->Closed)
        {
            const auto Generation = State->CancelGeneration.fetch_add(1U, std::memory_order_seq_cst) + 1U;
            State->Notify.cancel();
            if (State->ProtocolExecutor != State->Executor)
            {
                State->WakeCrossReceivers(CrossDatagramEventKind::Cancel, Generation);
            }
            if (State == Datagram_)
            {
                State->Outbound.cancel();
                WakeOutboundWriter(true);
            }
            CancelDatagramSends(*State, false);
        }
    }

    auto QuicCore::OnDatagram(const std::span<const std::byte> Data)
        -> void
    {
        if (!Datagram_ || Datagram_->Closed)
        {
            return;
        }
        if (ProtocolExecutor_ != Executor_)
        {
            try
            {
                DatagramWireBuffer Buffer(Data.begin(), Data.end());
                if (!Datagram_->TryQueueCrossDatagram(std::move(Buffer)))
                {
                    throw std::bad_alloc();
                }
                return;
            }
            catch (...)
            {
            }
            auto Dropped = DroppedDatagramsAtomic_.load(std::memory_order_relaxed);
            while (Dropped != (std::numeric_limits<std::uint64_t>::max)() &&
                !DroppedDatagramsAtomic_.compare_exchange_weak(Dropped, Dropped + 1U,
                    std::memory_order_relaxed))
            {
            }
            EmitLifecycle(Prism::Quic::ServerLifecycleStage::DatagramDropped);
            return;
        }
        if (Datagram_->Inbox.Enqueue(Data))
        {
            (void)Datagram_->Notify.try_send(boost::system::error_code{});
        }
        else
        {
            auto Dropped = DroppedDatagramsAtomic_.load(std::memory_order_relaxed);
            while (Dropped != (std::numeric_limits<std::uint64_t>::max)() &&
                !DroppedDatagramsAtomic_.compare_exchange_weak(Dropped, Dropped + 1U,
                    std::memory_order_relaxed))
            {
            }
            EmitLifecycle(Prism::Quic::ServerLifecycleStage::DatagramDropped);
        }
    }

} // namespace Prism::Quic::Detail
