/**
 * @file Providers.cpp
 * @brief 原生 QUIC stream/datagram provider owner。
 * @details 句柄弱持有连接并共享状态。
 * @note 连接等待队列只持有 State，避免反向强持有 provider。
 * @note 关联的独立执行器和 PMR owner 可查到时由句柄持有，不保留整个 Runtime 或 Worker。
 * @note 对外部执行上下文，调用方须负责保活，直到相关 channel 销毁。
 */
#include <Prism/Protocols/Quic/Session/Providers.hpp>
#include <Prism/Protocols/Quic/Session/Reservation.hpp>
#include <Prism/Protocols/Quic/Session/Types.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/channel_error.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/system/system_error.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism::Quic::Detail
{
    NativeStream::NativeStream(std::weak_ptr<QuicSession> OwnerValue, std::shared_ptr<StreamState> StateValue)
        : Context_(
              [&]() -> std::shared_ptr<Prism::Executor::IoContextOwner>
              {
                  if (StateValue)
                  {
                      return Prism::Executor::IoContextOwner::Find(StateValue->Executor);
                  }
                  return nullptr;
              }()),
          Owner_(std::move(OwnerValue)), State_(std::move(StateValue)),
          Activity_(
              [&]() -> std::shared_ptr<StreamAction>
              {
                  if (State_)
                  {
                      return std::make_shared<StreamAction>(State_);
                  }
                  return nullptr;
              }())
    {
        if (State_)
        {
            State_->Activity = Activity_;
        }
    }

    NativeDatagram::NativeDatagram(std::weak_ptr<QuicSession> OwnerValue,
        std::shared_ptr<DatagramState> StateValue, Net::any_io_executor ProtocolExecutor)
        : Context_(
              [&]() -> std::shared_ptr<Prism::Executor::IoContextOwner>
              {
                  if (ProtocolExecutor)
                  {
                      return Prism::Executor::IoContextOwner::Find(ProtocolExecutor);
                  }
                  return nullptr;
              }()),
          Owner_(std::move(OwnerValue)), State_(std::move(StateValue)),
          ProtocolExecutor_(std::move(ProtocolExecutor))
    {
        CrossExecutor_ = State_ && ProtocolExecutor_ != State_->Executor;
    }

    /** @brief 包关闭/取消动作固定 channel、Native 与原 executor context。 */
    struct DatagramProviderActionOwner final
    {
        std::shared_ptr<Prism::Executor::IoContextOwner> Context;
        std::shared_ptr<QuicSession> Connection;
        std::shared_ptr<DatagramState> State;
    };

    /** @brief 原 executor 完成单条 stream 的关闭命令并保留实际 callback receipt。 */
    struct StreamProviderCloseActionOwner final
    {
        StreamAction::CloseOperation Reservation;
        std::shared_ptr<StreamAction> Activity;
        std::shared_ptr<StreamState> State;
        QuicCore::OperationReservation ConnectionReservation;
        std::shared_ptr<QuicSession> Connection;
    };

    inline auto CloseStreamProvider(StreamProviderCloseActionOwner Action)
        -> void
    {
        StreamProvider::ControlResult Result{};
        if (!Action.State)
        {
            Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        else if (!Action.State->NativeTerminal.load(std::memory_order_acquire))
        {
            Action.State->Closed = true;
            Action.State->LocalWriteClosed = true;
            (void)Action.State->Notify.try_send(boost::system::error_code{});
            (void)Action.State->FinAcknowledgedNotify.try_send(boost::system::error_code{});
            if (!Action.Connection)
            {
                Result = std::unexpected(Prism::Fault::FromNative(ToStdError(Prism::Error::BrokenPipe)));
            }
            else
            {
                try
                {
                    Action.Connection->CloseStream(Action.State);
                    if (Action.State->StreamCloseFailure.Failed())
                    {
                        Result = std::unexpected(Action.State->StreamCloseFailure);
                    }
                }
                catch (const std::bad_alloc&)
                {
                    Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
                }
                catch (...)
                {
                    Result = std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
                }
            }
        }
        Action.Activity->CompleteClose(std::move(Result));
    }

    /** @brief 原 executor 关闭本连接的包状态，不关闭公共入口 socket。 */
    inline auto CloseDatagramProvider(std::shared_ptr<QuicSession> Owner,
        std::shared_ptr<DatagramState> State)
        -> void
    {
        if (!State || State->Closed)
            return;
        if (Owner)
            Owner->CloseDatagram(State);
        else
        {
            State->Closed.Store(true, std::memory_order_seq_cst);
            State->Notify.cancel();
            State->WakeCrossReceivers(CrossDatagramEventKind::Close);
        }
    }

    inline auto ReturnZero()
        -> Net::awaitable<std::size_t>
    {
        co_return 0;
    }

    /** @brief 有界登记一个 cross receive waiter，生命周期由 RAII 收回。 */
    class CrossReceiveWaiter final
    {
    public:
        [[nodiscard]] static auto TryAcquire(std::shared_ptr<DatagramState> State)
            -> std::optional<CrossReceiveWaiter>
        {
            auto Waiters = State->CrossWaiters.load(std::memory_order_relaxed);
            while (Waiters < DatagramState::MaxCrossReceiveWaiters)
            {
                if (State->CrossWaiters.compare_exchange_weak(Waiters, Waiters + 1U,
                        std::memory_order_seq_cst, std::memory_order_relaxed))
                {
                    return CrossReceiveWaiter(std::move(State));
                }
            }
            return std::nullopt;
        }

        CrossReceiveWaiter(const CrossReceiveWaiter&) = delete;

        auto operator=(const CrossReceiveWaiter&) -> CrossReceiveWaiter& = delete;

        auto operator=(CrossReceiveWaiter&&) -> CrossReceiveWaiter& = delete;

        CrossReceiveWaiter(CrossReceiveWaiter&& Other) noexcept : State_(std::move(Other.State_))
        {
        }

        ~CrossReceiveWaiter()
        {
            if (State_)
            {
                State_->CrossWaiters.fetch_sub(1U, std::memory_order_seq_cst);
            }
        }

    private:
        explicit CrossReceiveWaiter(std::shared_ptr<DatagramState> State) : State_(std::move(State))
        {
        }

        std::shared_ptr<DatagramState> State_;
    };

    [[nodiscard]] inline auto TryReceiveCrossEvent(const std::shared_ptr<DatagramState>& State,
        CrossDatagramEvent& Event)
        -> bool
    {
        auto Received = false;
        (void)State->CrossNotify.try_receive(
            [&Event, &Received](const boost::system::error_code Error, CrossDatagramEvent Value)
            {
                if (!Error)
                {
                    Event = std::move(Value);
                    Received = true;
                }
            });
        return Received;
    }

    /** @brief 记录跨执行器包事件的处理结果。 */
    struct CrossEventOutcome final
    {
        enum class Kind : std::uint8_t
        {
            Ignore,
            Data,
            Canceled,
            Closed,
            Error
        };

        Kind Type{Kind::Ignore};
        std::size_t Bytes{0U};
        std::error_code Error;
    };

    /** @brief 携带跨执行器接收的借用缓冲、状态和取消代次。 */
    struct CrossEventInput final
    {
        std::span<std::byte> Buffer;
        std::shared_ptr<DatagramState> State;
        std::uint64_t CancelGeneration{0U};
    };

    [[nodiscard]] inline auto HandleCrossEvent(CrossDatagramEvent& Event, const CrossEventInput& Input)
        -> CrossEventOutcome
    {
        const auto CancelGenerationChanged =
            Input.State->CancelGeneration.load(std::memory_order_seq_cst) != Input.CancelGeneration;
        if (Event.Kind == CrossDatagramEventKind::Data)
        {
            if (CancelGenerationChanged)
            {
                auto Requeued = false;
                try
                {
                    Requeued = Input.State->RequeueCrossDatagram(std::move(Event.Payload));
                }
                catch (...)
                {
                }
                if (!Requeued)
                    Input.State->ReleaseCrossDatagram();
                return CrossEventOutcome{CrossEventOutcome::Kind::Canceled, 0U};
            }
            const auto Length = std::min(Input.Buffer.size(), Event.Payload.size());
            if (Length != 0U)
                std::memcpy(Input.Buffer.data(), Event.Payload.data(), Length);
            Input.State->ReleaseCrossDatagram();
            return CrossEventOutcome{CrossEventOutcome::Kind::Data, Length};
        }
        if (CancelGenerationChanged)
        {
            return CrossEventOutcome{CrossEventOutcome::Kind::Canceled, 0U};
        }
        if (Event.Kind == CrossDatagramEventKind::Close)
        {
            return CrossEventOutcome{CrossEventOutcome::Kind::Closed, 0U};
        }
        if (Event.Generation != Input.CancelGeneration)
        {
            return CrossEventOutcome{CrossEventOutcome::Kind::Canceled, 0U};
        }
        return {};
    }

    /** @brief 保存跨执行器等待的事件输入、连接和预约状态。 */
    struct CrossWaitInput final
    {
        CrossEventInput Event;
        std::shared_ptr<QuicSession> Connection;
        bool Reserved{false};
    };

    [[nodiscard]] inline auto WaitForCrossWake(CrossWaitInput Input,
        const Net::cancellation_state& Cancellation)
        -> Net::awaitable<CrossEventOutcome>
    {
        while (true)
        {
            if (Input.Event.State->CancelGeneration.load(std::memory_order_seq_cst) !=
                Input.Event.CancelGeneration)
            {
                co_return CrossEventOutcome{CrossEventOutcome::Kind::Canceled};
            }

            CrossDatagramEvent Immediate;
            if (TryReceiveCrossEvent(Input.Event.State, Immediate))
            {
                auto Outcome = HandleCrossEvent(Immediate, Input.Event);
                if (Outcome.Type == CrossEventOutcome::Kind::Ignore)
                    continue;
                co_return Outcome;
            }
            if (Input.Event.State->Closed.Load(std::memory_order_seq_cst))
            {
                co_return CrossEventOutcome{CrossEventOutcome::Kind::Closed};
            }
            if (Cancellation.cancelled() != Net::cancellation_type::none)
            {
                co_return CrossEventOutcome{CrossEventOutcome::Kind::Canceled};
            }
            if (!Input.Connection || !Input.Reserved)
            {
                co_return CrossEventOutcome{CrossEventOutcome::Kind::Closed};
            }

            auto Waiter = CrossReceiveWaiter::TryAcquire(Input.Event.State);
            if (!Waiter)
            {
                co_return CrossEventOutcome{CrossEventOutcome::Kind::Error, 0U,
                    std::make_error_code(std::errc::resource_unavailable_try_again)};
            }
            if (Input.Event.State->CancelGeneration.load(std::memory_order_seq_cst) !=
                Input.Event.CancelGeneration)
            {
                co_return CrossEventOutcome{CrossEventOutcome::Kind::Canceled};
            }
            if (Input.Event.State->Closed.Load(std::memory_order_seq_cst))
            {
                co_return CrossEventOutcome{CrossEventOutcome::Kind::Closed};
            }
            if (Cancellation.cancelled() != Net::cancellation_type::none)
            {
                co_return CrossEventOutcome{CrossEventOutcome::Kind::Canceled};
            }
            if (!Input.Connection || !Input.Reserved)
            {
                co_return CrossEventOutcome{CrossEventOutcome::Kind::Closed};
            }

            CrossDatagramEvent Value;
            if (TryReceiveCrossEvent(Input.Event.State, Value))
            {
                auto Outcome = HandleCrossEvent(Value, Input.Event);
                if (Outcome.Type == CrossEventOutcome::Kind::Ignore)
                    continue;
                co_return Outcome;
            }

            boost::system::error_code ReceiveError;
            auto WakeEvent = co_await Input.Event.State->CrossNotify.async_receive(
                Net::bind_cancellation_slot(Cancellation.slot(),
                    Net::redirect_error(Net::use_awaitable, ReceiveError)));
            if (ReceiveError)
            {
                if (ReceiveError == Net::experimental::error::channel_cancelled)
                    continue;
                if (Cancellation.cancelled() != Net::cancellation_type::none)
                {
                    co_return CrossEventOutcome{CrossEventOutcome::Kind::Canceled};
                }
                if (Input.Event.State->CancelGeneration.load(std::memory_order_seq_cst) !=
                    Input.Event.CancelGeneration)
                {
                    co_return CrossEventOutcome{CrossEventOutcome::Kind::Canceled};
                }
                if (Input.Event.State->Closed.Load(std::memory_order_seq_cst))
                {
                    co_return CrossEventOutcome{CrossEventOutcome::Kind::Closed};
                }
                co_return CrossEventOutcome{CrossEventOutcome::Kind::Error, 0U,
                    static_cast<std::error_code>(ReceiveError)};
            }
            auto Outcome = HandleCrossEvent(WakeEvent, Input.Event);
            if (Outcome.Type == CrossEventOutcome::Kind::Ignore)
                continue;
            co_return Outcome;
        }
    }

    inline auto FailedShutdown(Prism::Fault::Failure Failure)
        -> Net::awaitable<StreamProvider::ShutdownResult>
    {
        co_return std::unexpected(std::move(Failure));
    }

    /**
     * @brief 在 provider 执行器上等待包操作，并传播调用者取消。
     * @param Executor 驱动操作的执行器。
     * @param Work 按值接收的待执行操作。
     * @param[out] ErrorCode 接收错误，须保持有效至协程完成。
     * @return 等待操作结束并返回字节数；起始时已取消或捕获异常时返回零并设置错误。
     */
    [[nodiscard]] static auto RunDatagramOnExecutor(Net::any_io_executor Executor,
        Net::awaitable<std::size_t> Work, std::error_code& ErrorCode)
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
            co_return co_await Net::co_spawn(Executor, std::move(Work), Net::use_awaitable);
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

    auto NativeStream::Read(const std::span<std::byte> Buffer, std::error_code& ErrorCode)
        -> Net::awaitable<std::size_t>
    {
        ErrorCode.clear();
        if (!State_ || Buffer.empty())
        {
            return ReturnZero();
        }
        const auto Provider = weak_from_this().lock();
        if (!Provider || !Activity_)
        {
            ErrorCode = ToStdError(Prism::Error::BrokenPipe);
            return ReturnZero();
        }
        auto Reservation = Activity_->BeginOperation(Provider);
        if (!Reservation)
        {
            auto BufferedRead = Activity_->BeginTerminalObservation(Provider);
            if (!BufferedRead)
            {
                ErrorCode = Prism::Fault::ToNative(BufferedRead.error());
                return ReturnZero();
            }
            return ReadOwned(std::move(*BufferedRead), Buffer, ErrorCode);
        }
        return ReadOwned(std::move(*Reservation), Buffer, ErrorCode);
    }

    auto NativeStream::ReadOwned(StreamAction::Operation Reservation, const std::span<std::byte> Buffer,
        std::error_code& ErrorCode)
        -> Net::awaitable<std::size_t>
    {
        const auto Provider = std::static_pointer_cast<NativeStream>(Reservation.Carrier());
        if (!Provider || !Provider->State_)
        {
            ErrorCode = ToStdError(Prism::Error::BrokenPipe);
            co_return 0;
        }
        const auto State = Provider->State_;
        const auto Connection = Provider->Owner_.lock();
        std::optional<QuicCore::OperationReservation> NativeReservation;
        if (Connection)
        {
            NativeReservation.emplace(Connection);
        }
        const auto Current = co_await Net::this_coro::executor;
        if (Current != State->Executor)
        {
            co_return co_await Net::co_spawn(State->Executor,
                ReadOwned(std::move(Reservation), Buffer, ErrorCode), Net::use_awaitable);
        }
        while (true)
        {
            if (State->Canceled)
            {
                State->Canceled = false;
                ErrorCode = ToStdError(Prism::Error::Canceled);
                co_return 0;
            }
            if (!State->Received.empty())
            {
                std::size_t Length = 0;
                while (!State->Received.empty() && Length < Buffer.size())
                {
                    auto& Front = State->Received.front();
                    const auto Remaining = Front.size() - State->ReceivedOffset;
                    const auto Count = std::min(Buffer.size() - Length, Remaining);
                    if (Count != 0U)
                    {
                        std::memcpy(Buffer.data() + Length, Front.data() + State->ReceivedOffset, Count);
                    }
                    Length += Count;
                    State->ReceivedOffset += Count;
                    if (State->ReceivedOffset == Front.size())
                    {
                        constexpr std::size_t MaxSpareChunks = 2U;
                        constexpr std::size_t MaxRetainedChunkBytes = 64U * 1024U;
                        if (State->SpareReceived.size() < MaxSpareChunks && Front.capacity() != 0U &&
                            Front.capacity() <= MaxRetainedChunkBytes)
                        {
                            Front.clear();
                            try
                            {
                                State->SpareReceived.push_back(std::move(Front));
                            }
                            catch (...)
                            {
                            }
                        }
                        State->Received.pop_front();
                        State->ReceivedOffset = 0;
                    }
                }
                if (Length != 0 && Connection && NativeReservation && *NativeReservation)
                {
                    if (State->NativeTerminal.load(std::memory_order_acquire))
                    {
                        Connection->OnTerminalStreamReadConsumed(Length);
                    }
                    else
                    {
                        Connection->OnStreamReadConsumed(State->Id, Length);
                    }
                }
                co_return Length;
            }
            if (State->PeerReset)
            {
                std::vector<std::vector<std::byte>>{}.swap(State->SpareReceived);
                ErrorCode = State->PeerReadFailure;
                co_return 0;
            }
            if (State->PeerFin)
            {
                std::vector<std::vector<std::byte>>{}.swap(State->SpareReceived);
                ErrorCode = static_cast<std::error_code>(
                    boost::asio::error::make_error_code(boost::asio::error::eof));
                co_return 0;
            }
            if (State->Closed || !Connection || !NativeReservation || !*NativeReservation)
            {
                std::vector<std::vector<std::byte>>{}.swap(State->SpareReceived);
                ErrorCode = ToStdError(Prism::Error::BrokenPipe);
                co_return 0;
            }
            boost::system::error_code NotifyError;
            co_await State->Notify.async_receive(Net::redirect_error(Net::use_awaitable, NotifyError));
            if (NotifyError && State->Closed)
            {
                if (!State->Received.empty())
                    continue;
                if (State->PeerReset)
                {
                    ErrorCode = State->PeerReadFailure;
                }
                else if (State->PeerFin)
                {
                    ErrorCode = static_cast<std::error_code>(
                        boost::asio::error::make_error_code(boost::asio::error::eof));
                }
                else
                    ErrorCode = ToStdError(Prism::Error::BrokenPipe);
                co_return 0;
            }
        }
    }

    auto NativeStream::Write(const std::span<const std::byte> Buffer, std::error_code& ErrorCode)
        -> Net::awaitable<std::size_t>
    {
        ErrorCode.clear();
        if (!State_ || Buffer.empty())
        {
            return ReturnZero();
        }
        const auto Provider = weak_from_this().lock();
        if (!Provider || !Activity_)
        {
            ErrorCode = ToStdError(Prism::Error::BrokenPipe);
            return ReturnZero();
        }
        auto Reservation = Activity_->BeginOperation(Provider);
        if (!Reservation)
        {
            ErrorCode = Prism::Fault::ToNative(Reservation.error());
            return ReturnZero();
        }
        return WriteOwned(std::move(*Reservation), Buffer, ErrorCode);
    }

    auto NativeStream::WriteOwned(StreamAction::Operation Reservation,
        const std::span<const std::byte> Buffer, std::error_code& ErrorCode)
        -> Net::awaitable<std::size_t>
    {
        const auto Provider = std::static_pointer_cast<NativeStream>(Reservation.Carrier());
        if (!Provider || !Provider->State_)
        {
            ErrorCode = ToStdError(Prism::Error::BrokenPipe);
            co_return 0;
        }
        const auto State = Provider->State_;
        const auto Connection = Provider->Owner_.lock();
        if (!Connection)
        {
            ErrorCode = ToStdError(Prism::Error::BrokenPipe);
            co_return 0;
        }
        QuicCore::OperationReservation NativeReservation{Connection};
        if (!NativeReservation)
        {
            ErrorCode = ToStdError(Prism::Error::BrokenPipe);
            co_return 0;
        }
        const auto Current = co_await Net::this_coro::executor;
        if (Current != State->Executor)
        {
            co_return co_await Net::co_spawn(State->Executor,
                WriteOwned(std::move(Reservation), Buffer, ErrorCode), Net::use_awaitable);
        }
        if (State->PeerStopSending)
        {
            ErrorCode = State->PeerWriteFailure;
            co_return 0;
        }
        if (State->Closed || State->LocalWriteClosed)
        {
            ErrorCode = ToStdError(Prism::Error::BrokenPipe);
            co_return 0;
        }
        auto Prepared = State->AcquireSentData(Buffer);
        const auto Result = co_await Connection->WriteStreamOnExecutor(State, std::move(Prepared));
        ErrorCode = Result.Error;
        co_return Result.Bytes;
    }

    auto NativeStream::Close()
        -> StreamProvider::ControlResult
    {
        const auto Provider = weak_from_this().lock();
        if (!Provider || !State_ || !Activity_)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        if (Activity_->CloseAccepted())
        {
            Activity_->Seal();
            return {};
        }
        if (State_->NativeTerminal.load(std::memory_order_acquire))
        {
            Activity_->MarkNativeTerminal(State_->StreamCloseFailure);
            Activity_->Seal();
            return {};
        }
        const auto Connection = Owner_.lock();
        if (!Connection)
        {
            if (Activity_->CloseAccepted() || State_->NativeTerminal.load(std::memory_order_acquire))
            {
                Activity_->Seal();
                return {};
            }
            return std::unexpected(Prism::Fault::FromNative(ToStdError(Prism::Error::BrokenPipe)));
        }
        auto Reservation = Activity_->BeginClose(Provider);
        if (!Reservation)
        {
            if (Activity_->CloseAccepted() || State_->NativeTerminal.load(std::memory_order_acquire))
            {
                Activity_->Seal();
                return {};
            }
            return std::unexpected(Reservation.error());
        }
        if (!*Reservation)
        {
            Activity_->Seal();
            return {};
        }
        QuicCore::OperationReservation ConnectionReservation{Connection};
        if (!ConnectionReservation)
        {
            Activity_->RollbackClose();
            if (Activity_->CloseAccepted() || State_->NativeTerminal.load(std::memory_order_acquire))
            {
                Activity_->Seal();
                return {};
            }
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        StreamProviderCloseActionOwner Action{std::move(*Reservation), Activity_, State_,
            std::move(ConnectionReservation), Connection};
        try
        {
            Net::dispatch(State_->Executor,
                [Action = std::move(Action)]() mutable { CloseStreamProvider(std::move(Action)); });
        }
        catch (const std::bad_alloc&)
        {
            Activity_->RollbackClose();
            if (Activity_->CloseAccepted() || State_->NativeTerminal.load(std::memory_order_acquire))
            {
                Activity_->Seal();
                return {};
            }
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        }
        catch (...)
        {
            Activity_->RollbackClose();
            if (Activity_->CloseAccepted() || State_->NativeTerminal.load(std::memory_order_acquire))
            {
                Activity_->Seal();
                return {};
            }
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        Activity_->CommitClose();
        return {};
    }

    auto NativeStream::ShutdownWrite()
        -> Net::awaitable<StreamProvider::ShutdownResult>
    {
        const auto Provider = weak_from_this().lock();
        if (!Provider || !Activity_)
        {
            return FailedShutdown(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        auto Reservation = Activity_->BeginOperation(Provider);
        if (!Reservation)
        {
            return FailedShutdown(Reservation.error());
        }
        return ShutdownOwned(Provider, std::move(*Reservation));
    }

    auto NativeStream::ShutdownOwned(std::shared_ptr<NativeStream> Owner, StreamAction::Operation Reservation)
        -> Net::awaitable<StreamProvider::ShutdownResult>
    {
        (void)Reservation;
        if (!Owner || !Owner->State_)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        const auto State = Owner->State_;
        const auto Connection = Owner->Owner_.lock();
        std::optional<QuicCore::OperationReservation> NativeReservation;
        if (Connection)
        {
            NativeReservation.emplace(Connection);
        }
        const auto Current = co_await Net::this_coro::executor;
        if (Current != State->Executor)
        {
            co_return co_await Net::co_spawn(State->Executor,
                ShutdownOwned(std::move(Owner), std::move(Reservation)), Net::use_awaitable);
        }
        if (State->FinSenderDrained)
        {
            co_return StreamProvider::ShutdownResult{};
        }
        if (!Connection)
        {
            if (State->LocalWriteFailure.Failed())
            {
                co_return std::unexpected(State->LocalWriteFailure);
            }
            co_return std::unexpected(Prism::Fault::FromNative(ToStdError(Prism::Error::BrokenPipe)));
        }
        if (!NativeReservation || !*NativeReservation)
        {
            co_return std::unexpected(Prism::Fault::FromNative(ToStdError(Prism::Error::BrokenPipe)));
        }
        const auto Result = co_await Connection->ShutdownStreamWrite(State);
        co_return Result;
    }

    auto NativeDatagram::Receive(const std::span<std::byte> Buffer, std::error_code& ErrorCode)
        -> Net::awaitable<std::size_t>
    {
        ErrorCode.clear();
        if (!State_ || Buffer.empty())
        {
            return ReturnZero();
        }
        auto Provider = weak_from_this().lock();
        if (!Provider)
        {
            ErrorCode = ToStdError(Prism::Error::BrokenPipe);
            return ReturnZero();
        }
        return ReceiveOwned(std::move(Provider), Buffer, ErrorCode);
    }

    auto NativeDatagram::ReceiveOwned(std::shared_ptr<NativeDatagram> Provider,
        const std::span<std::byte> Buffer, std::error_code& ErrorCode)
        -> Net::awaitable<std::size_t>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Current = co_await Net::this_coro::executor;
        if (Current != Provider->ProtocolExecutor_)
        {
            co_return co_await RunDatagramOnExecutor(Provider->ProtocolExecutor_,
                ReceiveOwned(std::move(Provider), Buffer, ErrorCode), ErrorCode);
        }
        if (Provider->CrossExecutor_)
        {
            co_return co_await ReceiveCrossOwned(std::move(Provider), Buffer, ErrorCode);
        }
        co_return co_await ReceiveLocalOwned(std::move(Provider), Buffer, ErrorCode);
    }

    auto NativeDatagram::ReceiveCrossOwned(std::shared_ptr<NativeDatagram> Provider,
        const std::span<std::byte> Buffer, std::error_code& ErrorCode)
        -> Net::awaitable<std::size_t>
    {
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        const auto State = Provider->State_;
        const auto Connection = Provider->Owner_.lock();
        std::optional<QuicCore::OperationReservation> Reservation;
        if (Connection)
        {
            Reservation.emplace(Connection);
        }
        const auto CancelGeneration = State->CancelGeneration.load(std::memory_order_seq_cst);
        const auto EventInput = CrossEventInput{Buffer, State, CancelGeneration};
        while (true)
        {
            if (State->CancelGeneration.load(std::memory_order_seq_cst) != CancelGeneration)
            {
                ErrorCode = ToStdError(Prism::Error::Canceled);
                co_return 0;
            }

            CrossDatagramEvent Immediate;
            std::optional<CrossEventOutcome> Outcome;
            if (TryReceiveCrossEvent(State, Immediate))
            {
                Outcome.emplace(HandleCrossEvent(Immediate, EventInput));
            }
            else
            {
                Outcome.emplace(co_await WaitForCrossWake(
                    CrossWaitInput{EventInput, Connection, Reservation && *Reservation}, Cancellation));
            }

            if (Outcome->Type == CrossEventOutcome::Kind::Data)
            {
                co_return Outcome->Bytes;
            }
            if (Outcome->Type == CrossEventOutcome::Kind::Canceled)
            {
                ErrorCode = ToStdError(Prism::Error::Canceled);
                co_return 0;
            }
            if (Outcome->Type == CrossEventOutcome::Kind::Closed)
            {
                ErrorCode = ToStdError(Prism::Error::BrokenPipe);
                co_return 0;
            }
            if (Outcome->Type == CrossEventOutcome::Kind::Error)
            {
                ErrorCode = Outcome->Error;
                co_return 0;
            }
        }
    }

    auto NativeDatagram::ReceiveLocalOwned(std::shared_ptr<NativeDatagram> Provider,
        const std::span<std::byte> Buffer, std::error_code& ErrorCode)
        -> Net::awaitable<std::size_t>
    {
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        const auto State = Provider->State_;
        const auto Connection = Provider->Owner_.lock();
        std::optional<QuicCore::OperationReservation> Reservation;
        if (Connection)
        {
            Reservation.emplace(Connection);
        }
        const auto CancelGeneration = State->CancelGeneration.load(std::memory_order_acquire);
        while (true)
        {
            if (State->CancelGeneration.load(std::memory_order_acquire) != CancelGeneration)
            {
                ErrorCode = ToStdError(Prism::Error::Canceled);
                co_return 0;
            }
            if (auto Value = State->Inbox.Dequeue())
            {
                const auto Length = std::min(Buffer.size(), Value->size());
                if (Length != 0U)
                    std::memcpy(Buffer.data(), Value->data(), Length);
                State->Inbox.Recycle(std::move(*Value));
                co_return Length;
            }
            if (State->Closed)
            {
                ErrorCode = ToStdError(Prism::Error::BrokenPipe);
                co_return 0;
            }
            if (!Connection || !Reservation || !*Reservation)
            {
                ErrorCode = ToStdError(Prism::Error::BrokenPipe);
                co_return 0;
            }
            boost::system::error_code NotifyError;
            co_await State->Notify.async_receive(Net::bind_cancellation_slot(Cancellation.slot(),
                Net::redirect_error(Net::use_awaitable, NotifyError)));
            if (NotifyError && Cancellation.cancelled() != Net::cancellation_type::none)
            {
                ErrorCode = ToStdError(Prism::Error::Canceled);
                co_return 0;
            }
            if (NotifyError && !State->Closed &&
                State->CancelGeneration.load(std::memory_order_acquire) == CancelGeneration)
            {
                ErrorCode = ToStdError(NotifyError);
                co_return 0;
            }
        }
    }

    auto NativeDatagram::Send(const std::span<const std::byte> Buffer, std::error_code& ErrorCode)
        -> Net::awaitable<std::size_t>
    {
        ErrorCode.clear();
        if (!State_)
        {
            ErrorCode = ToStdError(Prism::Error::BrokenPipe);
            return ReturnZero();
        }
        auto Provider = weak_from_this().lock();
        if (!Provider)
        {
            ErrorCode = ToStdError(Prism::Error::BrokenPipe);
            return ReturnZero();
        }
        return SendOwned(std::move(Provider), Buffer, ErrorCode);
    }

    auto NativeDatagram::SendOwned(std::shared_ptr<NativeDatagram> Provider,
        const std::span<const std::byte> Buffer, std::error_code& ErrorCode)
        -> Net::awaitable<std::size_t>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        const auto State = Provider->State_;
        const auto Connection = Provider->Owner_.lock();
        if (!Connection)
        {
            ErrorCode = ToStdError(Prism::Error::BrokenPipe);
            co_return 0;
        }
        if (Provider->CrossExecutor_)
        {
            if (State->Closed)
            {
                ErrorCode = ToStdError(Prism::Error::BrokenPipe);
                co_return 0;
            }
            DatagramWireBuffer Packet(Buffer.begin(), Buffer.end());
            if (State->Outbound.try_send(boost::system::error_code{}, std::move(Packet)))
            {
                co_return Buffer.size();
            }
            boost::system::error_code QueueError;
            co_await State->Outbound.async_send(boost::system::error_code{},
                DatagramWireBuffer(Buffer.begin(), Buffer.end()),
                Net::bind_cancellation_slot(Cancellation.slot(),
                    Net::redirect_error(Net::use_awaitable, QueueError)));
            if (QueueError)
            {
                if (Cancellation.cancelled() != Net::cancellation_type::none)
                {
                    ErrorCode = ToStdError(Prism::Error::Canceled);
                }
                else
                {
                    ErrorCode = static_cast<std::error_code>(QueueError);
                }
                co_return 0;
            }
            co_return Buffer.size();
        }
        const auto Current = co_await Net::this_coro::executor;
        if (Current != Provider->ProtocolExecutor_)
        {
            co_return co_await RunDatagramOnExecutor(Provider->ProtocolExecutor_,
                SendOwned(std::move(Provider), Buffer, ErrorCode), ErrorCode);
        }
        if (State->Closed)
        {
            ErrorCode = ToStdError(Prism::Error::BrokenPipe);
            co_return 0;
        }
        const auto Sent = co_await Connection->WriteDatagram(Buffer, ErrorCode);
        co_return Sent;
    }

    auto NativeDatagram::Close()
        -> void
    {
        auto Connection = Owner_.lock();
        if (!State_ || !Connection)
        {
            return;
        }
        DatagramProviderActionOwner Action{Context_, std::move(Connection), State_};
        QuicCore::OperationReservation Activity{Action.Connection};
        if (!Activity)
        {
            return;
        }
        const auto Executor = Action.State->Executor;
        Net::dispatch(Executor,
            [Action = std::move(Action), Activity = std::move(Activity)]() mutable
            {
                (void)Activity;
                CloseDatagramProvider(std::move(Action.Connection), std::move(Action.State));
            });
    }

    auto NativeDatagram::Cancel()
        -> void
    {
        auto Connection = Owner_.lock();
        if (!State_ || !Connection)
        {
            return;
        }
        DatagramProviderActionOwner Action{Context_, std::move(Connection), State_};
        QuicCore::OperationReservation Activity{Action.Connection};
        if (!Activity)
        {
            return;
        }
        const auto Executor = Action.State->Executor;
        Net::dispatch(Executor,
            [Action = std::move(Action), Activity = std::move(Activity)]() mutable
            {
                (void)Activity;
                Action.Connection->CancelDatagram(Action.State);
            });
    }

} // namespace Prism::Quic::Detail
