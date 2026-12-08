/** @file Dialer.cpp @brief TCP 拨号与阶段观察的非模板实现。 */
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Network/Dialer/Dialer.hpp>
#include <Prism/Network/Dialer/Egress.hpp>
#include <Prism/Network/Dialer/Worker.hpp>
#include <Prism/Network/SocketTransfer.hpp>
#include <Prism/Network/Transport/Reliable.hpp>

#include <boost/asio/associated_cancellation_slot.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/errc.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <new>
#include <system_error>
#include <type_traits>
#include <utility>
#include <variant>

#ifdef _WIN32
#include <mstcpip.h>
#endif

namespace Prism::Network::Dialer
{
    namespace
    {
        /** @brief 持有拨号结束处理器并防止重复交付。 */
        template <class Handler>
        struct FinalWaiter final
        {
            explicit FinalWaiter(Handler&& Value) noexcept : Completion(std::move(Value))
            {
                static_assert(std::is_nothrow_move_constructible_v<Handler>);
            }

            auto Deliver(boost::system::error_code Error)
                -> void
            {
                if (Delivered.exchange(true, std::memory_order_acq_rel))
                    return;
                std::move(Completion)(Error);
            }

            Handler Completion;
            std::atomic<bool> Delivered{false};
        };

        [[nodiscard]] auto ExceptionFailure(std::exception_ptr Exception) noexcept
            -> Prism::Fault::Failure
        {
            try
            {
                if (Exception)
                    std::rethrow_exception(Exception);
            }
            catch (const std::bad_alloc&)
            {
                return {Prism::Fault::Code::ResourceUnavailable};
            }
            catch (const boost::system::system_error& Error)
            {
                return Prism::Fault::FromNative(static_cast<std::error_code>(Error.code()));
            }
            catch (const std::system_error& Error)
            {
                return Prism::Fault::FromNative(Error.code());
            }
            catch (...)
            {
                return {Prism::Fault::Code::IoError};
            }
            return {Prism::Fault::Code::IoError};
        }

        auto ConfigureLoopbackSocket(Tcp::socket& Socket) noexcept
            -> void
        {
#ifdef _WIN32
            static const bool DisableFastPath = std::getenv("PRISM_DISABLE_LOOPBACK_FAST_PATH") != nullptr;
            if (!DisableFastPath)
            {
                BOOL Enabled = TRUE;
                DWORD Returned = 0;
                (void)::WSAIoctl(static_cast<SOCKET>(Socket.native_handle()), SIO_LOOPBACK_FAST_PATH,
                    &Enabled, sizeof(Enabled), nullptr, 0, &Returned, nullptr, nullptr);
            }
            TCP_INITIAL_RTO_PARAMETERS Rto{};
            Rto.Rtt = 1U;
            Rto.MaxSynRetransmissions = 2U;
            DWORD Returned = 0;
            (void)::WSAIoctl(static_cast<SOCKET>(Socket.native_handle()), SIO_TCP_INITIAL_RTO, &Rto,
                sizeof(Rto), nullptr, 0, &Returned, nullptr, nullptr);
#else
            (void)Socket;
#endif
        }

        [[nodiscard]] auto IsRetryableLoopbackConnect(const boost::system::error_code& Error) noexcept
            -> bool
        {
            return Error == Net::error::timed_out || Error == Net::error::connection_aborted ||
                Error == Net::error::connection_reset || Error == Net::error::network_reset;
        }

    } // namespace

    Dialer::Attempt::Attempt(Net::any_io_executor Executor) : Socket(std::move(Executor))
    {
    }

    Dialer::Race::Race(Net::any_io_executor Value, Net::any_io_executor Serial)
        : Executor(std::move(Value)), RaceExecutor(std::move(Serial)), Finished(RaceExecutor)
    {
        Finished.expires_at(Net::steady_timer::time_point::max());
    }

    StageObservation::StageObservation(const ObservationOwner& Owner,
        const Prism::Foundation::NetworkLatencyStage Stage)
        : Sink_(Owner.Sink.lock()), Worker_(Owner.Worker), Stage_(Stage)
    {
        if (Sink_)
            Started_ = std::chrono::steady_clock::now();
    }

    StageObservation::~StageObservation()
    {
        Complete(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
    }

    auto StageObservation::Complete(Prism::Fault::Failure Failure) noexcept
        -> void
    {
        if (!Sink_)
            return;
        auto Sink = std::move(Sink_);
        const auto Elapsed =
            std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - Started_)
                .count();
        Prism::Foundation::TrafficEvent Event;
        Event.Worker = Worker_;
        Event.Kind = Prism::Foundation::TrafficEventKind::NetworkLatency;
        if (Elapsed > 0)
        {
            Event.DurationMicroseconds = static_cast<std::uint64_t>(Elapsed);
        }
        else
        {
            Event.DurationMicroseconds = 0U;
        }
        Event.Failure = Failure;
        Event.NetworkStage = Stage_;
        Sink->Report(Event);
    }

    auto Dialer::ResolveCandidates(const DialOptions& Options, const Prism::Network::Target& Target)
        -> Net::awaitable<std::expected<std::vector<Tcp::endpoint>, Prism::Fault::Failure>>
    {
        std::vector<Tcp::endpoint> Candidates;
        if (const auto Literal = Prism::Network::IpAddress(Target.Host))
        {
            if (Literal->is_v6() && !Options.EnableIpv6)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported, {}});
            }
            Candidates.emplace_back(*Literal, Target.Port);
            co_return Candidates;
        }
        const auto* Domain = std::get_if<Prism::Network::DomainName>(&Target.Host.Get());
        if (Domain == nullptr || !Options.Resolver)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::DnsFailed, {}});
        }
        StageObservation Observation(Options.Observation,
            Prism::Foundation::NetworkLatencyStage::DnsResolution);
        const auto Addresses = co_await Options.Resolver->AsyncResolve(Domain->View());
        if (Addresses)
        {
            Observation.Complete(Prism::Fault::Failure{});
        }
        else
        {
            Observation.Complete(Addresses.error());
        }
        if (!Addresses)
        {
            co_return std::unexpected(Addresses.error());
        }
        for (const auto& Address : *Addresses)
        {
            if (Address.is_v6() && !Options.EnableIpv6)
            {
                continue;
            }
            Candidates.emplace_back(Address, Target.Port);
        }
        if (Candidates.empty())
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::DnsFailed, {}});
        }
        co_return Candidates;
    }

    auto Dialer::RunAttempt(std::shared_ptr<Race> State, const std::size_t Index)
        -> Net::awaitable<boost::system::error_code>
    {
        auto& Value = *State->Attempts[Index];
        StageObservation Observation(State->Observation, Prism::Foundation::NetworkLatencyStage::TcpConnect);
        boost::system::error_code ConnectError;
        const bool IsLoopback = State->Candidates[Index].address().is_loopback();
        constexpr std::size_t MaxLoopbackAttempts = 3U;
        std::size_t AttemptCount{1U};
        if (IsLoopback)
        {
            if (!State->Connect)
            {
                AttemptCount = MaxLoopbackAttempts;
            }
        }
        for (std::size_t AttemptIndex = 0; AttemptIndex < AttemptCount; ++AttemptIndex)
        {
            if (Value.CancelRequested)
            {
                ConnectError = Net::error::operation_aborted;
                break;
            }
            if (Value.Socket.is_open())
            {
                boost::system::error_code CloseError;
                Value.Socket.close(CloseError);
            }
            Value.Socket.open(State->Candidates[Index].protocol(), ConnectError);
            if (!ConnectError)
                Value.Socket.set_option(Tcp::no_delay(true), ConnectError);
            if (ConnectError)
                break;
            if (IsLoopback)
                ConfigureLoopbackSocket(Value.Socket);
            if (State->Connect)
            {
                ConnectError =
                    co_await State->Connect({Value.Socket, State->Candidates[Index]}, Value.Signal.slot());
            }
            else
            {
                co_await Value.Socket.async_connect(State->Candidates[Index],
                    Net::bind_cancellation_slot(Value.Signal.slot(),
                        Net::redirect_error(Net::use_awaitable, ConnectError)));
            }
            if (!ConnectError)
                break;
            if (AttemptIndex + 1U == AttemptCount || !IsRetryableLoopbackConnect(ConnectError))
                break;
        }
        if (ConnectError)
        {
            Observation.Complete(Prism::Fault::Failure{Prism::Fault::ToCode(ConnectError), ConnectError});
        }
        else
        {
            Observation.Complete(Prism::Fault::Failure{});
        }
        co_return ConnectError;
    }

    auto Dialer::WatchDeadline(std::shared_ptr<Race> State, const std::chrono::milliseconds Timeout)
        -> Net::awaitable<boost::system::error_code>
    {
        if (State->WatchCanceled)
            co_return Net::error::operation_aborted;
        Net::steady_timer Timer(co_await Net::this_coro::executor);
        Timer.expires_after(Timeout);
        boost::system::error_code WaitError;
        co_await Timer.async_wait(Net::redirect_error(Net::use_awaitable, WaitError));
        co_return WaitError;
    }

    auto Dialer::CloseAttempts(const Race& State, const std::optional<std::size_t> Keep)
        -> void
    {
        for (std::size_t Index = 0; Index < State.Attempts.size(); ++Index)
        {
            if (Keep && Index == *Keep)
            {
                continue;
            }
            boost::system::error_code CloseError;
            State.Attempts[Index]->Socket.close(CloseError);
        }
    }

    auto Dialer::CancelAttempt(Attempt& Value) noexcept
        -> void
    {
        Value.CancelRequested = true;
        try
        {
            Value.Signal.emit(Net::cancellation_type::all);
        }
        catch (...)
        {
            Value.CancelFailed = true;
            boost::system::error_code Error;
            Value.Socket.close(Error);
        }
    }

    auto Dialer::CancelWatch(Race& State) noexcept
        -> void
    {
        State.WatchCanceled = true;
        try
        {
            State.Watch->emit(Net::cancellation_type::all);
        }
        catch (...)
        {
            State.WatchCancelFailed = true;
        }
    }

    auto Dialer::StopRace(Race& State)
        -> void
    {
        State.Stopping = true;
        if (State.WatchStarted)
            CancelWatch(State);
        for (std::size_t Index = 0; Index < State.Started; ++Index)
            CancelAttempt(*State.Attempts[Index]);
        CloseAttempts(State, std::nullopt);
    }

    auto Dialer::TryFinish(Race& State) noexcept
        -> void
    {
        if (State.Starting || State.FinishRequested || State.Retired != State.Started || !State.WatchRetired)
            return;
        if (State.CancellationRequested.load(std::memory_order_acquire) &&
            !State.Outcome.StartFailure.Failed())
            State.Outcome.Aborted = true;
        for (const auto& Value : State.Attempts)
            if (Value->CancelFailed && !State.Outcome.StartFailure.Failed() && !State.Outcome.Aborted &&
                !State.Outcome.Expired)
                State.Outcome.StartFailure = {Prism::Fault::Code::IoError};
        if (State.WatchCancelFailed && !State.Outcome.StartFailure.Failed() && !State.Outcome.Aborted &&
            !State.Outcome.Expired)
            State.Outcome.StartFailure = {Prism::Fault::Code::IoError};
        const bool Failed =
            State.Outcome.Aborted || State.Outcome.Expired || State.Outcome.StartFailure.Failed();
        if (Failed)
        {
            CloseAttempts(State, std::nullopt);
        }
        else
        {
            CloseAttempts(State, State.Outcome.Winner);
        }
        State.FinishRequested = true;
        try
        {
            (void)State.Finished.cancel();
        }
        catch (...)
        {
            if (!State.Outcome.StartFailure.Failed() && !State.Outcome.Aborted && !State.Outcome.Expired)
                State.Outcome.StartFailure = ExceptionFailure(std::current_exception());
            try
            {
                (void)State.Finished.expires_at(Net::steady_timer::clock_type::now());
            }
            catch (...)
            {
                State.FinishRequested = false;
            }
        }
    }

    auto Dialer::RequestCancel(std::shared_ptr<Race> State)
        -> void
    {
        if (!State->Outcome.StartFailure.Failed())
            State->Outcome.Aborted = true;
        if (!State->Stopping)
            StopRace(*State);
        TryFinish(*State);
    }

    auto Dialer::CompleteAttempt(std::shared_ptr<Race> State, const std::size_t Index,
        AttemptCompletion Completion)
        -> void
    {
        if (State->CancellationRequested.load(std::memory_order_acquire) && !State->Stopping)
            RequestCancel(State);
        auto& Error = Completion.Error;
        if (Completion.Exception)
        {
            try
            {
                std::rethrow_exception(Completion.Exception);
            }
            catch (const boost::system::system_error& Failure)
            {
                Error = Failure.code();
            }
            catch (const std::system_error& Failure)
            {
                Error = boost::system::error_code(Failure.code());
            }
            catch (...)
            {
                Error = boost::system::errc::make_error_code(boost::system::errc::io_error);
            }
        }
        if (Error)
        {
            if (!State->WatchFailed)
                State->Outcome.LastError = Error;
        }
        else if (!State->Outcome.Winner && !State->Outcome.Expired && !State->Stopping && !State->WatchFailed)
        {
            State->Outcome.Winner = Index;
            if (State->WatchStarted)
                CancelWatch(*State);
            for (std::size_t Other = 0; Other < State->Started; ++Other)
                if (Other != Index)
                    CancelAttempt(*State->Attempts[Other]);
        }
        ++State->Retired;
        if (!State->Starting && State->Retired == State->Started && State->WatchStarted)
            CancelWatch(*State);
        TryFinish(*State);
    }

    auto Dialer::CompleteWatch(std::shared_ptr<Race> State, std::exception_ptr Exception,
        boost::system::error_code Error)
        -> void
    {
        State->WatchRetired = true;
        if (State->CancellationRequested.load(std::memory_order_acquire) && !State->Stopping)
            RequestCancel(State);
        if (Exception)
        {
            try
            {
                std::rethrow_exception(Exception);
            }
            catch (const boost::system::system_error& Failure)
            {
                Error = Failure.code();
            }
            catch (const std::system_error& Failure)
            {
                Error = boost::system::error_code(Failure.code());
            }
            catch (...)
            {
                Error = boost::system::errc::make_error_code(boost::system::errc::io_error);
            }
        }
        if (!Error && !State->Outcome.Winner && !State->Stopping)
        {
            State->Outcome.Expired = true;
            StopRace(*State);
        }
        else if (Error && Error != Net::error::operation_aborted && !State->Outcome.Winner &&
            !State->Stopping)
        {
            State->WatchFailed = true;
            State->Outcome.LastError = Error;
            StopRace(*State);
        }
        TryFinish(*State);
    }

    auto Dialer::StartRace(std::shared_ptr<Race> State, const std::chrono::milliseconds Timeout)
        -> void
    {
        if (State->Stopping || State->CancellationRequested.load(std::memory_order_acquire))
        {
            if (!State->Stopping)
                RequestCancel(State);
            State->Starting = false;
            TryFinish(*State);
            return;
        }
        try
        {
            State->Watch = std::make_shared<Net::cancellation_signal>();
            State->Attempts.reserve(State->Candidates.size());
            for (std::size_t Index = 0; Index < State->Candidates.size(); ++Index)
                State->Attempts.push_back(std::make_shared<Attempt>(State->Executor));
            for (std::size_t Index = 0; Index < State->Candidates.size(); ++Index)
            {
                if (State->CancellationRequested.load(std::memory_order_acquire))
                {
                    RequestCancel(State);
                    break;
                }
                Net::co_spawn(State->RaceExecutor, RunAttempt(State, Index),
                    [State, Index](std::exception_ptr Exception, boost::system::error_code Error)
                    { CompleteAttempt(State, Index, {std::move(Exception), Error}); });
                ++State->Started;
                if (State->Stopping)
                {
                    CancelAttempt(*State->Attempts[Index]);
                    break;
                }
                if (State->CancellationRequested.load(std::memory_order_acquire))
                {
                    RequestCancel(State);
                    break;
                }
            }
            if (!State->Stopping)
            {
                Net::co_spawn(State->RaceExecutor, WatchDeadline(State, Timeout),
                    Net::bind_cancellation_slot(State->Watch->slot(),
                        [State](std::exception_ptr Exception, boost::system::error_code Error)
                        { CompleteWatch(State, std::move(Exception), Error); }));
                State->WatchStarted = true;
                State->WatchRetired = false;
            }
        }
        catch (...)
        {
            State->Outcome.StartFailure = ExceptionFailure(std::current_exception());
            StopRace(*State);
        }
        State->Starting = false;
        if (State->CancellationRequested.load(std::memory_order_acquire) && !State->Stopping)
            RequestCancel(State);
        if (State->Retired == State->Started && State->WatchStarted)
            CancelWatch(*State);
        TryFinish(*State);
    }

    auto Dialer::RecordWaitCompletion(Race& State, const boost::system::error_code Error)
        -> void
    {
        if (State.CancellationRequested.load(std::memory_order_acquire) &&
            !State.Outcome.StartFailure.Failed())
        {
            State.Outcome.Aborted = true;
            CloseAttempts(State, std::nullopt);
        }
        if (Error != Net::error::operation_aborted && !State.Outcome.StartFailure.Failed() &&
            !State.Outcome.Aborted && !State.Outcome.Expired)
            State.Outcome.StartFailure = {Prism::Fault::Code::IoError};
    }

    auto Dialer::OnCallerCancellation(const std::weak_ptr<Race>& State, const Net::cancellation_type_t Type)
        -> void
    {
        if (Type == Net::cancellation_type::none)
            return;
        if (auto Owner = State.lock())
        {
            Owner->CancellationRequested.store(true, std::memory_order_release);
            try
            {
                Net::dispatch(Owner->RaceExecutor, [Owner] { RequestCancel(Owner); });
            }
            catch (...)
            { /* 保留取消标记，由下一次竞速回调复查。 */
            }
        }
    }

    template <class Handler>
    auto Dialer::InitiateRaceWait(std::shared_ptr<Race> State, const std::chrono::milliseconds Timeout,
        Handler Completion)
        -> void
    {
        using HandlerType = std::decay_t<Handler>;
        std::shared_ptr<FinalWaiter<HandlerType>> Waiter;
        try
        {
            Waiter = std::make_shared<FinalWaiter<HandlerType>>(std::move(Completion));
        }
        catch (...)
        {
            State->Outcome.StartFailure = ExceptionFailure(std::current_exception());
            std::move(Completion)(boost::system::error_code{});
            return;
        }
        try
        {
            State->Finished.async_wait(
                [State, Waiter](boost::system::error_code Error)
                {
                    RecordWaitCompletion(*State, Error);
                    Waiter->Deliver({});
                });
        }
        catch (...)
        {
            State->Outcome.StartFailure = ExceptionFailure(std::current_exception());
            Waiter->Deliver({});
            return;
        }
        try
        {
            State->CallerSlot = Net::get_associated_cancellation_slot(Waiter->Completion);
            if (State->CallerSlot.is_connected())
                State->CallerSlot.assign([Weak = std::weak_ptr<Race>(State)](Net::cancellation_type_t Type)
                    { OnCallerCancellation(Weak, Type); });
        }
        catch (...)
        {
            State->Outcome.StartFailure = ExceptionFailure(std::current_exception());
            State->Starting = false;
            TryFinish(*State);
            return;
        }
        if (!!State->InitialCancellation.cancelled())
        {
            State->CancellationRequested.store(true, std::memory_order_release);
            RequestCancel(State);
        }
        State->InitialCancellation = Net::cancellation_state{};
        StartRace(State, Timeout);
    }

    template <class Token>
    auto Dialer::StartAndWait(std::shared_ptr<Race> State, const std::chrono::milliseconds Timeout,
        Token&& Completion)
    {
        return Net::async_initiate<Token, void(boost::system::error_code)>(
            [State = std::move(State), Timeout](auto Handler) mutable
            { InitiateRaceWait(std::move(State), Timeout, std::move(Handler)); }, Completion);
    }

    auto Dialer::RunRace(std::shared_ptr<Race> State, const std::chrono::milliseconds Timeout)
        -> Net::awaitable<RaceOutcome>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        State->InitialCancellation = co_await Net::this_coro::cancellation_state;
        if (!!State->InitialCancellation.cancelled())
        {
            State->Outcome.Aborted = true;
            co_return State->Outcome;
        }
        boost::system::error_code Error;
        co_await StartAndWait(State, Timeout, Net::redirect_error(Net::deferred, Error));
        if (Error && !State->Outcome.StartFailure.Failed())
            State->Outcome.StartFailure = Prism::Fault::FromNative(static_cast<std::error_code>(Error));
        co_return State->Outcome;
    }

    auto Dialer::Connect(Prism::Network::Target Target)
        -> Net::awaitable<std::expected<Tcp::socket, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::throw_if_cancelled(false);
        if (!!(co_await Net::this_coro::cancellation_state).cancelled())
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        if (Target.Host.Empty() || Target.Port == 0)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument, {}});
        }

        std::optional<Tcp::endpoint> LiteralEndpoint;
        if (const auto Literal = Prism::Network::IpAddress(Target.Host))
        {
            if (Literal->is_v6() && !Options_.EnableIpv6)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::NotSupported, {}});
            }
            LiteralEndpoint.emplace(*Literal, Target.Port);
        }

        std::expected<std::vector<Tcp::endpoint>, Prism::Fault::Failure> Candidates;
        if (!LiteralEndpoint)
        {
            try
            {
                Candidates = co_await ResolveCandidates(Options_, Target);
            }
            catch (...)
            {
                Candidates = std::unexpected(ExceptionFailure(std::current_exception()));
            }
            if (!!(co_await Net::this_coro::cancellation_state).cancelled())
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            if (!Candidates)
            {
                co_return std::unexpected(Candidates.error());
            }
        }
        const auto CallerExecutor = co_await Net::this_coro::executor;
        if ((LiteralEndpoint || Candidates->size() == 1U) && !Options_.Connect &&
            Prism::Executor::IsStrand(CallerExecutor))
        {
            struct DirectAttempt final
            {
                explicit DirectAttempt(const Net::any_io_executor& Value) : Socket(Value)
                {
                }

                Tcp::socket Socket;
                std::optional<Net::steady_timer> Timer;
                bool Finished{false};
                bool TimedOut{false};
            };

            // 每工作线程共享粗粒度拨号超时轮（Timeout >= 500ms 启用）：
            // 活跃拨号数归零即销毁定时器，零悬垂 io_context 引用；稳态高并发下消除每连接 steady_timer 构造与 cancel IOCP 投递。
            struct CoarseDialWheel final
            {
                struct Entry final
                {
                    std::chrono::steady_clock::time_point Deadline;
                    std::weak_ptr<DirectAttempt> Target;
                };

                std::uintptr_t ContextTag{0U};
                std::optional<Net::steady_timer> Timer;
                std::vector<Entry> Entries;
                std::size_t ActiveCount{0U};
                bool Armed{false};

                auto ScheduleTick() -> void
                {
                    if (!Timer || !Armed)
                        return;
                    Timer->expires_after(std::chrono::milliseconds(250));
                    Timer->async_wait(
                        [this](const boost::system::error_code& Error) noexcept
                        {
                            if (Error || !Armed)
                                return;
                            const auto Now = std::chrono::steady_clock::now();
                            std::size_t WriteIdx = 0U;
                            for (std::size_t ReadIdx = 0U; ReadIdx < Entries.size(); ++ReadIdx)
                            {
                                auto Target = Entries[ReadIdx].Target.lock();
                                if (!Target || Target->Finished)
                                    continue;
                                if (Now >= Entries[ReadIdx].Deadline)
                                {
                                    Target->TimedOut = true;
                                    boost::system::error_code CancelError;
                                    Target->Socket.cancel(CancelError);
                                    continue;
                                }
                                if (WriteIdx != ReadIdx)
                                    Entries[WriteIdx] = std::move(Entries[ReadIdx]);
                                ++WriteIdx;
                            }
                            Entries.resize(WriteIdx);
                            if (ActiveCount == 0U && Entries.empty())
                            {
                                Armed = false;
                                Timer.reset();
                                return;
                            }
                            ScheduleTick();
                        });
                }

                [[nodiscard]] auto Register(const Net::any_io_executor& Executor,
                    const std::chrono::steady_clock::time_point Deadline,
                    const std::shared_ptr<DirectAttempt>& Target) -> bool
                {
                    const auto Tag = reinterpret_cast<std::uintptr_t>(&Executor.context());
                    if (ContextTag != Tag)
                    {
                        if (ActiveCount != 0U)
                            return false;
                        Armed = false;
                        Timer.reset();
                        Entries.clear();
                        ContextTag = Tag;
                    }
                    Entries.push_back(Entry{Deadline, Target});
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
                        Entries.clear();
                        Timer.reset();
                    }
                }
            };

            static thread_local CoarseDialWheel ThreadDialWheel{};

            struct DirectTimerGuard final
            {
                std::shared_ptr<DirectAttempt> State;
                bool UsesWheel{false};

                ~DirectTimerGuard() noexcept
                {
                    if (!State)
                        return;
                    State->Finished = true;
                    if (UsesWheel)
                    {
                        ThreadDialWheel.Unregister();
                        return;
                    }
                    if (State->Timer)
                    {
                        try
                        {
                            (void)State->Timer->cancel();
                        }
                        catch (...)
                        {
                        }
                    }
                }
            };

            std::shared_ptr<DirectAttempt> Direct;
            try
            {
                Direct = std::make_shared<DirectAttempt>(CallerExecutor);
            }
            catch (...)
            {
                co_return std::unexpected(ExceptionFailure(std::current_exception()));
            }
            DirectTimerGuard Guard{Direct, false};
            if (Options_.Timeout.count() > 0)
            {
                if (Options_.Timeout >= std::chrono::milliseconds(500) &&
                    ThreadDialWheel.Register(CallerExecutor,
                        std::chrono::steady_clock::now() + Options_.Timeout, Direct))
                {
                    Guard.UsesWheel = true;
                }
                else
                {
                    Direct->Timer.emplace(CallerExecutor);
                    Direct->Timer->expires_after(Options_.Timeout);
                    Direct->Timer->async_wait(
                        [Direct](const boost::system::error_code& WaitError) noexcept
                        {
                            if (WaitError || Direct->Finished)
                                return;
                            Direct->TimedOut = true;
                            boost::system::error_code CancelError;
                            Direct->Socket.cancel(CancelError);
                        });
                }
            }
            const auto& Endpoint = LiteralEndpoint ? *LiteralEndpoint : (*Candidates)[0];
            StageObservation Observation(Options_.Observation,
                Prism::Foundation::NetworkLatencyStage::TcpConnect);
            boost::system::error_code ConnectError;
            const bool IsLoopback = Endpoint.address().is_loopback();
            constexpr std::size_t MaxLoopbackAttempts = 3U;
            std::size_t AttemptCount{1U};
            if (IsLoopback)
            {
                AttemptCount = MaxLoopbackAttempts;
            }
            for (std::size_t AttemptIndex = 0; AttemptIndex < AttemptCount; ++AttemptIndex)
            {
                if (Direct->TimedOut || !!(co_await Net::this_coro::cancellation_state).cancelled())
                {
                    ConnectError = Net::error::operation_aborted;
                    break;
                }
                if (Direct->Socket.is_open())
                {
                    boost::system::error_code CloseError;
                    Direct->Socket.close(CloseError);
                }
                Direct->Socket.open(Endpoint.protocol(), ConnectError);
                if (!ConnectError)
                    Direct->Socket.set_option(Tcp::no_delay(true), ConnectError);
                if (ConnectError)
                    break;
                if (IsLoopback)
                    ConfigureLoopbackSocket(Direct->Socket);
                co_await Direct->Socket.async_connect(Endpoint,
                    Net::redirect_error(Net::use_awaitable, ConnectError));
                if (!ConnectError)
                    break;
                if (Direct->TimedOut || !!(co_await Net::this_coro::cancellation_state).cancelled())
                    break;
                if (AttemptIndex + 1U == AttemptCount || !IsRetryableLoopbackConnect(ConnectError))
                    break;
            }
            Direct->Finished = true;
            if (Guard.UsesWheel)
            {
                Guard.UsesWheel = false;
                ThreadDialWheel.Unregister();
            }
            else if (Direct->Timer)
            {
                try
                {
                    (void)Direct->Timer->cancel();
                }
                catch (...)
                {
                }
            }
            if (!ConnectError)
            {
                Observation.Complete(Prism::Fault::Failure{});
                if (!!(co_await Net::this_coro::cancellation_state).cancelled())
                {
                    boost::system::error_code CloseError;
                    Direct->Socket.close(CloseError);
                    co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled, {}});
                }
                co_return std::move(Direct->Socket);
            }
            boost::system::error_code CloseError;
            Direct->Socket.close(CloseError);
            if (Direct->TimedOut)
            {
                Observation.Complete(Prism::Fault::Failure{Prism::Fault::Code::Timeout, {}});
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Timeout, {}});
            }
            if (!!(co_await Net::this_coro::cancellation_state).cancelled())
            {
                Observation.Complete(Prism::Fault::Failure{Prism::Fault::Code::Canceled, {}});
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled, {}});
            }
            Observation.Complete(Prism::Fault::Failure{Prism::Fault::ToCode(ConnectError), ConnectError});
            co_return std::unexpected(
                Prism::Fault::Failure{Prism::Fault::ToCode(ConnectError), ConnectError});
        }
        Net::any_io_executor RaceExecutor;
        std::shared_ptr<Race> State;
        try
        {
            RaceExecutor = Prism::Executor::MakeNewStrand(Executor_);
            State = std::make_shared<Race>(Executor_, RaceExecutor);
            State->Observation = Options_.Observation;
            State->Connect = Options_.Connect;
            if (LiteralEndpoint)
            {
                State->Candidates.push_back(*LiteralEndpoint);
            }
            else
            {
                State->Candidates = std::move(*Candidates);
            }
        }
        catch (...)
        {
            co_return std::unexpected(ExceptionFailure(std::current_exception()));
        }
        RaceOutcome Outcome;
        try
        {
            Outcome =
                co_await Net::co_spawn(RaceExecutor, RunRace(State, Options_.Timeout), Net::use_awaitable);
        }
        catch (...)
        {
            co_return std::unexpected(ExceptionFailure(std::current_exception()));
        }
        if (Outcome.StartFailure.Failed())
            co_return std::unexpected(Outcome.StartFailure);
        if (Outcome.Aborted || !!(co_await Net::this_coro::cancellation_state).cancelled())
        {
            CloseAttempts(*State, std::nullopt);
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled, {}});
        }
        if (!Outcome.Winner)
        {
            if (Outcome.Expired)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Timeout, {}});
            }
            co_return std::unexpected(
                Prism::Fault::Failure{Prism::Fault::ToCode(Outcome.LastError), Outcome.LastError});
        }
        co_return std::move(State->Attempts[*Outcome.Winner]->Socket);
    }

} // namespace Prism::Network::Dialer

namespace Prism::Network::Services
{
    WorkerDial::WorkerDial(WorkerDialOptions Options)
        : Resolver_(std::make_shared<Prism::Network::Dns::Resolver>(Options.Executor, Options.Dns)),
          Dialer_(Options.Executor,
              Prism::Network::Dialer::DialOptions{Options.Timeout, Options.EnableIpv6, Resolver_,
                  Options.Observation})
    {
    }

    auto WorkerDial::Connect(Prism::Network::Target Target)
        -> Net::awaitable<std::expected<Net::ip::tcp::socket, Prism::Fault::Failure>>
    {
        if (Stopping_.load(std::memory_order_acquire))
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        co_return co_await Dialer_.Connect(std::move(Target));
    }

    auto WorkerDial::Shutdown()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        Stopping_.store(true, std::memory_order_release);
        if (!Resolver_)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        co_return co_await Resolver_->Shutdown();
    }
} // namespace Prism::Network::Services

namespace Prism::Network
{
    DialEgress::DialEgress(StreamEgressOptions Options)
        : Dialer_(Options.Executor,
              Prism::Network::Dialer::DialOptions{Options.Timeout, true, std::move(Options.Resolver)})
    {
    }

    auto DialEgress::Connect(Prism::Network::Target Target)
        -> boost::asio::awaitable<std::expected<Prism::SharedIoTransport, Prism::Fault::Failure>>
    {
        auto Socket = co_await Dialer_.Connect(std::move(Target));
        if (!Socket)
            co_return std::unexpected(Socket.error());
        const auto Executor = co_await Net::this_coro::executor;
        if (Socket->get_executor() == Executor)
            co_return std::make_shared<Prism::Transport::Reliable>(std::move(*Socket));
        auto Transferred = Prism::Network::Tcp::MoveAcceptedSocket(std::move(*Socket), Executor);
        if (!Transferred)
            co_return std::unexpected(Transferred.error());
        co_return std::make_shared<Prism::Transport::Reliable>(std::move(*Transferred));
    }
} // namespace Prism::Network
