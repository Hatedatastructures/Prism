/** @file Dialer.cpp @brief TCP 拨号与阶段观察的非模板实现。 */
#include <Prism/Net/Dialer/Dialer.hpp>
#include <Prism/Net/Services/StreamEgress.hpp>
#include <Prism/Net/Services/WorkerDialService.hpp>
#include <Prism/Net/Tcp/SocketExecutorTransfer.hpp>
#include <Prism/Transport/Reliable.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/errc.hpp>
#include <boost/system/error_code.hpp>

#include <cstdlib>
#include <cstdint>
#include <exception>
#include <utility>
#include <variant>

#ifdef _WIN32
#include <mstcpip.h>
#endif

namespace Prism::Network::Dialer
{
    namespace
    {
        auto ConfigureLoopbackSocket(Tcp::socket &Socket) noexcept -> void
        {
#ifdef _WIN32
            if (!std::getenv("PRISM_DISABLE_LOOPBACK_FAST_PATH"))
            {
                BOOL Enabled = TRUE;
                DWORD Returned = 0;
                (void)::WSAIoctl(static_cast<SOCKET>(Socket.native_handle()),
                    SIO_LOOPBACK_FAST_PATH, &Enabled, sizeof(Enabled), nullptr, 0, &Returned,
                    nullptr, nullptr);
            }
            TCP_INITIAL_RTO_PARAMETERS Rto{};
            Rto.Rtt = 1U;
            Rto.MaxSynRetransmissions = 2U;
            DWORD Returned = 0;
            (void)::WSAIoctl(static_cast<SOCKET>(Socket.native_handle()), SIO_TCP_INITIAL_RTO,
                &Rto, sizeof(Rto), nullptr, 0, &Returned, nullptr, nullptr);
#else
            (void)Socket;
#endif
        }

        [[nodiscard]] auto IsRetryableLoopbackConnect(
            const boost::system::error_code& Error) noexcept -> bool
        {
            return Error == Net::error::timed_out || Error == Net::error::connection_aborted ||
                Error == Net::error::connection_reset || Error == Net::error::network_reset;
        }

    } // namespace

    Dialer::Attempt::Attempt(Net::any_io_executor Executor)
        : Socket(std::move(Executor))
    {
    }

    StageObservation::StageObservation(
        const ObservationOwner &Owner,
        const Prism::Foundation::NetworkLatencyStage Stage)
        : Sink_(Owner.Sink.lock()), Worker_(Owner.Worker), Stage_(Stage)
    {
        if (Sink_) Started_ = std::chrono::steady_clock::now();
    }

    StageObservation::~StageObservation()
    {
        Complete(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
    }

    auto StageObservation::Complete(Prism::Fault::Failure Failure) noexcept -> void
    {
        if (!Sink_) return;
        auto Sink = std::move(Sink_);
        const auto Elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - Started_).count();
        Prism::Foundation::TrafficEvent Event;
        Event.Worker = Worker_;
        Event.Kind = Prism::Foundation::TrafficEventKind::NetworkLatency;
        Event.DurationMicroseconds = Elapsed > 0 ? static_cast<std::uint64_t>(Elapsed) : 0U;
        Event.Failure = Failure;
        Event.NetworkStage = Stage_;
        Sink->Report(Event);
    }
    auto Dialer::ResolveCandidates(const DialOptions &Options, const Prism::Network::Target &Target)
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
        const auto *Domain = std::get_if<Prism::Network::DomainName>(&Target.Host.Get());
        if (Domain == nullptr || !Options.Resolver)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::DnsFailed, {}});
        }
        StageObservation Observation(Options.Observation, Prism::Foundation::NetworkLatencyStage::DnsResolution);
        const auto Addresses = co_await Options.Resolver->AsyncResolve(Domain->View());
        Observation.Complete(Addresses ? Prism::Fault::Failure{} : Addresses.error());
        if (!Addresses)
        {
            co_return std::unexpected(Addresses.error());
        }
        for (const auto &Address : *Addresses)
        {
            if (Address.is_v6() && !Options.EnableIpv6)
            {
                continue;
            }
            Candidates.emplace_back(Address, Target.Port);
        }
        if (Candidates.empty())
        {
            co_return std::unexpected(Prism::Fault::Failure{
                Prism::Fault::Code::DnsFailed, {}});
        }
        co_return Candidates;
    }

    auto Dialer::RunAttempt(std::shared_ptr<Race> State, const std::size_t Index) -> Net::awaitable<void>
    {
        auto &Value = *State->Attempts[Index];
        StageObservation Observation(State->Observation, Prism::Foundation::NetworkLatencyStage::TcpConnect);
        boost::system::error_code ConnectError;
        const bool IsLoopback = State->Candidates[Index].address().is_loopback();
        constexpr std::size_t MaxLoopbackAttempts = 3U;
        const auto AttemptCount = IsLoopback && !State->Connect ? MaxLoopbackAttempts : 1U;
        for (std::size_t AttemptIndex = 0; AttemptIndex < AttemptCount; ++AttemptIndex)
        {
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
                ConnectError = co_await State->Connect(
                    {Value.Socket, State->Candidates[Index]}, Value.Signal.slot());
            }
            else
            {
                co_await Value.Socket.async_connect(
                    State->Candidates[Index],
                    Net::bind_cancellation_slot(
                        Value.Signal.slot(), Net::redirect_error(Net::use_awaitable, ConnectError)));
            }
            if (!ConnectError)
                break;
            if (AttemptIndex + 1U == AttemptCount || !IsRetryableLoopbackConnect(ConnectError))
                break;
        }
        Observation.Complete(ConnectError ? Prism::Fault::Failure{Prism::Fault::ToCode(ConnectError), ConnectError}
            : Prism::Fault::Failure{});
        boost::system::error_code SendError;
        co_await State->Events->async_send(boost::system::error_code{}, RaceEvent{Index, ConnectError, false},
            Net::redirect_error(Net::use_awaitable, SendError));
    }

    auto Dialer::WatchDeadline(std::shared_ptr<Race> State, const std::chrono::milliseconds Timeout)
        -> Net::awaitable<void>
    {
        Net::steady_timer Timer(co_await Net::this_coro::executor);
        Timer.expires_after(Timeout);
        boost::system::error_code WaitError;
        co_await Timer.async_wait(Net::redirect_error(Net::use_awaitable, WaitError));
        if (WaitError)
        {
            co_return;
        }
        for (const auto &Value : State->Attempts)
        {
            Value->Signal.emit(Net::cancellation_type::all);
        }
        boost::system::error_code SendError;
        co_await State->Events->async_send(boost::system::error_code{},
            RaceEvent{State->Attempts.size(), {}, true},
            Net::redirect_error(Net::use_awaitable, SendError));
    }

    auto Dialer::CloseAttempts(const Race &State, const std::optional<std::size_t> Keep) -> void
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

    auto Dialer::CompleteAttempt(std::shared_ptr<Race> State,
                                 const std::size_t Index,
                                 const bool Failed) -> void
    {
        if (Failed)
        {
            (void)State->Events->try_send(boost::system::error_code{}, RaceEvent{Index,
                boost::system::errc::make_error_code(boost::system::errc::io_error), false});
        }
        const auto Retired = State->Retired.fetch_add(1, std::memory_order_acq_rel) + 1U;
        if (Retired == State->Attempts.size())
        {
            (void)State->Events->try_send(boost::system::error_code{},
                RaceEvent{State->Attempts.size(), {}, false, true});
        }
    }

    auto Dialer::RunRace(std::shared_ptr<Race> State, const std::chrono::milliseconds Timeout)
        -> Net::awaitable<RaceOutcome>
    {
        const auto RaceExecutor = co_await Net::this_coro::executor;
        State->Events = std::make_shared<EventChannel>(RaceExecutor, State->Candidates.size() + 3U);
        State->Watch = std::make_shared<Net::cancellation_signal>();
        for (std::size_t Index = 0; Index < State->Candidates.size(); ++Index)
        {
            State->Attempts.push_back(std::make_shared<Attempt>(State->Executor));
        }
        for (std::size_t Index = 0; Index < State->Candidates.size(); ++Index)
        {
            Net::co_spawn(RaceExecutor, RunAttempt(State, Index), [State, Index]
                (std::exception_ptr Exception)
                {
                    CompleteAttempt(State, Index, static_cast<bool>(Exception));
                });
        }
        Net::co_spawn(RaceExecutor, WatchDeadline(State, Timeout),
            Net::bind_cancellation_slot(State->Watch->slot(), [State](std::exception_ptr Exception)
                {
                    if (Exception)
                        for (const auto &Value : State->Attempts) Value->Signal.emit(Net::cancellation_type::all);
                    const auto Error = Exception ? boost::system::errc::make_error_code(
                        boost::system::errc::io_error) : boost::system::error_code{};
                    (void)State->Events->try_send(boost::system::error_code{},
                        RaceEvent{State->Attempts.size() + 1U, Error, false, true});
                }));

        std::size_t Reported = 0;
        RaceOutcome Outcome;
        bool AllRetired = false;
        bool WatchRetired = false;
        bool WatchFailed = false;
        while (Reported < State->Attempts.size() || !AllRetired || !WatchRetired)
        {
            boost::system::error_code ReceiveError;
            const auto Event = co_await State->Events->async_receive(
                Net::redirect_error(Net::use_awaitable, ReceiveError));
            if (ReceiveError)
            {
                if (!Outcome.Aborted)
                {
                    Outcome.Aborted = true;
                    State->Watch->emit(Net::cancellation_type::all);
                    for (const auto &AttemptValue : State->Attempts)
                    {
                        AttemptValue->Signal.emit(Net::cancellation_type::all);
                    }
                    CloseAttempts(*State, std::nullopt);
                    co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
                }
                continue;
            }
            if (Event.Retired)
            {
                if (Event.Index == State->Attempts.size())
                    AllRetired = true;
                else
                {
                    WatchRetired = true;
                    if (Event.Error && !Outcome.Winner && !Outcome.Aborted)
                    {
                        WatchFailed = true;
                        Outcome.LastError = Event.Error;
                    }
                }
                continue;
            }
            if (Event.Expired)
            {
                if (!Outcome.Winner)
                    Outcome.Expired = true;
                continue;
            }
            ++Reported;
            if (Event.Error)
            {
                if (!WatchFailed)
                    Outcome.LastError = Event.Error;
            }
            else if (!Outcome.Winner && !Outcome.Expired && !Outcome.Aborted && !WatchFailed)
            {
                Outcome.Winner = Event.Index;
                State->Watch->emit(Net::cancellation_type::all);
                for (std::size_t Index = 0; Index < State->Attempts.size(); ++Index)
                {
                    if (Index != Event.Index)
                        State->Attempts[Index]->Signal.emit(Net::cancellation_type::all);
                }
            }
            if (Reported == State->Attempts.size())
            {
                State->Watch->emit(Net::cancellation_type::all);
                CloseAttempts(*State, Outcome.Aborted ? std::nullopt : Outcome.Winner);
            }
        }
        co_return Outcome;
    }

    auto Dialer::Connect(Prism::Network::Target Target)
        -> Net::awaitable<std::expected<Tcp::socket, Prism::Fault::Failure>>
    {
        if (Target.Host.Empty() || Target.Port == 0)
        {
            co_return std::unexpected(
                Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument, {}});
        }

        auto Candidates = co_await ResolveCandidates(Options_, Target);
        if (!Candidates)
        {
            co_return std::unexpected(Candidates.error());
        }

        auto State = std::make_shared<Race>(Executor_);
        State->Observation = Options_.Observation;
        State->Connect = Options_.Connect;
        State->Candidates = std::move(*Candidates);
        auto Outcome = co_await Net::co_spawn(Net::make_strand(Executor_), RunRace(State, Options_.Timeout),
            Net::use_awaitable);
        if (Outcome.Aborted)
        {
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

}

namespace Prism::Network::Services
{
    WorkerDialService::WorkerDialService(WorkerDialOptions Options)
        : Resolver_(std::make_shared<Prism::Network::Dns::Resolver>(Options.Executor, Options.Dns)),
          Dialer_(Options.Executor,
              Prism::Network::Dialer::DialOptions{
                  Options.Timeout, Options.EnableIpv6, Resolver_, Options.Observation})
    {
    }

    auto WorkerDialService::Connect(Prism::Network::Target Target)
        -> Net::awaitable<std::expected<Net::ip::tcp::socket, Prism::Fault::Failure>>
    {
        if (Stopping_.load(std::memory_order_acquire))
        {
            co_return std::unexpected(
                Prism::Fault::Failure{Prism::Fault::Code::Canceled});
        }
        co_return co_await Dialer_.Connect(std::move(Target));
    }

    auto WorkerDialService::Shutdown()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        Stopping_.store(true, std::memory_order_release);
        if (!Resolver_)
        {
            co_return std::unexpected(
                Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        co_return co_await Resolver_->Shutdown();
    }
}

namespace Prism::Network
{
    StreamEgress::StreamEgress(StreamEgressOptions Options)
        : Dialer_(Options.Executor,
              Prism::Network::Dialer::DialOptions{Options.Timeout, true, std::move(Options.Resolver)})
    {
    }

    auto StreamEgress::Connect(Prism::Network::Target Target)
        -> boost::asio::awaitable<std::expected<Prism::SharedTransmission, Prism::Fault::Failure>>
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
}
