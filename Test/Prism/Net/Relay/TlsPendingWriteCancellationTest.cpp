/** @file TlsPendingWriteCancellationTest.cpp @brief TLS 中继待写取消与退休回归。 */
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Transport/BufferPool.hpp>
#include <Prism/Transport/ConnectionLifetime.hpp>
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/IByteStream.hpp>
#include <Prism/Transport/RelayLane.hpp>
#include <Prism/Transport/RelaySession.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ssl.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>
namespace
{
    namespace Net = boost::asio;
    namespace Ssl = Net::ssl;
    using Tcp = Net::ip::tcp;
    constexpr std::size_t RelayBufferSize{Prism::Transport::BufferPool::BlockSize};
    constexpr std::size_t ResponseSize{2U * 1024U * 1024U};
    constexpr std::size_t ClientReadBufferSize{4U * 1024U};
    constexpr auto ScenarioDeadline{std::chrono::seconds(15)};
    struct SocketPair final
    {
        Tcp::socket Server;
        Tcp::socket Peer;
    };
    struct TlsWriteObservation final
    {
        std::atomic_bool Entered{false};
        std::atomic_bool Completed{false};
        std::atomic_bool Active{false};
        std::atomic_size_t Calls{0};
        std::atomic_size_t Completions{0};
        std::atomic_size_t ConcurrentCalls{0};
        std::atomic_size_t Bytes{0};
        std::atomic_size_t ReadCalls{0};
    };
    class WriteObservedByteStream final : public Prism::Transport::IByteStream
    {
    public:
        WriteObservedByteStream(std::unique_ptr<IByteStream> Inner,
            std::shared_ptr<TlsWriteObservation> Observation, std::shared_ptr<void> KeepAlive)
            : Inner_(std::move(Inner)), Observation_(std::move(Observation)), KeepAlive_(std::move(KeepAlive))
        {
        }
        auto ReadSome(std::span<std::byte>) -> Net::awaitable<Prism::IoResult> override
        {
            Observation_->ReadCalls.fetch_add(1U, std::memory_order_acq_rel);
            co_return Prism::IoResult{0, {Prism::Fault::Code::Eof}};
        }
        auto WriteSome(std::span<const std::byte> Buffer) -> Net::awaitable<Prism::IoResult> override
        {
            if (Observation_->Active.exchange(true, std::memory_order_acq_rel))
            {
                Observation_->ConcurrentCalls.fetch_add(1U, std::memory_order_acq_rel);
                co_return Prism::IoResult{0, {Prism::Fault::Code::WouldBlock}};
            }
            Observation_->Calls.fetch_add(1U, std::memory_order_acq_rel);
            Observation_->Entered.store(true, std::memory_order_release);
            Observation_->Completed.store(false, std::memory_order_release);
            struct ActiveReset final
            {
                std::atomic_bool& Active;
                ~ActiveReset()
                {
                    Active.store(false, std::memory_order_release);
                }
            } Reset{Observation_->Active};
            const auto Result = co_await Inner_->WriteSome(Buffer);
            Observation_->Bytes.fetch_add(Result.Bytes, std::memory_order_acq_rel);
            Observation_->Completions.fetch_add(1U, std::memory_order_acq_rel);
            Observation_->Completed.store(true, std::memory_order_release);
            co_return Result;
        }
        auto ShutdownWrite() -> Net::awaitable<ControlResult> override
        {
            co_return co_await Inner_->ShutdownWrite();
        }
        auto Executor() const -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

    private:
        std::unique_ptr<IByteStream> Inner_;
        std::shared_ptr<TlsWriteObservation> Observation_;
        std::shared_ptr<void> KeepAlive_;
    };
    struct LaneObservation final
    {
        std::exception_ptr Exception;
        Prism::Transport::RelayLaneResult Result;
        std::atomic_bool Finished{false};
        std::atomic_size_t CompletionCount{0};
    };
    struct ResponseWriteState final
    {
        std::vector<std::byte> Payload;
        boost::system::error_code Error;
        std::size_t Bytes{0};
        bool Started{false};
        bool Completed{false};
    };
    struct ScenarioOutcome final
    {
        bool Completed{false};
        bool SetupCompleted{false};
        bool ServerHandshakeSucceeded{false};
        bool ClientHandshakeSucceeded{false};
        bool StreamsCommitted{false};
        bool TlsReadObserved{false};
        bool TokenAbsentBeforeLane{false};
        bool LaneSpawned{false};
        bool LifetimeDirectionsAcquired{false};
        bool TlsWriteEntered{false};
        bool TlsWriteCompleted{false};
        bool TlsWritePendingObserved{false};
        bool DirectOperationObserved{false};
        bool LaneFinished{false};
        bool LaneCanceled{false};
        bool TokenReleasedAfterLane{false};
        bool FinishTransferredAttempted{false};
        bool FinishTransferredBlocked{false};
        bool FinishTransferredSucceeded{false};
        bool FinishTransferredCanceled{false};
        bool InboundClosed{false};
        bool OutboundClosed{false};
        bool InboundDispatched{false};
        bool OutboundDispatched{false};
        bool InboundDispatchRequired{false};
        bool OutboundDispatchRequired{false};
        bool InboundDrained{false};
        bool OutboundDrained{false};
        bool InboundRetired{false};
        bool OutboundRetired{false};
        bool ClientClosed{false};
        bool ClientDispatched{false};
        bool ClientDispatchRequired{false};
        bool ClientDrained{false};
        bool ClientTlsDrained{false};
        bool ResponseCleanupCompleted{false};
        bool TimedOut{false};
        std::size_t LaneCompletionCount{0};
        std::size_t CompletionsAtPending{0};
        std::size_t PendingCompletionCount{0};
        std::size_t CallsAtPending{0};
        std::size_t CallsAfterCancel{0};
        std::size_t ConcurrentWriteCalls{0};
        std::size_t TlsReadCount{0};
        Prism::Fault::Failure LaneFailure{};
        std::array<Prism::Fault::Failure, 2> LaneDirectionFailures{};
        Prism::Fault::Failure FinishFailure{};
        Prism::Fault::Failure InboundCloseFailure{};
        Prism::Fault::Failure OutboundCloseFailure{};
        Prism::Fault::Failure ClientCloseFailure{};
        Prism::Fault::Failure InboundDrainFailure{};
        Prism::Fault::Failure OutboundDrainFailure{};
        Prism::Fault::Failure ClientDrainFailure{};
        std::string FailedPhase;
        std::exception_ptr Exception;
    };
    struct ScenarioState final
    {
        ScenarioState(Net::any_io_executor ExecutorValue, std::shared_ptr<Net::io_context> ContextValue)
            : ContextOwner(std::move(ContextValue)), Context(ContextOwner.get()),
              Executor(std::move(ExecutorValue))
        {
        }
        std::shared_ptr<Net::io_context> ContextOwner;
        Net::io_context* Context{nullptr};
        Net::any_io_executor Executor;
        std::shared_ptr<Prism::Transport::Reliable> ServerSocket;
        std::shared_ptr<Prism::Transport::Reliable> OutboundSocket;
        std::shared_ptr<Prism::Transport::TlsStream> ClientTls;
        std::shared_ptr<Tcp::socket> Upstream;
        std::shared_ptr<Ssl::context> ServerContext;
        std::shared_ptr<Ssl::context> ClientContext;
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
        std::shared_ptr<Prism::Transport::BufferPool> RelayBuffers;
        std::shared_ptr<Prism::Transport::Encrypted> Inbound;
        std::shared_ptr<Prism::Transmission> InboundRoot;
        std::shared_ptr<Prism::Transmission> OutboundRoot;
        std::unique_ptr<Prism::Transport::RelaySession> InboundSession;
        std::shared_ptr<Prism::Transport::ConnectionLifetime> Lifetime;
        std::shared_ptr<TlsWriteObservation> TlsWrite;
        std::shared_ptr<LaneObservation> Lane;
        std::shared_ptr<ResponseWriteState> ResponseWrite;
        std::vector<std::byte> PeerBytes;
        boost::system::error_code PeerError;
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> LaneDone;
        Net::cancellation_signal LaneCancellation;
        bool TimedOut{false};
        ScenarioOutcome Outcome;
    };
    struct ActiveScenario final
    {
        std::unique_ptr<Prism::Transport::IByteStream> First;
        std::unique_ptr<Prism::Transport::IByteStream> Second;
    };
    struct CloseObservation final
    {
        bool Closed{false};
        bool DispatchRequired{false};
        bool Dispatched{false};
        bool Drained{false};
        Prism::Fault::Failure CloseFailure{};
        Prism::Fault::Failure DispatchFailure{};
        Prism::Fault::Failure DrainFailure{};
    };
    struct TimeoutCallback final
    {
        std::shared_ptr<ScenarioState> State;
        auto operator()(const boost::system::error_code Error) const -> void
        {
            if (Error || State->TimedOut)
                return;
            State->TimedOut = true;
            State->LaneCancellation.emit(Net::cancellation_type::terminal);
            if (State->InboundRoot)
            {
                (void)State->InboundRoot->Cancel();
                (void)State->InboundRoot->Close();
            }
            if (State->OutboundRoot)
            {
                (void)State->OutboundRoot->Cancel();
                (void)State->OutboundRoot->Close();
            }
            if (State->ClientTls)
            {
                (void)State->ClientTls->lowest_layer().Cancel();
                (void)State->ClientTls->lowest_layer().Close();
            }
            if (State->Upstream)
            {
                boost::system::error_code CloseError;
                State->Upstream->close(CloseError);
            }
            if (State->LaneDone)
                (void)State->LaneDone->try_send(boost::system::error_code{});
            if (State->Context)
                State->Context->stop();
        }
    };
    [[nodiscard]] auto ConnectLoopbackPair(const Net::any_io_executor& Executor) -> SocketPair
    {
        Tcp::acceptor Acceptor(Executor, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        Tcp::socket Peer(Executor);
        boost::system::error_code Error;
        Peer.connect(Acceptor.local_endpoint(), Error);
        if (Error)
            throw boost::system::system_error(Error);
        auto Server = Acceptor.accept(Error);
        if (Error)
            throw boost::system::system_error(Error);
        return SocketPair{std::move(Server), std::move(Peer)};
    }
    [[nodiscard]] auto MakeServerContext() -> std::shared_ptr<Ssl::context>
    {
        auto Context = std::make_shared<Ssl::context>(Ssl::context::tls_server);
        boost::system::error_code Error;
        const auto Repository = std::filesystem::path{PRISM_TEST_REPO_ROOT};
        Context->use_certificate_chain_file((Repository / "cert.pem").generic_string(), Error);
        if (Error)
            throw boost::system::system_error(Error);
        Context->use_private_key_file((Repository / "key.pem").generic_string(), Ssl::context::pem, Error);
        if (Error)
            throw boost::system::system_error(Error);
        return Context;
    }
    [[nodiscard]] auto MakeClientContext() -> std::shared_ptr<Ssl::context>
    {
        auto Context = std::make_shared<Ssl::context>(Ssl::context::tls_client);
        Context->set_verify_mode(Ssl::verify_none);
        return Context;
    }
    auto CloseAndDrain(Prism::Transmission& Owner) -> Net::awaitable<CloseObservation>
    {
        CloseObservation Observation;
        const auto Closed = Owner.Close();
        Observation.Closed = Closed.has_value() || !Owner.IsOpen();
        if (!Closed)
        {
            if (Owner.IsOpen())
                Observation.CloseFailure = Closed.error();
        }
        else
        {
            Observation.DispatchRequired = true;
            const auto Dispatched = co_await Owner.AwaitCloseDispatch();
            Observation.Dispatched = Dispatched.has_value();
            if (!Dispatched)
                Observation.DispatchFailure = Dispatched.error();
        }
        const auto Drained = co_await Owner.Activity()->Drain();
        Observation.Drained = Drained.has_value();
        if (!Drained)
            Observation.DrainFailure = Drained.error();
        co_return Observation;
    }
    auto CloseClientRoot(const std::shared_ptr<ScenarioState>& State) -> Net::awaitable<void>
    {
        if (!State->ClientTls)
            co_return;
        const auto Closed = co_await CloseAndDrain(State->ClientTls->lowest_layer());
        State->Outcome.ClientClosed = Closed.Closed;
        State->Outcome.ClientDispatchRequired = Closed.DispatchRequired;
        State->Outcome.ClientDispatched = Closed.Dispatched;
        State->Outcome.ClientCloseFailure = Closed.CloseFailure;
        State->Outcome.ClientDrained = Closed.Drained;
        State->Outcome.ClientDrainFailure = Closed.DrainFailure;
        const auto TlsDrained = co_await State->ClientTls->Activity()->Drain();
        State->Outcome.ClientTlsDrained = TlsDrained.has_value();
    }
    auto CloseRoots(const std::shared_ptr<ScenarioState>& State, const bool CloseClient = true)
        -> Net::awaitable<void>
    {
        if (State->InboundRoot)
        {
            const auto Closed = co_await CloseAndDrain(*State->InboundRoot);
            State->Outcome.InboundClosed = Closed.Closed;
            State->Outcome.InboundDispatchRequired = Closed.DispatchRequired;
            State->Outcome.InboundDispatched = Closed.Dispatched;
            State->Outcome.InboundCloseFailure = Closed.CloseFailure;
            State->Outcome.InboundDrained = Closed.Drained;
            State->Outcome.InboundDrainFailure = Closed.DrainFailure;
            State->Outcome.InboundRetired = State->InboundRoot->Activity()->IsRetired();
        }
        if (State->OutboundRoot)
        {
            const auto Closed = co_await CloseAndDrain(*State->OutboundRoot);
            State->Outcome.OutboundClosed = Closed.Closed;
            State->Outcome.OutboundDispatchRequired = Closed.DispatchRequired;
            State->Outcome.OutboundDispatched = Closed.Dispatched;
            State->Outcome.OutboundCloseFailure = Closed.CloseFailure;
            State->Outcome.OutboundDrained = Closed.Drained;
            State->Outcome.OutboundDrainFailure = Closed.DrainFailure;
            State->Outcome.OutboundRetired = State->OutboundRoot->Activity()->IsRetired();
        }
        if (CloseClient)
            co_await CloseClientRoot(State);
        if (State->Upstream)
        {
            boost::system::error_code Error;
            State->Upstream->close(Error);
        }
    }
    auto CleanupSetup(const std::shared_ptr<ScenarioState>& State) -> Net::awaitable<void>
    {
        if (State->InboundSession)
        {
            if (State->Outcome.StreamsCommitted)
                (void)co_await State->InboundSession->FinishTransferred();
            else
                (void)State->InboundSession->Finish();
        }
        co_await CloseRoots(State);
        if (State->ResponseWrite && State->ResponseWrite->Started && !State->ResponseWrite->Completed)
        {
            while (!State->ResponseWrite->Completed && !State->TimedOut)
                co_await Net::post(State->Executor, Net::use_awaitable);
        }
        if (State->ResponseWrite)
            State->Outcome.ResponseCleanupCompleted = State->ResponseWrite->Completed;
    }
    auto PrepareScenario(const std::shared_ptr<ScenarioState>& State)
        -> Net::awaitable<std::optional<ActiveScenario>>
    {
        const auto HandshakeDeadline =
            std::chrono::steady_clock::now() + Prism::Transport::Encrypted::DefaultHandshakeTimeout;
        auto ServerHandshake = Prism::Transport::Encrypted::SslHandshake(
            {State->ServerSocket, *State->ServerContext, HandshakeDeadline, State->Bytes});
        auto ClientHandshake = [State]() -> Net::awaitable<boost::system::error_code>
        {
            boost::system::error_code Error;
            co_await State->ClientTls->async_handshake(Ssl::stream_base::client,
                Net::redirect_error(Net::use_awaitable, Error));
            co_return Error;
        };
        using Net::experimental::awaitable_operators::operator&&;
        auto [ServerResult, ClientHandshakeError] =
            co_await (std::move(ServerHandshake) && ClientHandshake());
        State->Outcome.ServerHandshakeSucceeded = ServerResult.Failure.Succeeded() && ServerResult.Stream;
        State->Outcome.ClientHandshakeSucceeded = !ClientHandshakeError;
        if (!State->Outcome.ServerHandshakeSucceeded || !State->Outcome.ClientHandshakeSucceeded)
        {
            State->Outcome.FailedPhase = "tls-handshake server=" + ServerResult.Failure.Native.message() +
                " client=" + ClientHandshakeError.message();
            co_return std::nullopt;
        }
        State->Inbound = std::make_shared<Prism::Transport::Encrypted>(std::move(ServerResult.Stream),
            std::move(ServerResult.Bytes));
        State->InboundRoot = State->Inbound;
        State->OutboundRoot = State->OutboundSocket;
        auto InboundRoot = State->InboundRoot;
        State->InboundSession = co_await Prism::Transport::RelaySession::Open(InboundRoot, State->Executor);
        if (!State->InboundSession)
        {
            State->Outcome.FailedPhase = "relay-session-open";
            co_return std::nullopt;
        }
        if (!(co_await State->InboundSession->ActivateTls()))
        {
            State->Outcome.FailedPhase = "activate-tls";
            co_return std::nullopt;
        }
        State->Lifetime = std::make_shared<Prism::Transport::ConnectionLifetime>(State->Executor);
        const auto Prepared = State->InboundSession->PrepareStream(State->Lifetime);
        if (!Prepared)
        {
            State->Outcome.FailedPhase = "prepare-stream";
            co_return std::nullopt;
        }
        auto OutboundStream = State->OutboundSocket->AcquireRelayStream();
        if (!OutboundStream)
        {
            State->Outcome.FailedPhase = "outbound-stream";
            co_return std::nullopt;
        }
        auto Committed = State->InboundSession->CommitStream();
        if (!Committed)
        {
            State->Outcome.FailedPhase = "commit-stream";
            co_return std::nullopt;
        }
        State->Outcome.StreamsCommitted = true;
        State->TlsWrite = std::make_shared<TlsWriteObservation>();
        auto First = std::make_unique<WriteObservedByteStream>(std::move(*Committed), State->TlsWrite, State);
        State->Outcome.SetupCompleted = true;
        co_return ActiveScenario{std::move(First), std::move(OutboundStream)};
    }
    auto StartLane(const std::shared_ptr<ScenarioState>& State, ActiveScenario& Active) -> bool
    {
        auto Directions = State->Lifetime->AcquireDirections();
        State->Outcome.LifetimeDirectionsAcquired = Directions.has_value();
        if (!Directions)
        {
            State->Outcome.FailedPhase = "lifetime-directions";
            return false;
        }
        auto Done = std::make_shared<Net::experimental::channel<void(boost::system::error_code)>>(
            State->Executor, 1U);
        auto Observation = std::make_shared<LaneObservation>();
        State->LaneDone = Done;
        State->Lane = Observation;
        auto Completion = [State, Done, Observation](std::exception_ptr Error,
                              Prism::Transport::RelayLaneResult Result) mutable
        {
            Observation->Exception = std::move(Error);
            Observation->Result = std::move(Result);
            Observation->CompletionCount.fetch_add(1U, std::memory_order_acq_rel);
            Observation->Finished.store(true, std::memory_order_release);
            State->Outcome.LaneFinished = true;
            (void)Done->try_send(boost::system::error_code{});
        };
        Prism::Transport::RelayLaneInput Input{
            .First = std::move(Active.First),
            .Second = std::move(Active.Second),
            .Buffers = State->RelayBuffers.get(),
            .Lifetime = State->Lifetime,
            .Directions = std::move(Directions),
            .BufferSize = RelayBufferSize,
            .IdleTimeout = std::chrono::milliseconds::zero(),
        };
        Net::co_spawn(State->Executor, Prism::Transport::RelayLane::Run(std::move(Input)),
            Net::bind_cancellation_slot(State->LaneCancellation.slot(), std::move(Completion)));
        State->Outcome.LaneSpawned = true;
        return true;
    }
    auto StartResponseWrite(const std::shared_ptr<ScenarioState>& State) -> void
    {
        auto Response = std::make_shared<ResponseWriteState>();
        Response->Payload.resize(ResponseSize);
        for (std::size_t Index = 0; Index < Response->Payload.size(); ++Index)
            Response->Payload[Index] =
                static_cast<std::byte>((static_cast<std::uint32_t>(Index) * 2654435761U) >> 24U);
        State->ResponseWrite = Response;
        Net::co_spawn(
            State->Executor,
            [State, Response]() -> Net::awaitable<void>
            {
                Response->Started = true;
                Response->Bytes = co_await Net::async_write(*State->Upstream, Net::buffer(Response->Payload),
                    Net::redirect_error(Net::use_awaitable, Response->Error));
                Response->Completed = true;
            },
            Net::detached);
    }
    auto ReadClientAfterRelayClose(const std::shared_ptr<ScenarioState>& State) -> Net::awaitable<void>
    {
        State->PeerBytes.reserve(ResponseSize + ClientReadBufferSize);
        std::array<std::byte, ClientReadBufferSize> Buffer{};
        while (!State->TimedOut)
        {
            const auto Bytes = co_await State->ClientTls->async_read_some(Net::buffer(Buffer),
                Net::redirect_error(Net::use_awaitable, State->PeerError));
            if (Bytes != 0U)
            {
                State->PeerBytes.insert(State->PeerBytes.end(), Buffer.begin(),
                    Buffer.begin() + static_cast<std::ptrdiff_t>(Bytes));
                if (State->PeerBytes.size() > ResponseSize)
                {
                    State->PeerError = Net::error::message_size;
                    co_return;
                }
            }
            if (!State->PeerError && Bytes != 0U)
                continue;
            if (!State->PeerError)
                State->PeerError = Net::error::eof;
            co_return;
        }
    }
    auto FinishAndCleanup(const std::shared_ptr<ScenarioState>& State) -> Net::awaitable<void>
    {
        if (State->InboundSession)
        {
            State->Outcome.FinishTransferredAttempted = true;
            const auto Finished = co_await State->InboundSession->FinishTransferred();
            if (Finished)
            {
                State->Outcome.FinishTransferredSucceeded = true;
            }
            else
            {
                State->Outcome.FinishFailure = Finished.error();
                State->Outcome.FinishTransferredBlocked =
                    Finished.error().Code == Prism::Fault::Code::Blocked;
                State->Outcome.FinishTransferredCanceled =
                    Finished.error().Code == Prism::Fault::Code::Canceled;
            }
        }
        co_await CloseRoots(State, false);
        co_await ReadClientAfterRelayClose(State);
        co_await CloseClientRoot(State);
        if (State->ResponseWrite && State->ResponseWrite->Started && !State->ResponseWrite->Completed)
        {
            while (!State->ResponseWrite->Completed && !State->TimedOut)
                co_await Net::post(State->Executor, Net::use_awaitable);
        }
        if (State->ResponseWrite)
            State->Outcome.ResponseCleanupCompleted = State->ResponseWrite->Completed;
    }
    auto RunPendingWriteCancel(const std::shared_ptr<ScenarioState> State) -> Net::awaitable<void>
    {
        auto Active = co_await PrepareScenario(State);
        if (!Active)
        {
            State->Outcome.FailedPhase =
                State->Outcome.FailedPhase.empty() ? "setup" : State->Outcome.FailedPhase;
            co_await CleanupSetup(State);
            co_return;
        }
        State->Outcome.TokenAbsentBeforeLane = !State->ServerSocket->HasActiveDirectOperation();
        if (!State->Outcome.TokenAbsentBeforeLane)
        {
            State->Outcome.FailedPhase = "direct-token-before-lane";
            Active->First.reset();
            Active->Second.reset();
            co_await CleanupSetup(State);
            co_return;
        }
        if (!StartLane(State, *Active))
        {
            Active->First.reset();
            Active->Second.reset();
            co_await CleanupSetup(State);
            co_return;
        }
        StartResponseWrite(State);
        while (!State->TimedOut && !State->Lane->Finished.load(std::memory_order_acquire))
        {
            if (State->TlsWrite->Entered.load(std::memory_order_acquire) &&
                !State->TlsWrite->Completed.load(std::memory_order_acquire) &&
                State->ServerSocket->HasActiveDirectOperation())
            {
                State->Outcome.TlsWriteEntered = true;
                State->Outcome.TlsWritePendingObserved = true;
                State->Outcome.DirectOperationObserved = true;
                State->Outcome.CompletionsAtPending =
                    State->TlsWrite->Completions.load(std::memory_order_acquire);
                State->Outcome.CallsAtPending = State->TlsWrite->Calls.load(std::memory_order_acquire);
                break;
            }
            co_await Net::post(State->Executor, Net::use_awaitable);
        }
        if (!State->Outcome.TlsWritePendingObserved)
            State->Outcome.FailedPhase = "tls-pending-write-not-observed";
        State->LaneCancellation.emit(Net::cancellation_type::terminal);
        if (!State->Lane->Finished.load(std::memory_order_acquire))
        {
            boost::system::error_code WaitError;
            co_await State->LaneDone->async_receive(Net::redirect_error(Net::use_awaitable, WaitError));
        }
        State->Outcome.LaneFinished = State->Lane->Finished.load(std::memory_order_acquire);
        State->Outcome.LaneCompletionCount = State->Lane->CompletionCount.load(std::memory_order_acquire);
        State->Outcome.TlsWriteCompleted = State->TlsWrite->Completed.load(std::memory_order_acquire);
        State->Outcome.LaneFailure = State->Lane->Result.Failure;
        State->Outcome.LaneDirectionFailures = State->Lane->Result.DirectionFailure;
        State->Outcome.LaneCanceled = State->Outcome.LaneFailure.Code == Prism::Fault::Code::Canceled;
        for (const auto& Failure : State->Outcome.LaneDirectionFailures)
        {
            if (Failure.Code == Prism::Fault::Code::Canceled)
                State->Outcome.LaneCanceled = true;
        }
        State->Outcome.CallsAfterCancel = State->TlsWrite->Calls.load(std::memory_order_acquire);
        State->Outcome.ConcurrentWriteCalls =
            State->TlsWrite->ConcurrentCalls.load(std::memory_order_acquire);
        State->Outcome.PendingCompletionCount = State->TlsWrite->Completions.load(std::memory_order_acquire) -
            State->Outcome.CompletionsAtPending;
        State->Outcome.TlsReadCount = State->TlsWrite->ReadCalls.load(std::memory_order_acquire);
        State->Outcome.TlsReadObserved = State->Outcome.TlsReadCount != 0;
        State->Outcome.TokenReleasedAfterLane = !State->ServerSocket->HasActiveDirectOperation();
        if (!State->Outcome.LaneFinished)
            State->TimedOut = true;
        if (State->TimedOut)
            co_return;
        co_await FinishAndCleanup(State);
    }
    auto VerifyPendingWriteCancel(const std::shared_ptr<ScenarioState>& State) -> void;
    auto RunPendingWriteCancelScenario() -> void
    {
        auto Io = std::make_shared<Net::io_context>();
        const auto Executor = Net::make_strand(Net::any_io_executor(Io->get_executor()));
        auto State = std::make_shared<ScenarioState>(Executor, Io);
        auto TlsSockets = ConnectLoopbackPair(Executor);
        auto UpstreamSockets = ConnectLoopbackPair(Executor);
        State->ServerContext = MakeServerContext();
        State->ClientContext = MakeClientContext();
        State->ServerSocket = std::make_shared<Prism::Transport::Reliable>(std::move(TlsSockets.Server));
        State->OutboundSocket =
            std::make_shared<Prism::Transport::Reliable>(std::move(UpstreamSockets.Server));
        State->Upstream = std::make_shared<Tcp::socket>(std::move(UpstreamSockets.Peer));
        auto ClientCarrier = std::make_shared<Prism::Transport::Reliable>(std::move(TlsSockets.Peer));
        boost::system::error_code ServerSendBufferError;
        State->ServerSocket->NativeSocket().set_option(Net::socket_base::send_buffer_size(4096),
            ServerSendBufferError);
        boost::system::error_code ClientReceiveBufferError;
        ClientCarrier->NativeSocket().set_option(Net::socket_base::receive_buffer_size(4096),
            ClientReceiveBufferError);
        State->ClientTls = std::make_shared<Prism::Transport::TlsStream>(
            Prism::Transport::Connector(std::move(ClientCarrier)), *State->ClientContext);
        State->Bytes = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{Prism::Transport::BufferPool::BlockSize, 16U});
        State->RelayBuffers = std::make_shared<Prism::Transport::BufferPool>(State->Bytes, Executor);
        ASSERT_FALSE(ServerSendBufferError);
        ASSERT_FALSE(ClientReceiveBufferError);
        Net::steady_timer Deadline(Executor);
        Deadline.expires_after(ScenarioDeadline);
        Deadline.async_wait(TimeoutCallback{State});
        Net::co_spawn(State->Executor, RunPendingWriteCancel(State),
            [State, &Deadline](std::exception_ptr Error)
            {
                if (Error)
                    State->Outcome.Exception = std::move(Error);
                State->Outcome.Completed = true;
                (void)Deadline.cancel();
            });
        Io->run();
        State->Outcome.TimedOut = State->TimedOut;
        if (State->Outcome.Exception)
            std::rethrow_exception(State->Outcome.Exception);
        VerifyPendingWriteCancel(State);
    }
    auto VerifyPendingWriteCancel(const std::shared_ptr<ScenarioState>& State) -> void
    {
        EXPECT_FALSE(State->TimedOut);
        EXPECT_TRUE(State->Outcome.Completed);
        EXPECT_TRUE(State->Outcome.SetupCompleted);
        EXPECT_TRUE(State->Outcome.ServerHandshakeSucceeded);
        EXPECT_TRUE(State->Outcome.ClientHandshakeSucceeded);
        EXPECT_TRUE(State->Outcome.StreamsCommitted);
        EXPECT_TRUE(State->Outcome.TlsReadObserved) << "the test-only TLS ReadSome path did not run";
        EXPECT_EQ(State->Outcome.TlsReadCount, 1U);
        EXPECT_TRUE(State->Outcome.TokenAbsentBeforeLane)
            << "direct TLS token was active before RelayLane started";
        EXPECT_TRUE(State->Outcome.LaneSpawned);
        EXPECT_TRUE(State->Outcome.LifetimeDirectionsAcquired);
        EXPECT_TRUE(State->Outcome.TlsWriteEntered)
            << "the test did not observe the test-only TLS WriteSome entry";
        EXPECT_TRUE(State->Outcome.TlsWritePendingObserved)
            << "pending TLS write was not observed; phase=" << State->Outcome.FailedPhase;
        EXPECT_TRUE(State->Outcome.DirectOperationObserved)
            << "pending TLS write had no direct-operation witness; phase=" << State->Outcome.FailedPhase;
        // 2 MiB 响应可能被 RelayLane 分片为多次 WriteSome；允许 pending 前已完成的 partial retry，
        // 但当前调用必须是唯一未完成调用，且取消后不得再开始新调用。
        EXPECT_EQ(State->Outcome.ConcurrentWriteCalls, 0U) << "a concurrent TLS write was attempted";
        EXPECT_EQ(State->Outcome.CallsAtPending, State->Outcome.CompletionsAtPending + 1U)
            << "a prior TLS write was still active when the pending write was observed";
        EXPECT_EQ(State->Outcome.CallsAfterCancel, State->Outcome.CallsAtPending)
            << "a TLS write started after terminal cancellation";
        EXPECT_EQ(State->Outcome.CallsAfterCancel,
            State->Outcome.CompletionsAtPending + State->Outcome.PendingCompletionCount)
            << "not every observed TLS write completed exactly once";
        EXPECT_TRUE(State->Outcome.LaneFinished);
        EXPECT_EQ(State->Outcome.LaneCompletionCount, 1U);
        EXPECT_TRUE(State->Outcome.LaneCanceled)
            << "code=" << static_cast<unsigned>(State->Outcome.LaneFailure.Code)
            << " native=" << State->Outcome.LaneFailure.Native.category().name() << ":"
            << State->Outcome.LaneFailure.Native.value();
        EXPECT_EQ(State->Outcome.PendingCompletionCount, 1U)
            << "the pending TLS write must complete exactly once";
        EXPECT_TRUE(State->Outcome.TlsWriteCompleted);
        EXPECT_TRUE(State->Outcome.TokenReleasedAfterLane) << "direct TLS token outlived RelayLane";
        EXPECT_TRUE(State->Outcome.FinishTransferredAttempted);
        EXPECT_FALSE(State->Outcome.FinishTransferredBlocked)
            << "FinishTransferred remained Blocked after the direct token was released";
        EXPECT_TRUE(State->Outcome.FinishTransferredSucceeded || State->Outcome.FinishTransferredCanceled)
            << "code=" << static_cast<unsigned>(State->Outcome.FinishFailure.Code);
        EXPECT_TRUE(State->Outcome.InboundClosed);
        EXPECT_TRUE(State->Outcome.OutboundClosed);
        // 已关闭的 root 不再要求 dispatch；Close 接受命令时才必须完成 dispatch。
        EXPECT_TRUE(State->Outcome.InboundDispatched || !State->Outcome.InboundDispatchRequired)
            << "inbound close command was accepted but dispatch did not complete";
        EXPECT_TRUE(State->Outcome.OutboundDispatched || !State->Outcome.OutboundDispatchRequired)
            << "outbound close command was accepted but dispatch did not complete";
        EXPECT_TRUE(State->Outcome.ClientDispatched || !State->Outcome.ClientDispatchRequired)
            << "client close command was accepted but dispatch did not complete";
        EXPECT_TRUE(State->Outcome.InboundCloseFailure.Succeeded());
        EXPECT_TRUE(State->Outcome.OutboundCloseFailure.Succeeded());
        EXPECT_TRUE(State->Outcome.ClientCloseFailure.Succeeded());
        EXPECT_TRUE(State->Outcome.InboundDrained)
            << "code=" << static_cast<unsigned>(State->Outcome.InboundDrainFailure.Code);
        EXPECT_TRUE(State->Outcome.OutboundDrained)
            << "code=" << static_cast<unsigned>(State->Outcome.OutboundDrainFailure.Code);
        EXPECT_TRUE(State->Outcome.InboundRetired);
        EXPECT_TRUE(State->Outcome.OutboundRetired);
        EXPECT_TRUE(State->Outcome.ClientClosed);
        EXPECT_TRUE(State->Outcome.ClientDrained);
        EXPECT_TRUE(State->Outcome.ClientTlsDrained);
        EXPECT_TRUE(State->Outcome.ResponseCleanupCompleted);
        ASSERT_NE(State->ResponseWrite, nullptr);
        const auto& Payload = State->ResponseWrite->Payload;
        const auto PeerBytes = State->PeerBytes.size();
        const auto TlsBytes = State->TlsWrite->Bytes.load(std::memory_order_acquire);
        const auto FullPayload = PeerBytes == Payload.size();
        const auto PeerPrefix = PeerBytes <= Payload.size() &&
            std::equal(State->PeerBytes.begin(), State->PeerBytes.end(), Payload.begin());
        const auto PartialTerminal = State->PeerError != boost::system::error_code{} &&
            (State->PeerError == Net::error::eof || State->PeerError == Net::error::operation_aborted ||
                State->PeerError == Net::error::connection_reset ||
                State->PeerError.category() == Net::ssl::error::get_stream_category());
        EXPECT_TRUE(PeerPrefix) << "peer bytes are not an exact payload prefix";
        EXPECT_GT(PeerBytes, 0U) << "peer-integrity=NOT_RUN: no client plaintext observed";
        EXPECT_LE(PeerBytes, Payload.size());
        EXPECT_TRUE(State->ResponseWrite->Started);
        EXPECT_TRUE(State->ResponseWrite->Completed);
        EXPECT_LE(State->ResponseWrite->Bytes, ResponseSize);
        const auto ResponseSucceeded = !State->ResponseWrite->Error;
        const auto ResponseAborted = State->ResponseWrite->Error == Net::error::operation_aborted ||
            State->ResponseWrite->Error == Net::error::connection_reset ||
            State->ResponseWrite->Error == Net::error::broken_pipe ||
            State->ResponseWrite->Error == Net::error::eof;
        EXPECT_TRUE(ResponseSucceeded || ResponseAborted)
            << "unexpected upstream response error: " << State->ResponseWrite->Error.message();
        if (ResponseSucceeded)
            EXPECT_EQ(State->ResponseWrite->Bytes, ResponseSize);
        EXPECT_GT(TlsBytes, 0U) << "TLS write completed no plaintext bytes";
        EXPECT_LE(TlsBytes, ResponseSize);
        EXPECT_GE(TlsBytes, PeerBytes);
        if (FullPayload)
        {
            EXPECT_EQ(PeerBytes, Payload.size());
            EXPECT_EQ(State->PeerError, Net::error::eof);
            EXPECT_TRUE(ResponseSucceeded);
            EXPECT_EQ(State->ResponseWrite->Bytes, ResponseSize);
        }
        else
        {
            EXPECT_TRUE(PartialTerminal) << "partial peer payload ended without a terminal error";
            EXPECT_LE(PeerBytes, State->ResponseWrite->Bytes);
        }
        for (const auto& Failure : State->Outcome.LaneDirectionFailures)
            EXPECT_NE(Failure.Code, Prism::Fault::Code::Blocked)
                << "FinishTransferred left a lane direction blocked";
        EXPECT_TRUE(State->Outcome.FailedPhase.empty())
            << "unexpected diagnostic phase=" << State->Outcome.FailedPhase;
    }

    TEST(StreamRelayCancellation, TlsPendingWriteCancelRetiresBothRootsAndDrains)
    {
        RunPendingWriteCancelScenario();
    }
} // namespace
