/** @file TlsNotify.cpp @brief TLS close_notify 与反向未完成写的并发回归。 */
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Transport/BufferPool.hpp>
#include <Prism/Transport/ConnLife.hpp>
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/ByteStream.hpp>
#include <Prism/Transport/RelayLane.hpp>
#include <Prism/Transport/RelaySess.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ssl.hpp>
#include <gtest/gtest.h>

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
#include <system_error>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Ssl = Net::ssl;
    using Tcp = Net::ip::tcp;
    using ByteStream = Prism::Transport::ByteStream;

    constexpr std::size_t RelayBufferSize{Prism::Transport::BufferPool::BlockSize};
    constexpr std::size_t ResponseSize{2U * 1024U * 1024U};
    constexpr std::size_t ReadBufferSize{4U * 1024U};
    constexpr auto ScenarioDeadline{std::chrono::seconds(15)};
    /** @brief 持有测试连接的一对 TCP 套接字。 */
    struct SocketPair final
    {
        Tcp::socket Server;
        Tcp::socket Peer;
    };
    /** @brief 记录写入、并发及写入关闭操作的状态与计数。 */
    struct WriteObservation final
    {
        std::atomic_bool Entered{false};
        std::atomic_bool Completed{true};
        std::atomic_bool Active{false};
        std::atomic_size_t Calls{0};
        std::atomic_size_t Completions{0};
        std::atomic_size_t ConcurrentCalls{0};
        std::atomic_size_t Bytes{0};
        std::atomic_size_t ShutdownCalls{0};
        std::atomic_size_t ShutdownCompletions{0};
    };
    /** @brief 包装字节流并记录写入与写入关闭状态。 */
    class WriteObservedByteStream final : public Prism::Transport::ByteStream
    {
    public:
        WriteObservedByteStream(std::unique_ptr<ByteStream> Inner,
                                std::shared_ptr<WriteObservation> Observation)
            : Inner_(std::move(Inner)), Observation_(std::move(Observation))
        {
        }

        auto ReadSome(std::span<std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            co_return co_await Inner_->ReadSome(Buffer);
        }

        auto WriteSome(std::span<const std::byte> Buffer)
            -> Net::awaitable<Prism::IoResult> override
        {
            if (Observation_->Active.exchange(true, std::memory_order_acq_rel))
            {
                Observation_->ConcurrentCalls.fetch_add(1U, std::memory_order_acq_rel);
                co_return Prism::IoResult{0, {Prism::Fault::Code::Blocked}};
            }

            /** @brief 借用活动标记并在退出时清除；标记须保持有效。 */
            struct Reset final
            {
                std::atomic_bool& Active;

                ~Reset()
                {
                    Active.store(false, std::memory_order_release);
                }
            } Reset{Observation_->Active};

            Observation_->Calls.fetch_add(1U, std::memory_order_acq_rel);
            Observation_->Entered.store(true, std::memory_order_release);
            Observation_->Completed.store(false, std::memory_order_release);
            const auto Result = co_await Inner_->WriteSome(Buffer);
            Observation_->Bytes.fetch_add(Result.Bytes, std::memory_order_acq_rel);
            Observation_->Completions.fetch_add(1U, std::memory_order_acq_rel);
            Observation_->Completed.store(true, std::memory_order_release);
            co_return Result;
        }

        auto ShutdownWrite()
            -> Net::awaitable<ControlResult> override
        {
            Observation_->ShutdownCalls.fetch_add(1U, std::memory_order_acq_rel);
            const auto Result = co_await Inner_->ShutdownWrite();
            if (Result)
                Observation_->ShutdownCompletions.fetch_add(1U, std::memory_order_acq_rel);
            co_return Result;
        }

        auto Executor() const
            -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

    private:
        std::unique_ptr<ByteStream> Inner_;
        std::shared_ptr<WriteObservation> Observation_;
    };
    /** @brief 记录中继方向的结果、异常和完成次数。 */
    struct LaneObservation final
    {
        std::exception_ptr Exception;
        Prism::Transport::RelayLaneResult Result;
        std::atomic_bool Finished{false};
        std::atomic_size_t CompletionCount{0};
    };
    /** @brief 记录响应载荷的写入进度和错误。 */
    struct ResponseWriteState final
    {
        std::vector<std::byte> Payload;
        boost::system::error_code Error;
        std::size_t Bytes{0};
        bool Started{false};
        bool Completed{false};
    };
    /** @brief 记录客户端接收内容、结束状态和错误。 */
    struct ClientReadState final
    {
        std::vector<std::byte> Bytes;
        boost::system::error_code Error;
        bool Completed{false};
        bool Eof{false};
        bool Extra{false};
    };
    /** @brief 记录关闭请求、投递和排空的结果。 */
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
    /** @brief 汇集 TLS 关闭通知并发场景的阶段和资源结果。 */
    struct ScenarioOutcome final
    {
        bool Completed{false};
        bool SetupCompleted{false};
        bool ServerHandshakeSucceeded{false};
        bool ClientHandshakeSucceeded{false};
        bool StreamsCommitted{false};
        bool LaneSpawned{false};
        bool PendingObserved{false};
        bool ShutdownStartedWhilePending{false};
        bool ClientShutdownCompleted{false};
        bool ResponseStarted{false};
        bool ResponseCompleted{false};
        bool ClientReadCompleted{false};
        bool ClientEofAfterPayload{false};
        bool ClientPayloadMatched{false};
        bool UpstreamShutdownRequested{false};
        bool LaneFinished{false};
        bool FinishTransferredSucceeded{false};
        bool InboundClosed{false};
        bool OutboundClosed{false};
        bool ClientClosed{false};
        bool InboundDispatched{false};
        bool OutboundDispatched{false};
        bool ClientDispatched{false};
        bool InboundDrained{false};
        bool OutboundDrained{false};
        bool ClientDrained{false};
        bool ClientRetired{false};
        bool InboundRetired{false};
        bool OutboundRetired{false};
        bool TimedOut{false};
        std::size_t ClientShutdownCalls{0};
        std::size_t ResponseBytes{0};
        std::size_t ClientBytes{0};
        std::size_t LaneCompletionCount{0};
        std::size_t ClientWriteBytes{0};
        std::size_t ServerShutdownCalls{0};
        std::size_t ServerShutdownCompletions{0};
        Prism::Fault::Failure LaneFailure{};
        std::string FailedPhase;
        std::exception_ptr Exception;
    };
    /** @brief 持有 TLS 关闭通知并发场景的连接、执行器和观测状态。 */
    struct ScenarioState final
    {
        ScenarioState(std::shared_ptr<Net::io_context> ContextValue, Net::any_io_executor ExecutorValue)
            : ContextOwner(std::move(ContextValue)), Context(ContextOwner.get()),
              Executor(std::move(ExecutorValue))
        {
        }

        std::shared_ptr<Net::io_context> ContextOwner;
        Net::io_context* Context{nullptr};
        Net::any_io_executor Executor;
        std::shared_ptr<Prism::Transport::Reliable> ServerSocket;
        std::shared_ptr<Prism::Transport::Reliable> OutboundSocket;
        std::shared_ptr<Tcp::socket> Upstream;
        std::shared_ptr<Ssl::context> ServerContext;
        std::shared_ptr<Ssl::context> ClientContext;
        std::shared_ptr<Prism::Transport::TlsStream> ClientTls;
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
        std::shared_ptr<Prism::Transport::BufferPool> RelayBuffers;
        std::shared_ptr<Prism::Transport::Encrypted> Inbound;
        std::shared_ptr<Prism::IoCarrier> InboundRoot;
        std::shared_ptr<Prism::IoCarrier> OutboundRoot;
        std::unique_ptr<Prism::Transport::RelaySess> InboundSession;
        std::shared_ptr<Prism::Transport::ConnLife> Lifetime;
        std::shared_ptr<WriteObservation> TlsWrite;
        std::shared_ptr<LaneObservation> Lane;
        std::shared_ptr<ResponseWriteState> ResponseWrite;
        std::shared_ptr<ClientReadState> ClientRead;
        std::shared_ptr<Net::experimental::channel<void(boost::system::error_code)>> LaneDone;
        Net::cancellation_signal LaneCancellation;
        std::atomic_size_t ClientShutdownCalls{0};
        bool TimedOut{false};
        ScenarioOutcome Outcome;
    };
    /** @brief 持有准备移交给中继方向的两端字节流。 */
    struct ActiveScenario final
    {
        std::unique_ptr<ByteStream> First;
        std::unique_ptr<ByteStream> Second;
    };
    /** @brief 超时后请求取消中继并关闭测试连接。 */
    struct TimeoutCallback final
    {
        std::shared_ptr<ScenarioState> State;

        auto operator()(const boost::system::error_code Error) const
            -> void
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
                boost::system::error_code Ignored;
                State->Upstream->close(Ignored);
            }
            if (State->LaneDone)
                (void)State->LaneDone->try_send(boost::system::error_code{});
            if (State->Context)
                State->Context->stop();
        }
    };

    [[nodiscard]] auto ConnectLoopbackPair(const Net::any_io_executor& Executor)
        -> SocketPair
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

    [[nodiscard]] auto MakeServerContext()
        -> std::shared_ptr<Ssl::context>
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

    [[nodiscard]] auto MakeClientContext()
        -> std::shared_ptr<Ssl::context>
    {
        auto Context = std::make_shared<Ssl::context>(Ssl::context::tls_client);
        Context->set_verify_mode(Ssl::verify_none);
        return Context;
    }

    auto CloseAndDrain(Prism::IoCarrier& Owner)
        -> Net::awaitable<CloseObservation>
    {
        CloseObservation Observation;
        const auto Closed = Owner.Close();
        Observation.Closed = Closed.has_value() || !Owner.IsOpen();
        if (!Closed && Owner.IsOpen())
            Observation.CloseFailure = Closed.error();
        else if (Closed)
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

    auto CloseRoots(const std::shared_ptr<ScenarioState>& State)
        -> Net::awaitable<void>
    {
        if (State->InboundRoot)
        {
            const auto Closed = co_await CloseAndDrain(*State->InboundRoot);
            State->Outcome.InboundClosed = Closed.Closed;
            State->Outcome.InboundDispatched = Closed.Dispatched || !Closed.DispatchRequired;
            State->Outcome.InboundDrained = Closed.Drained;
            State->Outcome.InboundRetired = State->InboundRoot->Activity()->IsRetired();
        }
        if (State->OutboundRoot)
        {
            const auto Closed = co_await CloseAndDrain(*State->OutboundRoot);
            State->Outcome.OutboundClosed = Closed.Closed;
            State->Outcome.OutboundDispatched = Closed.Dispatched || !Closed.DispatchRequired;
            State->Outcome.OutboundDrained = Closed.Drained;
            State->Outcome.OutboundRetired = State->OutboundRoot->Activity()->IsRetired();
        }
        if (State->ClientTls)
        {
            const auto Closed = co_await CloseAndDrain(State->ClientTls->lowest_layer());
            State->Outcome.ClientClosed = Closed.Closed;
            State->Outcome.ClientDispatched = Closed.Dispatched || !Closed.DispatchRequired;
            State->Outcome.ClientDrained = Closed.Drained;
            const auto TlsDrained = co_await State->ClientTls->Activity()->Drain();
            State->Outcome.ClientDrained = State->Outcome.ClientDrained && TlsDrained.has_value();
            State->Outcome.ClientRetired = State->ClientTls->Activity()->IsRetired();
        }
        if (State->Upstream)
        {
            boost::system::error_code Ignored;
            State->Upstream->close(Ignored);
        }
    }

    auto CleanupSetup(const std::shared_ptr<ScenarioState>& State)
        -> Net::awaitable<void>
    {
        if (State->InboundSession)
        {
            if (State->Outcome.StreamsCommitted)
                (void)co_await State->InboundSession->FinishTransferred();
            else
                (void)State->InboundSession->Finish();
        }
        co_await CloseRoots(State);
        if (State->ResponseWrite)
        {
            while (!State->ResponseWrite->Completed && !State->TimedOut)
                co_await Net::post(State->Executor, Net::use_awaitable);
        }
        if (State->ClientRead)
        {
            while (!State->ClientRead->Completed && !State->TimedOut)
                co_await Net::post(State->Executor, Net::use_awaitable);
        }
    }

    auto PrepareScenario(const std::shared_ptr<ScenarioState>& State)
        -> Net::awaitable<std::optional<ActiveScenario>>
    {
        const auto HandshakeDeadline =
            std::chrono::steady_clock::now() + Prism::Transport::Encrypted::DefaultHandshakeTimeout;
        auto ServerHandshake = Prism::Transport::Encrypted::SslHandshake(
            {State->ServerSocket, *State->ServerContext, HandshakeDeadline});
        auto ClientHandshake = [State]() -> Net::awaitable<boost::system::error_code>
        {
            boost::system::error_code Error;
            co_await State->ClientTls->async_handshake(Ssl::stream_base::client,
                                                       Net::redirect_error(Net::use_awaitable, Error));
            co_return Error;
        };

        using Net::experimental::awaitable_operators::operator&&;
        auto [ServerResult, ClientError] = co_await (std::move(ServerHandshake) && ClientHandshake());
        State->Outcome.ServerHandshakeSucceeded = ServerResult.Failure.Succeeded() && ServerResult.Stream;
        State->Outcome.ClientHandshakeSucceeded = !ClientError;
        if (!State->Outcome.ServerHandshakeSucceeded || !State->Outcome.ClientHandshakeSucceeded)
        {
            State->Outcome.FailedPhase = "tls-handshake";
            co_return std::nullopt;
        }

        State->Inbound = std::make_shared<Prism::Transport::Encrypted>(std::move(ServerResult.Stream));
        State->InboundRoot = State->Inbound;
        State->OutboundRoot = State->OutboundSocket;
        auto InboundRoot = State->InboundRoot;
        State->InboundSession = co_await Prism::Transport::RelaySess::Open(InboundRoot, State->Executor);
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

        State->Lifetime = std::make_shared<Prism::Transport::ConnLife>(State->Executor);
        if (!State->InboundSession->PrepareStream(State->Lifetime))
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
        State->TlsWrite = std::make_shared<WriteObservation>();
        State->Outcome.SetupCompleted = true;
        co_return ActiveScenario{
            std::make_unique<WriteObservedByteStream>(std::move(*Committed), State->TlsWrite),
            std::move(OutboundStream)};
    }

    auto StartLane(const std::shared_ptr<ScenarioState>& State, ActiveScenario& Active)
        -> bool
    {
        auto Directions = State->Lifetime->AcquireDirections();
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

    auto StartResponseWrite(const std::shared_ptr<ScenarioState>& State)
        -> void
    {
        auto Response = std::make_shared<ResponseWriteState>();
        Response->Payload.resize(ResponseSize);
        for (std::size_t Index = 0; Index < Response->Payload.size(); ++Index)
            Response->Payload[Index] = static_cast<std::byte>(0x5aU + (Index & 0x3fU));
        State->ResponseWrite = Response;
        Net::co_spawn(
            State->Executor,
            [State, Response]() -> Net::awaitable<void>
            {
                Response->Started = true;
                Response->Bytes =
                    co_await Net::async_write(*State->Upstream, Net::buffer(Response->Payload),
                                              Net::redirect_error(Net::use_awaitable, Response->Error));
                Response->Completed = true;
            },
            Net::detached);
    }

    /**
     * @brief 接收 TLS 响应并记录 EOF、错误或超长结果。
     * @param State 借用的场景句柄，须保持有效至协程结束。
     * @param Read 借用的读取结果句柄，须保持有效至协程结束。
     * @return 等待读取结束，结果写入 Read。
     */
    auto ReadClientResponse(const std::shared_ptr<ScenarioState>& State,
                            const std::shared_ptr<ClientReadState>& Read)
        -> Net::awaitable<void>
    {
        std::array<std::byte, ReadBufferSize> Buffer{};
        while (!State->TimedOut)
        {
            boost::system::error_code Error;
            const auto Bytes = co_await State->ClientTls->async_read_some(
                Net::buffer(Buffer), Net::redirect_error(Net::use_awaitable, Error));
            if (Error == Net::error::eof)
            {
                Read->Eof = true;
                Read->Error = Error;
                Read->Completed = true;
                co_return;
            }
            if (Error)
            {
                Read->Error = Error;
                Read->Completed = true;
                co_return;
            }
            if (Bytes == 0U)
            {
                Read->Error = Net::error::eof;
                Read->Completed = true;
                co_return;
            }
            Read->Bytes.insert(Read->Bytes.end(), Buffer.begin(),
                               Buffer.begin() + static_cast<std::ptrdiff_t>(Bytes));
            if (Read->Bytes.size() > ResponseSize)
            {
                Read->Extra = true;
                Read->Completed = true;
                co_return;
            }
        }
        Read->Completed = true;
    }

    auto StartClientRead(const std::shared_ptr<ScenarioState>& State)
        -> void
    {
        auto Read = std::make_shared<ClientReadState>();
        Read->Bytes.reserve(ResponseSize + ReadBufferSize);
        State->ClientRead = Read;
        Net::co_spawn(
            State->Executor,
            [State, Read]() { return ReadClientResponse(State, Read); },
            Net::detached);
    }

    auto FinishAndCleanup(const std::shared_ptr<ScenarioState>& State)
        -> Net::awaitable<void>
    {
        if (State->InboundSession)
        {
            const auto Finished = co_await State->InboundSession->FinishTransferred();
            State->Outcome.FinishTransferredSucceeded = Finished.has_value();
        }
        co_await CloseRoots(State);
        if (State->ResponseWrite)
        {
            while (!State->ResponseWrite->Completed && !State->TimedOut)
                co_await Net::post(State->Executor, Net::use_awaitable);
        }
        if (State->ClientRead)
        {
            while (!State->ClientRead->Completed && !State->TimedOut)
                co_await Net::post(State->Executor, Net::use_awaitable);
        }
    }

    auto RunScenario(const std::shared_ptr<ScenarioState> State)
        -> Net::awaitable<void>
    {
        auto Active = co_await PrepareScenario(State);
        if (!Active)
        {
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

        while (!State->TimedOut &&
               !(State->TlsWrite->Entered.load(std::memory_order_acquire) &&
                 !State->TlsWrite->Completed.load(std::memory_order_acquire)))
        {
            co_await Net::post(State->Executor, Net::use_awaitable);
        }
        if (State->TimedOut)
        {
            State->Outcome.FailedPhase = "t65 timeout before pending reverse write";
            co_return;
        }
        State->Outcome.PendingObserved = true;
        State->Outcome.ShutdownStartedWhilePending =
            !State->TlsWrite->Completed.load(std::memory_order_acquire);
        State->ClientShutdownCalls.fetch_add(1U, std::memory_order_acq_rel);
        const auto Shutdown = co_await State->ClientTls->WriteShutdownRelay();
        State->Outcome.ClientShutdownCompleted = Shutdown.has_value();
        State->Outcome.ClientShutdownCalls = State->ClientShutdownCalls.load(std::memory_order_acquire);
        if (!Shutdown)
        {
            State->Outcome.FailedPhase = "client-tls-close-notify";
            co_return;
        }

        StartClientRead(State);
        while (!State->TimedOut && !State->ResponseWrite->Completed)
            co_await Net::post(State->Executor, Net::use_awaitable);
        State->Outcome.ResponseStarted = State->ResponseWrite->Started;
        State->Outcome.ResponseCompleted = State->ResponseWrite->Completed;
        State->Outcome.ResponseBytes = State->ResponseWrite->Bytes;
        if (!State->ResponseWrite->Completed)
        {
            State->Outcome.FailedPhase = "reverse-response-write-not-completed";
            co_return;
        }

        boost::system::error_code ShutdownError;
        State->Upstream->shutdown(Tcp::socket::shutdown_send, ShutdownError);
        State->Outcome.UpstreamShutdownRequested = !ShutdownError;
        if (ShutdownError)
        {
            State->Outcome.FailedPhase = "upstream-shutdown-send";
            co_return;
        }
        while (!State->TimedOut && !State->ClientRead->Completed)
            co_await Net::post(State->Executor, Net::use_awaitable);
        State->Outcome.ClientReadCompleted = State->ClientRead->Completed;
        State->Outcome.ClientEofAfterPayload = State->ClientRead->Eof;
        State->Outcome.ClientBytes = State->ClientRead->Bytes.size();
        State->Outcome.ClientPayloadMatched = State->ClientRead->Bytes == State->ResponseWrite->Payload;
        State->Outcome.ClientWriteBytes = State->TlsWrite->Bytes.load(std::memory_order_acquire);
        State->Outcome.ServerShutdownCalls = State->TlsWrite->ShutdownCalls.load(std::memory_order_acquire);
        State->Outcome.ServerShutdownCompletions =
            State->TlsWrite->ShutdownCompletions.load(std::memory_order_acquire);
        while (!State->TimedOut && !State->Lane->Finished.load(std::memory_order_acquire))
            co_await Net::post(State->Executor, Net::use_awaitable);
        if (!State->Lane->Finished.load(std::memory_order_acquire))
        {
            State->Outcome.FailedPhase = "relay-lane-not-finished";
            co_return;
        }
        State->Outcome.LaneCompletionCount = State->Lane->CompletionCount.load(std::memory_order_acquire);
        State->Outcome.LaneFailure = State->Lane->Result.Failure;
        co_await FinishAndCleanup(State);
    }

    auto RunScenarioTest()
        -> std::shared_ptr<ScenarioState>
    {
        auto Context = std::make_shared<Net::io_context>();
        const auto Executor = Net::make_strand(Net::any_io_executor(Context->get_executor()));
        auto State = std::make_shared<ScenarioState>(Context, Executor);
        auto TlsSockets = ConnectLoopbackPair(Executor);
        auto UpstreamSockets = ConnectLoopbackPair(Executor);
        State->ServerContext = MakeServerContext();
        State->ClientContext = MakeClientContext();
        State->ServerSocket = std::make_shared<Prism::Transport::Reliable>(std::move(TlsSockets.Server));
        State->OutboundSocket =
            std::make_shared<Prism::Transport::Reliable>(std::move(UpstreamSockets.Server));
        State->Upstream = std::make_shared<Tcp::socket>(std::move(UpstreamSockets.Peer));
        auto ClientCarrier = std::make_shared<Prism::Transport::Reliable>(std::move(TlsSockets.Peer));
        State->ServerSocket->NativeSocket().set_option(Net::socket_base::send_buffer_size(4096));
        ClientCarrier->NativeSocket().set_option(Net::socket_base::receive_buffer_size(4096));
        State->ClientTls = std::make_shared<Prism::Transport::TlsStream>(
            Prism::Transport::Connector(std::move(ClientCarrier)), *State->ClientContext);
        State->Bytes = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{Prism::Transport::BufferPool::BlockSize, 16U});
        State->RelayBuffers = std::make_shared<Prism::Transport::BufferPool>(State->Bytes, Executor);

        Net::steady_timer Deadline(Executor);
        Deadline.expires_after(ScenarioDeadline);
        Deadline.async_wait(TimeoutCallback{State});
        Net::co_spawn(State->Executor, RunScenario(State),
                      [State, &Deadline](std::exception_ptr Error)
                      {
                          if (Error)
                              State->Outcome.Exception = std::move(Error);
                          State->Outcome.Completed = true;
                          (void)Deadline.cancel();
                      });
        Context->run();
        State->Outcome.TimedOut = State->TimedOut;
        if (State->Outcome.Exception)
            std::rethrow_exception(State->Outcome.Exception);
        return State;
    }
} // namespace

TEST(StreamRelayCancellation, TlsCloseNotifyConcurrentWithPendingReverseWrite)
{
    auto State = RunScenarioTest();
    const auto& Outcome = State->Outcome;
    ASSERT_FALSE(Outcome.TimedOut) << "T65 INCONCLUSIVE/BLOCK: watchdog expired";
    ASSERT_TRUE(Outcome.Completed);
    ASSERT_TRUE(Outcome.SetupCompleted);
    EXPECT_TRUE(Outcome.ServerHandshakeSucceeded);
    EXPECT_TRUE(Outcome.ClientHandshakeSucceeded);
    EXPECT_TRUE(Outcome.StreamsCommitted);
    EXPECT_TRUE(Outcome.LaneSpawned);
    EXPECT_TRUE(Outcome.PendingObserved)
        << "T65 INCONCLUSIVE/BLOCK: pending reverse TLS write was not observed; phase="
        << Outcome.FailedPhase;
    EXPECT_TRUE(Outcome.ShutdownStartedWhilePending)
        << "T65 did not start close_notify while the reverse write was pending";
    EXPECT_EQ(Outcome.ClientShutdownCalls, 1U);
    EXPECT_TRUE(Outcome.ClientShutdownCompleted);
    EXPECT_TRUE(Outcome.ResponseStarted);
    EXPECT_TRUE(Outcome.ResponseCompleted);
    EXPECT_FALSE(State->ResponseWrite->Error);
    EXPECT_EQ(Outcome.ResponseBytes, ResponseSize);
    EXPECT_EQ(State->ClientRead->Error, Net::error::eof);
    EXPECT_TRUE(State->ClientRead->Eof);
    EXPECT_TRUE(Outcome.ClientEofAfterPayload);
    EXPECT_TRUE(Outcome.ClientPayloadMatched);
    EXPECT_EQ(Outcome.ClientBytes, ResponseSize);
    EXPECT_EQ(Outcome.ClientWriteBytes, ResponseSize);
    EXPECT_EQ(State->TlsWrite->ConcurrentCalls.load(std::memory_order_acquire), 0U);
    EXPECT_EQ(State->Lane->Result.Total[0], 0U);
    EXPECT_EQ(State->Lane->Result.Total[1], ResponseSize);
    EXPECT_EQ(Outcome.ServerShutdownCalls, 1U);
    EXPECT_EQ(Outcome.ServerShutdownCompletions, 1U);
    EXPECT_TRUE(Outcome.UpstreamShutdownRequested);
    EXPECT_TRUE(Outcome.LaneFinished);
    EXPECT_EQ(Outcome.LaneCompletionCount, 1U);
    EXPECT_TRUE(Outcome.LaneFailure.Succeeded());
    EXPECT_TRUE(Outcome.FinishTransferredSucceeded);
    EXPECT_TRUE(Outcome.InboundClosed);
    EXPECT_TRUE(Outcome.OutboundClosed);
    EXPECT_TRUE(Outcome.ClientClosed);
    EXPECT_TRUE(Outcome.InboundDispatched);
    EXPECT_TRUE(Outcome.OutboundDispatched);
    EXPECT_TRUE(Outcome.ClientDispatched);
    EXPECT_TRUE(Outcome.InboundDrained);
    EXPECT_TRUE(Outcome.OutboundDrained);
    EXPECT_TRUE(Outcome.ClientDrained);
    EXPECT_TRUE(Outcome.ClientRetired);
    EXPECT_TRUE(Outcome.InboundRetired);
    EXPECT_TRUE(Outcome.OutboundRetired);
    EXPECT_TRUE(Outcome.FailedPhase.empty()) << Outcome.FailedPhase;
}
