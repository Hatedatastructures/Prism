/** @file TlsMix.cpp @brief TLS 与已提交 Replay 混合回退的真实 socket 回归。 */
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Net/Relay/Relay.hpp>
#include <Prism/Transport/BufferPool.hpp>
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Encrypted.hpp>
#include <Prism/Transport/RelaySess.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/ReplayIo.hpp>
#include <Prism/Transport/TlsStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ssl.hpp>
#include <gtest/gtest.h>

#include <array>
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

namespace
{
    namespace Net = boost::asio;
    namespace Ssl = Net::ssl;
    using Tcp = Net::ip::tcp;

    constexpr std::size_t RelayBufferSize{4U * 1024U};
    constexpr std::size_t RequestSize{20U * 1024U};
    constexpr std::size_t ResponseSize{24U * 1024U};
    constexpr std::size_t ReverseSize{18U * 1024U};
    constexpr auto ScenarioDeadline{std::chrono::seconds(10)};

    /** @brief 持有测试连接的一对 TCP 套接字。 */
    struct SocketPair final
    {
        Tcp::socket Server;
        Tcp::socket Peer;
    };

    /** @brief 保存场景取消信号、载体弱引用与超时状态。 */
    struct ScenarioControl final
    {
        Net::cancellation_signal Cancellation;
        std::weak_ptr<Prism::IoCarrier> Inbound;
        std::weak_ptr<Prism::IoCarrier> Outbound;
        bool TimedOut{false};
    };

    /** @brief 记录关闭交付、派发、排空和错误。 */
    struct CloseObservation final
    {
        bool CloseDelivered{false};
        bool CloseDispatched{false};
        bool Drained{false};
        bool Closed{false};
        Prism::Fault::Failure CloseFailure{};
        Prism::Fault::Failure DispatchFailure{};
        Prism::Fault::Failure DrainFailure{};
    };

    /** @brief 记录 TLS 回退中继场景的阶段及资源结果。 */
    struct ScenarioOutcome final
    {
        bool Completed{false};
        bool SetupCompleted{false};
        bool ServerHandshakeSucceeded{false};
        bool ClientHandshakeSucceeded{false};
        bool InboundSessionOpened{false};
        bool InboundSessionNotDirect{false};
        bool InboundSessionFinished{false};
        bool InboundSessionRetirementReturned{false};
        bool ReplayCommitted{false};
        bool RelaySpawned{false};
        bool RequestWritten{false};
        bool RequestMatched{false};
        bool ResponseWritten{false};
        bool ResponseMatched{false};
        bool TlsHalfCloseCompleted{false};
        bool UpstreamEofObserved{false};
        bool ReverseWritten{false};
        bool ReverseMatched{false};
        bool RelayFinished{false};
        bool RelayCanceled{false};
        bool InboundClosed{false};
        bool OutboundClosed{false};
        bool InboundDrained{false};
        bool OutboundDrained{false};
        bool InboundRetired{false};
        bool OutboundRetired{false};
        bool ClientClosed{false};
        bool ClientDrained{false};
        bool ClientRetired{false};
        CloseObservation InboundSessionCleanup;
        CloseObservation ClientClose;
        Prism::Fault::Failure InboundSessionOpenFailure{};
        Prism::Fault::Failure InboundSessionFinishFailure{};
        Prism::Fault::Failure InboundDrainFailure{};
        Prism::Fault::Failure OutboundDrainFailure{};
        Prism::Fault::Failure ClientDrainFailure{};
        std::size_t RemainingRelayLeases{0};
        std::string FailedPhase;
        Prism::Fault::Failure RelayFailure;
        std::exception_ptr Exception;
    };

    /** @brief 测试场景的共享资源与借用对象；借用对象须存活至相关回调结束。 */
    struct ScenarioRequest final
    {
        Net::any_io_executor Executor;
        std::shared_ptr<Prism::Transport::Reliable> ServerSocket;
        std::shared_ptr<Prism::Transport::Reliable> OutboundSocket;
        std::shared_ptr<Prism::Transport::TlsStream> ClientTls;
        Tcp::socket& Upstream;
        Ssl::context& ServerContext;
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
        std::shared_ptr<Prism::Transport::BufferPool> RelayBuffers;
        ScenarioControl& Control;
        ScenarioOutcome& Outcome;
    };

    /** @brief 保存中继完成标志、结果和异常。 */
    struct RelayObservation final
    {
        std::exception_ptr Exception;
        Prism::Network::Relay::Result Result;
        bool Finished{false};
    };

    using RelaySignal = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 持有 TLS 回退场景使用的加密、回放和根载体。 */
    struct ActiveScenario final
    {
        std::shared_ptr<Prism::Transport::Encrypted> Inbound;
        std::shared_ptr<Prism::Transport::ReplayIo> Replay;
        std::shared_ptr<Prism::IoCarrier> InboundRoot;
        std::shared_ptr<Prism::IoCarrier> OutboundRoot;
    };

    /** @brief 持有中继完成通知和结果观测状态。 */
    struct RelayRun final
    {
        std::shared_ptr<RelaySignal> Done;
        std::shared_ptr<RelayObservation> Observation;
    };

    /** @brief 超时后取消中继并关闭连接；借用对象须存活至回调结束。 */
    struct TimeoutCallback final
    {
        ScenarioControl& Control;
        std::shared_ptr<Prism::Transport::TlsStream> ClientTls;
        Tcp::socket& Upstream;

        auto operator()(const boost::system::error_code Error) const
            -> void
        {
            if (Error)
            {
                return;
            }
            Control.TimedOut = true;
            Control.Cancellation.emit(Net::cancellation_type::terminal);
            if (auto Inbound = Control.Inbound.lock())
            {
                (void)Inbound->Cancel();
                (void)Inbound->Close();
            }
            if (auto Outbound = Control.Outbound.lock())
            {
                (void)Outbound->Cancel();
                (void)Outbound->Close();
            }
            boost::system::error_code CloseError;
            (void)ClientTls->lowest_layer().Cancel();
            (void)ClientTls->lowest_layer().Close();
            Upstream.close(CloseError);
        }
    };

    template <std::size_t Size>
    [[nodiscard]] auto MakePattern(const std::uint8_t Seed)
        -> std::array<std::byte, Size>
    {
        std::array<std::byte, Size> Result{};
        for (std::size_t Index = 0; Index < Result.size(); ++Index)
        {
            const auto Value =
                static_cast<std::uint8_t>((Seed + static_cast<std::uint8_t>(Index * 31U) + 1U) & 0xffU);
            Result[Index] = static_cast<std::byte>(Value);
        }
        return Result;
    }

    [[nodiscard]] auto ConnectLoopbackPair(const Net::any_io_executor& Executor)
        -> SocketPair
    {
        Tcp::acceptor Acceptor(Executor, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        Tcp::socket Peer(Executor);
        boost::system::error_code Error;
        Peer.connect(Acceptor.local_endpoint(), Error);
        if (Error)
        {
            throw boost::system::system_error(Error);
        }
        auto Server = Acceptor.accept(Error);
        if (Error)
        {
            throw boost::system::system_error(Error);
        }
        return SocketPair{std::move(Server), std::move(Peer)};
    }

    [[nodiscard]] auto ConfigureServerContext()
        -> Ssl::context
    {
        Ssl::context Context(Ssl::context::tls_server);
        boost::system::error_code Error;
        const auto Repository = std::filesystem::path{PRISM_TEST_REPO_ROOT};
        Context.use_certificate_chain_file((Repository / "cert.pem").generic_string(), Error);
        if (Error)
        {
            throw boost::system::system_error(Error);
        }
        Context.use_private_key_file((Repository / "key.pem").generic_string(), Ssl::context::pem, Error);
        if (Error)
        {
            throw boost::system::system_error(Error);
        }
        return Context;
    }

    [[nodiscard]] auto ConfigureClientContext()
        -> Ssl::context
    {
        Ssl::context Context(Ssl::context::tls_client);
        Context.set_verify_mode(Ssl::verify_none);
        return Context;
    }

    auto ReadExact(Tcp::socket& Socket, const std::span<std::byte> Buffer, boost::system::error_code& Error)
        -> Net::awaitable<void>
    {
        co_await Net::async_read(Socket, Net::buffer(Buffer), Net::redirect_error(Net::use_awaitable, Error));
    }

    auto WriteExact(Tcp::socket& Socket, const std::span<const std::byte> Buffer,
                    boost::system::error_code& Error)
        -> Net::awaitable<void>
    {
        co_await Net::async_write(Socket, Net::buffer(Buffer),
                                  Net::redirect_error(Net::use_awaitable, Error));
    }

    auto ReadExact(Prism::Transport::TlsStream& Stream, const std::span<std::byte> Buffer,
                   boost::system::error_code& Error)
        -> Net::awaitable<void>
    {
        co_await Net::async_read(Stream, Net::buffer(Buffer), Net::redirect_error(Net::use_awaitable, Error));
    }

    auto WriteExact(Prism::Transport::TlsStream& Stream, const std::span<const std::byte> Buffer,
                    boost::system::error_code& Error)
        -> Net::awaitable<void>
    {
        co_await Net::async_write(Stream, Net::buffer(Buffer),
                                  Net::redirect_error(Net::use_awaitable, Error));
    }

    /**
     * @brief 请求关闭并记录命令派发、活动排空与开放状态。
     * @param Owner 借用的载体，须存活至协程完成。
     * @return 等待处理结束，分别记录关闭、派发与排空结果；关闭失败时不等待派发。
     */
    auto CloseAndDrain(Prism::IoCarrier& Owner)
        -> Net::awaitable<CloseObservation>
    {
        CloseObservation Observation;
        const auto Close = Owner.Close();
        Observation.CloseDelivered = Close.has_value();
        if (!Close)
        {
            Observation.CloseFailure = Close.error();
        }
        else
        {
            const auto Dispatched = co_await Owner.AwaitCloseDispatch();
            Observation.CloseDispatched = Dispatched.has_value();
            if (!Dispatched)
            {
                Observation.DispatchFailure = Dispatched.error();
            }
        }
        const auto Drained = co_await Owner.Activity()->Drain();
        Observation.Drained = Drained.has_value();
        if (!Drained)
        {
            Observation.DrainFailure = Drained.error();
        }
        Observation.Closed = !Owner.IsOpen();
        co_return Observation;
    }

    auto VerifyInboundTlsReservation(ScenarioRequest& Request,
                                     const std::shared_ptr<Prism::Transport::Encrypted>& Inbound)
        -> Net::awaitable<bool>
    {
        std::shared_ptr<Prism::IoCarrier> InboundRoot = Inbound;
        auto Session = co_await Prism::Transport::RelaySess::Open(InboundRoot, Request.Executor);
        Request.Outcome.InboundSessionOpened = Session != nullptr;
        if (!Session)
        {
            Request.Outcome.InboundSessionOpenFailure = {Prism::Fault::Code::NotSupported};
            Request.Outcome.InboundSessionCleanup = co_await CloseAndDrain(*InboundRoot);
            co_return false;
        }

        Request.Outcome.InboundSessionNotDirect = !Session->CanPumpDirect();
        const auto Finished = Session->Finish();
        Request.Outcome.InboundSessionFinished = Finished.has_value();
        if (Finished)
        {
            Request.Outcome.InboundSessionRetirementReturned = !Session->HasPendingRetirement();
        }
        if (!Finished || !Request.Outcome.InboundSessionRetirementReturned)
        {
            if (!Finished)
            {
                Request.Outcome.InboundSessionFinishFailure = Finished.error();
            }
            else
            {
                Request.Outcome.InboundSessionFinishFailure = {Prism::Fault::Code::Blocked};
            }
            (void)InboundRoot->Cancel();
            (void)InboundRoot->Close();
            Session.reset();
            Request.Outcome.InboundSessionCleanup = co_await CloseAndDrain(*InboundRoot);
            co_return false;
        }
        Session.reset();
        co_return true;
    }

    auto PrepareScenario(ScenarioRequest& Request)
        -> Net::awaitable<std::optional<ActiveScenario>>
    {
        const auto HandshakeDeadline =
            std::chrono::steady_clock::now() + Prism::Transport::Encrypted::DefaultHandshakeTimeout;
        auto ServerHandshake = Prism::Transport::Encrypted::SslHandshake(
            {Request.ServerSocket, Request.ServerContext, HandshakeDeadline});
        auto ClientHandshake = [&Request]() -> Net::awaitable<boost::system::error_code>
        {
            boost::system::error_code Error;
            co_await Request.ClientTls->async_handshake(Ssl::stream_base::client,
                                                        Net::redirect_error(Net::use_awaitable, Error));
            co_return Error;
        };

        using Net::experimental::awaitable_operators::operator&&;
        auto [ServerResult, ClientHandshakeError] =
            co_await (std::move(ServerHandshake) && ClientHandshake());
        Request.Outcome.ServerHandshakeSucceeded = ServerResult.Failure.Succeeded() && ServerResult.Stream;
        Request.Outcome.ClientHandshakeSucceeded = !ClientHandshakeError;
        if (!Request.Outcome.ServerHandshakeSucceeded || !Request.Outcome.ClientHandshakeSucceeded)
        {
            Request.Outcome.FailedPhase = "tls-handshake server=" + ServerResult.Failure.Native.message() +
                " client=" + ClientHandshakeError.message();
            co_return std::nullopt;
        }

        auto Inbound = std::make_shared<Prism::Transport::Encrypted>(std::move(ServerResult.Stream));
        if (!co_await VerifyInboundTlsReservation(Request, Inbound))
        {
            Request.Outcome.FailedPhase = "inbound-relay-session";
            co_return std::nullopt;
        }
        auto ReplayResult = Prism::Transport::ReplayIo::Create(
            Request.OutboundSocket,
            {RelayBufferSize, Prism::Transport::ReplayMode::Candidate, Request.Bytes});
        if (!ReplayResult)
        {
            Request.Outcome.FailedPhase = "replay-create";
            co_return std::nullopt;
        }
        auto Replay = std::move(*ReplayResult);
        Replay->Commit();
        Request.Outcome.ReplayCommitted = !Replay->CanRewind();

        std::shared_ptr<Prism::IoCarrier> InboundRoot = Inbound;
        std::shared_ptr<Prism::IoCarrier> OutboundRoot = Replay;
        ActiveScenario Active{Inbound, Replay, std::move(InboundRoot), std::move(OutboundRoot)};
        Request.Control.Inbound = Active.InboundRoot;
        Request.Control.Outbound = Active.OutboundRoot;
        Request.Outcome.SetupCompleted = true;
        co_return Active;
    }

    /**
     * @brief 启动中继并由完成回调记录结果。
     * @param Request 借用的场景请求；其 Outcome 须存活至完成回调结束。
     * @param Active 持有两端载体的场景状态。
     * @return 用于等待完成并读取结果的共享状态。
     */
    auto StartRelay(ScenarioRequest& Request, const ActiveScenario& Active)
        -> RelayRun
    {
        RelayRun Run{std::make_shared<RelaySignal>(Request.Executor, 1),
                     std::make_shared<RelayObservation>()};
        auto RelayCompletion =
            [Outcome = &Request.Outcome, RelayDone = Run.Done,
             RelayState = Run.Observation](std::exception_ptr Error, Prism::Network::Relay::Result Result)
        {
            RelayState->Exception = std::move(Error);
            RelayState->Result = std::move(Result);
            RelayState->Finished = true;
            Outcome->RelayFinished = true;
            (void)RelayDone->try_send(boost::system::error_code{});
        };
        Prism::Network::Relay::Request RelayRequest{.Inbound = Active.InboundRoot,
                                                    .Outbound = Active.OutboundRoot,
                                                    .BufferSize = RelayBufferSize,
                                                    .IdleTimeout = std::chrono::milliseconds::zero(),
                                                    .Bytes = Request.Bytes,
                                                    .RelayBuffers = Request.RelayBuffers};
        Net::co_spawn(Request.Executor, Prism::Network::Relay::Run(std::move(RelayRequest)),
                      Net::bind_cancellation_slot(Request.Control.Cancellation.slot(), RelayCompletion));
        Request.Outcome.RelaySpawned = true;
        return Run;
    }

    auto ExchangeUploadAndResponse(ScenarioRequest& Request)
        -> Net::awaitable<void>
    {
        const auto RequestBytes = MakePattern<RequestSize>(0x19U);
        const auto ResponseBytes = MakePattern<ResponseSize>(0x53U);
        std::array<std::byte, RequestSize> SeenRequest{};
        std::array<std::byte, ResponseSize> SeenResponse{};
        boost::system::error_code Error;

        co_await WriteExact(*Request.ClientTls, RequestBytes, Error);
        Request.Outcome.RequestWritten = !Error;
        if (Error)
        {
            Request.Outcome.FailedPhase = "client-request-write: " + Error.message();
        }
        else
        {
            co_await ReadExact(Request.Upstream, SeenRequest, Error);
            if (Error)
            {
                Request.Outcome.FailedPhase = "upstream-request-read: " + Error.message();
            }
            else
            {
                Request.Outcome.RequestMatched = SeenRequest == RequestBytes;
                if (!Request.Outcome.RequestMatched)
                {
                    Request.Outcome.FailedPhase = "upstream-request-mismatch";
                }
            }
        }

        if (Request.Outcome.RequestMatched)
        {
            co_await WriteExact(Request.Upstream, ResponseBytes, Error);
            Request.Outcome.ResponseWritten = !Error;
            if (Error)
            {
                Request.Outcome.FailedPhase = "upstream-response-write: " + Error.message();
            }
            else
            {
                co_await ReadExact(*Request.ClientTls, SeenResponse, Error);
                if (Error)
                {
                    Request.Outcome.FailedPhase = "client-response-read: " + Error.message();
                }
                else
                {
                    Request.Outcome.ResponseMatched = SeenResponse == ResponseBytes;
                    if (!Request.Outcome.ResponseMatched)
                    {
                        Request.Outcome.FailedPhase = "client-response-mismatch";
                    }
                }
            }
        }
    }

    auto ExchangeReverseAfterHalfClose(ScenarioRequest& Request)
        -> Net::awaitable<void>
    {
        const auto ReverseBytes = MakePattern<ReverseSize>(0x91U);
        std::array<std::byte, ReverseSize> SeenReverse{};
        boost::system::error_code Error;
        if (Request.Outcome.ResponseMatched)
        {
            // 等待 Prism TLS engine 将 close_notify 经底层 BIO 真正写入 socket。
            const auto Shutdown = co_await Request.ClientTls->WriteShutdownRelay();
            Request.Outcome.TlsHalfCloseCompleted = Shutdown.has_value();
            if (!Shutdown)
            {
                Request.Outcome.FailedPhase = "client-tls-close-notify: " + Shutdown.error().Native.message();
            }
            else
            {
                std::array<std::byte, 1> Tail{};
                co_await ReadExact(Request.Upstream, Tail, Error);
                Request.Outcome.UpstreamEofObserved = Error == Net::error::eof;
                if (!Request.Outcome.UpstreamEofObserved)
                {
                    if (Error)
                    {
                        Request.Outcome.FailedPhase = "upstream-half-close: " + Error.message();
                    }
                    else
                    {
                        Request.Outcome.FailedPhase = "upstream-half-close-bytes";
                    }
                }
            }
        }

        if (Request.Outcome.UpstreamEofObserved)
        {
            co_await WriteExact(Request.Upstream, ReverseBytes, Error);
            Request.Outcome.ReverseWritten = !Error;
            if (Error)
            {
                Request.Outcome.FailedPhase = "reverse-write: " + Error.message();
            }
            else
            {
                co_await ReadExact(*Request.ClientTls, SeenReverse, Error);
                if (Error)
                {
                    Request.Outcome.FailedPhase = "reverse-read: " + Error.message();
                }
                else
                {
                    Request.Outcome.ReverseMatched = SeenReverse == ReverseBytes;
                    if (!Request.Outcome.ReverseMatched)
                    {
                        Request.Outcome.FailedPhase = "reverse-mismatch";
                    }
                }
            }
        }
    }

    auto FinishScenario(ScenarioRequest& Request, const ActiveScenario& Active, const RelayRun& Run)
        -> Net::awaitable<void>
    {
        Request.Control.Cancellation.emit(Net::cancellation_type::terminal);
        if (!Run.Observation->Finished)
        {
            boost::system::error_code WaitError;
            co_await Run.Done->async_receive(Net::redirect_error(Net::use_awaitable, WaitError));
        }
        Request.Outcome.Exception = Run.Observation->Exception;
        Request.Outcome.RelayFailure = Run.Observation->Result.Failure;
        Request.Outcome.RelayCanceled = Run.Observation->Result.Failure.Code == Prism::Fault::Code::Canceled;

        Request.Outcome.InboundClosed = !Active.InboundRoot->IsOpen();
        Request.Outcome.OutboundClosed = !Active.OutboundRoot->IsOpen();
        const auto InboundDrain = co_await Active.InboundRoot->Activity()->Drain();
        Request.Outcome.InboundDrained = InboundDrain.has_value();
        if (!InboundDrain)
        {
            Request.Outcome.InboundDrainFailure = InboundDrain.error();
        }
        const auto OutboundDrain = co_await Active.OutboundRoot->Activity()->Drain();
        Request.Outcome.OutboundDrained = OutboundDrain.has_value();
        if (!OutboundDrain)
        {
            Request.Outcome.OutboundDrainFailure = OutboundDrain.error();
        }
        Request.Outcome.InboundRetired = Active.InboundRoot->Activity()->IsRetired();
        Request.Outcome.OutboundRetired = Active.OutboundRoot->Activity()->IsRetired();
        if (Request.RelayBuffers)
        {
            Request.Outcome.RemainingRelayLeases = Request.RelayBuffers->ActiveLeases();
            Request.RelayBuffers->Trim();
        }

        Request.Outcome.ClientClose = co_await CloseAndDrain(Request.ClientTls->lowest_layer());
        Request.Outcome.ClientClosed = Request.Outcome.ClientClose.Closed;
        const auto ClientDrain = co_await Request.ClientTls->Activity()->Drain();
        Request.Outcome.ClientDrained = ClientDrain.has_value();
        if (!ClientDrain)
        {
            Request.Outcome.ClientDrainFailure = ClientDrain.error();
        }
        Request.Outcome.ClientRetired = Request.ClientTls->Activity()->IsRetired();

        boost::system::error_code Error;
        Request.Upstream.close(Error);
    }

    auto RunScenario(ScenarioRequest Request)
        -> Net::awaitable<void>
    {
        auto Active = co_await PrepareScenario(Request);
        if (!Active)
        {
            co_return;
        }
        auto Relay = StartRelay(Request, *Active);
        co_await ExchangeUploadAndResponse(Request);
        co_await ExchangeReverseAfterHalfClose(Request);
        co_await FinishScenario(Request, *Active, Relay);
    }

    auto ExpectScenarioOutcome(const ScenarioOutcome& Outcome, const bool WithRelayBuffers)
        -> void
    {
        EXPECT_TRUE(Outcome.SetupCompleted);
        EXPECT_TRUE(Outcome.ServerHandshakeSucceeded);
        EXPECT_TRUE(Outcome.ClientHandshakeSucceeded);
        EXPECT_TRUE(Outcome.InboundSessionOpened)
            << "code=" << static_cast<unsigned>(Outcome.InboundSessionOpenFailure.Code)
            << " native=" << Outcome.InboundSessionOpenFailure.Native.category().name() << ":"
            << Outcome.InboundSessionOpenFailure.Native.value();
        EXPECT_TRUE(Outcome.InboundSessionNotDirect);
        EXPECT_TRUE(Outcome.InboundSessionFinished)
            << "code=" << static_cast<unsigned>(Outcome.InboundSessionFinishFailure.Code)
            << " native=" << Outcome.InboundSessionFinishFailure.Native.category().name() << ":"
            << Outcome.InboundSessionFinishFailure.Native.value();
        EXPECT_TRUE(Outcome.InboundSessionRetirementReturned);
        if (!Outcome.InboundSessionOpened || !Outcome.InboundSessionFinished ||
            !Outcome.InboundSessionRetirementReturned)
        {
            EXPECT_TRUE(Outcome.InboundSessionCleanup.CloseDelivered)
                << "code=" << static_cast<unsigned>(Outcome.InboundSessionCleanup.CloseFailure.Code)
                << " native=" << Outcome.InboundSessionCleanup.CloseFailure.Native.category().name() << ":"
                << Outcome.InboundSessionCleanup.CloseFailure.Native.value();
            EXPECT_TRUE(Outcome.InboundSessionCleanup.CloseDispatched)
                << "code=" << static_cast<unsigned>(Outcome.InboundSessionCleanup.DispatchFailure.Code)
                << " native=" << Outcome.InboundSessionCleanup.DispatchFailure.Native.category().name() << ":"
                << Outcome.InboundSessionCleanup.DispatchFailure.Native.value();
            EXPECT_TRUE(Outcome.InboundSessionCleanup.Drained)
                << "code=" << static_cast<unsigned>(Outcome.InboundSessionCleanup.DrainFailure.Code)
                << " native=" << Outcome.InboundSessionCleanup.DrainFailure.Native.category().name() << ":"
                << Outcome.InboundSessionCleanup.DrainFailure.Native.value();
            EXPECT_TRUE(Outcome.InboundSessionCleanup.Closed);
        }
        EXPECT_TRUE(Outcome.ReplayCommitted);
        EXPECT_TRUE(Outcome.RelaySpawned);
        EXPECT_TRUE(Outcome.RequestWritten);
        EXPECT_TRUE(Outcome.RequestMatched);
        EXPECT_TRUE(Outcome.ResponseWritten);
        EXPECT_TRUE(Outcome.ResponseMatched);
        EXPECT_TRUE(Outcome.TlsHalfCloseCompleted);
        EXPECT_TRUE(Outcome.UpstreamEofObserved);
        EXPECT_TRUE(Outcome.ReverseWritten);
        EXPECT_TRUE(Outcome.ReverseMatched);
        EXPECT_TRUE(Outcome.RelayFinished);
        EXPECT_TRUE(Outcome.RelayCanceled) << "code=" << static_cast<unsigned>(Outcome.RelayFailure.Code)
                                           << " native=" << Outcome.RelayFailure.Native.category().name()
                                           << ":" << Outcome.RelayFailure.Native.value();
        EXPECT_TRUE(Outcome.InboundClosed);
        EXPECT_TRUE(Outcome.OutboundClosed);
        EXPECT_TRUE(Outcome.InboundDrained)
            << "code=" << static_cast<unsigned>(Outcome.InboundDrainFailure.Code)
            << " native=" << Outcome.InboundDrainFailure.Native.category().name() << ":"
            << Outcome.InboundDrainFailure.Native.value();
        EXPECT_TRUE(Outcome.OutboundDrained)
            << "code=" << static_cast<unsigned>(Outcome.OutboundDrainFailure.Code)
            << " native=" << Outcome.OutboundDrainFailure.Native.category().name() << ":"
            << Outcome.OutboundDrainFailure.Native.value();
        EXPECT_TRUE(Outcome.InboundRetired);
        EXPECT_TRUE(Outcome.OutboundRetired);
        EXPECT_TRUE(Outcome.ClientClose.CloseDelivered)
            << "code=" << static_cast<unsigned>(Outcome.ClientClose.CloseFailure.Code)
            << " native=" << Outcome.ClientClose.CloseFailure.Native.category().name() << ":"
            << Outcome.ClientClose.CloseFailure.Native.value();
        EXPECT_TRUE(Outcome.ClientClose.CloseDispatched)
            << "code=" << static_cast<unsigned>(Outcome.ClientClose.DispatchFailure.Code)
            << " native=" << Outcome.ClientClose.DispatchFailure.Native.category().name() << ":"
            << Outcome.ClientClose.DispatchFailure.Native.value();
        EXPECT_TRUE(Outcome.ClientClose.Drained)
            << "code=" << static_cast<unsigned>(Outcome.ClientClose.DrainFailure.Code)
            << " native=" << Outcome.ClientClose.DrainFailure.Native.category().name() << ":"
            << Outcome.ClientClose.DrainFailure.Native.value();
        EXPECT_TRUE(Outcome.ClientClosed);
        EXPECT_TRUE(Outcome.ClientDrained)
            << "code=" << static_cast<unsigned>(Outcome.ClientDrainFailure.Code)
            << " native=" << Outcome.ClientDrainFailure.Native.category().name() << ":"
            << Outcome.ClientDrainFailure.Native.value();
        EXPECT_TRUE(Outcome.ClientRetired);
        if (WithRelayBuffers)
        {
            EXPECT_EQ(Outcome.RemainingRelayLeases, 0U);
        }
        EXPECT_TRUE(Outcome.FailedPhase.empty()) << Outcome.FailedPhase;
    }

    auto RunTlsFallbackScenario(const bool WithRelayBuffers)
        -> void
    {
        ScenarioOutcome Outcome;
        Net::io_context Io;
        const auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        auto TlsSockets = ConnectLoopbackPair(Executor);
        auto UpstreamSockets = ConnectLoopbackPair(Executor);
        auto ServerContext = ConfigureServerContext();
        auto ClientContext = ConfigureClientContext();
        std::shared_ptr<Prism::IoCarrier> ClientCarrier =
            std::make_shared<Prism::Transport::Reliable>(std::move(TlsSockets.Peer));
        auto ClientTls = std::make_shared<Prism::Transport::TlsStream>(
            Prism::Transport::Connector(std::move(ClientCarrier)), ClientContext);
        auto ServerSocket = std::make_shared<Prism::Transport::Reliable>(std::move(TlsSockets.Server));
        auto OutboundSocket = std::make_shared<Prism::Transport::Reliable>(std::move(UpstreamSockets.Server));
        auto Upstream = std::move(UpstreamSockets.Peer);
        auto Bytes = std::make_shared<Prism::Memory::BytePool>(
            Prism::Memory::BytePoolOptions{Prism::Transport::BufferPool::BlockSize, 16U});
        std::shared_ptr<Prism::Transport::BufferPool> RelayBuffers;
        if (WithRelayBuffers)
        {
            RelayBuffers = std::make_shared<Prism::Transport::BufferPool>(Bytes, Executor);
        }

        ScenarioControl Control;
        Net::steady_timer Deadline(Io);
        Deadline.expires_after(ScenarioDeadline);
        Deadline.async_wait(TimeoutCallback{Control, ClientTls, Upstream});

        ScenarioRequest Request{Executor,      ServerSocket, OutboundSocket, ClientTls, Upstream,
                                ServerContext, Bytes,        RelayBuffers,   Control,   Outcome};
        Net::co_spawn(Executor, RunScenario(Request),
                      [&Deadline, &Outcome](std::exception_ptr Error)
                      {
                          if (Error)
                          {
                              Outcome.Exception = std::move(Error);
                          }
                          Outcome.Completed = true;
                          (void)Deadline.cancel();
                      });

        Io.run();
        Io.restart();
        Io.run();

        if (Outcome.Exception)
        {
            std::rethrow_exception(Outcome.Exception);
        }

        EXPECT_FALSE(Control.TimedOut);
        EXPECT_TRUE(Outcome.Completed);
        ExpectScenarioOutcome(Outcome, WithRelayBuffers);
    }

    TEST(StreamRelayCancellation, TlsEncryptedFallbackWithoutRelayBuffersPreservesPlaintextAndLifecycle)
    {
        RunTlsFallbackScenario(false);
    }

    TEST(StreamRelayCancellation, TlsEncryptedFallbackWithRelayBuffersPreservesPlaintextAndLifecycle)
    {
        RunTlsFallbackScenario(true);
    }
} // namespace
