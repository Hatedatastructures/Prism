/**
 * @file Http3RequestPerf.cpp
 * @brief 真实 UDP/TLS/QUIC/HTTP3 session 的大 header 请求吞吐基准。
 */

#include <Prism/Protocols/Http3/Detail/NativeClient.hpp>
#include <Prism/Protocols/Http3/NativeClient.hpp>
#include <Prism/Protocols/Http3/NativeServer.hpp>
#include <Prism/Protocols/Quic/Native.hpp>

#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ssl.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <ranges>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include "../../Quic/Core/LoopbackSupport.hpp"
#include "Http3BenchmarkSupport.hpp"

namespace Prism::Http3::Detail
{
    struct Http3ReadLoopTestAccess final
    {
        [[nodiscard]] static auto AwaitResponseDone(NativeClientSessionOwner& Owner)
            -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            co_return co_await Owner.AwaitResponseDone();
        }
    };
} // namespace Prism::Http3::Detail

namespace
{
    namespace Http3 = Prism::Http3;
    namespace Quic = Prism::Quic;
    using Udp = Net::ip::udp;
    using RunSignal = Net::experimental::channel<void(boost::system::error_code)>;

    constexpr std::size_t WarmupConnections = 8U;
    constexpr std::size_t WorkloadVariants = 64U;
    constexpr std::size_t WorkloadRepeats = 8U;
    constexpr std::size_t LargeHeaderConnections = WorkloadVariants;
    constexpr std::size_t SessionConnections = WorkloadVariants * WorkloadRepeats;
    constexpr std::size_t HeaderFieldCount = 4U;
    constexpr std::size_t HeaderValueBytes = 14U * 1024U;
    constexpr auto ExchangeTimeout = std::chrono::seconds(90);

    struct H3TlsBundle final
    {
        std::shared_ptr<Net::ssl::context> Server;
        std::shared_ptr<Net::ssl::context> Client;
    };

    [[nodiscard]] auto MakeH3TlsBundle() -> std::shared_ptr<H3TlsBundle>
    {
        auto Bundle = std::make_shared<H3TlsBundle>(
            H3TlsBundle{std::make_shared<Net::ssl::context>(Net::ssl::context::tlsv13_server),
                std::make_shared<Net::ssl::context>(Net::ssl::context::tlsv13_client)});
        ConfigureH3Tls(*Bundle->Server, *Bundle->Client);
        return Bundle;
    }

    [[nodiscard]] auto MakeHeaderValue(const char Marker, const std::size_t Index) -> std::string
    {
        std::string Value(HeaderValueBytes, Marker);
        for (std::size_t Position = 1U; Position < Value.size(); ++Position)
        {
            const auto Pattern = (Position * 131U + Index * 17U) % 90U;
            Value[Position] = static_cast<char>(0x21U + Pattern);
        }
        return Value;
    }

    [[nodiscard]] auto BenchFieldName(const std::string_view Prefix, const std::size_t Index) -> std::string
    {
        return std::string(Prefix) + std::to_string(Index);
    }

    [[nodiscard]] auto FieldName(const Http3::Qpack::HeaderField& Field) -> std::string_view
    {
        return std::string_view(Field.Name.data(), Field.Name.size());
    }

    [[nodiscard]] auto FieldValue(const Http3::Qpack::HeaderField& Field) -> std::string_view
    {
        return std::string_view(Field.value.data(), Field.value.size());
    }

    auto RequireAppend(Http3::HeaderBlock& Headers, const std::string_view Name, const std::string_view Value)
        -> void
    {
        if (!Headers.TryAppend(Name, Value))
        {
            throw std::runtime_error("HTTP/3 benchmark header append failed");
        }
    }

    [[nodiscard]] auto MakeRequest(const std::size_t Index) -> Http3::RequestHead
    {
        auto Owner = std::make_shared<Prism::Memory::SessionResource<>>();
        Http3::HeaderBlock Headers(Owner);
        const auto Path = "/bench/" + std::to_string(Index);
        RequireAppend(Headers, ":method", "GET");
        RequireAppend(Headers, ":scheme", "https");
        RequireAppend(Headers, ":authority", "bench.local");
        RequireAppend(Headers, ":path", Path);
        RequireAppend(Headers, "content-length", "0");
        for (std::size_t FieldIndex = 0U; FieldIndex < HeaderFieldCount; ++FieldIndex)
        {
            RequireAppend(Headers, BenchFieldName("x-prism-bench-request-", FieldIndex),
                MakeHeaderValue(static_cast<char>('Q' + FieldIndex), Index + FieldIndex));
        }
        return Http3::RequestHead(std::move(Headers), true);
    }

    [[nodiscard]] auto HasBenchHeaders(const Http3::HeaderBlock& Headers, const std::string_view Prefix)
        -> bool
    {
        for (std::size_t FieldIndex = 0U; FieldIndex < HeaderFieldCount; ++FieldIndex)
        {
            const auto Name = BenchFieldName(Prefix, FieldIndex);
            const auto Found = std::ranges::any_of(Headers.Fields, [&Name](const auto& Field)
                { return FieldName(Field) == Name && FieldValue(Field).size() == HeaderValueBytes; });
            if (!Found)
            {
                return false;
            }
        }
        return true;
    }

    struct ServerState final
    {
        explicit ServerState(const Net::any_io_executor ExecutorValue)
            : Executor(std::move(ExecutorValue)), Done(Executor, 1U)
        {
        }

        Net::any_io_executor Executor;
        RunSignal Done;
        std::shared_ptr<Quic::Server> Connection;
        std::shared_ptr<Http3::NativeServerSession> Session;
        std::exception_ptr Exception;
        std::optional<Prism::Fault::Failure> Failure;
        std::size_t Requests{0U};
        std::size_t MalformedRequests{0U};
        std::size_t ResponseHeaderBytes{0U};
        bool RunCompleted{false};
    };

    auto HandleServerEvent(const std::shared_ptr<ServerState>& State, Http3::ServerEvent Event)
        -> Net::awaitable<Http3::SessionAction>
    {
        if (auto* Request = std::get_if<Http3::RequestEvent>(&Event))
        {
            ++State->Requests;
            const bool Valid = HasBenchHeaders(Request->Head.Headers, "x-prism-bench-request-");
            if (!Valid)
            {
                ++State->MalformedRequests;
            }
            auto Owner = std::make_shared<Prism::Memory::SessionResource<>>();
            Http3::HeaderBlock Headers(Owner);
            RequireAppend(Headers, "content-length", "0");
            for (std::size_t FieldIndex = 0U; FieldIndex < HeaderFieldCount; ++FieldIndex)
            {
                RequireAppend(Headers, BenchFieldName("x-prism-bench-response-", FieldIndex),
                    MakeHeaderValue(static_cast<char>('R' + FieldIndex), State->Requests + FieldIndex));
            }
            State->ResponseHeaderBytes += Headers.ByteSize();
            co_return Http3::SessionAction(
                Http3::ResponseHead{Request->StreamId, 200, std::move(Headers), true});
        }
        co_return Http3::SessionAction{};
    }

    [[nodiscard]] auto MakeServerSession(const std::shared_ptr<ServerState>& State)
        -> std::shared_ptr<Http3::NativeServerSession>
    {
        Http3::NativeServerSessionOptions Options;
        Options.Executor = State->Executor;
        Options.Http.MemoryResource = Prism::Memory::CurrentResource();
        Options.OpenUnidirectional =
            [State]() -> Net::awaitable<std::expected<Quic::SharedStreamProvider, Prism::Fault::Failure>>
        {
            auto Connection = State->Connection;
            if (!Connection)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            co_return co_await Connection->OpenUnidirectionalStream();
        };
        Options.AcceptUnidirectional =
            [State]() -> Net::awaitable<std::expected<Quic::SharedStreamProvider, Prism::Fault::Failure>>
        {
            auto Connection = State->Connection;
            if (!Connection)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            co_return co_await Connection->AcceptUnidirectionalStream();
        };
        Options.AcceptBidirectional =
            [State]() -> Net::awaitable<std::expected<Quic::SharedStreamProvider, Prism::Fault::Failure>>
        {
            auto Connection = State->Connection;
            if (!Connection)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
            }
            co_return co_await Connection->AcceptBidirectionalStream();
        };
        Options.OnEvent = [State](Http3::ServerEvent Event)
        { return HandleServerEvent(State, std::move(Event)); };
        Options.MaxConcurrentStreams = 64U;
        return std::make_shared<Http3::NativeServerSession>(std::move(Options));
    }

    auto CompleteServerSession(const std::shared_ptr<ServerState>& State, std::exception_ptr Error,
        std::expected<void, Prism::Fault::Failure> RunResult) noexcept -> void
    {
        State->RunCompleted = true;
        if (Error)
        {
            State->Exception = std::move(Error);
        }
        else if (!RunResult && RunResult.error().Code != Prism::Fault::Code::Canceled)
        {
            State->Failure = RunResult.error();
        }
        (void)State->Done.try_send(boost::system::error_code{});
    }

    auto EstablishServerSession(const std::shared_ptr<ServerState>& State)
        -> std::expected<void, Prism::Fault::Failure>
    {
        if (State->Session)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        State->Session = MakeServerSession(State);
        Net::co_spawn(State->Executor, State->Session->Run(),
            [State](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> RunResult)
            { CompleteServerSession(State, std::move(Error), std::move(RunResult)); });
        return {};
    }

    struct Http3Loopback final
    {
        explicit Http3Loopback(Net::io_context& Io, std::shared_ptr<H3TlsBundle> TlsBundle = {})
            : State(std::make_shared<ServerState>(Io.get_executor()))
        {
            ServerTls = TlsBundle ? TlsBundle->Server
                                  : std::make_shared<Net::ssl::context>(Net::ssl::context::tlsv13_server);
            ClientTls = TlsBundle ? TlsBundle->Client
                                  : std::make_shared<Net::ssl::context>(Net::ssl::context::tlsv13_client);
            if (!TlsBundle)
            {
                ConfigureH3Tls(*ServerTls, *ClientTls);
            }
            ServerSocket =
                std::make_shared<Udp::socket>(Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0U));
            ClientSocket =
                std::make_shared<Udp::socket>(Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0U));

            Quic::ServerOptions ServerOptions;
            ServerOptions.Executor = Io.get_executor();
            ServerOptions.ProtocolExecutor = Io.get_executor();
            ServerOptions.Socket = ServerSocket;
            ServerOptions.Sender = Prism::Testing::Quic::MakeSender(ServerSocket);
            ServerOptions.TlsContext = ServerTls;
            ServerOptions.ExpectedAlpn = "h3";
            ServerOptions.MaxStreams = 64U;
            ServerOptions.MaxDatagrams = 64U;
            ServerOptions.OnEstablished = [State = State](std::string)
            { return EstablishServerSession(State); };
            Server = std::make_shared<Quic::Server>(ServerOptions);
            State->Connection = Server;

            Client = std::make_shared<Quic::Client>(Quic::ClientOptions{.Executor = Io.get_executor(),
                .ProtocolExecutor = Io.get_executor(),
                .Socket = ClientSocket,
                .Peer = ServerSocket->local_endpoint(),
                .TlsContext = ClientTls,
                .ServerName = "localhost"});
            Session = std::make_shared<Http3::Detail::NativeClientSessionOwner>(
                Http3::NativeClientSessionOptions{Io.get_executor(), Client, {}, 64U});
        }

        auto Close() noexcept -> void
        {
            try
            {
                if (Session)
                {
                    (void)Session->Close();
                }
                if (State && State->Session)
                {
                    (void)State->Session->Close();
                }
                if (Client)
                {
                    Client->Close();
                }
                if (Server)
                {
                    Server->Close();
                }
            }
            catch (...)
            {
            }
        }

        std::shared_ptr<Net::ssl::context> ServerTls;
        std::shared_ptr<Net::ssl::context> ClientTls;
        std::shared_ptr<Udp::socket> ServerSocket;
        std::shared_ptr<Udp::socket> ClientSocket;
        std::shared_ptr<ServerState> State;
        std::shared_ptr<Quic::Server> Server;
        std::shared_ptr<Quic::Client> Client;
        std::shared_ptr<Http3::Detail::NativeClientSessionOwner> Session;
    };

    struct ExchangeResult final
    {
        std::size_t RequestHeaderBytes{0U};
        std::size_t ResponseHeaderBytes{0U};
    };

    struct SequentialReuseResult final
    {
        std::size_t Requests{0U};
        std::size_t ServerRequests{0U};
        std::size_t MalformedRequests{0U};
        std::size_t Bytes{0U};
        std::size_t FailureIndex{0U};
        Prism::Fault::Code Failure{Prism::Fault::Code::Success};
        Prism::Fault::Code FinalFailure{Prism::Fault::Code::Success};
        bool FinalDone{false};
        bool Clean{false};
    };

    auto SendRequestOnce(const std::shared_ptr<Http3::Detail::NativeClientSessionOwner>& Session,
        const std::size_t Index) -> Net::awaitable<std::expected<ExchangeResult, Prism::Fault::Failure>>
    {
        auto Request = MakeRequest(Index);
        const auto RequestBytes = Request.Headers.ByteSize();
        auto Response = co_await Session->SendRequest(std::move(Request));
        if (!Response)
        {
            co_return std::unexpected(Response.error());
        }
        const bool HasExpectedHeader = HasBenchHeaders(Response->Headers, "x-prism-bench-response-");
        if (Response->Status != 200U || !HasExpectedHeader)
        {
            std::fprintf(stderr,
                "T188_HTTP3_VALIDATION status=%u fin=%d expected_header=%d fields=%zu "
                "header_bytes=%zu stream_id=%lld\n",
                static_cast<unsigned int>(Response->Status), Response->Fin ? 1 : 0, HasExpectedHeader ? 1 : 0,
                Response->Headers.Fields.size(), Response->Headers.ByteSize(),
                static_cast<long long>(Response->StreamId));
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ProtocolError});
        }
        co_return ExchangeResult{RequestBytes, Response->Headers.ByteSize()};
    }

    auto PrepareConnection(Http3Loopback& Fixture) -> Net::awaitable<void>
    {
        Fixture.Server->Start();
        Fixture.Client->Start();
        const auto Handshake = co_await (Fixture.Client->WaitHandshake() && Fixture.Server->WaitHandshake());
        if (!std::get<0>(Handshake) || !std::get<1>(Handshake) || !Fixture.State->Session)
        {
            throw std::runtime_error("HTTP/3 benchmark QUIC handshake failed");
        }
    }

    auto DrainConnection(Http3Loopback& Fixture, Http3RequestResult& Result) -> Net::awaitable<bool>
    {
        const auto ClientSession = Fixture.Session;
        const auto ServerSession = Fixture.State->Session;
        const bool PreCloseHealthy = !Fixture.State->Exception && !Fixture.State->Failure;
        if (!PreCloseHealthy)
        {
            std::fprintf(stderr,
                "T188_HTTP3_PRECLOSE exception=%d failure_code=%u server_requests=%zu malformed=%zu\n",
                Fixture.State->Exception ? 1 : 0,
                Fixture.State->Failure ? static_cast<unsigned int>(Fixture.State->Failure->Code) : 0U,
                Fixture.State->Requests, Fixture.State->MalformedRequests);
        }
        Fixture.Close();
        const auto ClientDrain = co_await ClientSession->Drain();
        const auto ServerDrain =
            ServerSession ? co_await ServerSession->Drain() : std::expected<void, Prism::Fault::Failure>{};
        const auto ConnectionDrain = co_await Fixture.Server->Drain();
        Result.ServerRequests += Fixture.State->Requests;
        Result.MalformedRequests += Fixture.State->MalformedRequests;
        const auto Clean = PreCloseHealthy && ClientDrain && ServerDrain && ClientSession->IsRetired() &&
            ServerSession->IsRetired() && ConnectionDrain;
        if (!Clean)
        {
            std::fprintf(stderr,
                "T188_HTTP3_DRAIN preclose=%d client_retired=%d server_retired=%d "
                "connection=%d client_code=%u server_code=%u connection_code=%u "
                "server_requests=%zu malformed=%zu\n",
                PreCloseHealthy ? 1 : 0, ClientSession->IsRetired() ? 1 : 0,
                ServerSession->IsRetired() ? 1 : 0, ConnectionDrain ? 1 : 0,
                ClientDrain ? 0U : static_cast<unsigned int>(ClientDrain.error().Code),
                ServerDrain ? 0U : static_cast<unsigned int>(ServerDrain.error().Code),
                ConnectionDrain ? 0U : static_cast<unsigned int>(ConnectionDrain.error().Code),
                Fixture.State->Requests, Fixture.State->MalformedRequests);
        }
        co_return Clean;
    }

    auto RunWarmupConnections(Net::io_context& Io, std::vector<std::unique_ptr<Http3Loopback>>& Fixtures,
        std::shared_ptr<H3TlsBundle> TlsBundle) -> Net::awaitable<void>;

    auto RunWarmupConnections(Net::io_context& Io, std::vector<std::unique_ptr<Http3Loopback>>& Fixtures)
        -> Net::awaitable<void>
    {
        co_await RunWarmupConnections(Io, Fixtures, {});
    }

    auto RunWarmupConnections(Net::io_context& Io) -> Net::awaitable<void>
    {
        std::vector<std::unique_ptr<Http3Loopback>> Fixtures;
        Fixtures.reserve(WarmupConnections);
        co_await RunWarmupConnections(Io, Fixtures);
    }

    auto RunWarmupConnections(Net::io_context& Io, std::vector<std::unique_ptr<Http3Loopback>>& Fixtures,
        std::shared_ptr<H3TlsBundle> TlsBundle) -> Net::awaitable<void>
    {
        for (std::size_t Index = 0U; Index < WarmupConnections; ++Index)
        {
            Fixtures.push_back(std::make_unique<Http3Loopback>(Io, TlsBundle));
            auto& Fixture = *Fixtures.back();
            co_await PrepareConnection(Fixture);
            const auto Exchange = co_await SendRequestOnce(Fixture.Session, Index);
            if (!Exchange)
            {
                throw std::runtime_error("HTTP/3 warmup request failed");
            }
            const auto Final =
                co_await Http3::Detail::Http3ReadLoopTestAccess::AwaitResponseDone(*Fixture.Session);
            if (!Final)
            {
                throw std::runtime_error("HTTP/3 warmup response completion failed");
            }
            Http3RequestResult DrainResult;
            if (!co_await DrainConnection(Fixture, DrainResult))
            {
                throw std::runtime_error("HTTP/3 warmup drain failed");
            }
            Fixtures.pop_back();
        }
    }

    auto RunFreshSessionWorkload(Net::io_context& Io, std::vector<std::unique_ptr<Http3Loopback>>& Fixtures,
        std::shared_ptr<H3TlsBundle> TlsBundle) -> Net::awaitable<Http3RequestResult>
    {
        Fixtures.reserve(SessionConnections);
        Http3RequestResult Result;
        Result.RequestCpuIntervals.reserve(SessionConnections);
        const auto WallStarted = std::chrono::steady_clock::now();
        const auto CpuStarted = ReadProcessCpuSample();
        for (std::size_t Index = 0U; Index < SessionConnections; ++Index)
        {
            Fixtures.push_back(std::make_unique<Http3Loopback>(Io, TlsBundle));
            auto& Fixture = *Fixtures.back();
            ++Result.Connections;
            co_await PrepareConnection(Fixture);
            const auto RequestCpuStarted = ReadProcessCpuSample();
            const auto Exchange = co_await SendRequestOnce(Fixture.Session, Index % WorkloadVariants);
            AccumulateRequestCpu(Result, RequestCpuStarted, ReadProcessCpuSample());
            if (!Exchange)
            {
                Result.FailureIndex = Index;
                Result.Failure = Exchange.error().Code;
                break;
            }
            const auto Final =
                co_await Http3::Detail::Http3ReadLoopTestAccess::AwaitResponseDone(*Fixture.Session);
            if (!Final)
            {
                Result.FailureIndex = Index;
                Result.Failure = Final.error().Code;
                break;
            }
            ++Result.Requests;
            Result.RequestHeaderBytes += Exchange->RequestHeaderBytes;
            Result.ResponseHeaderBytes += Exchange->ResponseHeaderBytes;
            Result.CleanConnections = co_await DrainConnection(Fixture, Result) && Result.CleanConnections;
            Fixtures.pop_back();
            if (!Result.CleanConnections)
            {
                Result.FailureIndex = Index;
                break;
            }
        }
        Result.FinalDone = Result.Requests == SessionConnections;
        Result.Bytes = Result.RequestHeaderBytes + Result.ResponseHeaderBytes;
        Result.WallSeconds =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - WallStarted).count();
        FinalizeLifecycleCpu(Result, CpuStarted, ReadProcessCpuSample());
        Result.Success = Result.Failure == Prism::Fault::Code::Success && Result.CleanConnections &&
            Result.FinalDone && Result.ServerRequests == SessionConnections &&
            Result.MalformedRequests == 0U && Result.Connections == SessionConnections;
        co_return Result;
    }

    auto RunReuseSessionWorkload(Net::io_context& Io, std::vector<std::unique_ptr<Http3Loopback>>& Fixtures,
        std::shared_ptr<H3TlsBundle> TlsBundle) -> Net::awaitable<Http3RequestResult>
    {
        Http3RequestResult Result;
        Result.RequestCpuIntervals.reserve(SessionConnections);
        const auto WallStarted = std::chrono::steady_clock::now();
        const auto CpuStarted = ReadProcessCpuSample();
        Fixtures.push_back(std::make_unique<Http3Loopback>(Io, TlsBundle));
        auto& Fixture = *Fixtures.back();
        Result.Connections = 1U;
        co_await PrepareConnection(Fixture);
        for (std::size_t Index = 0U; Index < SessionConnections; ++Index)
        {
            const auto RequestCpuStarted = ReadProcessCpuSample();
            const auto Exchange = co_await SendRequestOnce(Fixture.Session, Index % WorkloadVariants);
            AccumulateRequestCpu(Result, RequestCpuStarted, ReadProcessCpuSample());
            if (!Exchange)
            {
                Result.FailureIndex = Index;
                Result.Failure = Exchange.error().Code;
                break;
            }
            const auto Final =
                co_await Http3::Detail::Http3ReadLoopTestAccess::AwaitResponseDone(*Fixture.Session);
            if (!Final)
            {
                Result.FailureIndex = Index;
                Result.Failure = Final.error().Code;
                break;
            }
            ++Result.Requests;
            Result.RequestHeaderBytes += Exchange->RequestHeaderBytes;
            Result.ResponseHeaderBytes += Exchange->ResponseHeaderBytes;
        }
        Result.FinalDone = Result.Requests == SessionConnections;
        Result.CleanConnections = co_await DrainConnection(Fixture, Result);
        Fixtures.pop_back();
        Result.Bytes = Result.RequestHeaderBytes + Result.ResponseHeaderBytes;
        Result.WallSeconds =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - WallStarted).count();
        FinalizeLifecycleCpu(Result, CpuStarted, ReadProcessCpuSample());
        Result.Success = Result.Failure == Prism::Fault::Code::Success && Result.CleanConnections &&
            Result.FinalDone && Result.ServerRequests == SessionConnections &&
            Result.MalformedRequests == 0U && Result.Connections == 1U;
        co_return Result;
    }

    auto RunSessionMode(Net::io_context& Io, std::vector<std::unique_ptr<Http3Loopback>>& Fixtures,
        const bool Reuse) -> Net::awaitable<Http3RequestResult>
    {
        const auto TlsBundle = MakeH3TlsBundle();
        BenchmarkMarkerSequence Markers(Reuse ? "reuse" : "fresh");
        Markers.Emit(BenchmarkMarkerStep::Ready);
        co_await Markers.WaitForGo(Io, ExchangeTimeout);
        Markers.Emit(BenchmarkMarkerStep::WarmupStart);
        co_await RunWarmupConnections(Io, Fixtures, TlsBundle);
        Markers.Emit(BenchmarkMarkerStep::WarmupEnd);
        Markers.Emit(BenchmarkMarkerStep::MeasurementStart);
        co_await Markers.WaitForAck(Io, BenchmarkMarkerStep::MeasurementStart, ExchangeTimeout);
        auto Result = Reuse ? co_await RunReuseSessionWorkload(Io, Fixtures, TlsBundle)
                            : co_await RunFreshSessionWorkload(Io, Fixtures, TlsBundle);
        Markers.Emit(BenchmarkMarkerStep::MeasurementEnd);
        co_await Markers.WaitForAck(Io, BenchmarkMarkerStep::MeasurementEnd, ExchangeTimeout);
        FinalizeSessionMetrics(Result);
        Markers.Emit(BenchmarkMarkerStep::Completed,
            "\"success\":" + std::string(Result.Success ? "true" : "false") + ",\"requests\":" +
                std::to_string(Result.Requests) + ",\"connections\":" + std::to_string(Result.Connections));
        co_return Result;
    }

    auto RunMeasuredConnections(Net::io_context& Io, std::vector<std::unique_ptr<Http3Loopback>>& Fixtures)
        -> Net::awaitable<Http3RequestResult>
    {
        Fixtures.reserve(LargeHeaderConnections);
        Http3RequestResult Result;
        std::optional<Prism::Fault::Failure> RequestFailure;
        for (std::size_t Index = 0U; Index < LargeHeaderConnections; ++Index)
        {
            auto Fixture = std::make_unique<Http3Loopback>(Io);
            co_await PrepareConnection(*Fixture);
            Fixtures.push_back(std::move(Fixture));
            const auto WallStarted = std::chrono::steady_clock::now();
            const auto CpuStarted = ProcessCpuSeconds();
            const auto Exchange = co_await SendRequestOnce(Fixtures.back()->Session, Index);
            Result.CpuSeconds += std::max(0.0, ProcessCpuSeconds() - CpuStarted);
            Result.WallSeconds +=
                std::chrono::duration<double>(std::chrono::steady_clock::now() - WallStarted).count();
            if (!Exchange)
            {
                RequestFailure = Exchange.error();
                std::fprintf(stderr, "T188_HTTP3_REQUEST_FAILURE index=%zu code=%u\n", Index,
                    static_cast<unsigned int>(Exchange.error().Code));
            }
            else
            {
                ++Result.Requests;
                Result.RequestHeaderBytes += Exchange->RequestHeaderBytes;
                Result.ResponseHeaderBytes += Exchange->ResponseHeaderBytes;
            }
            Result.CleanConnections =
                co_await DrainConnection(*Fixtures.back(), Result) && Result.CleanConnections;
            if (RequestFailure)
            {
                break;
            }
        }
        Result.Bytes = Result.RequestHeaderBytes + Result.ResponseHeaderBytes;
        Result.Success = !RequestFailure && Result.Requests == LargeHeaderConnections && Result.Bytes != 0U &&
            Result.CleanConnections && Result.ServerRequests == LargeHeaderConnections &&
            Result.MalformedRequests == 0U;
        co_return Result;
    }

    auto RunBenchmark(Net::io_context& Io, std::vector<std::unique_ptr<Http3Loopback>>& Fixtures)
        -> Net::awaitable<Http3RequestResult>
    {
        co_await RunWarmupConnections(Io);
        auto Result = co_await RunMeasuredConnections(Io, Fixtures);
        Result.RequestsPerSecond = static_cast<double>(Result.Requests) / Result.WallSeconds;
        Result.ThroughputMiBPerSecond =
            static_cast<double>(Result.Bytes) / (1024.0 * 1024.0) / Result.WallSeconds;
        const auto GiB = static_cast<double>(Result.Bytes) / (1024.0 * 1024.0 * 1024.0);
        Result.CpuSecondsPerGiB = GiB > 0.0 ? Result.CpuSeconds / GiB : 0.0;
        co_return Result;
    }

    auto RunSequentialReuse(Http3Loopback& Fixture) -> Net::awaitable<SequentialReuseResult>
    {
        co_await PrepareConnection(Fixture);
        SequentialReuseResult Result;
        for (std::size_t Index = 0U; Index < LargeHeaderConnections; ++Index)
        {
            const auto Exchange = co_await SendRequestOnce(Fixture.Session, Index);
            if (!Exchange)
            {
                Result.FailureIndex = Index;
                Result.Failure = Exchange.error().Code;
                break;
            }
            ++Result.Requests;
            Result.Bytes += Exchange->RequestHeaderBytes + Exchange->ResponseHeaderBytes;
        }
        if (Result.Requests == LargeHeaderConnections)
        {
            const auto Final =
                co_await Http3::Detail::Http3ReadLoopTestAccess::AwaitResponseDone(*Fixture.Session);
            Result.FinalDone = static_cast<bool>(Final);
            if (!Final)
            {
                Result.FinalFailure = Final.error().Code;
            }
        }
        Http3RequestResult DrainResult;
        Result.Clean = co_await DrainConnection(Fixture, DrainResult);
        Result.ServerRequests = DrainResult.ServerRequests;
        Result.MalformedRequests = DrainResult.MalformedRequests;
        co_return Result;
    }

    auto CloseFixtures(std::vector<std::unique_ptr<Http3Loopback>>& Fixtures) noexcept -> void
    {
        for (auto& Fixture : Fixtures)
        {
            if (Fixture)
            {
                Fixture->Close();
            }
        }
    }
} // namespace

TEST(Http3RequestPerf, LargeHeaderRoundTrip)
{
    Net::io_context Io;
    std::vector<std::unique_ptr<Http3Loopback>> Fixtures;
    Http3RequestResult Result;
    RunLoopback(
        Io,
        [&Io, &Fixtures, &Result]() -> Net::awaitable<void> { Result = co_await RunBenchmark(Io, Fixtures); },
        LoopbackLifecycle{[&Fixtures] { CloseFixtures(Fixtures); }, [&Fixtures] { CloseFixtures(Fixtures); },
            ExchangeTimeout});
    std::printf("T188_HTTP3_REQUEST requests=%zu header_fields=%zu header_value_bytes=%zu total_bytes=%zu "
                "server_requests=%zu malformed=%zu wall_s=%.6f requests_s=%.3f mib_s=%.3f "
                "cpu_s=%.6f cpu_s_per_gib=%.6f clean=%d success=%d\n",
        Result.Requests, HeaderFieldCount, HeaderValueBytes, Result.Bytes, Result.ServerRequests,
        Result.MalformedRequests, Result.WallSeconds, Result.RequestsPerSecond, Result.ThroughputMiBPerSecond,
        Result.CpuSeconds, Result.CpuSecondsPerGiB, Result.CleanConnections ? 1 : 0, Result.Success ? 1 : 0);
    ASSERT_TRUE(Result.Success) << "real HTTP/3 request workload failed";
}

TEST(Http3RequestPerf, SequentialReuse)
{
    Net::io_context Io;
    auto Fixture = std::make_unique<Http3Loopback>(Io);
    SequentialReuseResult Result;
    RunLoopback(
        Io, [&Fixture, &Result]() -> Net::awaitable<void> { Result = co_await RunSequentialReuse(*Fixture); },
        LoopbackLifecycle{[&Fixture] { Fixture->Close(); }, [&Fixture] { Fixture->Close(); },
            ExchangeTimeout});
    std::printf("T189_HTTP3_REUSE requests=%zu expected=%zu server_requests=%zu malformed=%zu bytes=%zu "
                "failure_index=%zu failure=%u final_done=%d final_code=%u clean=%d\n",
        Result.Requests, LargeHeaderConnections, Result.ServerRequests, Result.MalformedRequests,
        Result.Bytes, Result.FailureIndex, static_cast<unsigned int>(Result.Failure),
        Result.FinalDone ? 1 : 0, static_cast<unsigned int>(Result.FinalFailure), Result.Clean ? 1 : 0);
    ASSERT_EQ(Result.Requests, LargeHeaderConnections);
    ASSERT_EQ(Result.Failure, Prism::Fault::Code::Success);
    ASSERT_EQ(Result.ServerRequests, LargeHeaderConnections);
    ASSERT_EQ(Result.MalformedRequests, 0U);
    ASSERT_NE(Result.Bytes, 0U);
    ASSERT_TRUE(Result.FinalDone);
    ASSERT_TRUE(Result.Clean);
}

TEST(Http3RequestPerf, SessionWorkloadAB)
{
#if !defined(_WIN32)
    GTEST_SKIP() << "T200 process-cycle measurement is Windows-only";
#endif
    const char* ArmValue = std::getenv("PRISM_HTTP3_ARM");
    if (!ArmValue)
    {
        GTEST_SKIP() << "PRISM_HTTP3_ARM is required";
    }
    const std::string_view Arm(ArmValue);
    if (Arm != "fresh" && Arm != "reuse")
    {
        FAIL() << "PRISM_HTTP3_ARM must be fresh or reuse";
    }

    Net::io_context Io;
    std::vector<std::unique_ptr<Http3Loopback>> Fixtures;
    Http3RequestResult Result;
    const bool Reuse = Arm == "reuse";
    RunLoopback(
        Io, [&Io, &Fixtures, &Result, Reuse]() -> Net::awaitable<void>
        { Result = co_await RunSessionMode(Io, Fixtures, Reuse); },
        LoopbackLifecycle{[&Fixtures] { CloseFixtures(Fixtures); }, [&Fixtures] { CloseFixtures(Fixtures); },
            ExchangeTimeout});
    if (const char* TracePath = std::getenv("PRISM_HTTP3_CPU_TRACE_PATH"))
    {
        AppendHttp3CpuTrace(TracePath, Arm, Result);
    }
    std::printf("T200_HTTP3_MODE arm=%.*s requests=%zu server_requests=%zu connections=%zu shared_tls=1 "
                "malformed=%zu bytes=%zu "
                "failure_index=%zu failure=%u final_done=%d wall_s=%.6f requests_s=%.3f mib_s=%.3f "
                "cpu_s=%.6f cpu_s_per_gib=%.6f request_cpu_s=%.6f request_cpu_s_per_gib=%.6f "
                "cpu_cycles=%llu request_cpu_cycles=%llu cpu_cycles_per_gib=%.6f "
                "request_cpu_cycles_per_gib=%.6f clean=%d success=%d\n",
        static_cast<int>(Arm.size()), Arm.data(), Result.Requests, Result.ServerRequests, Result.Connections,
        Result.MalformedRequests, Result.Bytes, Result.FailureIndex,
        static_cast<unsigned int>(Result.Failure), Result.FinalDone ? 1 : 0, Result.WallSeconds,
        Result.RequestsPerSecond, Result.ThroughputMiBPerSecond, Result.CpuSeconds, Result.CpuSecondsPerGiB,
        Result.RequestCpuSeconds, Result.RequestCpuSecondsPerGiB,
        static_cast<unsigned long long>(Result.ProcessCpuCycles),
        static_cast<unsigned long long>(Result.RequestCpuCycles), Result.CpuCyclesPerGiB,
        Result.RequestCpuCyclesPerGiB, Result.CleanConnections ? 1 : 0, Result.Success ? 1 : 0);
    ASSERT_EQ(Result.Requests, SessionConnections);
    ASSERT_EQ(Result.Connections, Reuse ? 1U : SessionConnections);
    ASSERT_EQ(Result.Failure, Prism::Fault::Code::Success);
    ASSERT_EQ(Result.ServerRequests, SessionConnections);
    ASSERT_EQ(Result.MalformedRequests, 0U);
    ASSERT_EQ(Result.Bytes, 58866096U);
    ASSERT_EQ(Result.RequestCpuIntervals.size(), SessionConnections);
    ASSERT_GT(Result.ProcessCpuCycles, 0U);
    ASSERT_GT(Result.RequestCpuCycles, 0U);
    ASSERT_TRUE(Result.FinalDone);
    ASSERT_TRUE(Result.CleanConnections);
    ASSERT_TRUE(Result.Success);
}
