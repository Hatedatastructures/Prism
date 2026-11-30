/**
 * @file T148SustainedPayloadBench.cpp
 * @brief 在同一真实 Shadowsocks-2022 TCP 连接上持续往返四记录负载。
 * @details 默认禁用；T148 runner 显式启用。每轮负载正好覆盖四个 MaxChunkSize
 *          record，并保留 listener、握手、AEAD、echo、半关闭、关闭和 drain。
 */

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Net/Services/StreamEgress.hpp>
#include <Prism/Protocols/Shadowsocks2022/Shadowsocks2022.hpp>
#include <Prism/Runtime/Listener.hpp>
#include <Prism/Runtime/Middleware/Context.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/this_coro.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <expected>
#include <memory>
#include <span>
#include <system_error>
#include <Test/Prism/Runtime/Session/AdmissionSupport.hpp>
#include <TestSupport/Fixtures/RuntimeTestHelpers.hpp>
#include <TestSupport/Prism/ProviderBindings.hpp>
#include <utility>
#include <vector>

namespace
{

    namespace Net = boost::asio;
    namespace Network = Prism::Network;
    namespace Fault = Prism::Fault;
    namespace Runtime = Prism::Runtime;
    namespace Shadowsocks2022 = Prism::Shadowsocks2022;
    using Tcp = Net::ip::tcp;
    using Prism::SharedTransmission;

    inline constexpr std::array<std::uint8_t, 16> Psk{0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39,
        0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40};
    inline constexpr std::size_t PayloadSize = 4U * static_cast<std::size_t>(Shadowsocks2022::MaxChunkSize);
    inline constexpr std::size_t IterationCount = 1024U;
    inline constexpr std::size_t ConnectionCount = 2U;

    [[nodiscard]] auto MakePayload() -> std::vector<std::byte>
    {
        std::vector<std::byte> Payload(PayloadSize);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
        {
            Payload[Index] = static_cast<std::byte>((Index % 251U) + 1U);
        }
        return Payload;
    }

    auto UpdatePayloadSequence(std::span<std::byte> Payload, const std::uint64_t Sequence) -> void
    {
        for (std::size_t Index = 0; Index < sizeof(Sequence); ++Index)
        {
            Payload[Index] = static_cast<std::byte>((Sequence >> (Index * 8U)) & 0xFFU);
        }
    }

    struct PayloadIoOutcome final
    {
        Fault::Failure Failure{};
        std::size_t Bytes{0};
    };

    auto WritePayload(const std::shared_ptr<Shadowsocks2022::Conn<>>& Proxy,
        std::span<const std::byte> Payload) -> Net::awaitable<PayloadIoOutcome>
    {
        const auto Result = co_await Proxy->WriteExact(Payload);
        PayloadIoOutcome Outcome{Result.Failure, Result.Bytes};
        if (Result.Bytes > Payload.size())
        {
            Outcome.Failure = {Fault::Code::InvalidArgument, Result.Failure.Native};
        }
        else if (!Result.Failure.Failed() && Result.Bytes != Payload.size())
        {
            Outcome.Failure = {Fault::Code::IoError};
        }
        co_return Outcome;
    }

    auto ReadPayload(const std::shared_ptr<Shadowsocks2022::Conn<>>& Proxy, std::span<std::byte> Output)
        -> Net::awaitable<PayloadIoOutcome>
    {
        const auto Result = co_await Proxy->ReadExact(Output);
        PayloadIoOutcome Outcome{Result.Failure, Result.Bytes};
        if (Result.Bytes > Output.size())
        {
            Outcome.Failure = {Fault::Code::InvalidArgument, Result.Failure.Native};
        }
        else if (!Result.Failure.Failed() && Result.Bytes != Output.size())
        {
            Outcome.Failure = {Fault::Code::IoError};
        }
        co_return Outcome;
    }

    struct SustainedPayloadResult final
    {
        Fault::Failure Failure{};
        std::vector<std::byte> Payload;
        std::vector<std::byte> Received;
        std::size_t CompletedIterations{0};
        bool SameExecutor{true};
        bool PayloadMismatch{false};
        bool ShutdownDelivered{false};
        bool CleanEof{false};
        bool Closed{false};
        bool Drained{false};
        bool ListenerStopped{false};
    };

    struct ProxyConnection final
    {
        Fault::Failure Failure{};
        std::shared_ptr<Shadowsocks2022::Conn<>> Proxy;
    };

    [[nodiscard]] auto MakeSs2022Session(const std::shared_ptr<Prism::Testing::ChainState>& State)
        -> std::shared_ptr<Runtime::Session>
    {
        Runtime::SessionOptions Options;
        Options.Services->Bytes =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8});
        Options.Services->AcceptProtocol =
            Prism::Testing::MakeSs2022Binding(Shadowsocks2022::ServerConfig{Psk});
        Options.Services->Dial = [State](const Network::Target& Target)
            -> Net::awaitable<std::expected<Prism::Middleware::Context::DialStream, Fault::Failure>>
        {
            auto Dialed = co_await Prism::Testing::DialUpstream(State, Target);
            if (!Dialed)
            {
                co_return std::unexpected(Dialed.error());
            }
            co_return Prism::Middleware::Context::DialStream{std::move(*Dialed)};
        };
        return std::make_shared<Runtime::Session>(std::move(Options));
    }

    auto OpenProxy(Net::io_context& Ioc, std::uint16_t ListenPort) -> Net::awaitable<ProxyConnection>
    {
        ProxyConnection Result;
        Network::StreamEgress Dialer({Ioc.get_executor(), {}, std::chrono::seconds(10)});
        auto Raw = co_await Dialer.Connect({*Prism::Network::ParseHost("127.0.0.1"), ListenPort});
        if (!Raw)
        {
            Result.Failure = Raw.error();
            co_return Result;
        }
        auto Connected =
            co_await Shadowsocks2022::Connect(std::move(*Raw), Shadowsocks2022::ClientConfig{Psk},
                Shadowsocks2022::Address{Shadowsocks2022::AddressType::Domain, "example.com", 80});
        if (!Connected)
        {
            Result.Failure = Connected.error();
        }
        else
        {
            Result.Proxy = std::move(*Connected);
        }
        co_return Result;
    }

    auto RunPayloadIterations(const std::shared_ptr<Shadowsocks2022::Conn<>>& Proxy,
        SustainedPayloadResult& Result, const std::size_t SequenceOffset) -> Net::awaitable<void>
    {
        using Net::experimental::awaitable_operators::operator&&;
        for (std::size_t Iteration = 0; Iteration < IterationCount; ++Iteration)
        {
            UpdatePayloadSequence(Result.Payload, SequenceOffset + Iteration);
            auto [Write, Read] =
                co_await (WritePayload(Proxy, Result.Payload) && ReadPayload(Proxy, Result.Received));
            if (Write.Failure.Failed())
            {
                Result.Failure = Write.Failure;
                co_return;
            }
            if (Read.Failure.Failed())
            {
                Result.Failure = Read.Failure;
                co_return;
            }
            if (Write.Bytes != PayloadSize || Read.Bytes != PayloadSize)
            {
                Result.Failure = {Fault::Code::IoError};
                co_return;
            }
            if (!std::equal(Result.Payload.begin(), Result.Payload.end(), Result.Received.begin(),
                    Result.Received.end()))
            {
                Result.PayloadMismatch = true;
                Result.Failure = {Fault::Code::InvalidArgument};
                co_return;
            }
            ++Result.CompletedIterations;
        }
    }

    auto FinishPayloadFlow(const std::shared_ptr<Shadowsocks2022::Conn<>>& Proxy,
        SustainedPayloadResult& Result) -> Net::awaitable<void>
    {
        const auto Shutdown = co_await Proxy->WriteShutdown();
        if (!Shutdown)
        {
            Result.Failure = Shutdown.error();
            co_return;
        }
        Result.ShutdownDelivered = true;
        std::array<std::byte, 8> Tail{};
        std::error_code TailError;
        const auto TailCount = co_await Prism::Testing::TailReadGuarded(Proxy, Tail, TailError);
        Result.CleanEof = TailCount == 0U && Fault::ToCode(TailError) == Fault::Code::Eof;
        if (!Result.CleanEof && Result.Failure.Succeeded())
        {
            Result.Failure = {Fault::Code::Eof, TailError};
        }
    }

    auto CloseAndDrain(const std::shared_ptr<Shadowsocks2022::Conn<>>& Proxy, SustainedPayloadResult& Result,
        std::exception_ptr& FirstFailure) -> Net::awaitable<void>
    {
        try
        {
            if (!Proxy)
            {
                co_return;
            }
            const auto Closed = Proxy->Close();
            Result.Closed = static_cast<bool>(Closed);
            if (!Closed && Result.Failure.Succeeded())
            {
                Result.Failure = Closed.error();
            }
            if (Closed)
            {
                const auto Dispatched = co_await Proxy->AwaitCloseDispatch();
                if (!Dispatched && Result.Failure.Succeeded())
                {
                    Result.Failure = Dispatched.error();
                }
            }
            const auto Activity = Proxy->Activity();
            if (!Activity)
            {
                co_return;
            }
            const auto Drained = co_await Activity->Drain();
            Result.Drained = static_cast<bool>(Drained);
            if (!Drained && Result.Failure.Succeeded())
            {
                Result.Failure = Drained.error();
            }
        }
        catch (...)
        {
            if (!FirstFailure)
            {
                FirstFailure = std::current_exception();
            }
        }
    }

    struct ConnectionFlow final
    {
        Net::io_context& Ioc;
        Runtime::TcpListener& Listener;
        std::uint16_t ListenPort;
        std::size_t SequenceOffset;
        SustainedPayloadResult& Result;
    };

    auto RunConnection(ConnectionFlow Flow) -> Net::awaitable<void>
    {
        std::exception_ptr FirstFailure;
        std::shared_ptr<Shadowsocks2022::Conn<>> Proxy;
        try
        {
            auto Opened = co_await OpenProxy(Flow.Ioc, Flow.ListenPort);
            Flow.Result.Failure = Opened.Failure;
            Proxy = std::move(Opened.Proxy);
            if (Proxy && Flow.Result.Failure.Succeeded())
            {
                const auto CurrentExecutor = co_await Net::this_coro::executor;
                Flow.Result.SameExecutor = Flow.Result.SameExecutor && CurrentExecutor == Proxy->Executor();
                co_await RunPayloadIterations(Proxy, Flow.Result, Flow.SequenceOffset);
            }
            if (Proxy && Flow.Result.Failure.Succeeded())
            {
                co_await FinishPayloadFlow(Proxy, Flow.Result);
            }
        }
        catch (...)
        {
            FirstFailure = std::current_exception();
        }
        co_await CloseAndDrain(Proxy, Flow.Result, FirstFailure);
        if (FirstFailure && Flow.Result.Failure.Succeeded())
        {
            Flow.Result.Failure = {Fault::Code::IoError};
        }
    }

    struct SustainedPayloadFlow final
    {
        Net::io_context& Ioc;
        Runtime::TcpListener& Listener;
        Tcp::acceptor& EchoAcceptor;
        SustainedPayloadResult& Result;
    };

    auto RunSustainedPayloadFlow(SustainedPayloadFlow Flow) -> Net::awaitable<void>
    {
        std::exception_ptr FirstFailure;
        try
        {
            const auto StartResult =
                co_await Flow.Listener.Start(Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
            if (StartResult != Fault::Code::Success)
            {
                Flow.Result.Failure = {StartResult};
                co_return;
            }
            const auto ListenPort = Flow.Listener.LocalEndpoint().port();
            for (std::size_t Connection = 0; Connection < ConnectionCount && Flow.Result.Failure.Succeeded();
                ++Connection)
            {
                co_await RunConnection(ConnectionFlow{Flow.Ioc, Flow.Listener, ListenPort,
                    Connection * IterationCount, Flow.Result});
            }
        }
        catch (...)
        {
            FirstFailure = std::current_exception();
        }
        if (FirstFailure && Flow.Result.Failure.Succeeded())
        {
            Flow.Result.Failure = {Fault::Code::IoError};
        }
        const auto Shutdown = co_await Flow.Listener.Shutdown();
        Flow.Result.ListenerStopped = static_cast<bool>(Shutdown);
        if (!Shutdown && Flow.Result.Failure.Succeeded())
        {
            Flow.Result.Failure = Shutdown.error();
        }
        boost::system::error_code CloseError;
        Flow.EchoAcceptor.close(CloseError);
    }

} // namespace

TEST(TcpListener, DISABLED_SS2022TcpSustainedPayloadBench)
{
    Net::io_context Ioc;
    Tcp::acceptor EchoAcceptor(Ioc, Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
    auto State = std::make_shared<Prism::Testing::ChainState>(
        Prism::Testing::ChainState{Ioc.get_executor(), EchoAcceptor.local_endpoint().port()});
    Net::co_spawn(Ioc.get_executor(), Prism::Testing::AcceptEchoLoop(EchoAcceptor),
        [](const std::exception_ptr&) {});
    Runtime::TcpListener Listener(Runtime::TcpListener::Options{.Executor = Ioc.get_executor(),
        .Factory = [State](Runtime::SessionAdmission) { return MakeSs2022Session(State); },
        .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(Prism::GenerationId{148})});

    SustainedPayloadResult Result;
    Result.Payload = MakePayload();
    Result.Received.resize(PayloadSize);
    const auto Started = std::chrono::steady_clock::now();
    Prism::Testing::RunCoro(Ioc,
        RunSustainedPayloadFlow(SustainedPayloadFlow{Ioc, Listener, EchoAcceptor, Result}));
    const auto Elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - Started).count();

    const auto TransferBytes = Result.CompletedIterations * PayloadSize * 2U;
    const auto MiBPerSecond = static_cast<double>(TransferBytes) / (1024.0 * 1024.0) / Elapsed;
    std::printf("T148_SS2022_SUSTAINED connections=%zu iterations=%zu payload_bytes=%zu "
                "transfer_bytes=%llu wall_s=%.6f mib_s=%.6f completed=%zu\n",
        ConnectionCount, IterationCount, PayloadSize, static_cast<unsigned long long>(TransferBytes), Elapsed,
        MiBPerSecond, Result.CompletedIterations);
    RecordProperty("connections", std::to_string(ConnectionCount));
    RecordProperty("iterations_per_connection", std::to_string(IterationCount));
    RecordProperty("payload_bytes", std::to_string(PayloadSize));
    RecordProperty("transfer_bytes", std::to_string(TransferBytes));
    RecordProperty("wall_seconds", std::to_string(Elapsed));

    EXPECT_TRUE(Result.Failure.Succeeded()) << Fault::Describe(Result.Failure.Code);
    EXPECT_TRUE(Result.SameExecutor);
    EXPECT_FALSE(Result.PayloadMismatch);
    EXPECT_EQ(Result.CompletedIterations, ConnectionCount * IterationCount);
    EXPECT_TRUE(Result.ShutdownDelivered);
    EXPECT_TRUE(Result.CleanEof);
    EXPECT_TRUE(Result.Closed);
    EXPECT_TRUE(Result.Drained);
    EXPECT_TRUE(Result.ListenerStopped);
}
