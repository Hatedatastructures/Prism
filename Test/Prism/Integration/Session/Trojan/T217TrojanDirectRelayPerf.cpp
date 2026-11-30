/** @file T217TrojanDirectRelayPerf.cpp @brief Trojan generic/direct lane 固定负载探针。 */

#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Runtime/Listener.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <utility>
#include <vector>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

#include "RuntimeTestSupport.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Trojan = Prism::Trojan;
    namespace Fault = Prism::Fault;
    namespace TrojanE2E = Prism::Testing::TrojanE2E;
    using Prism::SharedTransmission;
    using TrojanE2E::FinishTrojanTcpFlow;
    using TrojanE2E::MakeTrojanListenerAccounts;
    using TrojanE2E::RunCoro;
    using TrojanE2E::StartTrojanTcpEcho;
    using TrojanE2E::TailReadGuarded;
    using TrojanE2E::TrojanChainState;
    using TrojanE2E::TrojanSessionFactory;
    using TrojanE2E::TrojanTcpEchoOwner;

    inline constexpr std::size_t PayloadSize{65537U};
    inline constexpr std::size_t IterationCount{4096U};
    inline constexpr std::string_view GenericMode{"generic"};
    inline constexpr std::string_view NativeMode{"native"};

    struct PayloadIoOutcome final
    {
        Fault::Failure Failure{};
        std::size_t Bytes{0};
    };

    [[nodiscard]] auto ProcessCpuNanoseconds() -> std::uint64_t
    {
#ifdef _WIN32
        FILETIME Creation{};
        FILETIME Exit{};
        FILETIME Kernel{};
        FILETIME User{};
        if (::GetProcessTimes(::GetCurrentProcess(), &Creation, &Exit, &Kernel, &User) == 0)
        {
            return 0;
        }
        ULARGE_INTEGER KernelTicks{};
        KernelTicks.LowPart = Kernel.dwLowDateTime;
        KernelTicks.HighPart = Kernel.dwHighDateTime;
        ULARGE_INTEGER UserTicks{};
        UserTicks.LowPart = User.dwLowDateTime;
        UserTicks.HighPart = User.dwHighDateTime;
        return (KernelTicks.QuadPart + UserTicks.QuadPart) * 100ULL;
#else
        return 0;
#endif
    }

    [[nodiscard]] auto MakePayload() -> std::vector<std::byte>
    {
        std::vector<std::byte> Payload(PayloadSize);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
        {
            Payload[Index] = static_cast<std::byte>((Index % 251U) + 1U);
        }
        return Payload;
    }

    auto UpdateSequence(const std::span<std::byte> Payload, const std::uint64_t Sequence) -> void
    {
        for (std::size_t Index = 0; Index < sizeof(Sequence); ++Index)
        {
            Payload[Index] = static_cast<std::byte>((Sequence >> (Index * 8U)) & 0xFFU);
        }
    }

    auto WritePayload(const SharedTransmission& Proxy, const std::span<const std::byte> Payload)
        -> Net::awaitable<PayloadIoOutcome>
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

    auto ReadPayload(const SharedTransmission& Proxy, const std::span<std::byte> Output)
        -> Net::awaitable<PayloadIoOutcome>
    {
        PayloadIoOutcome Outcome;
        while (Outcome.Bytes < Output.size())
        {
            const auto Remaining = Output.size() - Outcome.Bytes;
            const auto Read = co_await Proxy->ReadSome(Output.subspan(Outcome.Bytes));
            if (Read.Bytes > Remaining)
            {
                Outcome.Failure = {Fault::Code::InvalidArgument, Read.Failure.Native};
                break;
            }
            Outcome.Bytes += Read.Bytes;
            if (Read.Failure.Failed())
            {
                Outcome.Failure = Read.Failure;
                break;
            }
            if (Read.Bytes == 0)
            {
                Outcome.Failure = {Fault::Code::Eof};
                break;
            }
        }
        co_return Outcome;
    }

    struct PerfResult final
    {
        Fault::Failure Failure{};
        std::vector<std::byte> Payload{MakePayload()};
        std::vector<std::byte> Received{PayloadSize};
        std::size_t CompletedIterations{0};
        std::uint64_t TransferNanoseconds{0};
        std::uint64_t CpuNanoseconds{0};
        bool PayloadMismatch{false};
        bool ShutdownDelivered{false};
        bool CleanEof{false};
        bool Closed{false};
        bool Drained{false};
    };

    struct PerfFlow final
    {
        Net::any_io_executor Executor;
        Prism::Runtime::TcpListener& Listener;
        TrojanTcpEchoOwner& Echo;
        PerfResult& Result;
    };

    auto RunPayloadIterations(const SharedTransmission& Proxy, PerfResult& Result) -> Net::awaitable<void>
    {
        using Net::experimental::awaitable_operators::operator&&;
        const auto Started = std::chrono::steady_clock::now();
        const auto CpuStarted = ProcessCpuNanoseconds();
        for (std::size_t Iteration = 0; Iteration < IterationCount; ++Iteration)
        {
            UpdateSequence(Result.Payload, Iteration);
            auto [Write, Read] =
                co_await (WritePayload(Proxy, Result.Payload) && ReadPayload(Proxy, Result.Received));
            if (Write.Failure.Failed() || Read.Failure.Failed())
            {
                Result.Failure = Write.Failure.Failed() ? Write.Failure : Read.Failure;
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
        Result.TransferNanoseconds = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - Started)
                .count());
        const auto CpuCompleted = ProcessCpuNanoseconds();
        if (CpuCompleted >= CpuStarted)
        {
            Result.CpuNanoseconds = CpuCompleted - CpuStarted;
        }
    }

    auto FinishPayload(const SharedTransmission& Proxy, PerfResult& Result) -> Net::awaitable<void>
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
        const auto TailCount = co_await TailReadGuarded(Proxy, Tail, TailError);
        Result.CleanEof = TailCount == 0 && Prism::Fault::ToCode(TailError) == Fault::Code::Eof;
        if (!Result.CleanEof && Result.Failure.Succeeded())
        {
            Result.Failure = {Fault::Code::Eof, TailError};
        }
    }

    auto RunPerfFlow(PerfFlow Flow) -> Net::awaitable<void>
    {
        std::exception_ptr FirstFailure;
        SharedTransmission Proxy;
        try
        {
            const auto StartResult =
                co_await Flow.Listener.Start(Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
            if (StartResult != Fault::Code::Success)
            {
                Flow.Result.Failure = {StartResult, {}};
            }
            else
            {
                Prism::Network::StreamEgress Dialer({Flow.Executor, {}, std::chrono::seconds(10)});
                auto Raw = co_await Dialer.Connect(Prism::Network::Target{
                    *Prism::Network::ParseHost("127.0.0.1"), Flow.Listener.LocalEndpoint().port()});
                if (!Raw)
                {
                    Flow.Result.Failure = Raw.error();
                }
                else
                {
                    auto Connected = co_await Trojan::Connect(
                        Trojan::ConnectParameters{std::move(*Raw), Trojan::ClientConfig{"Secret"},
                            Trojan::Address{Trojan::AddressType::Domain, "example.com", 443},
                            Trojan::Command::Connect});
                    if (!Connected)
                    {
                        Flow.Result.Failure = Connected.error();
                    }
                    else if (!*Connected)
                    {
                        Flow.Result.Failure = {Fault::Code::InvalidArgument};
                    }
                    else
                    {
                        Proxy = std::move(*Connected);
                        co_await RunPayloadIterations(Proxy, Flow.Result);
                        if (Flow.Result.Failure.Succeeded())
                        {
                            co_await FinishPayload(Proxy, Flow.Result);
                        }
                    }
                }
            }
        }
        catch (...)
        {
            FirstFailure = std::current_exception();
        }
        try
        {
            if (Proxy)
            {
                const auto Closed = Proxy->Close();
                Flow.Result.Closed = static_cast<bool>(Closed);
                if (!Closed && Flow.Result.Failure.Succeeded())
                {
                    Flow.Result.Failure = Closed.error();
                }
                if (Closed)
                {
                    const auto Activity = Proxy->Activity();
                    if (Activity)
                    {
                        const auto Drained = co_await Activity->Drain();
                        Flow.Result.Drained = static_cast<bool>(Drained);
                        if (!Drained && Flow.Result.Failure.Succeeded())
                        {
                            Flow.Result.Failure = Drained.error();
                        }
                    }
                }
            }
        }
        catch (...)
        {
            if (!FirstFailure)
            {
                FirstFailure = std::current_exception();
            }
        }
        co_await FinishTrojanTcpFlow(Flow.Echo, Flow.Listener, FirstFailure);
    }

    [[nodiscard]] auto ReadMode() -> std::string
    {
        const char* Value = std::getenv("T217_RELAY_MODE");
        return Value ? Value : "";
    }
} // namespace

TEST(TrojanDirectRelayPerf, DISABLED_FixedLoopbackPayload)
{
    const auto Mode = ReadMode();
    ASSERT_TRUE(Mode == GenericMode || Mode == NativeMode);
    Net::io_context Ioc;
    auto Executor = Net::make_strand(Net::any_io_executor(Ioc.get_executor()));
    auto Echo = StartTrojanTcpEcho(Ioc);
    const auto EchoPort = Echo.Acceptor->local_endpoint().port();
    auto State = std::make_shared<TrojanChainState>(TrojanChainState{Executor, EchoPort});
    const Trojan::ServerConfig Configuration{"Secret"};
    auto Accounts = MakeTrojanListenerAccounts(Configuration, Prism::GenerationId{217});
    Prism::Runtime::TcpListener Listener(Prism::Runtime::TcpListener::Options{.Executor = Executor,
        .Factory = TrojanSessionFactory{.Chain = State,
            .Configuration = Configuration,
            .Accounts = Accounts,
            .EnableNativeRelayBuffers = Mode == NativeMode},
        .Publication = Accounts->Publication});

    PerfResult Result;
    RunCoro(Ioc, RunPerfFlow(PerfFlow{Executor, Listener, Echo, Result}));

    const auto TransferBytes = static_cast<std::uint64_t>(Result.CompletedIterations * PayloadSize * 2U);
    const auto WallSeconds = static_cast<double>(Result.TransferNanoseconds) / 1'000'000'000.0;
    const auto MiBPerSecond =
        WallSeconds > 0.0 ? static_cast<double>(TransferBytes) / (1024.0 * 1024.0) / WallSeconds : 0.0;
    const auto TransferGiB = static_cast<double>(TransferBytes) / (1024.0 * 1024.0 * 1024.0);
    const auto CpuSecondsPerGiB =
        TransferGiB > 0.0 ? static_cast<double>(Result.CpuNanoseconds) / 1'000'000'000.0 / TransferGiB : 0.0;
    std::printf("T217_PERF {\"mode\":\"%s\",\"iterations\":%zu,\"payloadBytes\":%zu,"
                "\"transferBytes\":%llu,\"transferNs\":%llu,\"cpuNs\":%llu,"
                "\"mibPerSecond\":%.9f,\"cpuSecondsPerGib\":%.9f,"
                "\"completed\":%zu,\"mismatch\":%s,\"shutdown\":%s,\"cleanEof\":%s,"
                "\"closed\":%s,\"drained\":%s}\n",
        Mode.c_str(), Result.CompletedIterations, PayloadSize, static_cast<unsigned long long>(TransferBytes),
        static_cast<unsigned long long>(Result.TransferNanoseconds),
        static_cast<unsigned long long>(Result.CpuNanoseconds), MiBPerSecond, CpuSecondsPerGiB,
        Result.CompletedIterations, Result.PayloadMismatch ? "true" : "false",
        Result.ShutdownDelivered ? "true" : "false", Result.CleanEof ? "true" : "false",
        Result.Closed ? "true" : "false", Result.Drained ? "true" : "false");

    EXPECT_TRUE(Result.Failure.Succeeded()) << Fault::Describe(Result.Failure.Code);
    EXPECT_EQ(Result.CompletedIterations, IterationCount);
    EXPECT_GT(Result.TransferNanoseconds, 0U);
#ifdef _WIN32
    EXPECT_GT(Result.CpuNanoseconds, 0U);
#endif
    EXPECT_FALSE(Result.PayloadMismatch);
    EXPECT_TRUE(Result.ShutdownDelivered);
    EXPECT_TRUE(Result.CleanEof);
    EXPECT_TRUE(Result.Closed);
    EXPECT_TRUE(Result.Drained);
    EXPECT_FALSE(*Echo.Failure);
}
