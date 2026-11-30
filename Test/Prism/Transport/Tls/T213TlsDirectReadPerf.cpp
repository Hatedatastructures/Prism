/** @file T213TlsDirectReadPerf.cpp @brief 真实 TCP TLS 64 KiB 持续读的 direct-read 计数探针。 */
#include <Prism/Transport/Connector.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/TlsStream.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <gtest/gtest.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iomanip>
#include <iostream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "../Core/Resources.hpp"
#include "TlsPathCostSupport.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Cost = Prism::Test::TlsPathCost;
    using Net::experimental::awaitable_operators::operator&&;
    using Strand = Net::strand<Net::any_io_executor>;

    constexpr std::size_t WriteBytes = 64U * 1024U;
    constexpr std::size_t WarmupBytes = 64U * 1024U * 1024U;
    constexpr std::size_t MeasuredBytes = 1024U * 1024U * 1024U;
    constexpr std::size_t CorrectnessBytes = 64U * 1024U * 1024U;
    constexpr std::size_t VerifyEveryChunks = 256U;
    constexpr auto ScenarioDeadline = std::chrono::minutes(5);

    enum class WriteMode
    {
        Full,
        Partial
    };

    struct TransferOptions final
    {
        std::size_t Bytes{0};
        bool Timed{false};
        bool VerifyAll{false};
    };

    struct TransferCounters final
    {
        std::uint64_t Bytes{0};
        std::uint64_t WriteCalls{0};
        std::uint64_t ReadCalls{0};
    };

    struct TransferObservation final
    {
        std::uint64_t WallNs{0};
        std::uint64_t CpuNs{0};
    };

    struct PerfState final
    {
        explicit PerfState(Net::any_io_executor Executor)
            : Worker(std::move(Executor)), Contexts(), Deadline(Worker)
        {
        }

        Strand Worker;
        Cost::TlsContexts Contexts;
        Net::steady_timer Deadline;
        std::shared_ptr<Prism::Transport::Reliable> ServerCarrier;
        std::shared_ptr<Prism::Transport::Reliable> PeerCarrier;
        std::shared_ptr<Prism::Transport::TlsStream> Server;
        std::shared_ptr<Prism::Transport::TlsStream> Peer;
        Cost::TlsMetadata Metadata;
        std::string SocketOptions;
        TransferCounters Warmup;
        TransferCounters Measured;
        TransferCounters Correctness;
        TransferObservation WarmupObservation;
        TransferObservation MeasuredObservation;
        WriteMode Mode{WriteMode::Full};
        std::uint32_t ModeBefore{0};
        std::uint32_t ModeAfter{0};
        std::uint32_t PeerMode{0};
        bool CorrectnessPassed{false};
        bool ServerShutdown{false};
        bool PeerShutdown{false};
        bool ServerDrained{false};
        bool PeerDrained{false};
        bool CarriersClosed{false};
        bool TimedOut{false};
        bool Finished{false};
        bool Completed{false};
        std::exception_ptr Failure;
    };

    [[nodiscard]] auto ParseMode() -> WriteMode
    {
        const auto* Value = std::getenv("PRISM_T208_WRITE_MODE");
        if (!Value || std::string_view{Value} == "full")
            return WriteMode::Full;
        if (std::string_view{Value} == "partial")
            return WriteMode::Partial;
        throw std::runtime_error("PRISM_T208_WRITE_MODE must be 'full' or 'partial'");
    }

    [[nodiscard]] auto ModeName(const WriteMode Mode) noexcept -> const char*
    {
        return Mode == WriteMode::Full ? "full" : "partial";
    }

    [[nodiscard]] auto ExpectedWriteCalls(const WriteMode Mode) noexcept -> std::uint64_t
    {
        const auto CallsPerChunk = Mode == WriteMode::Full ? 1U : 4U;
        return static_cast<std::uint64_t>(MeasuredBytes / WriteBytes) * CallsPerChunk;
    }

    [[nodiscard]] auto MakeChunk(const std::uint64_t Seed) -> std::vector<std::byte>
    {
        std::vector<std::byte> Result(WriteBytes);
        std::uint64_t State = 0x9E3779B97F4A7C15ULL ^ Seed;
        for (std::size_t Index = sizeof(std::uint64_t); Index < Result.size(); ++Index)
        {
            State ^= State << 13U;
            State ^= State >> 7U;
            State ^= State << 17U;
            Result[Index] = static_cast<std::byte>(State >> 24U);
        }
        return Result;
    }

    [[nodiscard]] auto ShouldVerify(const std::size_t Chunk, const bool VerifyAll) noexcept -> bool
    {
        return VerifyAll || Chunk % VerifyEveryChunks == 0;
    }

    auto WriteChunks(PerfState& State, const TransferOptions Options, TransferCounters& Counters)
        -> Net::awaitable<void>
    {
        auto Chunk = MakeChunk(0xB63BULL);
        for (std::size_t Offset = 0; Offset < Options.Bytes; Offset += WriteBytes)
        {
            Cost::SetChunkOffset(Chunk, Offset);
            std::size_t Written = 0;
            while (Written != Chunk.size())
            {
                const auto Result = co_await State.Server->WriteRelay(
                    std::span<const std::byte>(Chunk.data() + Written, Chunk.size() - Written));
                if (Result.Failure.Failed() || Result.Bytes == 0 || Result.Bytes > Chunk.size() - Written)
                    throw std::runtime_error("TLS WriteRelay did not make valid progress");
                Written += Result.Bytes;
                ++Counters.WriteCalls;
            }
        }
    }

    auto ReadChunks(PerfState& State, const TransferOptions Options, TransferCounters& Counters)
        -> Net::awaitable<void>
    {
        std::vector<std::byte> Received(WriteBytes);
        for (std::size_t Offset = 0; Offset < Options.Bytes; Offset += WriteBytes)
        {
            std::size_t ReadBytes = 0;
            while (ReadBytes != Received.size())
            {
                const auto Result = co_await State.Peer->ReadRelay(
                    std::span<std::byte>(Received.data() + ReadBytes, Received.size() - ReadBytes));
                if (Result.Failure.Failed() || Result.Bytes == 0 ||
                    Result.Bytes > Received.size() - ReadBytes)
                    throw std::runtime_error("TLS ReadRelay did not make valid progress");
                ReadBytes += Result.Bytes;
                ++Counters.ReadCalls;
            }
            if (ShouldVerify(Offset / WriteBytes, Options.VerifyAll))
            {
                auto Expected = MakeChunk(0xB63BULL);
                Cost::SetChunkOffset(Expected, Offset);
                if (!Cost::MatchesChunk(Expected, Received))
                    throw std::runtime_error("TLS peer full plaintext mismatch");
            }
            else if (!Cost::MatchesChunkHeader(Received, Offset))
            {
                throw std::runtime_error("TLS peer offset mismatch");
            }
            Counters.Bytes += WriteBytes;
        }
    }

    auto RunTransfer(PerfState& State, const TransferOptions Options)
        -> Net::awaitable<std::pair<TransferCounters, TransferObservation>>
    {
        TransferCounters Counters;
        if (!Options.Timed)
        {
            co_await (WriteChunks(State, Options, Counters) && ReadChunks(State, Options, Counters));
            co_return std::pair{std::move(Counters), TransferObservation{}};
        }
        const auto CpuStart = Cost::ProcessCpuNanoseconds();
        const auto WallStart = std::chrono::steady_clock::now();
        co_await (WriteChunks(State, Options, Counters) && ReadChunks(State, Options, Counters));
        const auto WallEnd = std::chrono::steady_clock::now();
        const auto CpuEnd = Cost::ProcessCpuNanoseconds();
        co_return std::pair{std::move(Counters),
            TransferObservation{
                static_cast<std::uint64_t>(
                    std::chrono::duration_cast<std::chrono::nanoseconds>(WallEnd - WallStart).count()),
                CpuStart != 0 && CpuEnd >= CpuStart ? CpuEnd - CpuStart : 0}};
    }

    auto ConfigureMode(PerfState& State) -> void
    {
        auto* Server = State.Server->native_handle();
        auto* Peer = State.Peer->native_handle();
        State.ModeBefore = SSL_get_mode(Server);
        if (State.Mode == WriteMode::Partial)
            (void)SSL_set_mode(Server, SSL_MODE_ENABLE_PARTIAL_WRITE);
        else
            (void)SSL_clear_mode(Server, SSL_MODE_ENABLE_PARTIAL_WRITE);
        State.ModeAfter = SSL_get_mode(Server);
        State.PeerMode = SSL_get_mode(Peer);
        const auto Expected = State.Mode == WriteMode::Partial ? SSL_MODE_ENABLE_PARTIAL_WRITE : 0U;
        if ((State.ModeBefore & ~SSL_MODE_ENABLE_PARTIAL_WRITE) !=
                (State.ModeAfter & ~SSL_MODE_ENABLE_PARTIAL_WRITE) ||
            (State.ModeAfter & SSL_MODE_ENABLE_PARTIAL_WRITE) != Expected)
            throw std::runtime_error("TLS write mode setup did not produce the requested state");
    }

    auto Finish(const std::shared_ptr<PerfState>& State) -> Net::awaitable<void>
    {
        std::exception_ptr Failure;
        const auto Record = [&Failure](std::exception_ptr Error)
        {
            if (!Failure && Error)
                Failure = std::move(Error);
        };
        if (State->Server)
        {
            try
            {
                const auto Shutdown = co_await State->Server->WriteShutdownRelay();
                State->ServerShutdown = static_cast<bool>(Shutdown);
                if (!Shutdown)
                    throw std::runtime_error("TLS server write shutdown failed");
            }
            catch (...)
            {
                Record(std::current_exception());
            }
        }
        if (State->Peer)
        {
            try
            {
                const auto Shutdown = co_await State->Peer->WriteShutdownRelay();
                State->PeerShutdown = static_cast<bool>(Shutdown);
                if (!Shutdown)
                    throw std::runtime_error("TLS peer write shutdown failed");
            }
            catch (...)
            {
                Record(std::current_exception());
            }
        }
        if (State->Server)
        {
            try
            {
                State->ServerDrained = static_cast<bool>(co_await State->Server->Activity()->Drain());
                if (!State->ServerDrained)
                    throw std::runtime_error("TLS server activity did not drain");
            }
            catch (...)
            {
                Record(std::current_exception());
            }
        }
        if (State->Peer)
        {
            try
            {
                State->PeerDrained = static_cast<bool>(co_await State->Peer->Activity()->Drain());
                if (!State->PeerDrained)
                    throw std::runtime_error("TLS peer activity did not drain");
            }
            catch (...)
            {
                Record(std::current_exception());
            }
        }
        State->Server.reset();
        State->Peer.reset();
        bool CarriersClosed = true;
        for (const auto& Carrier : {State->ServerCarrier, State->PeerCarrier})
        {
            if (!Carrier)
                continue;
            try
            {
                const auto Receipt = co_await Prism::Testing::CloseFixture(Carrier);
                CarriersClosed = CarriersClosed && Receipt.Succeeded();
                if (!Receipt.Succeeded())
                    throw std::runtime_error("TCP carrier close or drain failed");
            }
            catch (...)
            {
                CarriersClosed = false;
                Record(std::current_exception());
            }
        }
        State->CarriersClosed = CarriersClosed;
        if (Failure)
            std::rethrow_exception(Failure);
    }

    auto RunScenario(const std::shared_ptr<PerfState>& State) -> Net::awaitable<void>
    {
        std::exception_ptr BusinessFailure;
        try
        {
            auto Pair = Cost::ConnectLoopback(State->Worker);
            State->SocketOptions =
                Cost::DescribeSocketOptions(Cost::ConfigureProductionTlsSocketOptions(Pair.Server),
                    Cost::ConfigureProductionTlsSocketOptions(Pair.Peer));
            State->ServerCarrier = std::make_shared<Prism::Transport::Reliable>(std::move(Pair.Server));
            State->PeerCarrier = std::make_shared<Prism::Transport::Reliable>(std::move(Pair.Peer));
            State->Peer = std::make_shared<Prism::Transport::TlsStream>(
                Prism::Transport::Connector(State->PeerCarrier), State->Contexts.Client);
            State->Server = std::make_shared<Prism::Transport::TlsStream>(
                Prism::Transport::Connector(State->ServerCarrier), State->Contexts.Server);
            if (SSL_set1_host(State->Peer->native_handle(), "localhost") != 1)
                throw std::runtime_error("could not configure TLS peer hostname");
            co_await (State->Server->async_handshake(Net::ssl::stream_base::server, Net::use_awaitable) &&
                State->Peer->async_handshake(Net::ssl::stream_base::client, Net::use_awaitable));
            State->Metadata = Cost::InspectTls(State->Peer->native_handle());
            if (!State->Metadata.PeerVerified)
                throw std::runtime_error("TLS peer verification failed");
            ConfigureMode(*State);

            auto Warmup = co_await RunTransfer(*State, TransferOptions{WarmupBytes, true, false});
            State->Warmup = std::move(Warmup.first);
            State->WarmupObservation = Warmup.second;
            auto Measured = co_await RunTransfer(*State, TransferOptions{MeasuredBytes, true, false});
            State->Measured = std::move(Measured.first);
            State->MeasuredObservation = Measured.second;
            auto Correctness = co_await RunTransfer(*State, TransferOptions{CorrectnessBytes, false, true});
            State->Correctness = std::move(Correctness.first);
            State->CorrectnessPassed = State->Correctness.Bytes == CorrectnessBytes;
        }
        catch (...)
        {
            BusinessFailure = std::current_exception();
            State->Failure = BusinessFailure;
        }
        try
        {
            co_await Finish(State);
        }
        catch (...)
        {
            if (!State->Failure)
                State->Failure = std::current_exception();
        }
        if (BusinessFailure)
            std::rethrow_exception(BusinessFailure);
        if (State->Failure)
            std::rethrow_exception(State->Failure);
        State->Completed = true;
    }

    [[nodiscard]] auto FailureText(const std::exception_ptr& Failure) -> std::string
    {
        if (!Failure)
            return {};
        try
        {
            std::rethrow_exception(Failure);
        }
        catch (const std::exception& Error)
        {
            return Error.what();
        }
        catch (...)
        {
            return "unknown exception";
        }
    }

    auto PrintResult(const PerfState& State) -> void
    {
        const auto WallSeconds = static_cast<double>(State.MeasuredObservation.WallNs) / 1'000'000'000.0;
        const auto Gib = static_cast<double>(State.Measured.Bytes) / (1024.0 * 1024.0 * 1024.0);
        const auto MibPerSecond = WallSeconds > 0.0 ? (Gib * 1024.0) / WallSeconds : 0.0;
        const auto CpuSecondsPerGib =
            Gib > 0.0 ? static_cast<double>(State.MeasuredObservation.CpuNs) / 1'000'000'000.0 / Gib : 0.0;
        std::cout << "T213_PERF {\"schema\":\"t213-tls-direct-read-perf/1\""
                  << ",\"requestedMode\":\"" << ModeName(State.Mode) << '"'
                  << ",\"modeBefore\":" << State.ModeBefore << ",\"modeAfter\":" << State.ModeAfter
                  << ",\"peerMode\":" << State.PeerMode << ",\"writeBytes\":" << WriteBytes
                  << ",\"measuredBytes\":" << State.Measured.Bytes
                  << ",\"chunks\":" << State.Measured.Bytes / WriteBytes
                  << ",\"writeCalls\":" << State.Measured.WriteCalls
                  << ",\"readCalls\":" << State.Measured.ReadCalls
                  << ",\"wallNs\":" << State.MeasuredObservation.WallNs
                  << ",\"cpuNs\":" << State.MeasuredObservation.CpuNs << ",\"mibPerSecond\":" << std::fixed
                  << std::setprecision(9) << MibPerSecond << ",\"cpuSecondsPerGib\":" << CpuSecondsPerGib
                  << ",\"correctnessBytes\":" << State.Correctness.Bytes
                  << ",\"correctnessPassed\":" << (State.CorrectnessPassed ? "true" : "false")
                  << ",\"tlsVersion\":\"" << Cost::EscapeJson(State.Metadata.Version) << '"'
                  << ",\"cipher\":\"" << Cost::EscapeJson(State.Metadata.Cipher) << '"'
                  << ",\"socketOptions\":\"" << Cost::EscapeJson(State.SocketOptions) << '"'
                  << ",\"serverShutdown\":" << (State.ServerShutdown ? "true" : "false")
                  << ",\"peerShutdown\":" << (State.PeerShutdown ? "true" : "false")
                  << ",\"serverDrained\":" << (State.ServerDrained ? "true" : "false")
                  << ",\"peerDrained\":" << (State.PeerDrained ? "true" : "false")
                  << ",\"carriersClosed\":" << (State.CarriersClosed ? "true" : "false")
                  << ",\"completed\":" << (State.Completed ? "true" : "false")
                  << ",\"timedOut\":" << (State.TimedOut ? "true" : "false") << ",\"failure\":\""
                  << Cost::EscapeJson(FailureText(State.Failure)) << "\"}\n";
    }

    auto StopOnTimeout(const std::shared_ptr<PerfState>& State, Net::io_context& Io,
        const boost::system::error_code Error) -> void
    {
        if (Error)
            return;
        State->TimedOut = true;
        if (State->ServerCarrier)
            (void)State->ServerCarrier->Cancel();
        if (State->PeerCarrier)
            (void)State->PeerCarrier->Cancel();
        Io.stop();
    }
} // namespace

TEST(T213TlsDirectReadPerf, OneGiB64KiB)
{
    const auto Mode = ParseMode();
    Net::io_context Io;
    const Net::any_io_executor Executor = Net::make_strand(Io);
    auto State = std::make_shared<PerfState>(Executor);
    State->Mode = Mode;
    State->Deadline.expires_after(ScenarioDeadline);
    State->Deadline.async_wait(
        [State, &Io](const boost::system::error_code Error) { StopOnTimeout(State, Io, Error); });
    Net::co_spawn(State->Worker, RunScenario(State),
        [State](std::exception_ptr Failure)
        {
            if (Failure && !State->Failure)
                State->Failure = std::move(Failure);
            State->Finished = true;
            (void)State->Deadline.cancel();
        });
    Io.run();
    if (State->TimedOut && !State->Failure)
        State->Failure =
            std::make_exception_ptr(std::runtime_error("T213 TLS performance scenario timed out"));
    PrintResult(*State);

    EXPECT_TRUE(State->Finished);
    EXPECT_FALSE(State->TimedOut);
    EXPECT_TRUE(State->Completed);
    EXPECT_FALSE(State->Failure) << FailureText(State->Failure);
    EXPECT_EQ(State->Metadata.Version, Cost::ExpectedVersion);
    EXPECT_EQ(State->Metadata.Cipher, Cost::ExpectedCipher);
    EXPECT_TRUE(State->Metadata.PeerVerified);
    EXPECT_EQ(State->Measured.Bytes, MeasuredBytes);
    EXPECT_GT(State->MeasuredObservation.WallNs, 0U);
    EXPECT_GT(State->MeasuredObservation.CpuNs, 0U);
    EXPECT_EQ(State->Measured.WriteCalls, ExpectedWriteCalls(Mode));
    EXPECT_GT(State->Measured.ReadCalls, 0U);
    EXPECT_TRUE(State->CorrectnessPassed);
    EXPECT_TRUE(State->ServerShutdown);
    EXPECT_TRUE(State->PeerShutdown);
    EXPECT_TRUE(State->ServerDrained);
    EXPECT_TRUE(State->PeerDrained);
    EXPECT_TRUE(State->CarriersClosed);
}
