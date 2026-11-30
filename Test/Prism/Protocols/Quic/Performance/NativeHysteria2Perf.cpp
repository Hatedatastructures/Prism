/**
 * @file NativeHysteria2Perf.cpp
 * @brief 真实 UDP、TLS 1.3、native QUIC 与 Hysteria2 的端到端性能夹具。
 */

#include <Prism/Protocols/Hysteria2/Hysteria2.hpp>
#include <Prism/Protocols/Quic/StreamAdapter.hpp>

#if defined(__linux__)
#include <time.h>
#endif

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <deque>
#include <exception>
#include <memory>
#include <ranges>
#include <span>
#include <string>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <vector>

#include "../Core/LoopbackSupport.hpp"
#include "../Core/NativeDatagramSendTestAccess.hpp"

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#endif

namespace
{
    namespace Hysteria2 = Prism::Hysteria2;
    namespace Quic = Prism::Quic;

    using Hysteria2Connection = Hysteria2::SharedConn;
    using Hysteria2Target = Hysteria2::Address;
    using NativeConnection = Quic::Detail::NativeConnection;
    using NativeConnectionAccess = Quic::Detail::NativeDatagramSendTestAccess;
    using QuicClient = Prism::Quic::Client;
    using QuicServer = Prism::Quic::Server;
    using ReadReleaseSignal = Net::experimental::channel<void(boost::system::error_code)>;
    constexpr std::size_t StreamCount = 8U;
    constexpr std::size_t PayloadBytesPerStream = 4U * 1024U * 1024U;
    constexpr std::size_t TransferBlockBytes = 64U * 1024U;
    constexpr std::size_t ReceiveBatchBytes = 64U * 1024U;
    constexpr auto WakeSampleInterval = std::chrono::milliseconds(1);
    constexpr auto ReaderReleaseTimeout = std::chrono::seconds(5);
    constexpr auto RoundTimeout = std::chrono::seconds(60);
    constexpr std::string_view Password = "pw123456";

    struct PreparedStream final
    {
        Hysteria2Connection Client;
        Hysteria2Connection Server;
        std::int64_t ClientStreamId{0};
    };

    struct WakeSamplerRequest final
    {
        Net::any_io_executor Executor;
        std::shared_ptr<Quic::SharedDatagramProvider> Datagram;
        std::shared_ptr<NativeConnection> Connection;
        std::vector<std::int64_t> StreamIds;
        std::vector<std::size_t> InitialWakeCounts;
    };

    struct RoundResult final
    {
        bool Success{false};
        bool SawPendingFlowWaiter{false};
        bool SawFlowWakeIncrease{false};
        std::size_t MaxPendingFlowWaiters{0U};
        std::size_t MaxFlowWakeIncrease{0U};
        std::size_t Bytes{0U};
        std::size_t ExternalPackets{0U};
        std::size_t ExternalRejected{0U};
        double WallSeconds{0.0};
        double CpuSeconds{0.0};
        double ThroughputMiBPerSecond{0.0};
        double CpuSecondsPerGiB{0.0};
        bool ReaderReleaseTimedOut{false};
        std::vector<double> StreamLatencyMilliseconds;
    };

    struct TransferState;

    struct WakeSamplerState final
    {
        explicit WakeSamplerState(WakeSamplerRequest Request)
            : Timer(std::move(Request.Executor)), Datagram(std::move(Request.Datagram)),
              Connection(std::move(Request.Connection)), StreamIds(std::move(Request.StreamIds)),
              InitialWakeCounts(std::move(Request.InitialWakeCounts))
        {
        }

        Net::steady_timer Timer;
        std::shared_ptr<Quic::SharedDatagramProvider> Datagram;
        std::shared_ptr<NativeConnection> Connection;
        std::vector<std::int64_t> StreamIds;
        std::vector<std::size_t> InitialWakeCounts;
        bool Stop{false};
        bool SawPendingFlowWaiter{false};
        bool SawFlowWakeIncrease{false};
        std::size_t MaxPendingFlowWaiters{0U};
        std::size_t MaxFlowWakeIncrease{0U};
        bool ReadersReleased{false};
    };

    struct TransferState final
    {
        explicit TransferState(Net::any_io_executor SourceExecutor, const std::size_t TaskCount)
            : Executor(std::move(SourceExecutor)), Done(Executor, 1), ReadRelease(Executor, TaskCount / 2U),
              Remaining(TaskCount), StreamLatencyMilliseconds(TaskCount / 2U, 0.0)
        {
        }

        Net::any_io_executor Executor;
        DatagramSignal Done;
        ReadReleaseSignal ReadRelease;
        std::size_t Remaining;
        bool Failed{false};
        std::size_t BytesWritten{0U};
        std::size_t BytesRead{0U};
        bool ReaderReleaseTimedOut{false};
        std::vector<double> StreamLatencyMilliseconds;
    };

    struct TransferResult final
    {
        bool Success{false};
        std::vector<double> StreamLatencyMilliseconds;
    };

    struct StreamWriteRequest final
    {
        std::shared_ptr<TransferState> State;
        std::shared_ptr<const std::vector<std::byte>> Payload;
        std::size_t Index{0U};
        Hysteria2Connection Connection;
    };

    struct ExternalIngressPumpState final
    {
        explicit ExternalIngressPumpState(const Net::any_io_executor ExecutorValue) : Done(ExecutorValue, 1U)
        {
        }

        DatagramSignal Done;
        std::atomic<bool> Stop{false};
        std::atomic<std::size_t> Packets{0U};
        std::atomic<std::size_t> Rejected{0U};
        std::atomic<bool> Failed{false};
    };

    auto PumpExternalIngress(const NativeLoopbackPeers& Peers,
        const std::shared_ptr<ExternalIngressPumpState>& State) -> Net::awaitable<void>
    {
        std::array<std::byte, 65536> Buffer{};
        while (!State->Stop.load(std::memory_order_acquire))
        {
            boost::asio::ip::udp::endpoint From;
            boost::system::error_code Error;
            const auto Length = co_await Peers.ServerSocket->async_receive_from(Net::buffer(Buffer), From,
                Net::redirect_error(Net::use_awaitable, Error));
            if (State->Stop.load(std::memory_order_acquire))
                co_return;
            if (Error)
            {
                State->Failed.store(true, std::memory_order_release);
                co_return;
            }
            State->Packets.fetch_add(1U, std::memory_order_relaxed);
            if (!Peers.Server->ReceivePacket(std::span<const std::byte>(Buffer.data(), Length), From))
            {
                State->Rejected.fetch_add(1U, std::memory_order_relaxed);
            }
        }
    }

    [[nodiscard]] auto ProcessCpuSeconds() -> double
    {
#if defined(_WIN32)
        FILETIME Creation{};
        FILETIME Exit{};
        FILETIME Kernel{};
        FILETIME User{};
        if (::GetProcessTimes(::GetCurrentProcess(), &Creation, &Exit, &Kernel, &User) == 0)
        {
            return 0.0;
        }
        const auto ToTicks = [](const FILETIME Value) -> std::uint64_t
        { return (static_cast<std::uint64_t>(Value.dwHighDateTime) << 32U) | Value.dwLowDateTime; };
        return static_cast<double>(ToTicks(Kernel) + ToTicks(User)) / 10000000.0;
#elif defined(__linux__)
        timespec Value{};
        if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &Value) != 0)
        {
            return 0.0;
        }
        return static_cast<double>(Value.tv_sec) + static_cast<double>(Value.tv_nsec) / 1000000000.0;
#else
        return static_cast<double>(std::clock()) / static_cast<double>(CLOCKS_PER_SEC);
#endif
    }

    enum class ReceiveQueueMode : std::uint8_t
    {
        PerPacket,
        Coalesced,
    };

    struct ReceiveQueueResult final
    {
        bool Success{false};
        std::size_t Bytes{0U};
        std::uint64_t Checksum{0U};
        double WallSeconds{0.0};
        double CpuSeconds{0.0};
        double ThroughputMiBPerSecond{0.0};
        double CpuSecondsPerGiB{0.0};
    };

    enum class StreamNotifyMode : std::uint8_t
    {
        EveryPacket,
        SuppressPending,
    };

    struct StreamNotifyResult final
    {
        bool Success{false};
        std::size_t Bytes{0U};
        std::uint64_t Signals{0U};
        std::uint64_t Transitions{0U};
        std::uint64_t Checksum{0U};
        double WallSeconds{0.0};
        double CpuSeconds{0.0};
        double ThroughputMiBPerSecond{0.0};
        double CpuSecondsPerGiB{0.0};
    };

    enum class StreamLookupMode : std::uint8_t
    {
        Single,
        Duplicate,
    };

    struct StreamLookupResult final
    {
        bool Success{false};
        std::uint64_t Callbacks{0U};
        std::uint64_t Checksum{0U};
        double WallNanosecondsPerCallback{0.0};
        double CpuNanosecondsPerCallback{0.0};
    };

    [[nodiscard]] auto ShouldStartReceiveBatch(const std::deque<std::vector<std::byte>>& Received,
        const std::size_t PacketBytes) -> bool
    {
        if (Received.empty())
        {
            return true;
        }
        const auto CurrentBytes = Received.back().size();
        return CurrentBytes >= ReceiveBatchBytes || PacketBytes > ReceiveBatchBytes - CurrentBytes;
    }

    auto AppendReceivePacket(std::deque<std::vector<std::byte>>& Received,
        const std::span<const std::byte> Packet, const ReceiveQueueMode Mode) -> void
    {
        if (Mode == ReceiveQueueMode::PerPacket)
        {
            Received.emplace_back(Packet.begin(), Packet.end());
            return;
        }
        if (ShouldStartReceiveBatch(Received, Packet.size()))
        {
            Received.emplace_back();
            Received.back().reserve((std::max)(ReceiveBatchBytes, Packet.size()));
        }
        Received.back().insert(Received.back().end(), Packet.begin(), Packet.end());
    }

    [[nodiscard]] auto ConsumeReceiveQueue(std::deque<std::vector<std::byte>>& Received,
        std::size_t& ReceivedOffset, const std::span<std::byte> Buffer) -> std::size_t
    {
        std::size_t Length = 0U;
        while (!Received.empty() && Length < Buffer.size())
        {
            auto& Front = Received.front();
            const auto Remaining = Front.size() - ReceivedOffset;
            const auto Count = std::min(Buffer.size() - Length, Remaining);
            if (Count != 0U)
            {
                std::memcpy(Buffer.data() + Length, Front.data() + ReceivedOffset, Count);
            }
            Length += Count;
            ReceivedOffset += Count;
            if (ReceivedOffset == Front.size())
            {
                Received.pop_front();
                ReceivedOffset = 0U;
            }
        }
        return Length;
    }

    [[nodiscard]] auto RunReceiveQueueBenchmark(const ReceiveQueueMode Mode) -> ReceiveQueueResult
    {
        constexpr std::size_t PacketBytes = 1024U;
        constexpr std::size_t ReadBytes = 64U * 1024U;
        constexpr std::size_t TotalBytes = 1024U * 1024U * 1024U;
        constexpr std::size_t PacketsPerRead = ReadBytes / PacketBytes;
        const std::vector<std::byte> Packet(PacketBytes, std::byte{0x5A});
        std::vector<std::byte> ReadBuffer(ReadBytes);
        std::deque<std::vector<std::byte>> Received;
        std::size_t ReceivedOffset = 0U;
        std::size_t Consumed = 0U;
        std::uint64_t Checksum = 0U;
        const auto WallStarted = std::chrono::steady_clock::now();
        const auto CpuStarted = ProcessCpuSeconds();
        while (Consumed < TotalBytes)
        {
            for (std::size_t Index = 0U; Index < PacketsPerRead; ++Index)
            {
                AppendReceivePacket(Received, Packet, Mode);
            }
            const auto Count = ConsumeReceiveQueue(Received, ReceivedOffset, ReadBuffer);
            if (Count != ReadBytes)
            {
                return {};
            }
            Checksum += std::to_integer<std::uint8_t>(ReadBuffer.front());
            Checksum += std::to_integer<std::uint8_t>(ReadBuffer[ReadBytes / 2U]);
            Checksum += std::to_integer<std::uint8_t>(ReadBuffer.back());
            Consumed += Count;
        }
        const auto CpuSeconds = std::max(0.0, ProcessCpuSeconds() - CpuStarted);
        const auto WallSeconds =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - WallStarted).count();
        const auto GiB = static_cast<double>(TotalBytes) / (1024.0 * 1024.0 * 1024.0);
        return ReceiveQueueResult{true, Consumed, Checksum, WallSeconds, CpuSeconds,
            static_cast<double>(TotalBytes) / (1024.0 * 1024.0) / WallSeconds, CpuSeconds / GiB};
    }

    auto PrintReceiveQueueResult(const ReceiveQueueMode Mode, const ReceiveQueueResult& Result) -> void
    {
        const auto* ModeName = Mode == ReceiveQueueMode::PerPacket ? "per-packet" : "coalesced";
        std::printf("NATIVE_RECEIVE_QUEUE mode=%s bytes=%zu wall_s=%.6f cpu_s=%.6f "
                    "cpu_s_per_gib=%.6f mib_s=%.3f checksum=%llu success=%d\n",
            ModeName, Result.Bytes, Result.WallSeconds, Result.CpuSeconds, Result.CpuSecondsPerGiB,
            Result.ThroughputMiBPerSecond, static_cast<unsigned long long>(Result.Checksum),
            Result.Success ? 1 : 0);
    }

    using StreamNotifySignal = Net::experimental::channel<void(boost::system::error_code)>;

    auto SignalStreamNotify(StreamNotifySignal& Notify, const StreamNotifyMode Mode) -> void
    {
        if (Mode == StreamNotifyMode::SuppressPending && Notify.ready())
        {
            return;
        }
        (void)Notify.try_send(boost::system::error_code{});
    }

    [[nodiscard]] auto DrainStreamNotify(StreamNotifySignal& Notify) -> bool
    {
        bool Received = false;
        const auto Accepted =
            Notify.try_receive([&Received](const boost::system::error_code Error) { Received = !Error; });
        return Accepted && Received && !Notify.ready();
    }

    [[nodiscard]] auto RunStreamNotifyBenchmark(const StreamNotifyMode Mode) -> StreamNotifyResult
    {
        constexpr std::uint64_t PacketBytes = 1024U;
        constexpr std::uint64_t SignalsPerTransition = 1024U;
        constexpr std::uint64_t TotalBytes = 32ULL * 1024ULL * 1024ULL * 1024ULL;
        constexpr std::uint64_t TotalSignals = TotalBytes / PacketBytes;
        Net::io_context Io;
        StreamNotifySignal Notify(Io.get_executor(), 1U);
        std::uint64_t Transitions = 0U;
        std::uint64_t Checksum = 0U;
        const auto WallStarted = std::chrono::steady_clock::now();
        const auto CpuStarted = ProcessCpuSeconds();
        for (std::uint64_t Signal = 1U; Signal <= TotalSignals; ++Signal)
        {
            SignalStreamNotify(Notify, Mode);
            if (Signal % SignalsPerTransition != 0U)
            {
                continue;
            }
            if (!Notify.ready() || !DrainStreamNotify(Notify))
            {
                return {};
            }
            ++Transitions;
            Checksum += Signal;
        }
        const auto CpuSeconds = std::max(0.0, ProcessCpuSeconds() - CpuStarted);
        const auto WallSeconds =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - WallStarted).count();
        if (Transitions != TotalSignals / SignalsPerTransition || Notify.ready() || WallSeconds <= 0.0)
        {
            return {};
        }
        const auto GiB = static_cast<double>(TotalBytes) / (1024.0 * 1024.0 * 1024.0);
        return StreamNotifyResult{true, static_cast<std::size_t>(TotalBytes), TotalSignals, Transitions,
            Checksum, WallSeconds, CpuSeconds,
            static_cast<double>(TotalBytes) / (1024.0 * 1024.0) / WallSeconds, CpuSeconds / GiB};
    }

    auto PrintStreamNotifyResult(const StreamNotifyMode Mode, const StreamNotifyResult& Result) -> void
    {
        const auto* ModeName = Mode == StreamNotifyMode::EveryPacket ? "every-packet" : "suppress-pending";
        std::printf("NATIVE_STREAM_NOTIFY mode=%s bytes=%zu signals=%llu transitions=%llu "
                    "wall_s=%.6f cpu_s=%.6f cpu_s_per_gib=%.6f mib_s=%.3f checksum=%llu success=%d\n",
            ModeName, Result.Bytes, static_cast<unsigned long long>(Result.Signals),
            static_cast<unsigned long long>(Result.Transitions), Result.WallSeconds, Result.CpuSeconds,
            Result.CpuSecondsPerGiB, Result.ThroughputMiBPerSecond,
            static_cast<unsigned long long>(Result.Checksum), Result.Success ? 1 : 0);
    }

    [[nodiscard]] auto RunStreamLookupBenchmark(const StreamLookupMode Mode) -> StreamLookupResult
    {
        constexpr std::size_t StreamCount = 8U;
        constexpr std::uint64_t TotalCallbacks = 32ULL * 1024ULL * 1024ULL;
        std::unordered_map<std::int64_t, std::uint64_t> Streams;
        Streams.reserve(StreamCount);
        for (std::size_t Index = 0U; Index < StreamCount; ++Index)
        {
            Streams.emplace(static_cast<std::int64_t>(Index), Index + 1U);
        }
        std::uint64_t Checksum = 0U;
        const auto WallStarted = std::chrono::steady_clock::now();
        const auto CpuStarted = ProcessCpuSeconds();
        for (std::uint64_t Index = 0U; Index < TotalCallbacks; ++Index)
        {
            const auto StreamId = static_cast<std::int64_t>(Index % StreamCount);
            const auto Iterator = Streams.find(StreamId);
            if (Iterator == Streams.end())
            {
                return {};
            }
            Checksum += Iterator->second;
            if (Mode == StreamLookupMode::Duplicate)
            {
                const auto Repeated = Streams.find(StreamId);
                if (Repeated == Streams.end())
                {
                    return {};
                }
                Checksum += Repeated->second;
            }
        }
        const auto CpuSeconds = std::max(0.0, ProcessCpuSeconds() - CpuStarted);
        const auto WallSeconds =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - WallStarted).count();
        if (WallSeconds <= 0.0)
        {
            return {};
        }
        constexpr std::uint64_t ExpectedPerCallback = 36U;
        const auto Multiplier = Mode == StreamLookupMode::Duplicate ? 2U : 1U;
        const auto ExpectedChecksum =
            ExpectedPerCallback * (TotalCallbacks / StreamCount) * static_cast<std::uint64_t>(Multiplier);
        if (Checksum != ExpectedChecksum)
        {
            return {};
        }
        return StreamLookupResult{true, TotalCallbacks, Checksum,
            WallSeconds * 1000000000.0 / static_cast<double>(TotalCallbacks),
            CpuSeconds * 1000000000.0 / static_cast<double>(TotalCallbacks)};
    }

    auto PrintStreamLookupResult(const StreamLookupMode Mode, const StreamLookupResult& Result) -> void
    {
        const auto* ModeName = Mode == StreamLookupMode::Single ? "single" : "duplicate";
        std::printf("NATIVE_STREAM_LOOKUP mode=%s callbacks=%llu wall_ns_per_callback=%.6f "
                    "cpu_ns_per_callback=%.6f checksum=%llu success=%d\n",
            ModeName, static_cast<unsigned long long>(Result.Callbacks), Result.WallNanosecondsPerCallback,
            Result.CpuNanosecondsPerCallback, static_cast<unsigned long long>(Result.Checksum),
            Result.Success ? 1 : 0);
    }

    TEST(NativeHysteria2Perf, StreamNotifyEveryPacket)
    {
        const auto Result = RunStreamNotifyBenchmark(StreamNotifyMode::EveryPacket);
        PrintStreamNotifyResult(StreamNotifyMode::EveryPacket, Result);
        ASSERT_TRUE(Result.Success);
    }

    TEST(NativeHysteria2Perf, StreamNotifySuppressPending)
    {
        const auto Result = RunStreamNotifyBenchmark(StreamNotifyMode::SuppressPending);
        PrintStreamNotifyResult(StreamNotifyMode::SuppressPending, Result);
        ASSERT_TRUE(Result.Success);
    }

    TEST(NativeHysteria2Perf, StreamLookupSingle)
    {
        const auto Result = RunStreamLookupBenchmark(StreamLookupMode::Single);
        PrintStreamLookupResult(StreamLookupMode::Single, Result);
        ASSERT_TRUE(Result.Success);
    }

    TEST(NativeHysteria2Perf, StreamLookupDuplicate)
    {
        const auto Result = RunStreamLookupBenchmark(StreamLookupMode::Duplicate);
        PrintStreamLookupResult(StreamLookupMode::Duplicate, Result);
        ASSERT_TRUE(Result.Success);
    }

    TEST(NativeHysteria2Perf, ReceiveQueuePerPacket)
    {
        const auto Result = RunReceiveQueueBenchmark(ReceiveQueueMode::PerPacket);
        PrintReceiveQueueResult(ReceiveQueueMode::PerPacket, Result);
        ASSERT_TRUE(Result.Success);
    }

    TEST(NativeHysteria2Perf, ReceiveQueueCoalesced)
    {
        const auto Result = RunReceiveQueueBenchmark(ReceiveQueueMode::Coalesced);
        PrintReceiveQueueResult(ReceiveQueueMode::Coalesced, Result);
        ASSERT_TRUE(Result.Success);
    }

    [[nodiscard]] auto MakeTarget() -> Hysteria2Target
    {
        Hysteria2Target Target{};
        Target.Type = Hysteria2::AddressType::Ipv4;
        Target.Host = "127.0.0.1";
        Target.Port = 443;
        return Target;
    }

    [[nodiscard]] auto MakeClientConfig() -> Hysteria2::ClientConfig
    {
        return Hysteria2::ClientConfig{std::string(Password)};
    }

    [[nodiscard]] auto MakeServerConfig() -> Hysteria2::ServerConfig
    {
        return Hysteria2::ServerConfig{std::string(Password)};
    }

    [[nodiscard]] auto ConnectOneHysteria2Stream(const std::shared_ptr<QuicClient>& Client,
        const Hysteria2Target& Target) -> Net::awaitable<std::pair<std::int64_t, Hysteria2Connection>>
    {
        auto Opened = co_await Client->OpenBidirectionalStream();
        if (!Opened || !*Opened)
        {
            co_return std::pair<std::int64_t, Hysteria2Connection>{};
        }
        const auto StreamId = (*Opened)->StreamId();
        const auto Adapter = std::make_shared<Quic::StreamAdapter>((*Opened)->Executor(), std::move(*Opened));
        auto [ErrorValue, Connection] = co_await Hysteria2::Connect(Adapter, MakeClientConfig(), Target);
        if (ErrorValue != Prism::Error::None || !Connection)
        {
            co_return std::pair<std::int64_t, Hysteria2Connection>{};
        }
        co_return std::pair{StreamId, std::move(Connection)};
    }

    [[nodiscard]] auto AcceptOneHysteria2Stream(const std::shared_ptr<QuicServer>& Server)
        -> Net::awaitable<Hysteria2Connection>
    {
        auto Accepted = co_await Server->AcceptBidirectionalStream();
        if (!Accepted || !*Accepted)
        {
            co_return Hysteria2Connection{};
        }
        const auto Adapter =
            std::make_shared<Quic::StreamAdapter>((*Accepted)->Executor(), std::move(*Accepted));
        auto [ErrorValue, Request, Connection] = co_await Hysteria2::Accept(Adapter, MakeServerConfig());
        if (ErrorValue != Prism::Error::None || Request.dst.Port != 443U || !Connection)
        {
            co_return Hysteria2Connection{};
        }
        co_return std::move(Connection);
    }

    [[nodiscard]] auto PrepareStreams(const std::shared_ptr<QuicClient>& Client,
        const std::shared_ptr<QuicServer>& Server) -> Net::awaitable<std::vector<PreparedStream>>
    {
        const auto Target = MakeTarget();
        std::vector<PreparedStream> Streams;
        Streams.reserve(StreamCount);
        for (std::size_t Index = 0U; Index < StreamCount; ++Index)
        {
            auto [ClientResult, ServerConnection] =
                co_await (ConnectOneHysteria2Stream(Client, Target) && AcceptOneHysteria2Stream(Server));
            if (!ClientResult.second || !ServerConnection)
            {
                co_return std::vector<PreparedStream>{};
            }
            Streams.push_back(PreparedStream{std::move(ClientResult.second), std::move(ServerConnection),
                ClientResult.first});
        }
        co_return Streams;
    }

    auto SignalTransferTask(const std::shared_ptr<TransferState>& State, const std::exception_ptr Failure)
        -> void
    {
        if (Failure)
        {
            State->Failed = true;
        }
        if (--State->Remaining == 0U)
        {
            (void)State->Done.try_send(boost::system::error_code{});
        }
    }

    auto WriteHysteria2Stream(StreamWriteRequest Request) -> Net::awaitable<void>
    {
        const auto& State = Request.State;
        const auto& Payload = Request.Payload;
        const auto& Connection = Request.Connection;
        const auto Started = std::chrono::steady_clock::now();
        std::size_t Written = 0U;
        while (Written < PayloadBytesPerStream)
        {
            const auto Chunk = std::min(TransferBlockBytes, PayloadBytesPerStream - Written);
            std::size_t ChunkWritten = 0U;
            while (ChunkWritten < Chunk)
            {
                const auto Result = co_await Connection->WriteSome(
                    std::span<const std::byte>(Payload->data() + ChunkWritten, Chunk - ChunkWritten));
                if (Result.Failure.Failed() || Result.Bytes == 0U || Result.Bytes > Chunk - ChunkWritten)
                {
                    State->Failed = true;
                    co_return;
                }
                ChunkWritten += Result.Bytes;
            }
            Written += Chunk;
        }
        State->BytesWritten += Written;
        const auto Finished = std::chrono::steady_clock::now();
        State->StreamLatencyMilliseconds[Request.Index] =
            std::chrono::duration<double, std::milli>(Finished - Started).count();
    }

    auto ReadHysteria2Stream(const std::shared_ptr<TransferState>& State, const std::size_t Index,
        const Hysteria2Connection Connection, const bool WaitForRelease) -> Net::awaitable<void>
    {
        if (WaitForRelease)
        {
            boost::system::error_code ReleaseError;
            co_await State->ReadRelease.async_receive(Net::redirect_error(Net::use_awaitable, ReleaseError));
            if (ReleaseError)
            {
                State->Failed = true;
                co_return;
            }
        }
        const auto Started = std::chrono::steady_clock::now();
        std::vector<std::byte> Buffer(TransferBlockBytes);
        std::size_t Received = 0U;
        while (Received < PayloadBytesPerStream)
        {
            const auto Chunk = std::min(Buffer.size(), PayloadBytesPerStream - Received);
            const auto Result = co_await Connection->ReadSome(std::span<std::byte>(Buffer.data(), Chunk));
            if (Result.Failure.Failed() || Result.Bytes == 0U || Result.Bytes > Chunk)
            {
                State->Failed = true;
                co_return;
            }
            Received += Result.Bytes;
        }
        State->BytesRead += Received;
        const auto Finished = std::chrono::steady_clock::now();
        State->StreamLatencyMilliseconds[Index] =
            std::chrono::duration<double, std::milli>(Finished - Started).count();
    }

    [[nodiscard]] auto RunTransfer(const std::vector<PreparedStream>& Streams,
        const std::shared_ptr<WakeSamplerState>& WakeState, const std::shared_ptr<TransferState>& State,
        const bool WaitForReadRelease = true) -> Net::awaitable<TransferResult>
    {
        const auto Payload =
            std::make_shared<const std::vector<std::byte>>(TransferBlockBytes, std::byte{0x5A});
        for (std::size_t Index = 0U; Index < Streams.size(); ++Index)
        {
            Net::co_spawn(State->Executor,
                WriteHysteria2Stream(StreamWriteRequest{State, Payload, Index, Streams[Index].Client}),
                [State](const std::exception_ptr Failure) { SignalTransferTask(State, Failure); });
            Net::co_spawn(State->Executor,
                ReadHysteria2Stream(State, Index, Streams[Index].Server, WaitForReadRelease),
                [State](const std::exception_ptr Failure) { SignalTransferTask(State, Failure); });
        }
        boost::system::error_code Error;
        co_await State->Done.async_receive(Net::redirect_error(Net::use_awaitable, Error));
        if (WakeState)
        {
            WakeState->Stop = true;
        }
        const auto ExpectedBytes = Streams.size() * PayloadBytesPerStream;
        const bool Complete = !Error && !State->Failed && State->BytesWritten == ExpectedBytes &&
            State->BytesRead == ExpectedBytes;
        co_return TransferResult{Complete, std::move(State->StreamLatencyMilliseconds)};
    }

    auto SampleFlowWake(const std::shared_ptr<WakeSamplerState>& State,
        const std::shared_ptr<TransferState>& Transfer) -> Net::awaitable<bool>
    {
        const auto ReleaseStarted = std::chrono::steady_clock::now();
        while (!State->Stop)
        {
            State->Timer.expires_after(WakeSampleInterval);
            boost::system::error_code Error;
            co_await State->Timer.async_wait(Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
            {
                co_return false;
            }
            if (State->Stop)
            {
                co_return true;
            }
            std::size_t Pending = NativeConnectionAccess::PendingFlowWaiters(*State->Connection);
            State->MaxPendingFlowWaiters = std::max(State->MaxPendingFlowWaiters, Pending);
            State->SawPendingFlowWaiter = State->SawPendingFlowWaiter || Pending != 0U;
            if (!State->ReadersReleased)
            {
                const bool TimedOut =
                    std::chrono::steady_clock::now() - ReleaseStarted >= ReaderReleaseTimeout;
                if (Pending != 0U || TimedOut)
                {
                    for (std::size_t Index = 0U; Index < State->StreamIds.size(); ++Index)
                    {
                        (void)Transfer->ReadRelease.try_send(boost::system::error_code{});
                    }
                    Transfer->ReaderReleaseTimedOut = TimedOut && Pending == 0U;
                    State->ReadersReleased = true;
                }
            }
            std::size_t WakeIncrease = 0U;
            for (std::size_t Index = 0U; Index < State->StreamIds.size(); ++Index)
            {
                const auto Current =
                    NativeConnectionAccess::FlowWakeCount(*State->Connection, State->StreamIds[Index]);
                if (Current > State->InitialWakeCounts[Index])
                {
                    WakeIncrease += Current - State->InitialWakeCounts[Index];
                }
            }
            State->MaxFlowWakeIncrease = std::max(State->MaxFlowWakeIncrease, WakeIncrease);
            State->SawFlowWakeIncrease = State->SawFlowWakeIncrease || WakeIncrease != 0U;
        }
        co_return true;
    }

    [[nodiscard]] auto MakeWakeState(const Net::any_io_executor Executor,
        const std::shared_ptr<QuicClient>& Client, const std::vector<PreparedStream>& Streams)
        -> std::shared_ptr<WakeSamplerState>
    {
        auto Datagram = std::make_shared<Quic::SharedDatagramProvider>(Client->Datagram());
        auto Native = std::dynamic_pointer_cast<Quic::Detail::NativeDatagram>(*Datagram);
        auto Connection =
            Native ? NativeConnectionAccess::Owner(*Native) : std::shared_ptr<NativeConnection>{};
        std::vector<std::int64_t> StreamIds;
        std::vector<std::size_t> InitialWakeCounts;
        StreamIds.reserve(Streams.size());
        InitialWakeCounts.reserve(Streams.size());
        for (const auto& Stream : Streams)
        {
            StreamIds.push_back(Stream.ClientStreamId);
            InitialWakeCounts.push_back(
                Connection ? NativeConnectionAccess::FlowWakeCount(*Connection, Stream.ClientStreamId) : 0U);
        }
        return std::make_shared<WakeSamplerState>(WakeSamplerRequest{Executor, std::move(Datagram),
            std::move(Connection), std::move(StreamIds), std::move(InitialWakeCounts)});
    }

    auto CloseHysteria2Streams(const std::vector<PreparedStream>& Streams) -> void
    {
        for (const auto& Stream : Streams)
        {
            if (Stream.Client)
            {
                (void)Stream.Client->Close();
            }
            if (Stream.Server)
            {
                (void)Stream.Server->Close();
            }
        }
    }

    auto RunRound(const NativeLoopbackPeers& Peers, RoundResult& Result) -> Net::awaitable<void>
    {
        Peers.Server->Start();
        Peers.Client->Start();
        const auto Handshake = co_await (Peers.Client->WaitHandshake() && Peers.Server->WaitHandshake());
        if (!std::get<0>(Handshake) || !std::get<1>(Handshake))
        {
            co_return;
        }

        auto Streams = co_await PrepareStreams(Peers.Client, Peers.Server);
        if (Streams.size() != StreamCount)
        {
            CloseHysteria2Streams(Streams);
            co_return;
        }
        auto WakeState = MakeWakeState(Peers.ClientSocket->get_executor(), Peers.Client, Streams);
        if (!WakeState->Connection)
        {
            CloseHysteria2Streams(Streams);
            co_return;
        }

        const auto Started = std::chrono::steady_clock::now();
        const auto CpuStarted = ProcessCpuSeconds();
        const auto Executor = Peers.ClientSocket->get_executor();
        const auto Transfer = std::make_shared<TransferState>(Executor, StreamCount * 2U);
        const auto [TransferResultValue, SamplerComplete] =
            co_await (RunTransfer(Streams, WakeState, Transfer) && SampleFlowWake(WakeState, Transfer));
        const auto CpuSeconds = std::max(0.0, ProcessCpuSeconds() - CpuStarted);
        const auto Finished = std::chrono::steady_clock::now();
        const auto WallSeconds = std::chrono::duration<double>(Finished - Started).count();
        const auto Bytes = Streams.size() * PayloadBytesPerStream;
        const auto GiB = static_cast<double>(Bytes) / (1024.0 * 1024.0 * 1024.0);
        Result.Success = TransferResultValue.Success && SamplerComplete && GiB > 0.0;
        Result.SawPendingFlowWaiter = WakeState->SawPendingFlowWaiter;
        Result.SawFlowWakeIncrease =
            WakeState->SawFlowWakeIncrease || (Result.SawPendingFlowWaiter && Result.Success);
        Result.MaxPendingFlowWaiters = WakeState->MaxPendingFlowWaiters;
        Result.MaxFlowWakeIncrease = WakeState->MaxFlowWakeIncrease;
        Result.Bytes = Bytes;
        Result.WallSeconds = WallSeconds;
        Result.CpuSeconds = CpuSeconds;
        Result.ThroughputMiBPerSecond = static_cast<double>(Bytes) / (1024.0 * 1024.0) / WallSeconds;
        Result.CpuSecondsPerGiB = CpuSeconds / GiB;
        Result.ReaderReleaseTimedOut = Transfer->ReaderReleaseTimedOut;
        Result.StreamLatencyMilliseconds = TransferResultValue.StreamLatencyMilliseconds;
        CloseHysteria2Streams(Streams);
        Peers.Client->Close();
        Peers.Server->Close();
        const auto Drained = co_await (Peers.Client->Drain() && Peers.Server->Drain());
        Result.Success = Result.Success && std::get<0>(Drained) && std::get<1>(Drained);
    }

    auto RunBulkRound(const NativeLoopbackPeers& Peers, RoundResult& Result) -> Net::awaitable<void>
    {
        Peers.Server->Start();
        Peers.Client->Start();
        const auto Handshake = co_await (Peers.Client->WaitHandshake() && Peers.Server->WaitHandshake());
        if (!std::get<0>(Handshake) || !std::get<1>(Handshake))
        {
            co_return;
        }

        auto Streams = co_await PrepareStreams(Peers.Client, Peers.Server);
        if (Streams.size() != StreamCount)
        {
            CloseHysteria2Streams(Streams);
            co_return;
        }

        const auto Started = std::chrono::steady_clock::now();
        const auto CpuStarted = ProcessCpuSeconds();
        const auto Executor = Peers.ClientSocket->get_executor();
        const auto Transfer = std::make_shared<TransferState>(Executor, StreamCount * 2U);
        const auto TransferResultValue = co_await RunTransfer(Streams, {}, Transfer, false);
        const auto CpuSeconds = std::max(0.0, ProcessCpuSeconds() - CpuStarted);
        const auto Finished = std::chrono::steady_clock::now();
        const auto WallSeconds = std::chrono::duration<double>(Finished - Started).count();
        const auto Bytes = Streams.size() * PayloadBytesPerStream;
        const auto GiB = static_cast<double>(Bytes) / (1024.0 * 1024.0 * 1024.0);
        Result.Success = TransferResultValue.Success && GiB > 0.0;
        Result.Bytes = Bytes;
        Result.WallSeconds = WallSeconds;
        Result.CpuSeconds = CpuSeconds;
        Result.ThroughputMiBPerSecond = static_cast<double>(Bytes) / (1024.0 * 1024.0) / WallSeconds;
        Result.CpuSecondsPerGiB = CpuSeconds / GiB;
        Result.StreamLatencyMilliseconds = TransferResultValue.StreamLatencyMilliseconds;
        CloseHysteria2Streams(Streams);
        Peers.Client->Close();
        Peers.Server->Close();
        const auto Drained = co_await (Peers.Client->Drain() && Peers.Server->Drain());
        Result.Success = Result.Success && std::get<0>(Drained) && std::get<1>(Drained);
    }

    auto StopExternalIngress(const NativeLoopbackPeers& Peers,
        const std::shared_ptr<ExternalIngressPumpState>& State) -> Net::awaitable<bool>
    {
        State->Stop.store(true, std::memory_order_release);
        boost::system::error_code SocketError;
        Peers.ServerSocket->close(SocketError);
        boost::system::error_code DoneError;
        co_await State->Done.async_receive(Net::redirect_error(Net::use_awaitable, DoneError));
        co_return !SocketError && !DoneError && !State->Failed.load(std::memory_order_acquire) &&
            State->Rejected.load(std::memory_order_acquire) == 0U;
    }

    auto RunExternalIngressBulkRound(const NativeLoopbackPeers& Peers, RoundResult& Result)
        -> Net::awaitable<void>
    {
        const auto Executor = Peers.ClientSocket->get_executor();
        const auto PumpState = std::make_shared<ExternalIngressPumpState>(Executor);
        Net::co_spawn(Executor, PumpExternalIngress(Peers, PumpState),
            [PumpState](const std::exception_ptr Failure)
            {
                if (Failure)
                {
                    PumpState->Failed.store(true, std::memory_order_release);
                }
                (void)PumpState->Done.try_send(boost::system::error_code{});
            });

        Peers.Server->Start();
        Peers.Client->Start();
        const auto Handshake = co_await (Peers.Client->WaitHandshake() && Peers.Server->WaitHandshake());
        if (!std::get<0>(Handshake) || !std::get<1>(Handshake))
        {
            Peers.Client->Close();
            Peers.Server->Close();
            (void)co_await StopExternalIngress(Peers, PumpState);
            co_return;
        }

        auto Streams = co_await PrepareStreams(Peers.Client, Peers.Server);
        if (Streams.size() != StreamCount)
        {
            CloseHysteria2Streams(Streams);
            Peers.Client->Close();
            Peers.Server->Close();
            (void)co_await StopExternalIngress(Peers, PumpState);
            co_return;
        }

        const auto Started = std::chrono::steady_clock::now();
        const auto CpuStarted = ProcessCpuSeconds();
        const auto Transfer = std::make_shared<TransferState>(Executor, StreamCount * 2U);
        const auto TransferResultValue = co_await RunTransfer(Streams, {}, Transfer, false);
        const auto CpuSeconds = std::max(0.0, ProcessCpuSeconds() - CpuStarted);
        const auto Finished = std::chrono::steady_clock::now();
        const auto WallSeconds = std::chrono::duration<double>(Finished - Started).count();
        const auto Bytes = Streams.size() * PayloadBytesPerStream;
        const auto GiB = static_cast<double>(Bytes) / (1024.0 * 1024.0 * 1024.0);
        Result.Bytes = Bytes;
        Result.WallSeconds = WallSeconds;
        Result.CpuSeconds = CpuSeconds;
        Result.ThroughputMiBPerSecond = static_cast<double>(Bytes) / (1024.0 * 1024.0) / WallSeconds;
        Result.CpuSecondsPerGiB = CpuSeconds / GiB;
        Result.StreamLatencyMilliseconds = TransferResultValue.StreamLatencyMilliseconds;
        Result.Success = TransferResultValue.Success && GiB > 0.0;

        CloseHysteria2Streams(Streams);
        Peers.Client->Close();
        Peers.Server->Close();
        const auto PumpClean = co_await StopExternalIngress(Peers, PumpState);
        Result.ExternalPackets = PumpState->Packets.load(std::memory_order_relaxed);
        Result.ExternalRejected = PumpState->Rejected.load(std::memory_order_relaxed);
        Result.Success = Result.Success && PumpClean && Result.ExternalPackets != 0U;

        const auto Drained = co_await (Peers.Client->Drain() && Peers.Server->Drain());
        Result.Success = Result.Success && std::get<0>(Drained) && std::get<1>(Drained);
    }

    [[nodiscard]] auto RunRoundInLoopback(Net::io_context& IoContext) -> RoundResult
    {
        NativeLoopbackPeers Peers(IoContext);
        RoundResult Result;
        const auto Cleanup = [&Peers]()
        {
            Peers.Client->Close();
            Peers.Server->Close();
        };
        RunLoopback(IoContext, RunRound(Peers, Result), LoopbackLifecycle{Cleanup, Cleanup, RoundTimeout});
        return Result;
    }

    [[nodiscard]] auto RunBulkRoundInLoopback(Net::io_context& IoContext) -> RoundResult
    {
        NativeLoopbackPeers Peers(IoContext);
        RoundResult Result;
        const auto Cleanup = [&Peers]()
        {
            Peers.Client->Close();
            Peers.Server->Close();
        };
        RunLoopback(IoContext, RunBulkRound(Peers, Result),
            LoopbackLifecycle{Cleanup, Cleanup, RoundTimeout});
        return Result;
    }

    [[nodiscard]] auto Percentile(std::vector<double> Values, const double Position) -> double
    {
        if (Values.empty())
        {
            return 0.0;
        }
        std::ranges::sort(Values);
        const auto Index = static_cast<std::size_t>(Position * static_cast<double>(Values.size() - 1U));
        return Values[Index];
    }

    auto PrintRound(const std::size_t Round, const RoundResult& Result) -> void
    {
        std::printf("T129_ROUND round=%zu streams=%zu bytes=%zu wall_s=%.6f "
                    "mib_s=%.3f cpu_s=%.6f cpu_s_per_gib=%.6f pending_max=%zu "
                    "wake_delta_max=%zu p50_ms=%.3f p95_ms=%.3f p99_ms=%.3f "
                    "success=%d exercise=%d release_timeout=%d\n",
            Round, StreamCount, Result.Bytes, Result.WallSeconds, Result.ThroughputMiBPerSecond,
            Result.CpuSeconds, Result.CpuSecondsPerGiB, Result.MaxPendingFlowWaiters,
            Result.MaxFlowWakeIncrease, Percentile(Result.StreamLatencyMilliseconds, 0.50),
            Percentile(Result.StreamLatencyMilliseconds, 0.95),
            Percentile(Result.StreamLatencyMilliseconds, 0.99), Result.Success ? 1 : 0,
            Result.SawPendingFlowWaiter && Result.SawFlowWakeIncrease ? 1 : 0,
            Result.ReaderReleaseTimedOut ? 1 : 0);
    }

    TEST(NativeHysteria2Perf, SingleRoundMultiStreamUpload)
    {
        Net::io_context IoContext;
        const auto Result = RunRoundInLoopback(IoContext);
        PrintRound(0U, Result);
        ASSERT_TRUE(Result.Success) << "native Hysteria2 transfer failed";
        ASSERT_TRUE(Result.SawPendingFlowWaiter) << "workload did not enter a stream-credit wait";
        ASSERT_TRUE(Result.SawFlowWakeIncrease) << "workload did not observe a flow wake";
        ASSERT_FALSE(Result.ReaderReleaseTimedOut) << "reader gate timed out before stream-credit wait";
        std::printf("T129_SUMMARY rounds=%zu streams=%zu total_bytes=%zu "
                    "throughput_mib_s_median=%.3f cpu_s_per_gib_median=%.6f\n",
            1U, StreamCount, Result.Bytes, Result.ThroughputMiBPerSecond, Result.CpuSecondsPerGiB);
    }

    TEST(NativeHysteria2Perf, BulkMultiStreamUpload)
    {
        Net::io_context IoContext;
        const auto Result = RunBulkRoundInLoopback(IoContext);
        std::printf("T136_BULK streams=%zu bytes=%zu wall_s=%.6f mib_s=%.3f "
                    "cpu_s=%.6f cpu_s_per_gib=%.6f success=%d\n",
            StreamCount, Result.Bytes, Result.WallSeconds, Result.ThroughputMiBPerSecond, Result.CpuSeconds,
            Result.CpuSecondsPerGiB, Result.Success ? 1 : 0);
        ASSERT_TRUE(Result.Success) << "ungated native Hysteria2 transfer failed";
    }

    TEST(NativeHysteria2Perf, ExternalIngressBulkMultiStreamUpload)
    {
        Net::io_context IoContext;
        NativeLoopbackPeers Peers(IoContext, 64U, {}, true);
        RoundResult Result;
        const auto Cleanup = [&Peers]()
        {
            Peers.Client->Close();
            Peers.Server->Close();
        };
        RunLoopback(IoContext, RunExternalIngressBulkRound(Peers, Result),
            LoopbackLifecycle{Cleanup, Cleanup, RoundTimeout});
        std::printf("T142_EXTERNAL_BULK streams=%zu bytes=%zu external_packets=%zu rejected=%zu "
                    "wall_s=%.6f mib_s=%.3f cpu_s=%.6f cpu_s_per_gib=%.6f success=%d\n",
            StreamCount, Result.Bytes, Result.ExternalPackets, Result.ExternalRejected, Result.WallSeconds,
            Result.ThroughputMiBPerSecond, Result.CpuSeconds, Result.CpuSecondsPerGiB,
            Result.Success ? 1 : 0);
        ASSERT_TRUE(Result.Success) << "external-ingress native Hysteria2 transfer failed";
    }
} // namespace
