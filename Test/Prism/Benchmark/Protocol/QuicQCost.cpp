/** @file QuicQCost.cpp @brief QUIC 队列与唤醒策略的组件成本测量。 */
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/system/error_code.hpp>
#include <gtest/gtest.h>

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
#include <span>
#include <unordered_map>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#endif

namespace
{
    namespace Net = boost::asio;
    constexpr std::size_t ReceiveBatchBytes = 64U * 1024U;

    [[nodiscard]] auto ProcessCpuSeconds()
        -> double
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

    /** @brief 保存接收队列的字节、校验和耗时结果。 */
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

    /** @brief 保存流通知的信号、状态转换及耗时。 */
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

    /** @brief 保存流查找回调的计数、校验和耗时。 */
    struct StreamLookupResult final
    {
        bool Success{false};
        std::uint64_t Callbacks{0U};
        std::uint64_t Checksum{0U};
        double WallNanosecondsPerCallback{0.0};
        double CpuNanosecondsPerCallback{0.0};
    };

    [[nodiscard]] auto ShouldStartReceiveBatch(const std::deque<std::vector<std::byte>>& Received,
                                               const std::size_t PacketBytes)
        -> bool
    {
        if (Received.empty())
        {
            return true;
        }
        const auto CurrentBytes = Received.back().size();
        return CurrentBytes >= ReceiveBatchBytes || PacketBytes > ReceiveBatchBytes - CurrentBytes;
    }

    auto AppendReceivePacket(std::deque<std::vector<std::byte>>& Received,
                             const std::span<const std::byte> Packet, const ReceiveQueueMode Mode)
        -> void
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
                                           std::size_t& ReceivedOffset, const std::span<std::byte> Buffer)
        -> std::size_t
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

    [[nodiscard]] auto RunReceiveQueueBenchmark(const ReceiveQueueMode Mode)
        -> ReceiveQueueResult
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
        return ReceiveQueueResult{true,
                                  Consumed,
                                  Checksum,
                                  WallSeconds,
                                  CpuSeconds,
                                  static_cast<double>(TotalBytes) / (1024.0 * 1024.0) / WallSeconds,
                                  CpuSeconds / GiB};
    }

    auto PrintReceiveQueueResult(const ReceiveQueueMode Mode, const ReceiveQueueResult& Result)
        -> void
    {
        const char* ModeName = "coalesced";
        if (Mode == ReceiveQueueMode::PerPacket)
        {
            ModeName = "per-packet";
        }
        int Success = 0;
        if (Result.Success)
        {
            Success = 1;
        }
        std::printf("NATIVE_RECEIVE_QUEUE mode=%s bytes=%zu wall_s=%.6f cpu_s=%.6f "
                    "cpu_s_per_gib=%.6f mib_s=%.3f checksum=%llu success=%d\n",
                    ModeName, Result.Bytes, Result.WallSeconds, Result.CpuSeconds, Result.CpuSecondsPerGiB,
                    Result.ThroughputMiBPerSecond, static_cast<unsigned long long>(Result.Checksum),
                    Success);
    }

    using StreamNotifySignal = Net::experimental::channel<void(boost::system::error_code)>;

    auto SignalStreamNotify(StreamNotifySignal& Notify, const StreamNotifyMode Mode)
        -> void
    {
        if (Mode == StreamNotifyMode::SuppressPending && Notify.ready())
        {
            return;
        }
        (void)Notify.try_send(boost::system::error_code{});
    }

    [[nodiscard]] auto DrainStreamNotify(StreamNotifySignal& Notify)
        -> bool
    {
        bool Received = false;
        const auto Accepted =
            Notify.try_receive([&Received](const boost::system::error_code Error) { Received = !Error; });
        return Accepted && Received && !Notify.ready();
    }

    [[nodiscard]] auto RunStreamNotifyBenchmark(const StreamNotifyMode Mode)
        -> StreamNotifyResult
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
        return StreamNotifyResult{true,
                                  static_cast<std::size_t>(TotalBytes),
                                  TotalSignals,
                                  Transitions,
                                  Checksum,
                                  WallSeconds,
                                  CpuSeconds,
                                  static_cast<double>(TotalBytes) / (1024.0 * 1024.0) / WallSeconds,
                                  CpuSeconds / GiB};
    }

    auto PrintStreamNotifyResult(const StreamNotifyMode Mode, const StreamNotifyResult& Result)
        -> void
    {
        const char* ModeName = "suppress-pending";
        if (Mode == StreamNotifyMode::EveryPacket)
        {
            ModeName = "every-packet";
        }
        int Success = 0;
        if (Result.Success)
        {
            Success = 1;
        }
        std::printf("NATIVE_STREAM_NOTIFY mode=%s bytes=%zu signals=%llu transitions=%llu "
                    "wall_s=%.6f cpu_s=%.6f cpu_s_per_gib=%.6f mib_s=%.3f checksum=%llu success=%d\n",
                    ModeName, Result.Bytes, static_cast<unsigned long long>(Result.Signals),
                    static_cast<unsigned long long>(Result.Transitions), Result.WallSeconds,
                    Result.CpuSeconds, Result.CpuSecondsPerGiB, Result.ThroughputMiBPerSecond,
                    static_cast<unsigned long long>(Result.Checksum), Success);
    }

    [[nodiscard]] auto RunStreamLookupBenchmark(const StreamLookupMode Mode)
        -> StreamLookupResult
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
        unsigned int Multiplier = 1U;
        if (Mode == StreamLookupMode::Duplicate)
        {
            Multiplier = 2U;
        }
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

    auto PrintStreamLookupResult(const StreamLookupMode Mode, const StreamLookupResult& Result)
        -> void
    {
        const char* ModeName = "duplicate";
        if (Mode == StreamLookupMode::Single)
        {
            ModeName = "single";
        }
        int Success = 0;
        if (Result.Success)
        {
            Success = 1;
        }
        std::printf("NATIVE_STREAM_LOOKUP mode=%s callbacks=%llu wall_ns_per_callback=%.6f "
                    "cpu_ns_per_callback=%.6f checksum=%llu success=%d\n",
                    ModeName, static_cast<unsigned long long>(Result.Callbacks),
                    Result.WallNanosecondsPerCallback, Result.CpuNanosecondsPerCallback,
                    static_cast<unsigned long long>(Result.Checksum), Success);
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

} // namespace
