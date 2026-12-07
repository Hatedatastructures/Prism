/**
 * @file Hy2FragPerf.cpp
 * @brief 使用内存数据报提供器测量 Hysteria2 Dgram 分片与重组。
 */

#include <Prism/Protocols/Proxy/Hysteria2/Packet/Packet.hpp>
#include <Prism/Protocols/Transport/Quic/PacketLink.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <exception>
#include <fstream>
#include <iomanip>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <TestSupport/Prism/Provider/QuicMemDgram.hpp>
#include <vector>

namespace
{
    namespace Hysteria = Prism::Hysteria2;
    namespace Net = boost::asio;

    constexpr std::size_t PayloadBytes{65'507U};
    constexpr std::size_t WarmupPackets{256U};
    constexpr std::size_t MeasuredPackets{8'192U};
    constexpr std::uint32_t SessionId{0x51A7U};
    constexpr std::string_view TargetHost{"127.0.0.1"};
    constexpr std::uint16_t TargetPort{53U};

    /** @brief 保存分片重组的延迟、吞吐、CPU 和校验结果。 */
    struct BulkResult final
    {
        std::int64_t P50Nanoseconds{0};
        std::int64_t P95Nanoseconds{0};
        std::int64_t P99Nanoseconds{0};
        std::uint64_t Checksum{0};
        double WallSeconds{0.0};
        double ThroughputMiBPerSecond{0.0};
        double CpuSeconds{0.0};
        double CpuSecondsPerGiB{0.0};
    };

    [[nodiscard]] auto Hash(const std::span<const std::uint8_t> Bytes)
        -> std::uint64_t
    {
        std::uint64_t Value = 1469598103934665603ULL;
        for (const auto Byte : Bytes)
            Value = (Value * 1099511628211ULL) ^ Byte;
        return Value;
    }

    /**
     * @brief 从已排序样本中选取百分位。
     * @param Sorted 非空且按升序排列的纳秒样本。
     * @param Numerator 百分位分子。
     * @return 选中样本的纳秒数，索引超出范围时取最后一个样本。
     */
    [[nodiscard]] auto Percentile(const std::span<const std::int64_t> Sorted, const std::size_t Numerator)
        -> std::int64_t
    {
        const auto Index = Sorted.size() * Numerator / 100U;
        return Sorted[(std::min)(Index, Sorted.size() - 1U)];
    }

    [[nodiscard]] auto ProcessCpuSeconds()
        -> double
    {
#ifdef _WIN32
        FILETIME Creation{};
        FILETIME Exit{};
        FILETIME Kernel{};
        FILETIME User{};
        if (::GetProcessTimes(::GetCurrentProcess(), &Creation, &Exit, &Kernel, &User) == 0)
        {
            throw std::runtime_error("GetProcessTimes failed");
        }
        ULARGE_INTEGER KernelTicks{};
        ULARGE_INTEGER UserTicks{};
        KernelTicks.LowPart = Kernel.dwLowDateTime;
        KernelTicks.HighPart = Kernel.dwHighDateTime;
        UserTicks.LowPart = User.dwLowDateTime;
        UserTicks.HighPart = User.dwHighDateTime;
        return static_cast<double>(KernelTicks.QuadPart + UserTicks.QuadPart) / 10000000.0;
#else
        return static_cast<double>(std::clock()) / static_cast<double>(CLOCKS_PER_SEC);
#endif
    }

    auto WriteResult(const BulkResult& Result)
        -> void
    {
        const auto* Path = std::getenv("PRISM_HYSTERIA2_PERF_OUTPUT");
        if (!Path || !*Path)
        {
            return;
        }
        std::ofstream Output(Path, std::ios::trunc);
        if (!Output)
        {
            throw std::runtime_error("Hysteria2 performance result file could not be opened");
        }
        const auto MeasuredBytes = static_cast<std::uint64_t>(PayloadBytes) * MeasuredPackets;
        Output << std::fixed << std::setprecision(9) << "{\n"
               << "  \"bytes\": " << MeasuredBytes << ",\n"
               << "  \"frame_bytes\": " << PayloadBytes << ",\n"
               << "  \"frames\": " << MeasuredPackets << ",\n"
               << "  \"wall_seconds\": " << Result.WallSeconds << ",\n"
               << "  \"throughput_mib_s\": " << Result.ThroughputMiBPerSecond << ",\n"
               << "  \"cpu_seconds\": " << Result.CpuSeconds << ",\n"
               << "  \"cpu_seconds_per_gib\": " << Result.CpuSecondsPerGiB << ",\n"
               << "  \"latency_p50_ms\": " << static_cast<double>(Result.P50Nanoseconds) / 1'000'000.0
               << ",\n"
               << "  \"latency_p95_ms\": " << static_cast<double>(Result.P95Nanoseconds) / 1'000'000.0
               << ",\n"
               << "  \"latency_p99_ms\": " << static_cast<double>(Result.P99Nanoseconds) / 1'000'000.0
               << ",\n"
               << "  \"client_correct\": true,\n"
               << "  \"server_correct\": true,\n"
               << "  \"checksum\": " << Result.Checksum << "\n"
               << "}\n";
    }

    [[nodiscard]] auto MakePayload()
        -> Hysteria::DatagramPayload
    {
        Hysteria::DatagramPayload Payload(PayloadBytes);
        for (std::size_t Index = 0U; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<std::uint8_t>((Index * 131U + 17U) & 0xFFU);
        return Payload;
    }

    [[nodiscard]] auto Target()
        -> const Hysteria::Address&
    {
        static const Hysteria::Address Value{Hysteria::AddressType::Ipv4, std::string(TargetHost),
            TargetPort};
        return Value;
    }

    auto RunTransfer()
        -> Net::awaitable<void>
    {
        auto [ClientProvider, ServerProvider] =
            Prism::Testing::MemDgram::MakePair(co_await Net::this_coro::executor);
        auto Client =
            std::make_shared<Hysteria::Dgram<>>(std::make_shared<Prism::Quic::DgramLink>(ClientProvider));
        auto Server =
            std::make_shared<Hysteria::Dgram<>>(std::make_shared<Prism::Quic::DgramLink>(ServerProvider));
        const auto Payload = MakePayload();
        const auto ExpectedHash = Hash(Payload);
        Hysteria::DatagramPayload Received;
        Received.reserve(PayloadBytes);
        for (std::size_t Index = 0U; Index < WarmupPackets; ++Index)
        {
            const auto Sent = co_await Client->AsyncSendTo(Target(), Payload, SessionId);
            Hysteria::Address Source;
            std::uint32_t ReceivedSessionId = 0U;
            const auto ReceivedError = co_await Server->AsyncReceiveFrom(Source, Received, ReceivedSessionId);
            const auto ReceivedHash = Hash(Received);
            if (!Sent.Succeeded() || ReceivedError != Prism::Error::None || Source.Host != TargetHost ||
                Source.Port != TargetPort || ReceivedSessionId != SessionId ||
                Received.size() != PayloadBytes || ReceivedHash != ExpectedHash)
            {
                EXPECT_TRUE(Sent.Succeeded());
                EXPECT_EQ(ReceivedError, Prism::Error::None);
                EXPECT_EQ(Source.Host, TargetHost);
                EXPECT_EQ(Source.Port, TargetPort);
                EXPECT_EQ(ReceivedSessionId, SessionId);
                EXPECT_EQ(Received.size(), PayloadBytes);
                EXPECT_EQ(ReceivedHash, ExpectedHash);
                co_return;
            }
        }
        BulkResult Result;
        std::vector<std::int64_t> Latencies;
        Latencies.reserve(MeasuredPackets);
        const auto CpuStarted = ProcessCpuSeconds();
        // 单包延迟包括接收内容的哈希和正确性检查。
        const auto Begin = std::chrono::steady_clock::now();
        for (std::size_t Index = 0U; Index < MeasuredPackets; ++Index)
        {
            const auto PacketBegin = std::chrono::steady_clock::now();
            const auto Sent = co_await Client->AsyncSendTo(Target(), Payload, SessionId);
            Hysteria::Address Source;
            std::uint32_t ReceivedSessionId = 0U;
            const auto ReceivedError = co_await Server->AsyncReceiveFrom(Source, Received, ReceivedSessionId);
            const auto ReceivedHash = Hash(Received);
            if (!Sent.Succeeded() || ReceivedError != Prism::Error::None || Source.Host != TargetHost ||
                Source.Port != TargetPort || ReceivedSessionId != SessionId ||
                Received.size() != PayloadBytes || ReceivedHash != ExpectedHash)
            {
                EXPECT_TRUE(Sent.Succeeded());
                EXPECT_EQ(ReceivedError, Prism::Error::None);
                EXPECT_EQ(Source.Host, TargetHost);
                EXPECT_EQ(Source.Port, TargetPort);
                EXPECT_EQ(ReceivedSessionId, SessionId);
                EXPECT_EQ(Received.size(), PayloadBytes);
                EXPECT_EQ(ReceivedHash, ExpectedHash);
                co_return;
            }
            Latencies.push_back(std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now() - PacketBegin)
                    .count());
            Result.Checksum = Result.Checksum * 1099511628211ULL + ReceivedHash;
        }
        const auto Elapsed = std::chrono::steady_clock::now() - Begin;
        const auto CpuFinished = ProcessCpuSeconds();
        std::sort(Latencies.begin(), Latencies.end());
        Result.WallSeconds = std::chrono::duration<double>(Elapsed).count();
        const auto Bytes = static_cast<double>(PayloadBytes) * MeasuredPackets;
        Result.ThroughputMiBPerSecond = Bytes / Result.WallSeconds / (1024.0 * 1024.0);
        Result.CpuSeconds = (std::max)(0.0, CpuFinished - CpuStarted);
        Result.CpuSecondsPerGiB = Result.CpuSeconds / (Bytes / (1024.0 * 1024.0 * 1024.0));
        Result.P50Nanoseconds = Percentile(Latencies, 50U);
        Result.P95Nanoseconds = Percentile(Latencies, 95U);
        Result.P99Nanoseconds = Percentile(Latencies, 99U);
        WriteResult(Result);
        std::printf("HYSTERIA2_FRAGMENT_REASSEMBLY_PERF packets=%zu payload_bytes=%zu "
                    "elapsed_ns=%lld mib_per_second=%.6f ns_per_packet=%.3f "
                    "p50_ns=%lld p95_ns=%lld p99_ns=%lld checksum=%llu\n",
            MeasuredPackets, PayloadBytes,
            static_cast<long long>(std::chrono::duration_cast<std::chrono::nanoseconds>(Elapsed).count()),
            Result.ThroughputMiBPerSecond,
            std::chrono::duration<double, std::nano>(Elapsed).count() / static_cast<double>(MeasuredPackets),
            static_cast<long long>(Result.P50Nanoseconds), static_cast<long long>(Result.P95Nanoseconds),
            static_cast<long long>(Result.P99Nanoseconds), static_cast<unsigned long long>(Result.Checksum));
        EXPECT_TRUE(Client->Close());
        EXPECT_TRUE(Server->Close());
        EXPECT_TRUE(co_await Client->Activity()->Drain());
        EXPECT_TRUE(co_await Server->Activity()->Drain());
    }

    auto RunCoroutine()
        -> void
    {
        Net::io_context Io;
        std::exception_ptr Failure;
        Net::co_spawn(Io, RunTransfer(),
            [&Failure, &Io](std::exception_ptr Error)
            {
                Failure = std::move(Error);
                Io.stop();
            });
        Io.run();
        if (Failure)
            std::rethrow_exception(Failure);
    }

    TEST(Hysteria2FragmentReassemblyPerf, FragmentedDatagramBulk)
    {
        RunCoroutine();
    }
} // namespace
