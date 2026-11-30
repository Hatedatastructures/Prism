/**
 * @file ChunkedForwardPerf.cpp
 * @brief HTTP/1.1 chunked forwarding control-line benchmark.
 */

#include <Prism/Contract/Io/IoResult.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Http1/Forward/Request/Transport.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <exception>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include "../Core/HttpTestSupport.hpp"

namespace
{
    namespace Net = boost::asio;
    using Prism::SharedTransmission;
    using Prism::Http11::ForwardBodyMode;
    using Prism::Http11::ForwardRequestOptions;
    using Prism::Http11::MakeForwardRequestTransport;

    constexpr std::size_t UnderlyingReadQuantum = 64U * 1024U;
    constexpr std::size_t ForwardReadQuantum = 64U * 1024U;
    constexpr std::size_t MeasuredRepetitions = 5U;
    constexpr std::string_view Header = "POST /upload HTTP/1.1\r\n"
                                        "Host: example.com\r\n"
                                        "Transfer-Encoding: chunked\r\n"
                                        "\r\n";

    class ChunkedWireTransmission final : public Prism::Transmission
    {
    public:
        ChunkedWireTransmission(Net::any_io_executor Executor,
            std::shared_ptr<const std::vector<std::byte>> Wire, std::size_t InitialOffset)
            : Prism::Transmission(Executor), Executor_(std::move(Executor)), Wire_(std::move(Wire)),
              Offset_(InitialOffset)
        {
        }

        [[nodiscard]] auto Executor() const -> ExecutorType override
        {
            return Executor_;
        }

        [[nodiscard]] auto ReadCalls() const noexcept -> std::size_t
        {
            return ReadCalls_;
        }

        auto StartRead(std::span<std::byte> Buffer, Completion Handler) -> void override
        {
            ++ReadCalls_;
            Prism::IoResult Result;
            if (!TerminalDelivered_)
            {
                const auto Available = Wire_->size() - Offset_;
                const auto Count = (std::min)({Buffer.size(), UnderlyingReadQuantum, Available});
                if (Count != 0U)
                {
                    std::memcpy(Buffer.data(), Wire_->data() + Offset_, Count);
                    Offset_ += Count;
                    Result.Bytes = Count;
                }
                if (Offset_ == Wire_->size())
                {
                    Result.Failure = {Prism::Fault::Code::Eof};
                    TerminalDelivered_ = true;
                }
            }
            else
            {
                Result.Failure = {Prism::Fault::Code::WouldBlock};
            }
            Prism::Transmission::PostResult(Executor_, std::move(Handler), std::move(Result));
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override
        {
            Prism::Transmission::PostResult(Executor_, std::move(Handler),
                Prism::IoResult{Buffer.size(), {}});
        }

        auto StartWriteShutdown(Completion Handler) -> void override
        {
            Prism::Transmission::PostResult(Executor_, std::move(Handler), {});
        }

    protected:
        [[nodiscard]] auto OnClose() -> ControlResult override
        {
            return {};
        }

        [[nodiscard]] auto OnCancel() -> ControlResult override
        {
            return {};
        }

    private:
        Net::any_io_executor Executor_;
        std::shared_ptr<const std::vector<std::byte>> Wire_;
        std::size_t Offset_{0};
        std::size_t ReadCalls_{0};
        bool TerminalDelivered_{false};
    };

    struct Scenario final
    {
        std::size_t ChunkBytes{0};
        std::size_t PayloadBytes{0};
        std::shared_ptr<const std::vector<std::byte>> Wire;
        std::size_t HeaderBytes{0};
        std::size_t WireBytes{0};
        std::uint64_t ExpectedHash{0};
    };

    struct PassResult final
    {
        bool Correct{false};
        std::size_t InnerReads{0};
        std::size_t OutputReads{0};
        std::size_t OutputBytes{0};
        std::uint64_t OutputHash{0};
        double WallSeconds{0.0};
        double CpuSeconds{0.0};
        double ThroughputMiBPerSecond{0.0};
        double CpuSecondsPerGiB{0.0};
        std::vector<double> ReadLatenciesMs;
        Prism::Fault::Failure Failure;
        std::string Stage{"setup"};
    };

    /**
     * @brief Append one ASCII text fragment to a byte vector.
     * @param Wire Destination wire image.
     * @param Text Fragment to append.
     */
    auto AppendText(std::vector<std::byte>& Wire, const std::string_view Text) -> void
    {
        const auto* Bytes = reinterpret_cast<const std::byte*>(Text.data());
        Wire.insert(Wire.end(), Bytes, Bytes + Text.size());
    }

    /**
     * @brief Build a deterministic chunked wire image outside the measured region.
     * @param ChunkBytes Payload bytes per nonterminal chunk.
     * @param PayloadBytes Total logical body bytes.
     * @return Timed scenario with the complete request image.
     */
    [[nodiscard]] auto MakeScenario(const std::size_t ChunkBytes, const std::size_t PayloadBytes) -> Scenario
    {
        std::vector<std::byte> Wire;
        Wire.reserve(Header.size() + PayloadBytes + PayloadBytes / ChunkBytes * 24U + 64U);
        AppendText(Wire, Header);
        std::size_t Offset = 0;
        while (Offset < PayloadBytes)
        {
            const auto Count = (std::min)(ChunkBytes, PayloadBytes - Offset);
            std::array<char, 32> SizeText{};
            const auto [End, Error] =
                std::to_chars(SizeText.data(), SizeText.data() + SizeText.size(), Count, 16);
            if (Error != std::errc{})
            {
                throw std::runtime_error("failed to format chunk size");
            }
            AppendText(Wire, std::string_view(SizeText.data(), End - SizeText.data()));
            AppendText(Wire, "\r\n");
            const auto First = Wire.size();
            Wire.resize(First + Count);
            for (std::size_t Index = 0; Index < Count; ++Index)
            {
                Wire[First + Index] = static_cast<std::byte>((Offset + Index) & 0xFFU);
            }
            AppendText(Wire, "\r\n");
            Offset += Count;
        }
        AppendText(Wire, "0\r\n\r\n");
        auto SharedWire = std::make_shared<const std::vector<std::byte>>(std::move(Wire));
        std::uint64_t Hash = 1469598103934665603ULL;
        for (const auto Byte : *SharedWire)
        {
            Hash ^= std::to_integer<std::uint8_t>(Byte);
            Hash *= 1099511628211ULL;
        }
        const auto WireBytes = SharedWire->size();
        return Scenario{ChunkBytes, PayloadBytes, std::move(SharedWire), Header.size(), WireBytes, Hash};
    }

    [[nodiscard]] auto IsExpectedBytes(const Scenario& Case, const std::size_t Offset,
        const std::span<const std::byte> Bytes) noexcept -> bool
    {
        return Offset <= Case.Wire->size() && Bytes.size() <= Case.Wire->size() - Offset &&
            std::memcmp(Case.Wire->data() + Offset, Bytes.data(), Bytes.size()) == 0;
    }

    /**
     * @brief Drive one complete forward transfer through the production transport.
     * @param Case Timed wire scenario.
     * @param Result Detailed timing and correctness result.
     */
    auto RunTransfer(const Scenario& Case, PassResult& Result, SharedTransmission Forwarded)
        -> Net::awaitable<void>
    {
        if (!Forwarded)
        {
            Result.Stage = "construct";
            Result.Failure = Prism::Fault::FromNative(std::make_error_code(std::errc::io_error));
            co_return;
        }

        std::array<std::byte, ForwardReadQuantum> Buffer{};
        std::size_t Offset = 0;
        std::uint64_t Hash = 1469598103934665603ULL;
        Result.ReadLatenciesMs.reserve(Case.WireBytes / ForwardReadQuantum + 64U);
        Result.Stage = "transfer";
        const auto CpuStart = std::clock();
        const auto WallStart = std::chrono::steady_clock::now();
        while (true)
        {
            const auto ReadStart = std::chrono::steady_clock::now();
            const auto Part = co_await Forwarded->ReadSome(Buffer);
            const auto ReadEnd = std::chrono::steady_clock::now();
            Result.ReadLatenciesMs.push_back(
                std::chrono::duration<double, std::milli>(ReadEnd - ReadStart).count());
            ++Result.OutputReads;
            if (Part.Bytes > Buffer.size())
            {
                Result.Stage = "overreport";
                Result.Failure = Prism::Fault::FromNative(std::make_error_code(std::errc::protocol_error));
                break;
            }
            const auto Bytes = std::span<const std::byte>(Buffer).first(Part.Bytes);
            if (!IsExpectedBytes(Case, Offset, Bytes))
            {
                Result.Stage = "mismatch";
                Result.Failure = Prism::Fault::FromNative(std::make_error_code(std::errc::protocol_error));
                break;
            }
            for (const auto Byte : Bytes)
            {
                Hash ^= std::to_integer<std::uint8_t>(Byte);
                Hash *= 1099511628211ULL;
            }
            Offset += Part.Bytes;
            if (Part.Failure.Failed())
            {
                Result.Failure = Part.Failure;
                break;
            }
            if (Part.Bytes == 0U)
            {
                Result.Stage = "would-block";
                Result.Failure = {Prism::Fault::Code::WouldBlock};
                break;
            }
        }
        const auto WallEnd = std::chrono::steady_clock::now();
        const auto CpuEnd = std::clock();
        Result.WallSeconds = std::chrono::duration<double>(WallEnd - WallStart).count();
        if (CpuStart != static_cast<std::clock_t>(-1) && CpuEnd != static_cast<std::clock_t>(-1))
        {
            Result.CpuSeconds = static_cast<double>(CpuEnd - CpuStart) / CLOCKS_PER_SEC;
        }
        Result.OutputBytes = Offset;
        Result.OutputHash = Hash;
        Result.Correct = Offset == Case.WireBytes && Hash == Case.ExpectedHash &&
            Result.Failure.Code == Prism::Fault::Code::Eof;
        Result.Stage = Result.Correct ? "complete" : "terminal";
        if (Result.WallSeconds > 0.0)
        {
            Result.ThroughputMiBPerSecond =
                static_cast<double>(Case.PayloadBytes) / (1024.0 * 1024.0) / Result.WallSeconds;
        }
        if (Case.PayloadBytes != 0U)
        {
            Result.CpuSecondsPerGiB =
                Result.CpuSeconds / (static_cast<double>(Case.PayloadBytes) / (1024.0 * 1024.0 * 1024.0));
        }
        co_return;
    }

    /**
     * @brief Run one transfer on a private executor and close all owned layers.
     * @param Case Timed wire scenario.
     * @param Result Detailed timing and correctness result.
     */
    auto RunPass(const Scenario& Case, PassResult& Result) -> void
    {
        Net::io_context Context;
        auto Inner =
            std::make_shared<ChunkedWireTransmission>(Context.get_executor(), Case.Wire, Case.HeaderBytes);
        ForwardRequestOptions Options;
        Options.Inner = Inner;
        Options.Header = std::string(Header);
        Options.BodyMode = ForwardBodyMode::Chunked;
        auto Forwarded = MakeForwardRequestTransport(std::move(Options));
        if (!Forwarded)
        {
            Result.Stage = "construct";
            Result.Failure = Prism::Fault::FromNative(std::make_error_code(std::errc::io_error));
            return;
        }
        Prism::Testing::Http11::RunOwnedCase(Context, {Forwarded}, RunTransfer(Case, Result, Forwarded));
        Result.InnerReads = Inner->ReadCalls();
    }

    [[nodiscard]] auto Median(std::vector<double> Values) -> double
    {
        if (Values.empty())
        {
            return 0.0;
        }
        std::sort(Values.begin(), Values.end());
        return Values[Values.size() / 2U];
    }

    [[nodiscard]] auto Percentile(std::vector<double> Values, const double Fraction) -> double
    {
        if (Values.empty())
        {
            return 0.0;
        }
        std::sort(Values.begin(), Values.end());
        const auto RawIndex =
            static_cast<std::size_t>(std::ceil(Fraction * static_cast<double>(Values.size())) - 1.0);
        const auto Index = (std::min)(RawIndex, Values.size() - 1U);
        return Values[Index];
    }

    /**
     * @brief Run one warmup and three measured passes and print stable JSON.
     * @param ChunkBytes Payload bytes per chunk.
     * @param PayloadBytes Measured logical payload bytes.
     */
    auto RunScenario(const std::size_t ChunkBytes, const std::size_t PayloadBytes) -> void
    {
        const auto Warmup = MakeScenario(ChunkBytes, 1024U * 1024U);
        PassResult WarmupResult;
        RunPass(Warmup, WarmupResult);
        ASSERT_TRUE(WarmupResult.Correct)
            << "warmup failed at " << WarmupResult.Stage
            << " failure=" << Prism::Fault::ToNative(WarmupResult.Failure).message();

        const auto Case = MakeScenario(ChunkBytes, PayloadBytes);
        std::vector<PassResult> Passes;
        Passes.reserve(MeasuredRepetitions);
        for (std::size_t Index = 0; Index < MeasuredRepetitions; ++Index)
        {
            PassResult Result;
            RunPass(Case, Result);
            ASSERT_TRUE(Result.Correct) << "pass " << Index + 1 << " failed at " << Result.Stage
                                        << " failure=" << Prism::Fault::ToNative(Result.Failure).message();
            Passes.push_back(Result);
        }

        std::vector<double> Throughput;
        std::vector<double> CpuPerGiB;
        for (const auto& Pass : Passes)
        {
            Throughput.push_back(Pass.ThroughputMiBPerSecond);
            CpuPerGiB.push_back(Pass.CpuSecondsPerGiB);
        }
        const auto ThroughputMedian = Median(std::move(Throughput));
        const auto CpuMedian = Median(std::move(CpuPerGiB));
        std::vector<double> ReadLatencies;
        for (const auto& Pass : Passes)
        {
            ReadLatencies.insert(ReadLatencies.end(), Pass.ReadLatenciesMs.begin(),
                Pass.ReadLatenciesMs.end());
        }
        const auto ReadLatencyP99 = Percentile(std::move(ReadLatencies), 0.99);
        std::ostringstream Line;
        Line << std::fixed << std::setprecision(9) << "{\"schema\":\"prism.http1-chunked-forward-perf/2\""
             << ",\"chunk_bytes\":" << Case.ChunkBytes << ",\"payload_bytes\":" << Case.PayloadBytes
             << ",\"wire_bytes\":" << Case.WireBytes
             << ",\"chunks\":" << (Case.PayloadBytes / Case.ChunkBytes)
             << ",\"repetitions\":" << Passes.size() << ",\"throughput_mib_s\":" << ThroughputMedian
             << ",\"cpu_s_per_gib\":" << CpuMedian << ",\"read_latency_p99_ms\":" << ReadLatencyP99
             << ",\"inner_reads\":" << Passes.front().InnerReads
             << ",\"output_reads\":" << Passes.front().OutputReads
             << ",\"hash\":" << Passes.front().OutputHash << ",\"correct\":true}\n";
        std::cout << Line.str();
        if (const auto* OutputPath = std::getenv("PRISM_HTTP1_PERF_OUTPUT");
            OutputPath != nullptr && OutputPath[0] != '\0')
        {
            std::ofstream Output(OutputPath, std::ios::app);
            if (!Output)
            {
                throw std::runtime_error("failed to open HTTP/1 performance output");
            }
            Output << Line.str();
            if (!Output)
            {
                throw std::runtime_error("failed to write HTTP/1 performance output");
            }
        }
    }
} // namespace

TEST(Http1ChunkedForwardPerf, Chunk64B)
{
    RunScenario(64U, 8U * 1024U * 1024U);
}

TEST(Http1ChunkedForwardPerf, Chunk64BLong)
{
    RunScenario(64U, 128U * 1024U * 1024U);
}

TEST(Http1ChunkedForwardPerf, Chunk1KiB)
{
    RunScenario(1024U, 32U * 1024U * 1024U);
}

TEST(Http1ChunkedForwardPerf, Chunk16KiB)
{
    RunScenario(16U * 1024U, 64U * 1024U * 1024U);
}

TEST(Http1ChunkedForwardPerf, Chunk16KiBLong)
{
    RunScenario(16U * 1024U, 1024U * 1024U * 1024U);
}
