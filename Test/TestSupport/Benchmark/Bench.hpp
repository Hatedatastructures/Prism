/**
 * @file Bench.hpp
 * @brief 提供逐块往返的吞吐量与延迟测量。
 * @details 结果保留部分字节和失败原因。
 */

#pragma once

#include <Prism/Contracts/Io/Result.hpp>
#include <Prism/Infra/ByteSpan.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <chrono>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <numeric>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace Prism
{

    /** @brief Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;

    /** @brief 吞吐与延迟测量选项。 */
    struct BenchOptions
    {
        /** @brief 单方向计划传输总字节数。 */
        std::size_t Total{64 * 1024 * 1024};
        /** @brief 单块缓冲区大小。 */
        std::size_t Block{64 * 1024};
    };

    /**
     * @brief 完整读写往返的吞吐量、延迟与样本数。
     * @note 分位数取排序后索引 floor(p * (N - 1)) 的样本；无样本时为零。
     */
    struct BenchReport
    {
        /** @brief 完整写入、读回且校验通过的 payload 字节数。 */
        std::size_t Bytes{0};
        /** @brief 实际测量耗时；即使 I/O 失败也记录已耗时。 */
        std::chrono::duration<double> Elapsed{0.0};
        /** @brief 完整往返 payload 的 MiB/s。 */
        double MiBPerSecond{0.0};
        /** @brief 完整块往返延迟的算术平均值，单位为毫秒。 */
        double LatencyAvg{0.0};
        /** @brief 完整块往返延迟的 P50，单位为毫秒。 */
        double LatencyP50{0.0};
        /** @brief 完整块往返延迟的 P95，单位为毫秒。 */
        double LatencyP95{0.0};
        /** @brief 完整块往返延迟的 P99，单位为毫秒。 */
        double LatencyP99{0.0};
        /** @brief 完整块往返延迟的最小值，单位为毫秒。 */
        double LatencyMin{0.0};
        /** @brief 完整块往返延迟的最大值，单位为毫秒。 */
        double LatencyMax{0.0};
        /** @brief 已完整往返、校验通过并进入延迟分布的块数。 */
        std::size_t Samples{0};

        /**
         * @brief 将吞吐换算为十进制 Mbps。
         * @return 以每秒百万比特为单位的吞吐。
         */
        [[nodiscard]] auto MegabitsPerSecond() const noexcept
            -> double
        {
            return MiBPerSecond * (8.0 * 1024.0 * 1024.0 / 1'000'000.0);
        }
    };

    /** @brief 逐块基准的统计结果和终态失败。 */
    struct PrismBenchResult final
    {
        /** @brief 仅累计完整往返块的报告。 */
        BenchReport Report{};
        /** @brief 实际写入字节数，包含未完成块的部分进度。 */
        std::size_t BytesWritten{0};
        /** @brief 实际回读字节数，包含未完成块的部分进度。 */
        std::size_t BytesRead{0};
        /** @brief 测量停止时的失败；成功完成时为空。 */
        Fault::Failure Failure{};
    };

    /**
     * @brief Prism 正式传输能力：只接受唯一 ReadSome/WriteSome 与 IoResult 契约。
     * @tparam T 由 IoTransport 或遵循相同正式接口的测试传输实现。
     */
    template <typename T>
    concept PrismBenchTransport =
        requires(T& Value, std::span<std::byte> ReadBuffer, std::span<const std::byte> WriteBuffer) {
            { Value.ReadSome(ReadBuffer) } -> std::same_as<Net::awaitable<IoResult>>;
            { Value.WriteSome(WriteBuffer) } -> std::same_as<Net::awaitable<IoResult>>;
        };

    namespace Detail
    {

        /**
         * @brief 逐次写满基准块，累计真实 Bytes 后再交付同次 Failure。
         * @tparam T 写入载体类型。
         * @param Stream 写入载体，借用至协程结束。
         * @param Data 本轮写入块，借用至协程结束。
         * @return 等待写入结束，返回实际字节与失败；零进度映射为 IoError。
         */
        template <PrismBenchTransport T>
        auto WritePrismBlock(T& Stream, std::span<const std::uint8_t> Data)
            -> Net::awaitable<IoResult>
        {
            std::size_t Bytes = 0;
            while (Bytes < Data.size())
            {
                const auto Remaining = Data.subspan(Bytes);
                const auto Result = co_await Stream.WriteSome(AsBytes(Remaining));
                if (Result.Bytes > Remaining.size())
                {
                    co_return IoResult{Bytes, Fault::Failure{Fault::Code::InvalidArgument}};
                }
                Bytes += Result.Bytes;
                if (Result.Failure.Failed())
                {
                    co_return IoResult{Bytes, Result.Failure};
                }
                if (Result.Bytes == 0)
                {
                    co_return IoResult{Bytes, Fault::Failure{Fault::Code::IoError}};
                }
            }
            co_return IoResult{Bytes, {}};
        }

        /**
         * @brief 逐次读满基准块，累计真实 Bytes 后再交付同次 Failure。
         * @tparam T 读取载体类型。
         * @param Stream 读取载体，借用至协程结束。
         * @param Data 本轮读取块，借用至协程结束。
         * @return 等待读取结束，返回实际字节与失败；零进度映射为 IoError。
         */
        template <PrismBenchTransport T>
        auto ReadPrismBlock(T& Stream, std::span<std::uint8_t> Data)
            -> Net::awaitable<IoResult>
        {
            std::size_t Bytes = 0;
            while (Bytes < Data.size())
            {
                const auto Remaining = Data.subspan(Bytes);
                const auto Result = co_await Stream.ReadSome(AsBytes(Remaining));
                if (Result.Bytes > Remaining.size())
                {
                    co_return IoResult{Bytes, Fault::Failure{Fault::Code::InvalidArgument}};
                }
                Bytes += Result.Bytes;
                if (Result.Failure.Failed())
                {
                    co_return IoResult{Bytes, Result.Failure};
                }
                if (Result.Bytes == 0)
                {
                    co_return IoResult{Bytes, Fault::Failure{Fault::Code::IoError}};
                }
            }
            co_return IoResult{Bytes, {}};
        }

        /** @brief 持有基准结果、延迟样本及计时起点。 */
        struct PrismBenchMeasurement final
        {
            /** @brief 测量期间持续累积的部分结果。 */
            PrismBenchResult Result{};
            /** @brief 每个完整往返块的延迟毫秒值。 */
            std::vector<double> Latencies;
            /** @brief 在参数校验和缓冲分配前记录的计时起点。 */
            std::chrono::steady_clock::time_point Started{std::chrono::steady_clock::now()};

            /**
             * @brief 完成耗时、吞吐和延迟统计。
             * @return 包含已累计字节、耗时、吞吐、分位数和失败的结果。
             */
            auto Finish()
                -> PrismBenchResult
            {
                Result.Report.Elapsed =
                    std::chrono::duration<double>(std::chrono::steady_clock::now() - Started);
                Result.Report.Samples = Latencies.size();
                const auto Seconds = Result.Report.Elapsed.count();
                if (Seconds > 0.0)
                {
                    Result.Report.MiBPerSecond =
                        static_cast<double>(Result.Report.Bytes) / (1024.0 * 1024.0) / Seconds;
                }
                else if (Result.Report.Bytes > 0)
                {
                    Result.Report.MiBPerSecond =
                        static_cast<double>(Result.Report.Bytes) / (1024.0 * 1024.0) / 1e-9;
                }

                if (Latencies.empty())
                {
                    return std::move(Result);
                }
                std::sort(Latencies.begin(), Latencies.end());
                const auto Percentile = [this](double Position) -> double
                {
                    const auto Index =
                        static_cast<std::size_t>(Position * static_cast<double>(Latencies.size() - 1));
                    return Latencies[Index];
                };
                Result.Report.LatencyAvg = std::accumulate(Latencies.begin(), Latencies.end(), 0.0) /
                    static_cast<double>(Latencies.size());
                Result.Report.LatencyP50 = Percentile(0.50);
                Result.Report.LatencyP95 = Percentile(0.95);
                Result.Report.LatencyP99 = Percentile(0.99);
                Result.Report.LatencyMin = Latencies.front();
                Result.Report.LatencyMax = Latencies.back();
                return std::move(Result);
            }
        };

        /**
         * @brief 执行 Prism typed 逐块往返测量并保留部分结果。
         * @tparam Writer 满足 PrismBenchTransport 的写入端。
         * @tparam Reader 满足 PrismBenchTransport 的读取端。
         * @param Write 写入载体，借用至协程结束。
         * @param Read 读取载体，借用至协程结束。
         * @param Options 总量与块大小，借用至协程结束。
         * @return 完整往返报告、实际上下行字节、耗时、延迟样本及唯一领域 Failure。
         */
        template <PrismBenchTransport Writer, PrismBenchTransport Reader>
        auto RunPrismBench(Writer& Write, Reader& Read, const BenchOptions& Options)
            -> Net::awaitable<PrismBenchResult>
        {
            PrismBenchMeasurement Measurement;
            if (Options.Block == 0)
            {
                if (Options.Total > 0)
                {
                    Measurement.Result.Failure = Fault::Failure{Fault::Code::InvalidArgument};
                }
                co_return Measurement.Finish();
            }

            std::vector<std::uint8_t> WriteBuffer(Options.Block, 0x5a);
            std::vector<std::uint8_t> ReadBuffer(Options.Block);
            Measurement.Latencies.reserve(Options.Total / Options.Block);
            while (Measurement.Result.Report.Bytes < Options.Total)
            {
                const auto Chunk = std::min(Options.Block, Options.Total - Measurement.Result.Report.Bytes);
                std::fill_n(ReadBuffer.begin(), Chunk, std::uint8_t{0xa5});
                const auto BlockStart = std::chrono::steady_clock::now();
                const auto WriteResult =
                    co_await WritePrismBlock(Write, std::span<const std::uint8_t>(WriteBuffer.data(), Chunk));
                if (WriteResult.Failure.Failed())
                {
                    Measurement.Result.BytesWritten += WriteResult.Bytes;
                    Measurement.Result.Failure = WriteResult.Failure;
                    break;
                }
                if (WriteResult.Bytes < Chunk)
                {
                    Measurement.Result.BytesWritten += WriteResult.Bytes;
                    Measurement.Result.Failure = Fault::Failure{Fault::Code::IoError};
                    break;
                }
                Measurement.Result.BytesWritten += WriteResult.Bytes;

                const auto ReadResult =
                    co_await ReadPrismBlock(Read, std::span<std::uint8_t>(ReadBuffer.data(), Chunk));
                Measurement.Result.BytesRead += ReadResult.Bytes;
                if (ReadResult.Failure.Failed())
                {
                    Measurement.Result.Failure = ReadResult.Failure;
                    break;
                }
                if (ReadResult.Bytes < Chunk)
                {
                    Measurement.Result.Failure = Fault::Failure{Fault::Code::IoError};
                    break;
                }

                const auto BlockEnd = std::chrono::steady_clock::now();
                if (!std::equal(WriteBuffer.begin(), WriteBuffer.begin() + Chunk, ReadBuffer.begin()))
                {
                    Measurement.Result.Failure = Fault::Failure{Fault::Code::ProtocolError};
                    break;
                }
                Measurement.Result.Report.Bytes += Chunk;
                Measurement.Latencies.push_back(
                    std::chrono::duration<double, std::milli>(BlockEnd - BlockStart).count());
            }
            co_return Measurement.Finish();
        }
    } // namespace Detail

    /**
     * @brief 对 Prism typed 传输执行吞吐与往返延迟测量。
     * @tparam Writer 满足 PrismBenchTransport 的写入端类型。
     * @tparam Reader 满足 PrismBenchTransport 的读取端类型。
     * @param Write 写入端，借用至协程结束。
     * @param Read 读取端，借用至协程结束。
     * @param Options 总字节数与块大小，借用至协程结束。
     * @return 等待测量结束，返回校验后的往返统计、实际读写字节和失败原因。
     * @details 延迟不含初始化和校验，吞吐耗时包含两者。
     */
    template <PrismBenchTransport Writer, PrismBenchTransport Reader>
    auto BenchPrismThroughput(Writer& Write, Reader& Read, const BenchOptions& Options)
        -> Net::awaitable<PrismBenchResult>
    {
        return Detail::RunPrismBench(Write, Read, Options);
    }
} // namespace Prism
