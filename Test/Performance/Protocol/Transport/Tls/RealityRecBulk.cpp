/**
 * @file RealityRecBulk.cpp
 * @brief Reality TLS record stream 的真实 loopback TCP 批量回显基准。
 */

#include <Prism/Infra/Fault/Handling.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Transport/Reality/Session/TlsStream.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <exception>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace
{
    namespace Net = boost::asio;
    using Prism::SharedIoTransport;
    using Prism::Reality::Detail::Tls13Keys;
    using Prism::Reality::Detail::TlsStream;
    using Tcp = Net::ip::tcp;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;

    constexpr std::size_t RecordBytes = 16U * 1024U;
    constexpr std::size_t WarmupBytes = 128U * 1024U * 1024U;
    constexpr std::size_t MeasuredBytes = 1024U * 1024U * 1024U;
    constexpr std::size_t OffsetBytes = sizeof(std::uint64_t);

    /** @brief 累计下层调用次数和请求缓冲长度，并非已完成的字节数。 */
    struct IoCounters final
    {
        std::uint64_t ReadCalls{0};
        std::uint64_t WriteCalls{0};
        std::uint64_t ReadBytes{0};
        std::uint64_t WriteBytes{0};
    };

    /** @brief 汇总 Reality 记录层批量传输的正确性、资源和性能结果。 */
    struct PerfResult final
    {
        bool ClientCorrect{false};
        bool ServerCorrect{false};
        bool ClientRetired{false};
        bool ServerRetired{false};
        std::uint64_t Frames{0};
        std::uint64_t ClientWrites{0};
        std::uint64_t ClientReads{0};
        std::uint64_t ServerReads{0};
        std::uint64_t ServerWrites{0};
        double WallSeconds{0.0};
        double ThroughputMiBPerSecond{0.0};
        double CpuSeconds{0.0};
        double CpuSecondsPerGiB{0.0};
        double LatencyP50Ms{0.0};
        double LatencyP95Ms{0.0};
        double LatencyP99Ms{0.0};
        IoCounters ClientLower;
        IoCounters ServerLower;
        std::string ClientStage{"setup"};
        std::string ServerStage{"setup"};
        Prism::Fault::Failure ClientFailure;
        Prism::Fault::Failure ServerFailure;
        std::exception_ptr Exception;
    };

    /** @brief 包装下层载体并统计读写调用及请求缓冲长度。 */
    class CountingTransmission final : public Prism::IoTransport
    {
    public:
        CountingTransmission(SharedIoTransport Inner, std::shared_ptr<IoCounters> Counters)
            : Prism::IoTransport(Inner->Executor()), Inner_(std::move(Inner)), Counters_(std::move(Counters))
        {
        }

        [[nodiscard]] auto Executor() const
            -> ExecutorType override
        {
            if (Inner_)
            {
                return Inner_->Executor();
            }
            return ExecutorType{};
        }

        auto SetTimeout(const std::chrono::milliseconds Timeout)
            -> void override
        {
            Inner_->SetTimeout(Timeout);
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return Inner_ && Inner_->IsOpen();
        }

        [[nodiscard]] auto NextLayer() noexcept
            -> Prism::IoTransport* override
        {
            return Inner_.get();
        }

        [[nodiscard]] auto NextLayer() const noexcept
            -> const Prism::IoTransport* override
        {
            return Inner_.get();
        }

        auto StartRead(const std::span<std::byte> Buffer, Completion Handler)
            -> void override
        {
            auto Owner =
                std::static_pointer_cast<CountingTransmission>(Prism::IoTransport::shared_from_this());
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(ReadWork{}, Executor()), Handler,
                ReadInput{std::move(Owner), Buffer});
        }

        auto StartWrite(const std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            auto Owner =
                std::static_pointer_cast<CountingTransmission>(Prism::IoTransport::shared_from_this());
            Net::async_initiate<Completion, void(Prism::IoResult)>(
                Net::co_composed<void(Prism::IoResult)>(WriteWork{}, Executor()), Handler,
                WriteInput{std::move(Owner), Buffer});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            return Inner_->Close();
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return Inner_->Cancel();
        }

    private:
        /** @brief 保活读取包装器；借用缓冲须保持至读取完成。 */
        struct ReadInput final
        {
            std::shared_ptr<CountingTransmission> Owner;
            std::span<std::byte> Buffer;
        };

        /** @brief 保活写入包装器；借用缓冲须保持有效且不变至写入完成。 */
        struct WriteInput final
        {
            std::shared_ptr<CountingTransmission> Owner;
            std::span<const std::byte> Buffer;
        };

        /** @brief 在组合操作中统计并转发一次读取。 */
        struct ReadWork final
        {
            template <class State>
            auto operator()(State Operation, ReadInput Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                auto& Counters = *Input.Owner->Counters_;
                ++Counters.ReadCalls;
                Counters.ReadBytes += Input.Buffer.size();
                const auto Result = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->Inner_->ReadSome(Input.Buffer), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        /** @brief 在组合操作中统计并转发一次写入。 */
        struct WriteWork final
        {
            template <class State>
            auto operator()(State Operation, WriteInput Input) const
                -> void
            {
                Prism::IoTransport::ConfigureIo(Operation);
                auto& Counters = *Input.Owner->Counters_;
                ++Counters.WriteCalls;
                Counters.WriteBytes += Input.Buffer.size();
                const auto Result = co_await Net::co_spawn(Input.Owner->Executor(),
                    Input.Owner->Inner_->WriteSome(Input.Buffer), Net::deferred);
                co_return std::tuple{Result};
            }
        };

        SharedIoTransport Inner_;
        std::shared_ptr<IoCounters> Counters_;
    };

    [[nodiscard]] auto MakeTcpPair(const Net::any_io_executor Executor)
        -> std::pair<SharedIoTransport, SharedIoTransport>
    {
        Tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Tcp::socket Client(Executor);
        Client.connect(Acceptor.local_endpoint());
        auto Server = Acceptor.accept();
        Client.set_option(Tcp::no_delay(true));
        Server.set_option(Tcp::no_delay(true));
        return {Prism::Transport::MakeReliable(std::move(Client)),
            Prism::Transport::MakeReliable(std::move(Server))};
    }

    [[nodiscard]] auto MakeKeys()
        -> std::pair<Tls13Keys, Tls13Keys>
    {
        Tls13Keys ClientKeys;
        Tls13Keys ServerKeys;
        ClientKeys.ClientApplicationKey.fill(0x31);
        ClientKeys.ClientApplicationIv.fill(0x42);
        ClientKeys.ServerApplicationKey.fill(0x53);
        ClientKeys.ServerApplicationIv.fill(0x64);
        ServerKeys.ClientApplicationKey = ClientKeys.ServerApplicationKey;
        ServerKeys.ClientApplicationIv = ClientKeys.ServerApplicationIv;
        ServerKeys.ServerApplicationKey = ClientKeys.ClientApplicationKey;
        ServerKeys.ServerApplicationIv = ClientKeys.ClientApplicationIv;
        return {ClientKeys, ServerKeys};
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

    [[nodiscard]] auto MakePayload()
        -> std::vector<std::byte>
    {
        std::vector<std::byte> Result(RecordBytes);
        for (std::size_t Index = OffsetBytes; Index < Result.size(); ++Index)
        {
            Result[Index] = static_cast<std::byte>((Index * 131U + 23U) & 0xFFU);
        }
        return Result;
    }

    auto SetOffset(std::vector<std::byte>& Buffer, const std::uint64_t Offset)
        -> void
    {
        for (std::size_t Index = 0; Index < OffsetBytes; ++Index)
        {
            Buffer[Index] = static_cast<std::byte>(Offset >> ((OffsetBytes - Index - 1U) * 8U));
        }
    }

    [[nodiscard]] auto HasOffset(const std::vector<std::byte>& Buffer, const std::uint64_t Offset)
        -> bool
    {
        for (std::size_t Index = 0; Index < OffsetBytes; ++Index)
        {
            const auto Expected = static_cast<std::byte>(Offset >> ((OffsetBytes - Index - 1U) * 8U));
            if (Buffer[Index] != Expected)
            {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] auto DescribeFailure(const Prism::Fault::Failure& Failure)
        -> std::string
    {
        if (Failure.Succeeded())
        {
            return {};
        }
        const auto Native = Failure.Native.message();
        if (Native.empty())
        {
            return std::string{Prism::Fault::Describe(Failure.Code)};
        }
        return std::string{Prism::Fault::Describe(Failure.Code)} + ": " + Native;
    }

    auto CloseAndDrain(const std::shared_ptr<TlsStream>& Stream,
        const std::shared_ptr<CountingTransmission>& Lower)
        -> Net::awaitable<bool>
    {
        if (!Stream || !Lower)
        {
            co_return false;
        }
        const auto Closed = Stream->Close();
        const auto StreamDispatched = co_await Stream->AwaitCloseDispatch();
        const auto LowerDispatched = co_await Lower->AwaitCloseDispatch();
        const auto Drained = co_await Stream->Activity()->Drain();
        const auto LowerDrained = co_await Lower->Activity()->Drain();
        co_return Closed && StreamDispatched && LowerDispatched && !Lower->IsOpen() && Drained &&
            LowerDrained && Stream->Activity()->IsRetired() && Lower->Activity()->IsRetired();
    }

    auto RunServer(std::shared_ptr<TlsStream> Stream, const std::shared_ptr<PerfResult> Result,
        const std::shared_ptr<Signal> Done)
        -> Net::awaitable<void>
    {
        try
        {
            std::vector<std::byte> Buffer(RecordBytes);
            std::uint64_t Offset = 0;
            while (Offset < WarmupBytes + MeasuredBytes)
            {
                const auto Read = co_await Stream->ReadExact(Buffer);
                if (Read.Failure.Failed() || Read.Bytes != Buffer.size())
                {
                    Result->ServerFailure = Read.Failure;
                    throw std::runtime_error("server Reality record read failed");
                }
                if (!HasOffset(Buffer, Offset))
                {
                    Result->ServerFailure = {Prism::Fault::Code::BadMessage};
                    throw std::runtime_error("server Reality record order mismatch");
                }
                const auto Write = co_await Stream->WriteExact(Buffer);
                if (Write.Failure.Failed() || Write.Bytes != Buffer.size())
                {
                    Result->ServerFailure = Write.Failure;
                    throw std::runtime_error("server Reality record echo failed");
                }
                Offset += Buffer.size();
                ++Result->ServerReads;
                ++Result->ServerWrites;
            }
            Result->ServerCorrect = true;
            Result->ServerStage = "complete";
        }
        catch (...)
        {
            Result->Exception = std::current_exception();
            Result->ServerStage = "failed";
        }
        (void)Done->try_send(boost::system::error_code{});
    }

    auto RunClient(std::shared_ptr<TlsStream> Stream, const std::shared_ptr<PerfResult> Result)
        -> Net::awaitable<void>
    {
        std::vector<std::byte> Source = MakePayload();
        std::vector<std::byte> Echo(RecordBytes);
        Result->ClientStage = "warmup";
        for (std::uint64_t Offset = 0; Offset < WarmupBytes; Offset += RecordBytes)
        {
            SetOffset(Source, Offset);
            const auto Write = co_await Stream->WriteExact(Source);
            if (Write.Failure.Failed() || Write.Bytes != Source.size())
            {
                Result->ClientFailure = Write.Failure;
                throw std::runtime_error("client Reality warmup write failed");
            }
            const auto Read = co_await Stream->ReadExact(Echo);
            if (Read.Failure.Failed() || Read.Bytes != Echo.size())
            {
                Result->ClientFailure = Read.Failure;
                throw std::runtime_error("client Reality warmup read failed");
            }
            if (Echo != Source)
            {
                Result->ClientFailure = {Prism::Fault::Code::BadMessage};
                throw std::runtime_error("client Reality warmup mismatch");
            }
        }

        std::vector<double> Latencies;
        Latencies.reserve(MeasuredBytes / RecordBytes);
        Result->ClientStage = "measurement";
        const auto CpuStarted = ProcessCpuSeconds();
        const auto Started = std::chrono::steady_clock::now();
        for (std::uint64_t Offset = 0; Offset < MeasuredBytes; Offset += RecordBytes)
        {
            SetOffset(Source, WarmupBytes + Offset);
            // 单块延迟截止于回显读取结束，内容比对仍计入总墙钟。
            const auto BlockStarted = std::chrono::steady_clock::now();
            const auto Write = co_await Stream->WriteExact(Source);
            if (Write.Failure.Failed() || Write.Bytes != Source.size())
            {
                Result->ClientFailure = Write.Failure;
                throw std::runtime_error("client Reality measured write failed");
            }
            const auto Read = co_await Stream->ReadExact(Echo);
            if (Read.Failure.Failed() || Read.Bytes != Echo.size())
            {
                Result->ClientFailure = Read.Failure;
                throw std::runtime_error("client Reality measured read failed");
            }
            const auto BlockFinished = std::chrono::steady_clock::now();
            if (Echo != Source)
            {
                Result->ClientFailure = {Prism::Fault::Code::BadMessage};
                throw std::runtime_error("client Reality measured mismatch");
            }
            Latencies.push_back(
                std::chrono::duration<double, std::milli>(BlockFinished - BlockStarted).count());
            ++Result->ClientWrites;
            ++Result->ClientReads;
        }
        const auto Finished = std::chrono::steady_clock::now();
        const auto CpuFinished = ProcessCpuSeconds();

        Result->Frames = MeasuredBytes / RecordBytes;
        Result->WallSeconds = std::chrono::duration<double>(Finished - Started).count();
        Result->CpuSeconds = (std::max)(0.0, CpuFinished - CpuStarted);
        Result->ThroughputMiBPerSecond =
            static_cast<double>(MeasuredBytes) / (1024.0 * 1024.0) / Result->WallSeconds;
        const auto MeasuredGiB = static_cast<double>(MeasuredBytes) / (1024.0 * 1024.0 * 1024.0);
        Result->CpuSecondsPerGiB = Result->CpuSeconds / MeasuredGiB;
        std::sort(Latencies.begin(), Latencies.end());
        const auto Percentile = [&Latencies](const double Position) -> double
        {
            const auto Index =
                static_cast<std::size_t>(Position * static_cast<double>(Latencies.size() - 1U));
            return Latencies[Index];
        };
        Result->LatencyP50Ms = Percentile(0.50);
        Result->LatencyP95Ms = Percentile(0.95);
        Result->LatencyP99Ms = Percentile(0.99);
        Result->ClientCorrect = true;
        Result->ClientStage = "complete";
    }

    auto RunScenario(const std::shared_ptr<PerfResult> Result)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        const auto Done = std::make_shared<Signal>(Executor, 1);
        const auto ClientCounters = std::make_shared<IoCounters>();
        const auto ServerCounters = std::make_shared<IoCounters>();
        auto Pair = MakeTcpPair(Executor);
        const auto ClientLower =
            std::make_shared<CountingTransmission>(std::move(Pair.first), ClientCounters);
        const auto ServerLower =
            std::make_shared<CountingTransmission>(std::move(Pair.second), ServerCounters);
        auto [ClientKeys, ServerKeys] = MakeKeys();
        const auto ClientStream = std::make_shared<TlsStream>(ClientLower, ClientKeys);
        const auto ServerStream = std::make_shared<TlsStream>(ServerLower, ServerKeys);

        Net::co_spawn(Executor, RunServer(ServerStream, Result, Done),
            [Result, Done](const std::exception_ptr Error)
            {
                if (Error)
                {
                    Result->Exception = Error;
                }
                (void)Done->try_send(boost::system::error_code{});
            });
        co_await RunClient(ClientStream, Result);
        (void)co_await Done->async_receive(Net::use_awaitable);

        Result->ClientRetired = co_await CloseAndDrain(ClientStream, ClientLower);
        Result->ServerRetired = co_await CloseAndDrain(ServerStream, ServerLower);
        Result->ClientLower = *ClientCounters;
        Result->ServerLower = *ServerCounters;
    }

    template <typename Awaitable>
    auto RunCoroutine(Net::io_context& Io, Awaitable Operation)
        -> void
    {
        std::exception_ptr Failure;
        Net::co_spawn(Io, std::move(Operation),
            [&](const std::exception_ptr Error)
            {
                Failure = Error;
                Io.stop();
            });
        Io.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    /**
     * @brief 将布尔值表示为 JSON 字面量。
     * @param Value 待表示的布尔值。
     * @return 指向静态的 true 或 false 字面量。
     */
    [[nodiscard]] auto JsonBoolean(const bool Value) noexcept
        -> const char*
    {
        if (Value)
        {
            return "true";
        }
        return "false";
    }

    [[nodiscard]] auto WriteResult(const PerfResult& Result)
        -> bool
    {
        const auto* Path = std::getenv("PRISM_REALITY_PERF_OUTPUT");
        if (Path == nullptr || *Path == '\0')
        {
            return true;
        }
        std::ofstream Output(Path, std::ios::trunc);
        if (!Output)
        {
            return false;
        }
        Output << std::fixed << std::setprecision(9) << "{\n"
               << "  \"record_bytes\": " << RecordBytes << ",\n"
               << "  \"warmup_bytes\": " << WarmupBytes << ",\n"
               << "  \"measured_bytes\": " << MeasuredBytes << ",\n"
               << "  \"round_trip_bytes\": " << MeasuredBytes * 2U << ",\n"
               << "  \"frames\": " << Result.Frames << ",\n"
               << "  \"wall_seconds\": " << Result.WallSeconds << ",\n"
               << "  \"throughput_mib_s\": " << Result.ThroughputMiBPerSecond << ",\n"
               << "  \"cpu_seconds\": " << Result.CpuSeconds << ",\n"
               << "  \"cpu_seconds_per_gib\": " << Result.CpuSecondsPerGiB << ",\n"
               << "  \"latency_p50_ms\": " << Result.LatencyP50Ms << ",\n"
               << "  \"latency_p95_ms\": " << Result.LatencyP95Ms << ",\n"
               << "  \"latency_p99_ms\": " << Result.LatencyP99Ms << ",\n"
               << "  \"client_writes\": " << Result.ClientWrites << ",\n"
               << "  \"client_reads\": " << Result.ClientReads << ",\n"
               << "  \"server_reads\": " << Result.ServerReads << ",\n"
               << "  \"server_writes\": " << Result.ServerWrites << ",\n"
               << "  \"client_lower_read_calls\": " << Result.ClientLower.ReadCalls << ",\n"
               << "  \"client_lower_write_calls\": " << Result.ClientLower.WriteCalls << ",\n"
               << "  \"server_lower_read_calls\": " << Result.ServerLower.ReadCalls << ",\n"
               << "  \"server_lower_write_calls\": " << Result.ServerLower.WriteCalls << ",\n"
               << "  \"client_lower_read_bytes\": " << Result.ClientLower.ReadBytes << ",\n"
               << "  \"client_lower_write_bytes\": " << Result.ClientLower.WriteBytes << ",\n"
               << "  \"server_lower_read_bytes\": " << Result.ServerLower.ReadBytes << ",\n"
               << "  \"server_lower_write_bytes\": " << Result.ServerLower.WriteBytes << ",\n"
               << "  \"client_correct\": " << JsonBoolean(Result.ClientCorrect) << ",\n"
               << "  \"server_correct\": " << JsonBoolean(Result.ServerCorrect) << ",\n"
               << "  \"client_retired\": " << JsonBoolean(Result.ClientRetired) << ",\n"
               << "  \"server_retired\": " << JsonBoolean(Result.ServerRetired) << ",\n"
               << "  \"client_stage\": " << std::quoted(Result.ClientStage) << ",\n"
               << "  \"server_stage\": " << std::quoted(Result.ServerStage) << ",\n"
               << "  \"client_failure\": " << std::quoted(DescribeFailure(Result.ClientFailure)) << ",\n"
               << "  \"server_failure\": " << std::quoted(DescribeFailure(Result.ServerFailure)) << "\n}\n";
        return static_cast<bool>(Output);
    }
} // namespace

TEST(RealityRecordBulkPerf, LoopbackTlsRecordEcho)
{
    Net::io_context Io;
    const auto Result = std::make_shared<PerfResult>();
    RunCoroutine(Io, RunScenario(Result));

    std::cout << std::fixed << std::setprecision(6) << "REALITY_RECORD_BULK_PERF"
              << " bytes=" << MeasuredBytes << " record_bytes=" << RecordBytes << " frames=" << Result->Frames
              << " wall_s=" << Result->WallSeconds << " throughput_mib_s=" << Result->ThroughputMiBPerSecond
              << " cpu_s=" << Result->CpuSeconds << " cpu_s_per_gib=" << Result->CpuSecondsPerGiB
              << " latency_p95_ms=" << Result->LatencyP95Ms << " latency_p99_ms=" << Result->LatencyP99Ms
              << " client_lower_reads=" << Result->ClientLower.ReadCalls
              << " client_lower_writes=" << Result->ClientLower.WriteCalls
              << " server_lower_reads=" << Result->ServerLower.ReadCalls
              << " server_lower_writes=" << Result->ServerLower.WriteCalls
              << " client_stage=" << Result->ClientStage << " server_stage=" << Result->ServerStage << '\n';

    EXPECT_TRUE(Result->ClientFailure.Succeeded()) << DescribeFailure(Result->ClientFailure);
    EXPECT_TRUE(Result->ServerFailure.Succeeded()) << DescribeFailure(Result->ServerFailure);
    EXPECT_TRUE(Result->ClientCorrect);
    EXPECT_TRUE(Result->ServerCorrect);
    EXPECT_TRUE(Result->ClientRetired);
    EXPECT_TRUE(Result->ServerRetired);
    EXPECT_EQ(Result->Frames, MeasuredBytes / RecordBytes);
    EXPECT_EQ(Result->ClientWrites, Result->Frames);
    EXPECT_EQ(Result->ClientReads, Result->Frames);
    EXPECT_EQ(Result->ServerReads, (WarmupBytes + MeasuredBytes) / RecordBytes);
    EXPECT_EQ(Result->ServerWrites, (WarmupBytes + MeasuredBytes) / RecordBytes);
    EXPECT_GT(Result->ClientLower.ReadCalls, 0U);
    EXPECT_GT(Result->ClientLower.WriteCalls, 0U);
    EXPECT_GT(Result->ServerLower.ReadCalls, 0U);
    EXPECT_GT(Result->ServerLower.WriteCalls, 0U);
    EXPECT_GT(Result->ThroughputMiBPerSecond, 0.0);
    EXPECT_GT(Result->CpuSecondsPerGiB, 0.0);
    EXPECT_TRUE(WriteResult(*Result));
}
