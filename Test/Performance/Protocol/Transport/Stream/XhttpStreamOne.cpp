/**
 * @file XhttpStreamOne.cpp
 * @brief XHTTP Stream-one 真实回环 TCP/TLS/HTTP2 批量基准。
 */

#include <Prism/Network/Transport/Io/Callback.hpp>
#include <Prism/Network/Transport/Reliable.hpp>

#include <boost/asio/ip/tcp.hpp>

#include <algorithm>
#include <cerrno>
#include <chrono>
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
#include <numeric>
#include <span>
#include <stdexcept>
#include <string>
#include <TestSupport/Benchmark/Bench.hpp>
#include <TestSupport/Clients/Xhttp/ClientConnect.hpp>
#include <utility>
#include <vector>

#include "../../../../Prism/Protocols/Xhttp/StreamMatrix/StreamOne.hpp"
#include "XhttpWireTrace.hpp"

#ifdef _WIN32
#include <windows.h>
#endif

namespace
{
    namespace XhttpPerformance = Prism::Testing::XhttpPerformance;

    constexpr std::size_t DefaultThroughputBytes = 64U * 1024U * 1024U;
    constexpr std::size_t DefaultWarmupBytes = 8U * 1024U * 1024U;
    constexpr std::size_t ThroughputBlock = 64U * 1024U;

    [[nodiscard]] auto ReadWorkloadBytes(const char* Name, const std::size_t DefaultValue)
        -> std::size_t
    {
        const char* Text = std::getenv(Name);
        if (Text == nullptr || *Text == '\0')
            return DefaultValue;
        errno = 0;
        char* End = nullptr;
        const auto Value = std::strtoull(Text, &End, 10);
        if (errno != 0 || End == Text || *End != '\0' || Value < ThroughputBlock ||
            Value % ThroughputBlock != 0)
        {
            throw std::runtime_error(std::string("invalid benchmark byte count: ") + Name);
        }
        return static_cast<std::size_t>(Value);
    }

    const std::size_t ThroughputBytes =
        ReadWorkloadBytes("PRISM_XHTTP_THROUGHPUT_BYTES", DefaultThroughputBytes);
    const std::size_t WarmupBytes = ReadWorkloadBytes("PRISM_XHTTP_WARMUP_BYTES", DefaultWarmupBytes);

    /** @brief 汇总 XHTTP 批量传输的性能、正确性和资源指标。 */
    struct XhttpBulkResult final
    {
        Prism::BenchReport Report;
        double CpuSeconds{0.0};
        double CpuSecondsPerGiB{0.0};
        bool Correct{false};
        bool ServerCorrect{false};
        std::uint64_t AffinityMask{0};
        std::uint32_t ProcessId{0};
        std::size_t ClientWrites{0};
        std::size_t ClientReads{0};
        std::size_t ServerReads{0};
        std::size_t ServerWrites{0};
        XhttpPerformance::WireTraceCounters ClientRaw;
        XhttpPerformance::WireTraceCounters ServerRaw;
        Prism::Fault::Failure ClientFailure;
        Prism::Fault::Failure ServerReadFailure;
        Prism::Fault::Failure ServerWriteFailure;
        Prism::Fault::Failure ClientWriterFailure;
        Prism::Fault::Failure ClientReaderFailure;
        std::size_t ClientWrittenBytes{0U};
        std::size_t ClientReadBytes{0U};
        std::string ServerStage;
    };

    /** @brief 保存批量读写状态；借用缓冲须在状态访问和读写协程期间有效。 */
    struct BulkIoState final
    {
        Prism::SharedIoTransport Transport;
        std::span<const std::byte> Source;
        std::span<std::byte> Sink;
        Prism::Fault::Failure WriterFailure;
        Prism::Fault::Failure ReaderFailure;
        std::size_t Written{0};
        std::size_t Read{0};
        std::size_t WriteCalls{0};
        std::size_t ReadCalls{0};
        std::vector<double> ReadLatencies;
    };

    /** @brief 持有回环连接的客户端和服务端载体。 */
    struct TcpPair final
    {
        Prism::SharedIoTransport Client;
        Prism::SharedIoTransport Server;
    };

    /** @brief 持有一端的回环传输及 TLS 配置。 */
    struct TlsEndpoint final
    {
        /** @brief 升级 TLS 前的底层传输。 */
        Prism::SharedIoTransport Raw_;

        /** @brief 握手及后续读写使用的 TLS 上下文。 */
        std::shared_ptr<SSL::context> Context_;
    };

    /** @brief 服务端向本轮测试发送的完成通知。 */
    using ServerDoneSignal = Net::experimental::channel<void(boost::system::error_code)>;

    [[nodiscard]] auto WriteResultFile(const XhttpBulkResult& Result)
        -> bool
    {
        const char* Path = std::getenv("PRISM_XHTTP_PERF_OUTPUT");
        if (Path == nullptr || *Path == '\0')
        {
            return true;
        }
        std::ofstream Output(Path, std::ios::trunc);
        if (!Output)
        {
            return false;
        }
        const auto ClientRaw = Result.ClientRaw.TakeSnapshot();
        const auto ServerRaw = Result.ServerRaw.TakeSnapshot();
        Output << std::fixed << std::setprecision(9) << "{\n"
               << "  \"pid\": " << Result.ProcessId << ",\n"
               << "  \"affinity_mask\": " << Result.AffinityMask << ",\n"
               << "  \"warmup_bytes\": " << WarmupBytes << ",\n"
               << "  \"throughput_bytes\": " << ThroughputBytes << ",\n"
               << "  \"application_block_bytes\": " << ThroughputBlock << ",\n"
               << "  \"bytes\": " << Result.Report.Bytes << ",\n"
               << "  \"wall_seconds\": " << Result.Report.Elapsed.count() << ",\n"
               << "  \"throughput_mib_s\": " << Result.Report.MiBPerSecond << ",\n"
               << "  \"cpu_seconds\": " << Result.CpuSeconds << ",\n"
               << "  \"cpu_seconds_per_gib\": " << Result.CpuSecondsPerGiB << ",\n"
               << "  \"latency_avg_ms\": " << Result.Report.LatencyAvg << ",\n"
               << "  \"latency_p95_ms\": " << Result.Report.LatencyP95 << ",\n"
               << "  \"latency_p99_ms\": " << Result.Report.LatencyP99 << ",\n"
               << "  \"client_writes\": " << Result.ClientWrites << ",\n"
               << "  \"client_reads\": " << Result.ClientReads << ",\n"
               << "  \"server_reads\": " << Result.ServerReads << ",\n"
               << "  \"server_writes\": " << Result.ServerWrites << ",\n"
               << "  \"raw_client_reads\": " << ClientRaw.ReadCalls << ",\n"
               << "  \"raw_server_reads\": " << ServerRaw.ReadCalls << ",\n"
               << "  \"raw_client_read_bytes\": " << ClientRaw.ReadBytes << ",\n"
               << "  \"raw_server_read_bytes\": " << ServerRaw.ReadBytes << ",\n"
               << "  \"raw_client_completed_read_bytes\": " << ClientRaw.CompletedReadBytes << ",\n"
               << "  \"raw_server_completed_read_bytes\": " << ServerRaw.CompletedReadBytes << ",\n"
               << "  \"raw_client_full_reads\": " << ClientRaw.FullReads << ",\n"
               << "  \"raw_server_full_reads\": " << ServerRaw.FullReads << ",\n"
               << "  \"raw_client_partial_reads\": " << ClientRaw.PartialReads << ",\n"
               << "  \"raw_server_partial_reads\": " << ServerRaw.PartialReads << ",\n"
               << "  \"raw_client_failed_reads\": " << ClientRaw.FailedReads << ",\n"
               << "  \"raw_server_failed_reads\": " << ServerRaw.FailedReads << ",\n"
               << "  \"raw_client_immediate_reads\": " << ClientRaw.ImmediateReads << ",\n"
               << "  \"raw_server_immediate_reads\": " << ServerRaw.ImmediateReads << ",\n"
               << "  \"raw_client_immediate_writes\": " << ClientRaw.ImmediateWrites << ",\n"
               << "  \"raw_server_immediate_writes\": " << ServerRaw.ImmediateWrites << ",\n"
               << "  \"raw_client_writes\": " << Result.ClientRaw.WriteCalls.load(std::memory_order_relaxed)
               << ",\n"
               << "  \"raw_server_writes\": " << Result.ServerRaw.WriteCalls.load(std::memory_order_relaxed)
               << ",\n"
               << "  \"raw_client_write_bytes\": "
               << Result.ClientRaw.WriteBytes.load(std::memory_order_relaxed) << ",\n"
               << "  \"raw_server_write_bytes\": "
               << Result.ServerRaw.WriteBytes.load(std::memory_order_relaxed) << ",\n"
               << "  \"raw_client_completed_bytes\": " << ClientRaw.CompletedBytes << ",\n"
               << "  \"raw_server_completed_bytes\": " << ServerRaw.CompletedBytes << ",\n"
               << "  \"raw_client_full_writes\": " << ClientRaw.FullWrites << ",\n"
               << "  \"raw_server_full_writes\": " << ServerRaw.FullWrites << ",\n"
               << "  \"raw_client_partial_writes\": " << ClientRaw.PartialWrites << ",\n"
               << "  \"raw_server_partial_writes\": " << ServerRaw.PartialWrites << ",\n"
               << "  \"raw_client_failed_writes\": " << ClientRaw.FailedWrites << ",\n"
               << "  \"raw_server_failed_writes\": " << ServerRaw.FailedWrites << ",\n"
               << "  \"raw_client_write_groups\": " << ClientRaw.WriteGroups << ",\n"
               << "  \"raw_server_write_groups\": " << ServerRaw.WriteGroups << ",\n"
               << "  \"raw_client_max_group_calls\": " << ClientRaw.MaximumGroupCalls << ",\n"
               << "  \"raw_server_max_group_calls\": " << ServerRaw.MaximumGroupCalls << ",\n"
               << "  \"raw_client_max_group_bytes\": " << ClientRaw.MaximumGroupBytes << ",\n"
               << "  \"raw_server_max_group_bytes\": " << ServerRaw.MaximumGroupBytes << ",\n";
        XhttpPerformance::WriteSizeCount(Output, "raw_client_requested_read_size_counts",
            ClientRaw.RequestedReadSizes);
        XhttpPerformance::WriteSizeCount(Output, "raw_server_requested_read_size_counts",
            ServerRaw.RequestedReadSizes);
        XhttpPerformance::WriteSizeCount(Output, "raw_client_completed_read_size_counts",
            ClientRaw.CompletedReadSizes);
        XhttpPerformance::WriteSizeCount(Output, "raw_server_completed_read_size_counts",
            ServerRaw.CompletedReadSizes);
        XhttpPerformance::WriteSizeCount(Output, "raw_client_requested_size_counts",
            ClientRaw.RequestedSizes);
        XhttpPerformance::WriteSizeCount(Output, "raw_server_requested_size_counts",
            ServerRaw.RequestedSizes);
        XhttpPerformance::WriteSizeCount(Output, "raw_client_completed_size_counts",
            ClientRaw.CompletedSizes);
        XhttpPerformance::WriteSizeCount(Output, "raw_server_completed_size_counts",
            ServerRaw.CompletedSizes);
        XhttpPerformance::WriteSizeCount(Output, "raw_client_group_call_counts", ClientRaw.GroupCallCounts);
        XhttpPerformance::WriteSizeCount(Output, "raw_server_group_call_counts", ServerRaw.GroupCallCounts);
        XhttpPerformance::WriteSizeCount(Output, "raw_client_group_size_counts", ClientRaw.GroupSizes);
        XhttpPerformance::WriteSizeCount(Output, "raw_server_group_size_counts", ServerRaw.GroupSizes);
        XhttpPerformance::WriteEvents(Output, "raw_client_read_events", ClientRaw.ReadEvents);
        XhttpPerformance::WriteEvents(Output, "raw_server_read_events", ServerRaw.ReadEvents);
        XhttpPerformance::WriteEvents(Output, "raw_client_events", ClientRaw.Events);
        XhttpPerformance::WriteEvents(Output, "raw_server_events", ServerRaw.Events);
        Output << "  \"client_written_bytes\": " << Result.ClientWrittenBytes << ",\n"
               << "  \"client_read_bytes\": " << Result.ClientReadBytes << ",\n"
               << "  \"client_failure\": " << std::quoted(Prism::Fault::Describe(Result.ClientFailure.Code))
               << ",\n"
               << "  \"server_read_failure\": "
               << std::quoted(Prism::Fault::Describe(Result.ServerReadFailure.Code)) << ",\n"
               << "  \"server_write_failure\": "
               << std::quoted(Prism::Fault::Describe(Result.ServerWriteFailure.Code)) << ",\n"
               << "  \"client_writer_failure\": "
               << std::quoted(Prism::Fault::Describe(Result.ClientWriterFailure.Code)) << ",\n"
               << "  \"client_reader_failure\": "
               << std::quoted(Prism::Fault::Describe(Result.ClientReaderFailure.Code)) << ",\n"
               << "  \"client_correct\": " << XhttpPerformance::JsonBoolean(Result.Correct) << ",\n"
               << "  \"server_correct\": " << XhttpPerformance::JsonBoolean(Result.ServerCorrect) << ",\n"
               << "  \"server_stage\": " << std::quoted(Result.ServerStage) << "\n"
               << "}\n";
        return static_cast<bool>(Output);
    }

    [[nodiscard]] auto ProcessCpuSeconds()
        -> double
    {
#ifdef _WIN32
        FILETIME Creation;
        FILETIME Exit;
        FILETIME Kernel;
        FILETIME User;
        if (::GetProcessTimes(::GetCurrentProcess(), &Creation, &Exit, &Kernel, &User) == 0)
        {
            throw std::runtime_error("GetProcessTimes failed");
        }
        const auto ToTicks = [](const FILETIME& Value)
        {
            ULARGE_INTEGER Ticks;
            Ticks.LowPart = Value.dwLowDateTime;
            Ticks.HighPart = Value.dwHighDateTime;
            return Ticks.QuadPart;
        };
        return static_cast<double>(ToTicks(Kernel) + ToTicks(User)) / 10000000.0;
#else
        return static_cast<double>(std::clock()) / static_cast<double>(CLOCKS_PER_SEC);
#endif
    }

    [[nodiscard]] auto ConfigureProcessAffinity()
        -> std::uint64_t
    {
#ifdef _WIN32
        const char* Text = std::getenv("PRISM_XHTTP_STREAM_AFFINITY");
        if (Text == nullptr || *Text == '\0')
        {
            return 0;
        }
        char* End = nullptr;
        const auto Requested = std::strtoull(Text, &End, 0);
        if (End == Text || *End != '\0' || Requested == 0)
        {
            throw std::runtime_error("invalid PRISM_XHTTP_STREAM_AFFINITY");
        }
        if (::SetProcessAffinityMask(::GetCurrentProcess(), static_cast<DWORD_PTR>(Requested)) == 0)
        {
            throw std::runtime_error("SetProcessAffinityMask failed");
        }
        (void)::SetPriorityClass(::GetCurrentProcess(), HIGH_PRIORITY_CLASS);
        (void)::SetThreadPriority(::GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
        DWORD_PTR ProcessMask = 0;
        DWORD_PTR SystemMask = 0;
        if (::GetProcessAffinityMask(::GetCurrentProcess(), &ProcessMask, &SystemMask) == 0)
        {
            throw std::runtime_error("GetProcessAffinityMask failed");
        }
        return static_cast<std::uint64_t>(ProcessMask);
#else
        return 0;
#endif
    }

    [[nodiscard]] auto CurrentProcessId()
        -> std::uint32_t
    {
#ifdef _WIN32
        return static_cast<std::uint32_t>(::GetCurrentProcessId());
#else
        return 0;
#endif
    }

    [[nodiscard]] auto MakeTcpPair(Net::any_io_executor Executor)
        -> Net::awaitable<TcpPair>
    {
        Net::ip::tcp::acceptor Acceptor(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::ip::tcp::socket Client(Executor);
        co_await Client.async_connect(Acceptor.local_endpoint(), Net::use_awaitable);
        auto Server = co_await Acceptor.async_accept(Net::use_awaitable);
        Client.set_option(Net::ip::tcp::no_delay(true));
        Server.set_option(Net::ip::tcp::no_delay(true));
        co_return TcpPair{Prism::Transport::MakeReliable(std::move(Client)),
            Prism::Transport::MakeReliable(std::move(Server))};
    }

    auto FillPattern(std::span<std::byte> Buffer, const std::size_t Offset)
        -> void
    {
        for (std::size_t Index = 0; Index < Buffer.size(); ++Index)
        {
            Buffer[Index] = static_cast<std::byte>((Offset + Index) * 131U + 17U);
        }
    }

    auto RunBulkWriter(std::shared_ptr<BulkIoState> State)
        -> Net::awaitable<void>
    {
        while (State->Written < State->Source.size())
        {
            const auto Chunk = (std::min)(ThroughputBlock, State->Source.size() - State->Written);
            const auto Result =
                co_await State->Transport->WriteExact(State->Source.subspan(State->Written, Chunk));
            if (Result.Failure.Failed() || Result.Bytes != Chunk)
            {
                if (Result.Failure.Failed())
                {
                    State->WriterFailure = Result.Failure;
                }
                else
                {
                    State->WriterFailure = Prism::Fault::Failure{Prism::Fault::Code::IoError};
                }
                co_return;
            }
            State->Written += Result.Bytes;
            ++State->WriteCalls;
        }
    }

    auto RunBulkReader(std::shared_ptr<BulkIoState> State)
        -> Net::awaitable<void>
    {
        while (State->Read < State->Sink.size())
        {
            const auto Chunk = (std::min)(ThroughputBlock, State->Sink.size() - State->Read);
            const auto Started = std::chrono::steady_clock::now();
            const auto Result = co_await State->Transport->ReadExact(State->Sink.subspan(State->Read, Chunk));
            if (Result.Failure.Failed() || Result.Bytes != Chunk)
            {
                if (Result.Failure.Failed())
                {
                    State->ReaderFailure = Result.Failure;
                }
                else
                {
                    State->ReaderFailure = Prism::Fault::Failure{Prism::Fault::Code::IoError};
                }
                co_return;
            }
            State->Read += Result.Bytes;
            ++State->ReadCalls;
            State->ReadLatencies.push_back(
                std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - Started)
                    .count());
        }
    }

    /**
     * @brief 从对端提供的 ALPN 协议中选择 h2。
     * @param 1 当前 TLS 连接。
     * @param[out] Output 指向输入中的 h2 协议名。
     * @param[out] OutputLength h2 协议名的字节数。
     * @param Input 对端提供的协议列表。
     * @param InputLength 协议列表的字节数。
     * @param 6 注册回调时传入的数据，此处为空。
     * @return 找到 h2 时返回 SSL_TLSEXT_ERR_OK，否则返回 SSL_TLSEXT_ERR_NOACK。
     */
    auto SelectH2(::SSL*, const unsigned char** Output, unsigned char* OutputLength,
        const unsigned char* Input, const unsigned int InputLength, void*)
        -> int
    {
        static constexpr unsigned char H2[] = {2, 'h', '2'};
        for (unsigned int Offset = 0; Offset + H2[0] < InputLength; Offset += Input[Offset] + 1U)
        {
            if (Input[Offset] == H2[0] && std::memcmp(Input + Offset + 1U, H2 + 1U, H2[0]) == 0)
            {
                *Output = Input + Offset + 1U;
                *OutputLength = H2[0];
                return SSL_TLSEXT_ERR_OK;
            }
        }
        return SSL_TLSEXT_ERR_NOACK;
    }

    /**
     * @brief 优先返回底层错误，底层成功时报告本次校验错误。
     * @param Failure 底层读写结果中的错误。
     * @param Fallback 字节数或内容不符时使用的错误码。
     * @return 已有错误或由备用错误码构造的错误。
     */
    [[nodiscard]] auto FailureOr(const Prism::Fault::Failure& Failure, const Prism::Fault::Code Fallback)
        -> Prism::Fault::Failure
    {
        if (Failure.Failed())
        {
            return Failure;
        }
        return Prism::Fault::Failure{Fallback};
    }

    /**
     * @brief 接受 XHTTP 连接并回显预热与正式数据。
     * @param Endpoint 服务端持有的底层传输及 TLS 上下文。
     * @param[out] Result 回显次数、结果及失败阶段。
     * @param Done 服务端结束时通知等待方。
     * @return 等待接受失败或回显与关闭结束。
     */
    auto RunServer(TlsEndpoint Endpoint, std::shared_ptr<XhttpBulkResult> Result,
        std::shared_ptr<ServerDoneSignal> Done)
        -> Net::awaitable<void>
    {
        Xhttp::Config Config;
        auto Accepted = co_await Xhttp::Accept(
            Xhttp::AcceptRequest{std::move(Endpoint.Raw_), *Endpoint.Context_, Config});
        if (!Accepted)
        {
            Result->ServerStage = "accept";
            (void)Done->try_send(boost::system::error_code{});
            co_return;
        }
        auto Transport = std::move(Accepted->Transport);
        std::vector<std::byte> Buffer(ThroughputBlock);
        std::size_t Total = 0;
        while (Total < ThroughputBytes + WarmupBytes)
        {
            const auto Read = co_await Transport->ReadExact(Buffer);
            if (Read.Failure.Failed() || Read.Bytes != Buffer.size())
            {
                Result->ServerReadFailure = FailureOr(Read.Failure, Prism::Fault::Code::IoError);
                Result->ServerStage = "read";
                break;
            }
            ++Result->ServerReads;
            const auto Write =
                co_await Transport->WriteExact(std::span<const std::byte>(Buffer.data(), Read.Bytes));
            if (Write.Failure.Failed() || Write.Bytes != Read.Bytes)
            {
                Result->ServerWriteFailure = FailureOr(Write.Failure, Prism::Fault::Code::IoError);
                Result->ServerStage = "write";
                break;
            }
            ++Result->ServerWrites;
            Total += Read.Bytes;
        }
        Result->ServerCorrect = Total == ThroughputBytes + WarmupBytes;
        if (Result->ServerCorrect)
        {
            Result->ServerStage = "complete";
        }
        const auto Retirement = co_await CloseAndDrainXhttp(Transport);
        if (!Retirement)
        {
            Result->ServerCorrect = false;
            Result->ServerStage = std::string{"retire:"} +
                std::string(Prism::Fault::Describe(Retirement.error().Code)) + ":" +
                Retirement.error().Native.message();
        }
        (void)Done->try_send(boost::system::error_code{});
    }

    /**
     * @brief 预热后测量 XHTTP 批量回显。
     * @param Endpoint 客户端持有的底层传输及 TLS 上下文。
     * @param[out] Result 客户端计时、读写统计和错误。
     * @return 等待客户端结束，测量值和错误写入 Result。
     */
    auto RunClient(TlsEndpoint Endpoint, const std::shared_ptr<XhttpBulkResult>& Result)
        -> Net::awaitable<void>
    {
        Xhttp::Config Config;
        auto Connected = co_await Xhttp::Connect(Xhttp::ClientConnectRequest{std::move(Endpoint.Raw_),
            Endpoint.Context_.get(), Config, "example.com"});
        if (!Connected)
        {
            Result->ClientFailure = Connected.error();
            co_return;
        }
        auto Transport = std::move(*Connected);
        std::vector<std::byte> Source(WarmupBytes + ThroughputBytes);
        FillPattern(Source, 0);
        std::vector<std::byte> ReadBuffer(ThroughputBlock);
        std::size_t Warmed = 0;
        while (Warmed < WarmupBytes)
        {
            const auto Chunk = (std::min)(ThroughputBlock, WarmupBytes - Warmed);
            const auto WriteBytes = std::span<const std::byte>(Source).subspan(Warmed, Chunk);
            const auto ReadBytes = std::span(ReadBuffer).first(Chunk);
            const auto Write = co_await Transport->WriteExact(WriteBytes);
            if (Write.Failure.Failed() || Write.Bytes != Chunk)
            {
                Result->ClientFailure = FailureOr(Write.Failure, Prism::Fault::Code::IoError);
                (void)co_await CloseAndDrainXhttp(Transport);
                co_return;
            }
            const auto Read = co_await Transport->ReadExact(ReadBytes);
            if (Read.Failure.Failed() || Read.Bytes != Chunk ||
                !std::equal(WriteBytes.begin(), WriteBytes.end(), ReadBytes.begin()))
            {
                Result->ClientFailure = FailureOr(Read.Failure, Prism::Fault::Code::ProtocolError);
                (void)co_await CloseAndDrainXhttp(Transport);
                co_return;
            }
            Warmed += Chunk;
        }
        std::vector<std::byte> Received(ThroughputBytes);
        const auto Executor = co_await Net::this_coro::executor;
        auto State = std::make_shared<BulkIoState>();
        State->Transport = Transport;
        State->Source = std::span<const std::byte>(Source).subspan(WarmupBytes, ThroughputBytes);
        State->Sink = Received;
        State->ReadLatencies.reserve(ThroughputBytes / ThroughputBlock);
        // 墙钟覆盖 CPU 基线采样及双向读写，内容比对在计时结束后执行。
        const auto Started = std::chrono::steady_clock::now();
        const auto CpuStarted = ProcessCpuSeconds();
        auto Writer = Net::co_spawn(Executor, RunBulkWriter(State), Net::use_awaitable);
        auto Reader = Net::co_spawn(Executor, RunBulkReader(State), Net::use_awaitable);
        co_await (std::move(Writer) && std::move(Reader));
        const auto Finished = std::chrono::steady_clock::now();
        const auto CpuFinished = ProcessCpuSeconds();
        Result->CpuSeconds = (std::max)(0.0, CpuFinished - CpuStarted);
        Result->Report.Elapsed = std::chrono::duration<double>(Finished - Started);
        const auto Completed = (std::min)(State->Written, State->Read);
        Result->Report.Bytes = Completed;
        Result->Report.Samples = State->ReadLatencies.size();
        Result->ClientWrites = State->WriteCalls;
        Result->ClientReads = State->ReadCalls;
        Result->ClientWrittenBytes = State->Written;
        Result->ClientReadBytes = State->Read;
        Result->ClientWriterFailure = State->WriterFailure;
        Result->ClientReaderFailure = State->ReaderFailure;
        const auto Seconds = Result->Report.Elapsed.count();
        if (Seconds > 0.0)
        {
            Result->Report.MiBPerSecond = static_cast<double>(Completed) / (1024.0 * 1024.0) / Seconds;
        }
        if (!State->ReadLatencies.empty())
        {
            std::sort(State->ReadLatencies.begin(), State->ReadLatencies.end());
            Result->Report.LatencyAvg =
                std::accumulate(State->ReadLatencies.begin(), State->ReadLatencies.end(), 0.0) /
                static_cast<double>(State->ReadLatencies.size());
            Result->Report.LatencyMin = State->ReadLatencies.front();
            Result->Report.LatencyMax = State->ReadLatencies.back();
            Result->Report.LatencyP50 = State->ReadLatencies[(State->ReadLatencies.size() - 1U) * 50U / 100U];
            Result->Report.LatencyP95 = State->ReadLatencies[(State->ReadLatencies.size() - 1U) * 95U / 100U];
            Result->Report.LatencyP99 = State->ReadLatencies[(State->ReadLatencies.size() - 1U) * 99U / 100U];
        }
        const auto Gib = static_cast<double>(Completed) / (1024.0 * 1024.0 * 1024.0);
        if (Gib > 0.0)
        {
            Result->CpuSecondsPerGiB = Result->CpuSeconds / Gib;
        }
        if (State->WriterFailure.Failed())
        {
            Result->ClientFailure = State->WriterFailure;
        }
        else
        {
            Result->ClientFailure = State->ReaderFailure;
        }
        Result->Correct = Result->ClientFailure.Succeeded() && State->Written == ThroughputBytes &&
            State->Read == ThroughputBytes &&
            std::equal(State->Source.begin(), State->Source.end(), Received.begin());
        const auto Retirement = co_await CloseAndDrainXhttp(Transport);
        if (!Retirement)
        {
            Result->Correct = false;
            Result->ClientFailure = Retirement.error();
        }
    }

    /**
     * @brief 在同一执行器上运行回显两端。
     * @param[out] Result 两端写入的结果。
     * @param Client 客户端的底层传输和 TLS 上下文。
     * @param Server 服务端的底层传输和 TLS 上下文。
     * @return 等待客户端结束并收到服务端完成通知。
     */
    auto RunPair(const std::shared_ptr<XhttpBulkResult>& Result, TlsEndpoint Client, TlsEndpoint Server)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto Done = std::make_shared<ServerDoneSignal>(Executor, 1);
        Net::co_spawn(Executor, RunServer(std::move(Server), Result, Done),
            [Result](std::exception_ptr Exception)
            {
                if (Exception)
                {
                    Result->ServerCorrect = false;
                    Result->ServerStage = "exception";
                }
            });
        co_await RunClient(std::move(Client), Result);
        (void)co_await Done->async_receive(Net::use_awaitable);
    }

    /**
     * @brief 运行带超时的回显测试并清理两端传输。
     * @param[out] Result 本轮测量和失败结果。
     * @param Client 客户端的底层传输和 TLS 上下文。
     * @param Server 服务端的底层传输和 TLS 上下文。
     * @return 等待回显结束或超时，并完成两端清理。
     */
    auto RunScenario(const std::shared_ptr<XhttpBulkResult>& Result, TlsEndpoint Client, TlsEndpoint Server)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto Pair = Net::co_spawn(Executor, RunPair(Result, Client, Server), Net::use_awaitable);
        Net::steady_timer Deadline(Executor, std::chrono::seconds(30));
        auto Timeout = Deadline.async_wait(Net::use_awaitable);
        auto Completed = co_await (std::move(Pair) || std::move(Timeout));
        if (Completed.index() != 0)
        {
            Result->Correct = false;
            Result->ServerCorrect = false;
            Result->ClientFailure = {Prism::Fault::Code::Timeout};
        }
        const auto ClientClosed = co_await CloseAndDrainXhttp(std::move(Client.Raw_));
        const auto ServerClosed = co_await CloseAndDrainXhttp(std::move(Server.Raw_));
        if (!ClientClosed || !ServerClosed)
        {
            Result->Correct = false;
            Result->ServerCorrect = false;
        }
    }
} // namespace

TEST(XhttpStreamOnePerf, LoopbackBulkEcho)
{
    auto IoContext = std::make_shared<Net::io_context>();
    auto Result = std::make_shared<XhttpBulkResult>();
    Result->AffinityMask = ConfigureProcessAffinity();
    Result->ProcessId = CurrentProcessId();
    auto Pair = std::make_shared<TcpPair>();
    auto ServerContext = std::make_shared<SSL::context>(SSL::context::tlsv13);
    LoadSelfSigned(*ServerContext);
    SSL_CTX_set_alpn_select_cb(ServerContext->native_handle(), SelectH2, nullptr);
    auto ClientContext = std::make_shared<SSL::context>(SSL::context::tlsv13);
    ClientContext->set_verify_mode(SSL::verify_none);

    RunCoroutine(IoContext,
        [IoContext, Result, Pair, ServerContext, ClientContext]() -> Net::awaitable<void>
        {
            *Pair = co_await MakeTcpPair(IoContext->get_executor());
            Pair->Client = XhttpPerformance::TrackIfRequested(std::move(Pair->Client), Result->ClientRaw,
                "PRISM_XHTTP_TRACE_RAW");
            Pair->Server = XhttpPerformance::TrackIfRequested(std::move(Pair->Server), Result->ServerRaw,
                "PRISM_XHTTP_TRACE_RAW");
            co_await RunScenario(Result, {Pair->Client, ClientContext}, {Pair->Server, ServerContext});
        });

    std::cout << std::fixed << std::setprecision(6) << "XHTTP_STREAM_ONE_PERF"
              << " pid=" << Result->ProcessId << " affinity_mask=" << Result->AffinityMask
              << " warmup_bytes=" << WarmupBytes << " throughput_bytes=" << ThroughputBytes
              << " bytes=" << Result->Report.Bytes << " wall_s=" << Result->Report.Elapsed.count()
              << " throughput_mib_s=" << Result->Report.MiBPerSecond << " cpu_s=" << Result->CpuSeconds
              << " cpu_s_per_gib=" << Result->CpuSecondsPerGiB
              << " latency_avg_ms=" << Result->Report.LatencyAvg
              << " latency_p95_ms=" << Result->Report.LatencyP95
              << " latency_p99_ms=" << Result->Report.LatencyP99 << " client_writes=" << Result->ClientWrites
              << " client_reads=" << Result->ClientReads << " server_reads=" << Result->ServerReads
              << " server_writes=" << Result->ServerWrites
              << " raw_client_reads=" << Result->ClientRaw.ReadCalls.load(std::memory_order_relaxed)
              << " raw_server_reads=" << Result->ServerRaw.ReadCalls.load(std::memory_order_relaxed)
              << " raw_client_writes=" << Result->ClientRaw.WriteCalls.load(std::memory_order_relaxed)
              << " raw_server_writes=" << Result->ServerRaw.WriteCalls.load(std::memory_order_relaxed)
              << " raw_client_immediate_reads="
              << Result->ClientRaw.ImmediateReads.load(std::memory_order_relaxed)
              << " raw_server_immediate_reads="
              << Result->ServerRaw.ImmediateReads.load(std::memory_order_relaxed)
              << " raw_client_immediate_writes="
              << Result->ClientRaw.ImmediateWrites.load(std::memory_order_relaxed)
              << " raw_server_immediate_writes="
              << Result->ServerRaw.ImmediateWrites.load(std::memory_order_relaxed)
              << " raw_client_write_bytes=" << Result->ClientRaw.WriteBytes.load(std::memory_order_relaxed)
              << " raw_server_write_bytes=" << Result->ServerRaw.WriteBytes.load(std::memory_order_relaxed)
              << " client_correct=" << Result->Correct << " server_correct=" << Result->ServerCorrect
              << " server_stage=" << Result->ServerStage << '\n';

    EXPECT_TRUE(Result->ClientFailure.Succeeded());
    EXPECT_TRUE(Result->Correct);
    EXPECT_TRUE(Result->ServerCorrect);
    EXPECT_EQ(Result->Report.Bytes, ThroughputBytes);
    EXPECT_EQ(Result->ClientWrites, ThroughputBytes / ThroughputBlock);
    EXPECT_EQ(Result->ClientReads, ThroughputBytes / ThroughputBlock);
    EXPECT_EQ(Result->ServerReads, (ThroughputBytes + WarmupBytes) / ThroughputBlock);
    EXPECT_EQ(Result->ServerWrites, (ThroughputBytes + WarmupBytes) / ThroughputBlock);
    EXPECT_EQ(Result->Report.Samples, ThroughputBytes / ThroughputBlock);
    EXPECT_GT(Result->Report.MiBPerSecond, 0.0);
    EXPECT_GT(Result->CpuSecondsPerGiB, 0.0);
    EXPECT_TRUE(WriteResultFile(*Result));
}
