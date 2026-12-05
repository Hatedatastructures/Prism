/** @file SmuxMulti.cpp @brief 通过真实 TCP 诊断 Smux 混合流接收。 */

#include <Prism/Protocols/Mux/Smux/Smux.hpp>
#include <Prism/Transport/Reliable.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <climits>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <exception>
#include <limits>
#include <memory>
#include <numeric>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "SmuxDiag.hpp"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace
{
    namespace Net = boost::asio;
    namespace Smux = Prism::Mux::Smux;
    using Prism::Testing::MuxPerformance::CarrierFrameEvent;
    using Prism::Testing::MuxPerformance::CountingTransport;
    using Prism::Testing::MuxPerformance::FirstEventAt;
    using Prism::Testing::MuxPerformance::LastEventAt;
    using Prism::Testing::MuxPerformance::TailValues;
    using Prism::Testing::MuxPerformance::WireWriteEvent;
    using Tcp = Net::ip::tcp;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;
    using Clock = std::chrono::steady_clock;

    constexpr std::size_t LargeBlockBytes = 16U * 1024U;
    constexpr std::size_t ShortBlockBytes = 64U;

    /** @brief 指定 Smux 多流场景的载荷、分块和读写节奏。 */
    struct StreamSpec final
    {
        std::size_t TotalBytes;
        std::size_t BlockBytes;
        std::chrono::milliseconds WriterDelay;
        std::chrono::milliseconds ReaderPause;
        std::size_t ReadBytesPerPause;
        std::byte Payload;
        bool Large;
    };

    /** @brief 保存一次进程用户态和内核态 CPU 时间采样。 */
    struct CpuSample final
    {
        std::uint64_t User{0U};
        std::uint64_t Kernel{0U};
    };

    /** @brief 记录单个 Smux 流的读写时序、接收结果和帧数。 */
    struct StreamMetric final
    {
        std::vector<double> WriterDurationsMilliseconds;
        std::vector<double> ReaderGapsMilliseconds;
        std::vector<double> ReaderWaitDurationsMilliseconds;
        std::vector<Clock::time_point> ReaderCompletionTimes;
        std::size_t ReceivedBytes{0U};
        std::size_t LowerFrames{0U};
        bool PayloadValid{true};
        bool Eof{false};
        double CompletedMilliseconds{0.0};
    };

    [[nodiscard]] auto ReadProcessCpu()
        -> CpuSample
    {
#ifdef _WIN32
        FILETIME Creation{};
        FILETIME Exit{};
        FILETIME Kernel{};
        FILETIME User{};
        if (!GetProcessTimes(GetCurrentProcess(), &Creation, &Exit, &Kernel, &User))
            return {};
        const auto Convert = [](const FILETIME& Value) -> std::uint64_t
        {
            ULARGE_INTEGER Number{};
            Number.LowPart = Value.dwLowDateTime;
            Number.HighPart = Value.dwHighDateTime;
            return Number.QuadPart;
        };
        return {.User = Convert(User), .Kernel = Convert(Kernel)};
#else
        const auto Ticks = static_cast<std::uint64_t>(std::clock());
        return {.User = Ticks, .Kernel = 0U};
#endif
    }

    [[nodiscard]] auto CpuSeconds(const CpuSample Before, const CpuSample After)
        -> double
    {
#ifdef _WIN32
        return static_cast<double>(After.User - Before.User + After.Kernel - Before.Kernel) * 1e-7;
#else
        return static_cast<double>(After.User - Before.User) / static_cast<double>(CLOCKS_PER_SEC);
#endif
    }

    /** @brief 持有 Smux 多流场景的资源和指标；借用的事件循环须覆盖异步任务。 */
    struct PerfState final
    {
        PerfState(Net::io_context& Io, std::string CaseName, std::vector<StreamSpec> StreamSpecs)
            : Context(Io), Name(std::move(CaseName)), Specs(std::move(StreamSpecs)),
              Acceptor(Io, {Net::ip::address_v4::loopback(), 0}), Peer(Io),
              ReaderGo(Io.get_executor(), Specs.size()), WriterDone(Io.get_executor(), Specs.size()),
              ReaderDone(Io.get_executor(), Specs.size())
        {
        }

        auto Fail(std::string Message)
            -> void
        {
            bool Expected = false;
            if (Failure.compare_exchange_strong(Expected, true, std::memory_order_acq_rel))
                FirstFailure = std::move(Message);
        }

        auto Stop()
            -> void
        {
            if (Client && !Client->Close())
                Fail("Smux client close request failed");
            if (Server && !Server->Close())
                Fail("Smux server close request failed");
            if (ClientCarrier)
                (void)ClientCarrier->Close();
            if (ServerCarrier)
                (void)ServerCarrier->Close();
            boost::system::error_code Error;
            Peer.close(Error);
            Acceptor.close(Error);
        }

        Net::io_context& Context;
        std::string Name;
        std::vector<StreamSpec> Specs;
        Tcp::acceptor Acceptor;
        Tcp::socket Peer;
        std::optional<Tcp::socket> Accepted;
        Signal ReaderGo;
        Signal WriterDone;
        Signal ReaderDone;
        Prism::SharedIoCarrier ClientCarrier;
        Prism::SharedIoCarrier ServerCarrier;
        std::shared_ptr<CountingTransport> ClientCounter;
        std::shared_ptr<CountingTransport> Counter;
        std::shared_ptr<Smux::Client<>> Client;
        std::shared_ptr<Smux::Server<>> Server;
        std::vector<Prism::SharedIoCarrier> ClientStreams;
        std::vector<Prism::SharedIoCarrier> ServerStreams;
        std::vector<StreamMetric> Metrics;
        std::atomic<bool> Failure{false};
        std::string FirstFailure;
        Clock::time_point Started{};
        double WallSeconds{0.0};
        CpuSample CpuBefore{};
        CpuSample CpuAfter{};
        bool TimedOut{false};
    };

    [[nodiscard]] auto Quantile(std::vector<double> Values, const double Percentile)
        -> double
    {
        if (Values.empty())
            return 0.0;
        std::sort(Values.begin(), Values.end());
        const auto Index = static_cast<std::size_t>(Percentile * static_cast<double>(Values.size() - 1U));
        return Values[Index];
    }

    /**
     * @brief 查询样本最大值。
     * @param Values 待检查的样本。
     * @return 最大值；样本为空时返回零。
     */
    [[nodiscard]] auto Maximum(const std::vector<double>& Values)
        -> double
    {
        if (Values.empty())
        {
            return 0.0;
        }
        return *std::max_element(Values.begin(), Values.end());
    }

    /**
     * @brief 查询首个样本。
     * @param Values 待检查的样本。
     * @return 首个样本；样本为空时返回零。
     */
    [[nodiscard]] auto FirstOrZero(const std::vector<double>& Values)
        -> double
    {
        if (Values.empty())
        {
            return 0.0;
        }
        return Values.front();
    }

    /**
     * @brief 计算时间点相对于起点的毫秒差。
     * @param At 可选的目标时间点。
     * @param Origin 测量起点。
     * @return 有目标时返回毫秒差，否则返回零。
     */
    [[nodiscard]] auto RelativeMilliseconds(const std::optional<Clock::time_point> At,
        const Clock::time_point Origin)
        -> double
    {
        if (At)
        {
            return std::chrono::duration<double, std::milli>(*At - Origin).count();
        }
        return 0.0;
    }

    [[nodiscard]] auto AllBytesAre(const std::span<const std::byte> Value, const std::byte Expected) noexcept
        -> bool
    {
        return std::all_of(Value.begin(), Value.end(),
            [Expected](const std::byte Byte) { return Byte == Expected; });
    }

    auto ConnectCarrier(const std::shared_ptr<PerfState>& State)
        -> Net::awaitable<bool>
    {
        Signal AcceptedSignal(State->Context.get_executor(), 1);
        boost::system::error_code AcceptError;
        State->Acceptor.async_accept(
            [State, &AcceptedSignal, &AcceptError](boost::system::error_code Error, Tcp::socket Socket)
            {
                AcceptError = Error;
                if (!Error)
                    State->Accepted.emplace(std::move(Socket));
                (void)AcceptedSignal.try_send(boost::system::error_code{});
            });
        boost::system::error_code ConnectError;
        co_await State->Peer.async_connect(State->Acceptor.local_endpoint(),
            Net::redirect_error(Net::use_awaitable, ConnectError));
        co_await AcceptedSignal.async_receive(Net::use_awaitable);
        if (ConnectError || AcceptError || !State->Accepted)
        {
            State->Fail("real TCP loopback Smux carrier setup failed");
            co_return false;
        }
        State->ClientCounter =
            std::make_shared<CountingTransport>(Prism::Transport::MakeReliable(std::move(State->Peer)), true);
        State->ClientCarrier = State->ClientCounter;
        State->Counter =
            std::make_shared<CountingTransport>(Prism::Transport::MakeReliable(std::move(*State->Accepted)));
        State->ServerCarrier = State->Counter;
        co_return true;
    }

    auto OpenStreams(const std::shared_ptr<PerfState>& State)
        -> Net::awaitable<bool>
    {
        State->Client = std::make_shared<Smux::Client<>>();
        State->Server = std::make_shared<Smux::Server<>>();
        Prism::Mux::SessOpts ClientOptions;
        ClientOptions.MaxStreamRxBytes = 64U * 1024U * 1024U;
        ClientOptions.MaxSessionRxBytes = 128U * 1024U * 1024U;
        Prism::Mux::SessOpts ServerOptions;
        ServerOptions.MaxStreamRxBytes = 64U * 1024U * 1024U;
        ServerOptions.MaxSessionRxBytes = 128U * 1024U * 1024U;
        if (!State->Client->Connect(State->ClientCarrier, ClientOptions) ||
            !State->Server->Accept(State->ServerCarrier, ServerOptions))
        {
            State->Fail("Smux client or server session construction failed");
            co_return false;
        }
        for (std::size_t Index = 0U; Index < State->Specs.size(); ++Index)
        {
            auto ClientStream = co_await State->Client->OpenStream();
            if (!ClientStream)
            {
                State->Fail("client failed to open the expected Smux stream");
                co_return false;
            }
            State->ClientStreams.push_back(std::move(ClientStream));
        }
        for (std::size_t Index = 0U; Index < State->Specs.size(); ++Index)
        {
            auto ServerStream = co_await State->Server->AcceptStream();
            if (!ServerStream)
            {
                State->Fail("server failed to accept the expected Smux stream");
                co_return false;
            }
            State->ServerStreams.push_back(std::move(ServerStream));
        }
        State->Metrics.resize(State->Specs.size());
        co_return true;
    }

    auto RunWriter(Net::io_context& Context, const std::shared_ptr<PerfState>& State, const std::size_t Index)
        -> Net::awaitable<void>
    {
        const auto& Spec = State->Specs[Index];
        auto& Metric = State->Metrics[Index];
        try
        {
            if (Spec.WriterDelay.count() > 0)
            {
                Net::steady_timer Delay(Context, Spec.WriterDelay);
                co_await Delay.async_wait(Net::use_awaitable);
            }
            std::vector<std::byte> Block(Spec.BlockBytes, Spec.Payload);
            std::size_t Sent = 0U;
            while (Sent < Spec.TotalBytes)
            {
                const auto Count = (std::min)(Block.size(), Spec.TotalBytes - Sent);
                const auto Begin = Clock::now();
                const auto Written = co_await State->ServerStreams[Index]->WriteExact(
                    std::span<const std::byte>(Block).first(Count));
                const auto End = Clock::now();
                Metric.WriterDurationsMilliseconds.push_back(
                    std::chrono::duration<double, std::milli>(End - Begin).count());
                ++Metric.LowerFrames;
                if (Written.Failure.Failed() || Written.Bytes != Count)
                {
                    State->Fail("Smux stream write failed");
                    break;
                }
                Sent += Count;
            }
            const auto Shutdown = co_await State->ServerStreams[Index]->WriteShutdown();
            if (!Shutdown)
                State->Fail("Smux stream half-close failed");
        }
        catch (...)
        {
            State->Fail("Smux stream writer threw an exception");
        }
        (void)State->ServerStreams[Index]->Close();
        (void)State->WriterDone.try_send(boost::system::error_code{});
    }

    auto MaybePauseReader(Net::io_context& Context, const StreamSpec& Spec, const std::size_t Received)
        -> Net::awaitable<void>
    {
        if (Spec.ReaderPause.count() == 0 || Spec.ReadBytesPerPause == 0U ||
            Received % Spec.ReadBytesPerPause != 0U)
            co_return;
        Net::steady_timer Pause(Context, Spec.ReaderPause);
        co_await Pause.async_wait(Net::use_awaitable);
    }

    auto RunReader(Net::io_context& Context, const std::shared_ptr<PerfState>& State, const std::size_t Index)
        -> Net::awaitable<void>
    {
        const auto& Spec = State->Specs[Index];
        auto& Metric = State->Metrics[Index];
        try
        {
            co_await State->ReaderGo.async_receive(Net::use_awaitable);
            const auto Begin = Clock::now();
            auto Last = Begin;
            std::vector<std::byte> Buffer(Spec.BlockBytes);
            std::size_t Received = 0U;
            while (Received < Spec.TotalBytes)
            {
                const auto ReadStarted = Clock::now();
                const auto Read = co_await State->ClientStreams[Index]->ReadSome(Buffer);
                const auto Now = Clock::now();
                if (Read.Failure.Failed() || Read.Bytes == 0U || Read.Bytes > Spec.TotalBytes - Received)
                {
                    Metric.PayloadValid = false;
                    State->Fail("Smux stream read ended before the exact payload");
                    break;
                }
                Metric.ReaderGapsMilliseconds.push_back(
                    std::chrono::duration<double, std::milli>(Now - Last).count());
                Metric.ReaderWaitDurationsMilliseconds.push_back(
                    std::chrono::duration<double, std::milli>(Now - ReadStarted).count());
                Metric.ReaderCompletionTimes.push_back(Now);
                Last = Now;
                Metric.PayloadValid = Metric.PayloadValid &&
                    AllBytesAre(std::span<const std::byte>(Buffer).first(Read.Bytes), Spec.Payload);
                Received += Read.Bytes;
                Metric.ReceivedBytes = Received;
                co_await MaybePauseReader(Context, Spec, Received);
            }
            std::array<std::byte, 1> Tail{};
            const auto TailRead = co_await State->ClientStreams[Index]->ReadSome(Tail);
            Metric.Eof = TailRead.Bytes == 0U && TailRead.Failure.Code == Prism::Fault::Code::Eof;
            if (!Metric.Eof)
                State->Fail("Smux stream did not deliver the expected EOF");
            Metric.CompletedMilliseconds =
                std::chrono::duration<double, std::milli>(Clock::now() - Begin).count();
        }
        catch (...)
        {
            State->Fail("Smux stream reader threw an exception");
        }
        (void)State->ClientStreams[Index]->Close();
        (void)State->ReaderDone.try_send(boost::system::error_code{});
    }

    auto RunScenario(const std::shared_ptr<PerfState>& State)
        -> Net::awaitable<void>
    {
        try
        {
            const auto Connected = co_await ConnectCarrier(State);
            if (!Connected)
                co_return;
            const auto Opened = co_await OpenStreams(State);
            if (!Opened)
                co_return;
            for (std::size_t Index = 0U; Index < State->Specs.size(); ++Index)
            {
                Net::co_spawn(State->Context.get_executor(), RunReader(State->Context, State, Index),
                    [State](std::exception_ptr Error)
                    {
                        if (Error)
                            State->Fail("Smux reader completion reported an exception");
                    });
            }
            State->CpuBefore = ReadProcessCpu();
            // 墙钟从放行读端前开始，覆盖读写完成通知及结束 CPU 采样。
            State->Started = Clock::now();
            for (std::size_t Index = 0U; Index < State->Specs.size(); ++Index)
                (void)State->ReaderGo.try_send(boost::system::error_code{});
            for (std::size_t Index = 0U; Index < State->Specs.size(); ++Index)
            {
                Net::co_spawn(State->Context.get_executor(), RunWriter(State->Context, State, Index),
                    [State](std::exception_ptr Error)
                    {
                        if (Error)
                            State->Fail("Smux writer completion reported an exception");
                    });
            }
            for (std::size_t Index = 0U; Index < State->Specs.size(); ++Index)
                co_await State->WriterDone.async_receive(Net::use_awaitable);
            for (std::size_t Index = 0U; Index < State->Specs.size(); ++Index)
                co_await State->ReaderDone.async_receive(Net::use_awaitable);
            State->CpuAfter = ReadProcessCpu();
            State->WallSeconds = std::chrono::duration<double>(Clock::now() - State->Started).count();
        }
        catch (...)
        {
            State->Fail("Smux fairness scenario threw an exception");
        }
        State->Stop();
        if (State->Client->Session())
        {
            const auto Closed = co_await State->Client->Session()->Close();
            if (!Closed)
                State->Fail("client Smux session did not retire");
        }
        if (State->Server->Session())
        {
            const auto Closed = co_await State->Server->Session()->Close();
            if (!Closed)
                State->Fail("server Smux session did not retire");
        }
        if (State->ClientCarrier)
        {
            const auto Activity = State->ClientCarrier->Activity();
            if (Activity)
            {
                Activity->Seal();
                if (!co_await Activity->Drain())
                    State->Fail("client Smux carrier activity did not drain");
            }
        }
        if (State->ServerCarrier)
        {
            const auto Activity = State->ServerCarrier->Activity();
            if (Activity)
            {
                Activity->Seal();
                if (!co_await Activity->Drain())
                    State->Fail("server Smux carrier activity did not drain");
            }
        }
    }

    [[nodiscard]] auto MakeSpecs(const std::size_t Streams)
        -> std::vector<StreamSpec>
    {
        if (Streams == 1U)
        {
            return {{.TotalBytes = 64U * 1024U * 1024U,
                .BlockBytes = LargeBlockBytes,
                .WriterDelay = {},
                .ReaderPause = {},
                .ReadBytesPerPause = 0U,
                .Payload = std::byte{0x51},
                .Large = true}};
        }
        std::vector<StreamSpec> Specs;
        Specs.push_back({.TotalBytes = 64U * 1024U * 1024U,
            .BlockBytes = LargeBlockBytes,
            .WriterDelay = {},
            .ReaderPause = {},
            .ReadBytesPerPause = 0U,
            .Payload = std::byte{0x51},
            .Large = true});
        for (std::size_t Index = 1U; Index < Streams; ++Index)
        {
            Specs.push_back({.TotalBytes = 4096U * ShortBlockBytes,
                .BlockBytes = ShortBlockBytes,
                .WriterDelay = std::chrono::milliseconds(10),
                .ReaderPause = {},
                .ReadBytesPerPause = 0U,
                .Payload = static_cast<std::byte>(0x60U + Index),
                .Large = false});
        }
        return Specs;
    }

    /**
     * @brief 计算本轮传输吞吐量。
     * @param State 同步借用的测量状态。
     * @param TotalBytes 同步借用的传输字节数。
     * @return 墙钟时长为正时返回 MiB/s，否则返回零。
     */
    [[nodiscard]] auto ReportThroughput(const std::shared_ptr<PerfState>& State,
        const std::size_t& TotalBytes)
        -> double
    {
        if (State->WallSeconds > 0.0)
        {
            return static_cast<double>(TotalBytes) / (1024.0 * 1024.0) / State->WallSeconds;
        }
        return 0.0;
    }

    /**
     * @brief 计算每 GiB 传输对应的 CPU 秒数。
     * @param TotalBytes 同步借用的传输字节数。
     * @param Cpu 同步借用的 CPU 秒数。
     * @return 字节数为零时返回零，否则返回每 GiB 的 CPU 秒数。
     */
    [[nodiscard]] auto ReportCpuPerGiB(const std::size_t& TotalBytes, const double& Cpu)
        -> double
    {
        if (TotalBytes == 0U)
        {
            return 0.0;
        }
        return Cpu / (static_cast<double>(TotalBytes) / (1024.0 * 1024.0 * 1024.0));
    }

    /**
     * @brief 输出诊断；事件按索引配对，分片或合并时不保证一一对应。
     * @param State 包含本轮测量和事件的状态。
     */
    auto PrintResult(const std::shared_ptr<PerfState>& State)
        -> void
    {
        const auto TotalBytes = std::accumulate(State->Specs.begin(), State->Specs.end(), std::size_t{0U},
            [](const std::size_t Sum, const StreamSpec& Spec) { return Sum + Spec.TotalBytes; });
        const auto Cpu = CpuSeconds(State->CpuBefore, State->CpuAfter);
        const auto Throughput = ReportThroughput(State, TotalBytes);
        const auto CpuPerGiB = ReportCpuPerGiB(TotalBytes, Cpu);
        std::vector<double> ClientReadWaits;
        for (const auto& Event : State->ClientCounter->ReadEvents())
        {
            ClientReadWaits.push_back(
                std::chrono::duration<double, std::milli>(Event.CompletedAt - Event.RequestedAt).count());
        }
        std::printf("t392-smux-receive case=%s streams=%zu total_bytes=%zu wall_seconds=%.6f "
                    "mib_per_second=%.3f cpu_seconds=%.6f cpu_seconds_per_gib=%.6f "
                    "server_write_requests=%zu server_write_bytes=%zu client_read_requests=%zu "
                    "client_read_completions=%zu client_read_bytes=%zu client_read_p95_ms=%.6f "
                    "client_read_max_ms=%.6f carrier_frame_parse_valid=%u\n",
            State->Name.c_str(), State->Specs.size(), TotalBytes, State->WallSeconds, Throughput, Cpu,
            CpuPerGiB, State->Counter->WriteRequests(), State->Counter->WriteBytes(),
            State->ClientCounter->ReadRequests(), State->ClientCounter->ReadEvents().size(),
            State->ClientCounter->ReadBytes(), Quantile(ClientReadWaits, 0.95), Maximum(ClientReadWaits),
            static_cast<unsigned int>(State->ClientCounter->FrameParseValid()));
        for (std::size_t Index = 0U; Index < State->Specs.size(); ++Index)
        {
            const auto& Spec = State->Specs[Index];
            const auto& Metric = State->Metrics[Index];
            std::vector<double> WireGapsMilliseconds;
            std::vector<const WireWriteEvent*> ServerPushes;
            std::optional<Clock::time_point> PreviousPush;
            const auto ExpectedStreamId = static_cast<std::uint32_t>(Index * 2U + 1U);
            for (const auto& Event : State->Counter->WriteEvents())
            {
                if (Event.Command != static_cast<std::uint8_t>(Smux::Command::Push) ||
                    Event.StreamId != ExpectedStreamId)
                    continue;
                if (PreviousPush)
                {
                    WireGapsMilliseconds.push_back(
                        std::chrono::duration<double, std::milli>(Event.At - *PreviousPush).count());
                }
                ServerPushes.push_back(&Event);
                PreviousPush = Event.At;
            }
            std::vector<const CarrierFrameEvent*> CarrierPushes;
            std::vector<double> CarrierGapsMilliseconds;
            std::optional<Clock::time_point> PreviousCarrierPush;
            for (const auto& Event : State->ClientCounter->FrameEvents())
            {
                if (Event.Command != static_cast<std::uint8_t>(Smux::Command::Push) ||
                    Event.StreamId != ExpectedStreamId)
                    continue;
                if (PreviousCarrierPush)
                {
                    CarrierGapsMilliseconds.push_back(
                        std::chrono::duration<double, std::milli>(Event.At - *PreviousCarrierPush).count());
                }
                CarrierPushes.push_back(&Event);
                PreviousCarrierPush = Event.At;
            }
            std::vector<double> ServerToCarrierMilliseconds;
            std::vector<double> CarrierToReaderMilliseconds;
            const auto Matched =
                (std::min)({ServerPushes.size(), CarrierPushes.size(), Metric.ReaderCompletionTimes.size()});
            for (std::size_t Pair = 0U; Pair < Matched; ++Pair)
            {
                ServerToCarrierMilliseconds.push_back(std::chrono::duration<double, std::milli>(
                    CarrierPushes[Pair]->At - ServerPushes[Pair]->At)
                        .count());
                CarrierToReaderMilliseconds.push_back(std::chrono::duration<double, std::milli>(
                    Metric.ReaderCompletionTimes[Pair] - CarrierPushes[Pair]->At)
                        .count());
            }
            const auto CarrierFirstMilliseconds =
                RelativeMilliseconds(FirstEventAt(CarrierPushes), State->Started);
            const auto CarrierLastMilliseconds =
                RelativeMilliseconds(LastEventAt(CarrierPushes), State->Started);
            const auto ReaderWaitTail = TailValues(Metric.ReaderWaitDurationsMilliseconds);
            const auto ReadWaitFirst = FirstOrZero(Metric.ReaderWaitDurationsMilliseconds);
            std::printf("t392-smux-receive case=%s stream=%zu large=%u bytes=%zu received=%zu "
                        "writer_frames=%zu write_p50_ms=%.6f write_p95_ms=%.6f write_max_ms=%.6f "
                        "wire_push_start_gap_p50_ms=%.6f wire_push_start_gap_p95_ms=%.6f "
                        "wire_push_start_gap_max_ms=%.6f "
                        "carrier_push_gap_p50_ms=%.6f carrier_push_gap_p95_ms=%.6f "
                        "carrier_push_gap_max_ms=%.6f carrier_first_ms=%.6f carrier_last_ms=%.6f "
                        "server_to_carrier_p95_ms=%.6f server_to_carrier_max_ms=%.6f "
                        "carrier_to_reader_p95_ms=%.6f carrier_to_reader_max_ms=%.6f "
                        "read_wait_p50_ms=%.6f read_wait_p95_ms=%.6f read_wait_max_ms=%.6f "
                        "read_wait_first_ms=%.6f read_wait_tail_p95_ms=%.6f "
                        "read_wait_tail_max_ms=%.6f "
                        "read_gap_p50_ms=%.6f read_gap_p95_ms=%.6f read_gap_max_ms=%.6f "
                        "completed_ms=%.6f payload_valid=%u eof=%u writer_delay_ms=%lld "
                        "reader_pause_ms=%lld reader_pause_bytes=%zu\n",
                State->Name.c_str(), Index + 1U, static_cast<unsigned int>(Spec.Large), Spec.TotalBytes,
                Metric.ReceivedBytes, Metric.LowerFrames, Quantile(Metric.WriterDurationsMilliseconds, 0.50),
                Quantile(Metric.WriterDurationsMilliseconds, 0.95),
                Maximum(Metric.WriterDurationsMilliseconds), Quantile(WireGapsMilliseconds, 0.50),
                Quantile(WireGapsMilliseconds, 0.95), Maximum(WireGapsMilliseconds),
                Quantile(CarrierGapsMilliseconds, 0.50), Quantile(CarrierGapsMilliseconds, 0.95),
                Maximum(CarrierGapsMilliseconds), CarrierFirstMilliseconds, CarrierLastMilliseconds,
                Quantile(ServerToCarrierMilliseconds, 0.95), Maximum(ServerToCarrierMilliseconds),
                Quantile(CarrierToReaderMilliseconds, 0.95), Maximum(CarrierToReaderMilliseconds),
                Quantile(Metric.ReaderWaitDurationsMilliseconds, 0.50),
                Quantile(Metric.ReaderWaitDurationsMilliseconds, 0.95),
                Maximum(Metric.ReaderWaitDurationsMilliseconds), ReadWaitFirst,
                Quantile(ReaderWaitTail, 0.95), Maximum(ReaderWaitTail),
                Quantile(Metric.ReaderGapsMilliseconds, 0.50), Quantile(Metric.ReaderGapsMilliseconds, 0.95),
                Maximum(Metric.ReaderGapsMilliseconds), Metric.CompletedMilliseconds,
                static_cast<unsigned int>(Metric.PayloadValid), static_cast<unsigned int>(Metric.Eof),
                static_cast<long long>(Spec.WriterDelay.count()),
                static_cast<long long>(Spec.ReaderPause.count()), Spec.ReadBytesPerPause);
        }
        std::fflush(stdout);
    }

    auto RunCase(const std::string& Name, std::vector<StreamSpec> Specs)
        -> void
    {
        Net::io_context Context;
        auto State = std::make_shared<PerfState>(Context, Name, std::move(Specs));
        Net::steady_timer Watchdog(Context, std::chrono::seconds(60));
        Watchdog.async_wait(
            [State](const boost::system::error_code& Error)
            {
                if (!Error)
                {
                    State->TimedOut = true;
                    State->Fail("Smux fairness benchmark watchdog expired");
                    State->Stop();
                }
            });
        Net::co_spawn(Context, RunScenario(State),
            [State, &Watchdog](std::exception_ptr Error)
            {
                if (Error)
                    State->Fail("Smux fairness top-level coroutine threw");
                (void)Watchdog.cancel();
            });
        Context.run();
        EXPECT_FALSE(State->TimedOut);
        EXPECT_FALSE(State->Failure.load()) << State->FirstFailure;
        for (const auto& Metric : State->Metrics)
        {
            EXPECT_TRUE(Metric.PayloadValid);
            EXPECT_TRUE(Metric.Eof);
        }
        EXPECT_EQ(State->Counter->WriteBytes() >=
                std::accumulate(State->Specs.begin(), State->Specs.end(), std::size_t{0U},
                    [](const std::size_t Sum, const StreamSpec& Spec) { return Sum + Spec.TotalBytes; }),
            true);
        PrintResult(State);
    }

    TEST(SmuxMultiStreamPerf, OneLarge)
    {
        RunCase("one-large", MakeSpecs(1U));
    }

    TEST(SmuxMultiStreamPerf, TwoMixedControl)
    {
        auto Specs = MakeSpecs(2U);
        Specs[0].ReaderPause = {};
        Specs[0].ReadBytesPerPause = 0U;
        for (auto& Spec : Specs)
            Spec.WriterDelay = {};
        RunCase("two-mixed-control", std::move(Specs));
    }

    TEST(SmuxMultiStreamPerf, TwoMixedWriterDelayOnly)
    {
        auto Specs = MakeSpecs(2U);
        Specs[0].ReaderPause = {};
        Specs[0].ReadBytesPerPause = 0U;
        RunCase("two-mixed-writer-delay-only", std::move(Specs));
    }

    TEST(SmuxMultiStreamPerf, TwoMixedReaderSlowOnly)
    {
        auto Specs = MakeSpecs(2U);
        Specs[0].ReaderPause = std::chrono::milliseconds(10);
        Specs[0].ReadBytesPerPause = 1024U * 1024U;
        for (auto& Spec : Specs)
            Spec.WriterDelay = {};
        RunCase("two-mixed-reader-slow-only", std::move(Specs));
    }

    TEST(SmuxMultiStreamPerf, TwoMixedSlow)
    {
        auto Specs = MakeSpecs(2U);
        Specs[0].ReaderPause = std::chrono::milliseconds(10);
        Specs[0].ReadBytesPerPause = 1024U * 1024U;
        RunCase("two-mixed-slow", std::move(Specs));
    }

    TEST(SmuxMultiStreamPerf, FourMixedSlow)
    {
        auto Specs = MakeSpecs(4U);
        Specs[0].ReaderPause = std::chrono::milliseconds(10);
        Specs[0].ReadBytesPerPause = 1024U * 1024U;
        RunCase("four-mixed-slow", std::move(Specs));
    }
} // namespace
