/**
 * @file YamuxMulti.cpp
 * @brief 通过真实 TCP 诊断 Yamux 窗口等待。
 */

#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Multiplex/Yamux/Yamux.hpp>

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
#include <exception>
#include <limits>
#include <memory>
#include <numeric>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "../../Proxy/Baseline/PerfReport.hpp"
#include "../Multi/CpuTime.hpp"
#include "YamuxAux.hpp"
#include "YamuxDiag.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Yamux = Prism::Mux::Yamux;
    namespace PerfReport = Prism::Testing::PerfReport;
    using PerfReport::FirstOrZero;
    using PerfReport::MaximumOrZero;
    using PerfReport::RelativeMilliseconds;
    using Prism::Testing::MuxPerformance::AllBytesAre;
    using Prism::Testing::MuxPerformance::Quantile;
    using Prism::Testing::MuxPerformance::YamuxCountingTransport;
    using Prism::Testing::MuxPerformance::YamuxFrameEvent;
    using Prism::Testing::MuxPerformance::YamuxWriteEvent;
    using Tcp = Net::ip::tcp;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;
    using Clock = std::chrono::steady_clock;

    constexpr std::size_t LargeBlockBytes = 16U * 1024U;
    constexpr std::size_t ShortBlockBytes = 64U;

    /** @brief 指定 Yamux 多流场景的载荷、分块和读写节奏。 */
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

    /** @brief 记录单个 Yamux 流的读写时序、接收结果和帧数。 */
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

    /** @brief 持有 Yamux 多流场景的资源和指标；借用的事件循环须覆盖异步任务。 */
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
                Fail("Yamux client close request failed");
            if (Server && !Server->Close())
                Fail("Yamux server close request failed");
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
        Prism::SharedIoTransport ClientCarrier;
        Prism::SharedIoTransport ServerCarrier;
        std::shared_ptr<YamuxCountingTransport> ClientCounter;
        std::shared_ptr<YamuxCountingTransport> Counter;
        std::shared_ptr<Yamux::Client<>> Client;
        std::shared_ptr<Yamux::Server<>> Server;
        std::vector<Prism::SharedIoTransport> ClientStreams;
        std::vector<Prism::SharedIoTransport> ServerStreams;
        std::vector<StreamMetric> Metrics;
        std::atomic<bool> Failure{false};
        std::string FirstFailure;
        Clock::time_point Started{};
        double WallSeconds{0.0};
        CpuSample CpuBefore{};
        CpuSample CpuAfter{};
        bool TimedOut{false};
    };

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
            State->Fail("real TCP loopback Yamux carrier setup failed");
            co_return false;
        }
        State->ClientCounter = std::make_shared<YamuxCountingTransport>(
            Prism::Transport::MakeReliable(std::move(State->Peer)), true);
        State->ClientCarrier = State->ClientCounter;
        State->Counter = std::make_shared<YamuxCountingTransport>(
            Prism::Transport::MakeReliable(std::move(*State->Accepted)), true);
        State->ServerCarrier = State->Counter;
        co_return true;
    }

    auto OpenStreams(const std::shared_ptr<PerfState>& State)
        -> Net::awaitable<bool>
    {
        State->Client = std::make_shared<Yamux::Client<>>();
        State->Server = std::make_shared<Yamux::Server<>>();
        Prism::Mux::SessionOptions ClientOptions;
        ClientOptions.MaxStreamRxBytes = 64U * 1024U * 1024U;
        ClientOptions.MaxSessionRxBytes = 128U * 1024U * 1024U;
        Prism::Mux::SessionOptions ServerOptions;
        ServerOptions.MaxStreamRxBytes = 64U * 1024U * 1024U;
        ServerOptions.MaxSessionRxBytes = 128U * 1024U * 1024U;
        if (!State->Client->Connect(State->ClientCarrier, ClientOptions) ||
            !State->Server->Accept(State->ServerCarrier, ServerOptions))
        {
            State->Fail("Yamux client or server session construction failed");
            co_return false;
        }
        for (std::size_t Index = 0U; Index < State->Specs.size(); ++Index)
        {
            auto ClientStream = co_await State->Client->OpenStream();
            if (!ClientStream)
            {
                State->Fail("client failed to open the expected Yamux stream");
                co_return false;
            }
            State->ClientStreams.push_back(std::move(ClientStream));
        }
        for (std::size_t Index = 0U; Index < State->Specs.size(); ++Index)
        {
            auto ServerStream = co_await State->Server->AcceptStream();
            if (!ServerStream)
            {
                State->Fail("server failed to accept the expected Yamux stream");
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
                    State->Fail("Yamux stream write failed");
                    break;
                }
                Sent += Count;
            }
            const auto Shutdown = co_await State->ServerStreams[Index]->WriteShutdown();
            if (!Shutdown)
                State->Fail("Yamux stream half-close failed");
        }
        catch (...)
        {
            State->Fail("Yamux stream writer threw an exception");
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
                    State->Fail("Yamux stream read ended before the exact payload");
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
                State->Fail("Yamux stream did not deliver the expected EOF");
            Metric.CompletedMilliseconds =
                std::chrono::duration<double, std::milli>(Clock::now() - Begin).count();
        }
        catch (...)
        {
            State->Fail("Yamux stream reader threw an exception");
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
                            State->Fail("Yamux reader completion reported an exception");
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
                            State->Fail("Yamux writer completion reported an exception");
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
            State->Fail("Yamux credit scenario threw an exception");
        }
        State->Stop();
        if (State->Client->Session())
        {
            const auto Closed = co_await State->Client->Session()->Close();
            const auto Retired = State->Client->Session()->IsRetired();
            if (!Closed)
            {
                const auto Failure = Closed.error();
                std::fprintf(stderr, "Client close: code=%d native=%s:%d retired=%d\n",
                    static_cast<int>(Failure.Code), Failure.Native.category().name(), Failure.Native.value(),
                    static_cast<int>(Retired));
                State->Fail("client Yamux session close failed");
            }
            if (!Retired)
            {
                State->Fail("client Yamux session did not retire");
            }
        }
        if (State->Server->Session())
        {
            const auto Closed = co_await State->Server->Session()->Close();
            const auto Retired = State->Server->Session()->IsRetired();
            if (!Closed)
            {
                const auto Failure = Closed.error();
                std::fprintf(stderr, "Server close: code=%d native=%s:%d retired=%d\n",
                    static_cast<int>(Failure.Code), Failure.Native.category().name(), Failure.Native.value(),
                    static_cast<int>(Retired));
                State->Fail("server Yamux session close failed");
            }
            if (!Retired)
            {
                State->Fail("server Yamux session did not retire");
            }
        }
        if (State->ClientCarrier)
        {
            const auto Activity = State->ClientCarrier->Activity();
            if (Activity)
            {
                Activity->Seal();
                if (!co_await Activity->Drain())
                    State->Fail("client Yamux carrier activity did not drain");
            }
        }
        if (State->ServerCarrier)
        {
            const auto Activity = State->ServerCarrier->Activity();
            if (Activity)
            {
                Activity->Seal();
                if (!co_await Activity->Drain())
                    State->Fail("server Yamux carrier activity did not drain");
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
            Specs.push_back({.TotalBytes = 8192U * ShortBlockBytes,
                .BlockBytes = ShortBlockBytes,
                .WriterDelay = {},
                .ReaderPause = {},
                .ReadBytesPerPause = 0U,
                .Payload = static_cast<std::byte>(0x60U + Index),
                .Large = false});
        }
        return Specs;
    }

    template <typename Events>
    [[nodiscard]] auto CountEventType(const Events& Input, const std::uint8_t Type)
        -> std::size_t
    {
        return static_cast<std::size_t>(std::count_if(Input.begin(), Input.end(),
            [Type](const auto& Event)
            {
                if constexpr (requires { Event.Parsed; })
                    return Event.Parsed && Event.Type == Type;
                else
                    return Event.Type == Type;
            }));
    }

    /** @brief 汇总流的事件时序；借用的事件元素须在使用期间保持有效。 */
    struct StreamTimeline final
    {
        std::vector<double> ServerDataGaps;
        std::vector<const YamuxWriteEvent*> ServerPushes;
        std::vector<const YamuxFrameEvent*> CarrierPushes;
        std::vector<double> CarrierDataGaps;
        std::vector<double> ServerToCarrier;
        std::vector<double> CarrierToReader;
        std::vector<double> CreditToNextData;
        std::vector<double> ReaderWaitTail;
        std::size_t SlowWrites{0U};
        std::size_t SlowDataGaps{0U};
        std::size_t ShortFramesDuringLargeWait{0U};
        std::size_t RegularWindowUpdates{0U};
        double CarrierFirstMilliseconds{0.0};
        double CarrierLastMilliseconds{0.0};
        double ReadWaitFirstMilliseconds{0.0};
    };

    /** @brief 提供流时间线的帧类型和事件；借用的事件元素须在使用期间有效。 */
    struct TimelineInputs final
    {
        std::uint8_t DataType;
        std::uint8_t WindowType;
        std::vector<const YamuxWriteEvent*> LargeDataWrites;
    };

    [[nodiscard]] auto BuildStreamTimeline(const PerfState& State, const std::size_t Index,
        const TimelineInputs& Inputs)
        -> StreamTimeline
    {
        const auto DataType = Inputs.DataType;
        const auto WindowType = Inputs.WindowType;
        const auto& LargeDataWrites = Inputs.LargeDataWrites;
        const auto& Spec = State.Specs[Index];
        const auto& Metric = State.Metrics[Index];
        const auto ExpectedStreamId = static_cast<std::uint32_t>(Index * 2U + 1U);
        StreamTimeline Timeline;
        std::optional<Clock::time_point> PreviousPush;
        for (const auto& Event : State.Counter->WriteEvents())
        {
            if (!Event.Parsed || Event.Type != DataType || Event.StreamId != ExpectedStreamId)
                continue;
            if (PreviousPush)
            {
                const auto PreviousCompleted =
                    Timeline.ServerPushes.back()->CompletedAt.value_or(*PreviousPush);
                Timeline.ServerDataGaps.push_back(
                    std::chrono::duration<double, std::milli>(Event.At - PreviousCompleted).count());
            }
            Timeline.ServerPushes.push_back(&Event);
            PreviousPush = Event.At;
        }

        std::optional<Clock::time_point> PreviousCarrierPush;
        for (const auto& Event : State.ClientCounter->FrameEvents())
        {
            if (Event.Type != DataType || Event.StreamId != ExpectedStreamId)
                continue;
            if (PreviousCarrierPush)
            {
                Timeline.CarrierDataGaps.push_back(
                    std::chrono::duration<double, std::milli>(Event.At - *PreviousCarrierPush).count());
            }
            Timeline.CarrierPushes.push_back(&Event);
            PreviousCarrierPush = Event.At;
        }

        // 诊断按索引配对事件，分片或合并时不保证一一对应。
        const auto Matched = (std::min)({Timeline.ServerPushes.size(), Timeline.CarrierPushes.size(),
            Metric.ReaderCompletionTimes.size()});
        for (std::size_t Pair = 0U; Pair < Matched; ++Pair)
        {
            Timeline.ServerToCarrier.push_back(std::chrono::duration<double, std::milli>(
                Timeline.CarrierPushes[Pair]->At - Timeline.ServerPushes[Pair]->At)
                    .count());
            Timeline.CarrierToReader.push_back(std::chrono::duration<double, std::milli>(
                Metric.ReaderCompletionTimes[Pair] - Timeline.CarrierPushes[Pair]->At)
                    .count());
        }
        std::optional<Clock::time_point> CarrierFirstAt;
        if (!Timeline.CarrierPushes.empty())
        {
            CarrierFirstAt = Timeline.CarrierPushes.front()->At;
        }
        Timeline.CarrierFirstMilliseconds = RelativeMilliseconds(CarrierFirstAt, State.Started);
        std::optional<Clock::time_point> CarrierLastAt;
        if (!Timeline.CarrierPushes.empty())
        {
            CarrierLastAt = Timeline.CarrierPushes.back()->At;
        }
        Timeline.CarrierLastMilliseconds = RelativeMilliseconds(CarrierLastAt, State.Started);
        const auto WaitTail = std::views::drop(Metric.ReaderWaitDurationsMilliseconds, 1);
        Timeline.ReaderWaitTail.assign(WaitTail.begin(), WaitTail.end());
        Timeline.ReadWaitFirstMilliseconds = FirstOrZero(Metric.ReaderWaitDurationsMilliseconds);
        for (const auto& Event : State.Counter->FrameEvents())
        {
            if (Event.Type != WindowType || Event.StreamId != ExpectedStreamId || Event.Flags != 0U)
                continue;
            ++Timeline.RegularWindowUpdates;
            const auto NextData = std::find_if(Timeline.ServerPushes.begin(), Timeline.ServerPushes.end(),
                [&Event](const YamuxWriteEvent* Data) { return Data->At >= Event.At; });
            if (NextData != Timeline.ServerPushes.end())
            {
                Timeline.CreditToNextData.push_back(
                    std::chrono::duration<double, std::milli>((*NextData)->At - Event.At).count());
            }
        }
        Timeline.SlowWrites =
            static_cast<std::size_t>(std::count_if(Metric.WriterDurationsMilliseconds.begin(),
                Metric.WriterDurationsMilliseconds.end(), [](const double Value) { return Value >= 5.0; }));
        Timeline.SlowDataGaps = static_cast<std::size_t>(std::count_if(Timeline.ServerDataGaps.begin(),
            Timeline.ServerDataGaps.end(), [](const double Value) { return Value >= 1.0; }));
        if (Spec.Large || LargeDataWrites.size() <= 1U)
            return Timeline;
        for (std::size_t GapIndex = 1U; GapIndex < LargeDataWrites.size(); ++GapIndex)
        {
            const auto GapStart =
                LargeDataWrites[GapIndex - 1U]->CompletedAt.value_or(LargeDataWrites[GapIndex - 1U]->At);
            const auto GapEnd = LargeDataWrites[GapIndex]->At;
            const auto GapMilliseconds = std::chrono::duration<double, std::milli>(GapEnd - GapStart).count();
            if (GapMilliseconds < 1.0)
                continue;
            Timeline.ShortFramesDuringLargeWait +=
                static_cast<std::size_t>(std::count_if(Timeline.ServerPushes.begin(),
                    Timeline.ServerPushes.end(), [GapStart, GapEnd](const YamuxWriteEvent* Data)
                    { return Data->At >= GapStart && Data->At < GapEnd; }));
        }
        return Timeline;
    }

    auto PrintSummary(const PerfState& State)
        -> void
    {
        const auto TotalBytes = std::accumulate(State.Specs.begin(), State.Specs.end(), std::size_t{0U},
            [](const std::size_t Sum, const StreamSpec& Spec) { return Sum + Spec.TotalBytes; });
        const auto Cpu = CpuSeconds(State.CpuBefore, State.CpuAfter);
        const auto Throughput = PerfReport::ThroughputMiB(State.WallSeconds, TotalBytes);
        const auto CpuPerGiB = PerfReport::CpuPerGiB(TotalBytes, Cpu);
        std::vector<double> ClientReadWaits;
        for (const auto& Event : State.ClientCounter->ReadEvents())
        {
            ClientReadWaits.push_back(
                std::chrono::duration<double, std::milli>(Event.CompletedAt - Event.RequestedAt).count());
        }
        const auto DataType = static_cast<std::uint8_t>(Yamux::MessageType::Data);
        const auto WindowType = static_cast<std::uint8_t>(Yamux::MessageType::WindowUpdate);
        std::printf("t394-yamux-credit case=%s streams=%zu total_bytes=%zu wall_seconds=%.6f "
                    "mib_per_second=%.3f cpu_seconds=%.6f cpu_seconds_per_gib=%.6f "
                    "server_write_requests=%zu server_write_bytes=%zu client_write_requests=%zu "
                    "client_write_bytes=%zu client_read_requests=%zu "
                    "client_read_completions=%zu client_read_bytes=%zu client_read_p95_ms=%.6f "
                    "client_read_max_ms=%.6f server_data_writes=%zu server_window_updates=%zu "
                    "client_data_writes=%zu client_window_writes=%zu client_data_frames=%zu "
                    "client_window_updates=%zu server_frame_parse_valid=%u "
                    "client_frame_parse_valid=%u\n",
            State.Name.c_str(), State.Specs.size(), TotalBytes, State.WallSeconds, Throughput, Cpu, CpuPerGiB,
            State.Counter->WriteRequests(), State.Counter->WriteBytes(), State.ClientCounter->WriteRequests(),
            State.ClientCounter->WriteBytes(), State.ClientCounter->ReadRequests(),
            State.ClientCounter->ReadEvents().size(), State.ClientCounter->ReadBytes(),
            Quantile(ClientReadWaits, 0.95), MaximumOrZero(ClientReadWaits),
            CountEventType(State.Counter->WriteEvents(), DataType),
            CountEventType(State.Counter->WriteEvents(), WindowType),
            CountEventType(State.ClientCounter->WriteEvents(), DataType),
            CountEventType(State.ClientCounter->WriteEvents(), WindowType),
            CountEventType(State.ClientCounter->FrameEvents(), DataType),
            CountEventType(State.ClientCounter->FrameEvents(), WindowType),
            static_cast<unsigned int>(State.Counter->FrameParseValid()),
            static_cast<unsigned int>(State.ClientCounter->FrameParseValid()));
    }

    auto PrintStream(const PerfState& State, const std::size_t Index, const StreamTimeline& Timeline)
        -> void
    {
        const auto& Spec = State.Specs[Index];
        const auto& Metric = State.Metrics[Index];
        std::printf("t394-yamux-credit case=%s stream=%zu large=%u bytes=%zu received=%zu "
                    "writer_frames=%zu write_p50_ms=%.6f write_p95_ms=%.6f write_max_ms=%.6f "
                    "slow_writes_ge_5ms=%zu data_start_gap_p50_ms=%.6f data_start_gap_p95_ms=%.6f "
                    "data_start_gap_max_ms=%.6f slow_data_gaps_ge_1ms=%zu "
                    "regular_window_updates=%zu credit_to_next_data_p50_ms=%.6f "
                    "credit_to_next_data_p95_ms=%.6f credit_to_next_data_max_ms=%.6f "
                    "short_frames_during_large_wait=%zu carrier_data_gap_p50_ms=%.6f "
                    "carrier_data_gap_p95_ms=%.6f carrier_data_gap_max_ms=%.6f "
                    "carrier_first_ms=%.6f carrier_last_ms=%.6f server_to_carrier_p95_ms=%.6f "
                    "server_to_carrier_max_ms=%.6f carrier_to_reader_p95_ms=%.6f "
                    "carrier_to_reader_max_ms=%.6f read_wait_p50_ms=%.6f read_wait_p95_ms=%.6f "
                    "read_wait_max_ms=%.6f read_wait_first_ms=%.6f read_wait_tail_p95_ms=%.6f "
                    "read_wait_tail_max_ms=%.6f read_gap_p50_ms=%.6f read_gap_p95_ms=%.6f "
                    "read_gap_max_ms=%.6f completed_ms=%.6f payload_valid=%u eof=%u "
                    "writer_delay_ms=%lld reader_pause_ms=%lld reader_pause_bytes=%zu\n",
            State.Name.c_str(), Index + 1U, static_cast<unsigned int>(Spec.Large), Spec.TotalBytes,
            Metric.ReceivedBytes, Metric.LowerFrames, Quantile(Metric.WriterDurationsMilliseconds, 0.50),
            Quantile(Metric.WriterDurationsMilliseconds, 0.95),
            MaximumOrZero(Metric.WriterDurationsMilliseconds), Timeline.SlowWrites,
            Quantile(Timeline.ServerDataGaps, 0.50), Quantile(Timeline.ServerDataGaps, 0.95),
            MaximumOrZero(Timeline.ServerDataGaps), Timeline.SlowDataGaps, Timeline.RegularWindowUpdates,
            Quantile(Timeline.CreditToNextData, 0.50), Quantile(Timeline.CreditToNextData, 0.95),
            MaximumOrZero(Timeline.CreditToNextData), Timeline.ShortFramesDuringLargeWait,
            Quantile(Timeline.CarrierDataGaps, 0.50), Quantile(Timeline.CarrierDataGaps, 0.95),
            MaximumOrZero(Timeline.CarrierDataGaps), Timeline.CarrierFirstMilliseconds,
            Timeline.CarrierLastMilliseconds, Quantile(Timeline.ServerToCarrier, 0.95),
            MaximumOrZero(Timeline.ServerToCarrier), Quantile(Timeline.CarrierToReader, 0.95),
            MaximumOrZero(Timeline.CarrierToReader), Quantile(Metric.ReaderWaitDurationsMilliseconds, 0.50),
            Quantile(Metric.ReaderWaitDurationsMilliseconds, 0.95),
            MaximumOrZero(Metric.ReaderWaitDurationsMilliseconds), Timeline.ReadWaitFirstMilliseconds,
            Quantile(Timeline.ReaderWaitTail, 0.95), MaximumOrZero(Timeline.ReaderWaitTail),
            Quantile(Metric.ReaderGapsMilliseconds, 0.50), Quantile(Metric.ReaderGapsMilliseconds, 0.95),
            MaximumOrZero(Metric.ReaderGapsMilliseconds), Metric.CompletedMilliseconds,
            static_cast<unsigned int>(Metric.PayloadValid), static_cast<unsigned int>(Metric.Eof),
            static_cast<long long>(Spec.WriterDelay.count()),
            static_cast<long long>(Spec.ReaderPause.count()), Spec.ReadBytesPerPause);
    }

    auto PrintResult(const std::shared_ptr<PerfState>& State)
        -> void
    {
        PrintSummary(*State);
        const auto DataType = static_cast<std::uint8_t>(Yamux::MessageType::Data);
        const auto WindowType = static_cast<std::uint8_t>(Yamux::MessageType::WindowUpdate);

        std::vector<const YamuxWriteEvent*> LargeDataWrites;
        for (const auto& Event : State->Counter->WriteEvents())
        {
            if (Event.Parsed && Event.Type == DataType && Event.StreamId == 1U)
                LargeDataWrites.push_back(&Event);
        }
        const TimelineInputs Inputs{.DataType = DataType,
            .WindowType = WindowType,
            .LargeDataWrites = std::move(LargeDataWrites)};
        for (std::size_t Index = 0U; Index < State->Specs.size(); ++Index)
        {
            PrintStream(*State, Index, BuildStreamTimeline(*State, Index, Inputs));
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
                    State->Fail("Yamux credit benchmark watchdog expired");
                    State->Stop();
                }
            });
        Net::co_spawn(Context, RunScenario(State),
            [State, &Watchdog](std::exception_ptr Error)
            {
                if (Error)
                    State->Fail("Yamux credit top-level coroutine threw");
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

    TEST(YamuxMultiStreamPerf, OneLargeControl)
    {
        RunCase("one-large-control", MakeSpecs(1U));
    }

    TEST(YamuxMultiStreamPerf, TwoMixedControl)
    {
        auto Specs = MakeSpecs(2U);
        Specs[0].ReaderPause = {};
        Specs[0].ReadBytesPerPause = 0U;
        RunCase("two-mixed-control", std::move(Specs));
    }

    TEST(YamuxMultiStreamPerf, TwoMixedCredit)
    {
        auto Specs = MakeSpecs(2U);
        Specs[0].ReaderPause = std::chrono::milliseconds(10);
        Specs[0].ReadBytesPerPause = 256U * 1024U;
        RunCase("two-mixed-credit", std::move(Specs));
    }

    TEST(YamuxMultiStreamPerf, FourMixedControl)
    {
        auto Specs = MakeSpecs(4U);
        Specs[0].ReaderPause = {};
        Specs[0].ReadBytesPerPause = 0U;
        RunCase("four-mixed-control", std::move(Specs));
    }

    TEST(YamuxMultiStreamPerf, FourMixedCredit)
    {
        auto Specs = MakeSpecs(4U);
        Specs[0].ReaderPause = std::chrono::milliseconds(10);
        Specs[0].ReadBytesPerPause = 256U * 1024U;
        RunCase("four-mixed-credit", std::move(Specs));
    }
} // namespace
