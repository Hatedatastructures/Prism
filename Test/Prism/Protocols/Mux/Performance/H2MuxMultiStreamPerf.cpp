/** @file H2MuxMultiStreamPerf.cpp @brief 单 H2Mux carrier 的 1/2/4/8 流共享窗口与 Flush 诊断。 */

#include <Prism/Contract/Io/CarrierActivity.hpp>
#include <Prism/Protocols/Http2/Session.hpp>
#include <Prism/Protocols/Mux/H2Mux/Server.hpp>
#include <Prism/Protocols/Mux/H2Mux/Stream.hpp>
#include <Prism/Transport/Reliable.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <expected>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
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
    namespace H2 = Prism::Http2;
    namespace H2Mux = Prism::Mux::H2Mux;
    using Tcp = Net::ip::tcp;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;
    using Clock = std::chrono::steady_clock;

    constexpr std::size_t DefaultTotalBytes = 64U * 1024U * 1024U;
    constexpr std::size_t MinimumTotalBytes = 8U * 1024U * 1024U;
    constexpr std::size_t MaximumTotalBytes = 256U * 1024U * 1024U;
    constexpr std::size_t DataBlockBytes = 16U * 1024U;
    constexpr std::size_t ReadBufferBytes = 64U * 1024U;
    constexpr std::size_t MaximumHttp2FrameBytes = 16U * 1024U;
    constexpr std::byte PayloadByte{0x5a};

    struct CpuSample final
    {
        std::uint64_t User{0U};
        std::uint64_t Kernel{0U};
    };

    [[nodiscard]] auto ReadProcessCpu() -> CpuSample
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

    [[nodiscard]] auto CpuSeconds(const CpuSample Before, const CpuSample After) -> double
    {
#ifdef _WIN32
        return static_cast<double>(After.User - Before.User + After.Kernel - Before.Kernel) * 1e-7;
#else
        return static_cast<double>(After.User - Before.User) / static_cast<double>(CLOCKS_PER_SEC);
#endif
    }

    class CountingTransport final : public Prism::Transmission
    {
    public:
        explicit CountingTransport(Prism::SharedTransmission Inner)
            : Prism::Transmission(Inner->Executor()), Inner_(std::move(Inner))
        {
        }

        [[nodiscard]] auto IsOpen() const -> bool override
        {
            return Inner_->IsOpen();
        }

        [[nodiscard]] auto WriteRequests() const noexcept -> std::size_t
        {
            return WriteRequests_.load(std::memory_order_relaxed);
        }

        [[nodiscard]] auto WriteBytes() const noexcept -> std::size_t
        {
            return WriteBytes_.load(std::memory_order_relaxed);
        }

        auto Reset() noexcept -> void
        {
            WriteRequests_.store(0U, std::memory_order_relaxed);
            WriteBytes_.store(0U, std::memory_order_relaxed);
        }

    protected:
        auto StartRead(std::span<std::byte> Buffer, Completion Handler) -> void override
        {
            Inner_->ReadSome(Buffer, std::move(Handler));
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler) -> void override
        {
            WriteRequests_.fetch_add(1U, std::memory_order_relaxed);
            WriteBytes_.fetch_add(Buffer.size(), std::memory_order_relaxed);
            Inner_->WriteSome(Buffer, std::move(Handler));
        }

        auto StartWriteShutdown(Completion Handler) -> void override
        {
            Inner_->WriteShutdown(std::move(Handler));
        }

        [[nodiscard]] auto OnClose() -> ControlResult override
        {
            return Inner_->Close();
        }

        [[nodiscard]] auto OnCancel() -> ControlResult override
        {
            return Inner_->Cancel();
        }

    private:
        Prism::SharedTransmission Inner_;
        std::atomic<std::size_t> WriteRequests_{0U};
        std::atomic<std::size_t> WriteBytes_{0U};
    };

    struct WireCounts final
    {
        std::size_t Headers{0U};
        std::size_t Data{0U};
        std::size_t WindowUpdate{0U};
        std::size_t Settings{0U};
        std::size_t DataPayloadBytes{0U};
    };

    struct WireObserver final
    {
        WireCounts Counts;
        std::vector<std::byte> Remainder;
    };

    struct StreamRecord final
    {
        std::int32_t Id{0};
        std::size_t ExpectedBytes{0U};
        std::size_t Bytes{0U};
        bool PayloadValid{true};
        bool Closed{false};
        std::uint32_t CloseError{0U};
        Clock::time_point LastData{};
        std::vector<double> GapsMilliseconds;
        double CompletedMilliseconds{0.0};
    };

    struct PerfState final
    {
        explicit PerfState(Net::io_context& Io, const std::size_t StreamsValue)
            : Context(Io), Streams(StreamsValue), Acceptor(Io, {Net::ip::address_v4::loopback(), 0}),
              Peer(Io), ServerRunDone(Io.get_executor(), 1), WriterDone(Io.get_executor(), StreamsValue),
              WriterTurn(Io.get_executor(), 1), ClientDone(Io.get_executor(), 1)
        {
        }

        auto Fail(const std::string& Message) -> void
        {
            if (Failure.empty())
                Failure = Message;
        }

        auto Stop() -> void
        {
            if (Server)
                Server->Close();
            for (const auto& Stream : ServerStreams)
                if (Stream)
                    (void)Stream->Close();
            if (ClientCarrier)
                (void)ClientCarrier->Close();
            if (ServerCarrier)
            {
                const auto Counting = std::static_pointer_cast<CountingTransport>(ServerCarrier);
                if (Counting)
                    (void)Counting->Close();
            }
            boost::system::error_code Error;
            Peer.close(Error);
            Acceptor.close(Error);
        }

        [[nodiscard]] auto IsComplete() const noexcept -> bool
        {
            return !StreamStates.empty() &&
                std::all_of(StreamStates.begin(), StreamStates.end(),
                    [](const auto& Entry) { return Entry.second.Closed; });
        }

        Net::io_context& Context;
        std::size_t Streams{0U};
        bool SerialWriters{false};
        Tcp::acceptor Acceptor;
        Tcp::socket Peer;
        std::optional<Tcp::socket> Accepted;
        Signal ServerRunDone;
        Signal WriterDone;
        Signal WriterTurn;
        Signal ClientDone;
        Prism::SharedTransmission ClientCarrier;
        Prism::SharedTransmission ServerCarrier;
        std::shared_ptr<CountingTransport> Counter;
        std::shared_ptr<H2Mux::Http2Server> Server;
        std::unique_ptr<H2::Session> ClientSession;
        std::vector<std::int32_t> StreamIds;
        std::vector<std::shared_ptr<H2Mux::Http2Stream>> ServerStreams;
        std::unordered_map<std::int32_t, StreamRecord> StreamStates;
        WireObserver Incoming;
        WireObserver Outgoing;
        std::size_t TotalBytes{0U};
        std::size_t BytesPerStream{0U};
        Clock::time_point Started{};
        double WallSeconds{0.0};
        double MinimumStreamMilliseconds{0.0};
        double MaximumStreamMilliseconds{0.0};
        double FairnessRatio{0.0};
        std::size_t ClientReadCalls{0U};
        std::size_t CreditConsumeCalls{0U};
        std::size_t CreditConsumeQueued{0U};
        std::size_t EndStreams{0U};
        CpuSample CpuBefore{};
        CpuSample CpuAfter{};
        std::string Failure;
        std::string ServerRunFailure;
        bool TimedOut{false};
        bool ServerRunFinished{false};
        bool ServerRunSucceeded{false};
    };

    [[nodiscard]] auto ReadTotalBytes() -> std::size_t
    {
        const char* Value = std::getenv("PRISM_T290_TOTAL_MIB");
        if (!Value || !*Value)
            return DefaultTotalBytes;
        char* End = nullptr;
        const auto MiB = std::strtoull(Value, &End, 10);
        if (!End || *End != '\0' || MiB == 0U)
            return DefaultTotalBytes;
        const auto Bytes = MiB * 1024U * 1024U;
        return std::clamp(Bytes, MinimumTotalBytes, MaximumTotalBytes);
    }

    [[nodiscard]] auto FrameCountsEnabled() -> bool
    {
        const char* Value = std::getenv("PRISM_T290_FRAME_COUNTS");
        return !Value || std::string_view(Value) != "0";
    }

    [[nodiscard]] auto SerialWritersEnabled() -> bool
    {
        const char* Value = std::getenv("PRISM_T290_SERIAL_WRITERS");
        return Value && std::string_view(Value) == "1";
    }

    [[nodiscard]] auto AllDataMatch(const std::span<const std::byte> Data) -> bool
    {
        return std::all_of(Data.begin(), Data.end(),
            [](const std::byte Value) { return Value == PayloadByte; });
    }

    [[nodiscard]] auto Decode23(const std::span<const std::byte> Value) noexcept -> std::size_t
    {
        return (std::to_integer<std::size_t>(Value[0]) << 16U) |
            (std::to_integer<std::size_t>(Value[1]) << 8U) | std::to_integer<std::size_t>(Value[2]);
    }

    auto ObserveFrames(PerfState& State, const std::span<const std::byte> Input, WireObserver& Observer)
        -> bool
    {
        if (!FrameCountsEnabled())
            return true;
        Observer.Remainder.insert(Observer.Remainder.end(), Input.begin(), Input.end());
        std::size_t Offset = 0U;
        while (Observer.Remainder.size() - Offset >= 9U)
        {
            const auto Header = std::span<const std::byte>(Observer.Remainder).subspan(Offset, 9U);
            const auto Length = Decode23(Header.first(3U));
            if (Observer.Remainder.size() - Offset < 9U + Length)
                break;
            const auto Type = std::to_integer<std::uint8_t>(Header[3]);
            constexpr std::uint8_t TypeData = 0x00U;
            constexpr std::uint8_t TypeHeaders = 0x01U;
            constexpr std::uint8_t TypeSettings = 0x04U;
            constexpr std::uint8_t TypeWindowUpdate = 0x08U;
            if (Type == TypeData)
            {
                if (Length > MaximumHttp2FrameBytes)
                {
                    State.Fail("HTTP/2 DATA frame exceeds the benchmark frame ceiling");
                    return false;
                }
                ++Observer.Counts.Data;
                Observer.Counts.DataPayloadBytes += Length;
            }
            else if (Type == TypeHeaders)
                ++Observer.Counts.Headers;
            else if (Type == TypeSettings)
                ++Observer.Counts.Settings;
            else if (Type == TypeWindowUpdate)
                ++Observer.Counts.WindowUpdate;
            Offset += 9U + Length;
        }
        if (Offset != 0U)
            Observer.Remainder.erase(Observer.Remainder.begin(),
                Observer.Remainder.begin() + static_cast<std::ptrdiff_t>(Offset));
        return true;
    }

    auto HandleClientData(std::weak_ptr<PerfState> Weak, const std::int32_t Id,
        const std::span<const std::byte> Data) -> void
    {
        const auto State = Weak.lock();
        if (!State)
            return;
        const auto Iterator = State->StreamStates.find(Id);
        if (Iterator == State->StreamStates.end())
        {
            State->Fail("client received DATA for an unknown stream");
            return;
        }
        auto& Record = Iterator->second;
        const auto Now = Clock::now();
        Record.GapsMilliseconds.push_back(
            std::chrono::duration<double, std::milli>(Now - Record.LastData).count());
        Record.LastData = Now;
        Record.Bytes += Data.size();
        Record.PayloadValid = Record.PayloadValid && AllDataMatch(Data);
        ++State->CreditConsumeCalls;
        if (State->ClientSession->ConsumeData(Id, Data.size()))
            ++State->CreditConsumeQueued;
    }

    auto HandleClientClose(std::weak_ptr<PerfState> Weak, const H2::StreamReceiveClosure& Closure) -> void
    {
        const auto State = Weak.lock();
        if (!State)
            return;
        const auto Iterator = State->StreamStates.find(Closure.StreamId);
        if (Iterator == State->StreamStates.end())
        {
            State->Fail("client observed closure for an unknown stream");
            return;
        }
        auto& Record = Iterator->second;
        Record.Closed = Closure.Kind == H2::StreamReceiveClosureKind::EndStream;
        Record.CloseError = Closure.ErrorCode;
        Record.CompletedMilliseconds =
            std::chrono::duration<double, std::milli>(Clock::now() - State->Started).count();
        if (!Record.Closed || Record.CloseError != H2::ErrorNoError)
            State->Fail("client stream did not close with a clean END_STREAM");
    }

    auto HandleServerRun(const std::shared_ptr<PerfState>& State, std::exception_ptr Error,
        const std::expected<void, Prism::Fault::Failure>& Result) -> void
    {
        if (Error)
            State->ServerRunFailure = "server run threw";
        State->ServerRunSucceeded = static_cast<bool>(Result);
        if (!Result)
        {
            State->ServerRunFailure = "server run failed with code " +
                std::to_string(static_cast<unsigned int>(Result.error().Code));
        }
        State->ServerRunFinished = true;
        (void)State->ServerRunDone.try_send(boost::system::error_code{});
    }

    auto FlushClientFrames(std::shared_ptr<PerfState> State) -> Net::awaitable<bool>
    {
        std::vector<std::byte> Wire;
        if (!State->ClientSession->Collect(Wire))
            co_return true;
        if (!ObserveFrames(*State, Wire, State->Outgoing))
            co_return false;
        const auto Written = co_await State->ClientCarrier->WriteExact(Wire);
        if (Written.Failure.Failed() || Written.Bytes != Wire.size())
        {
            State->Fail("manual H2 client wire flush failed");
            co_return false;
        }
        co_return true;
    }

    auto PumpClient(std::shared_ptr<PerfState> State) -> Net::awaitable<void>
    {
        try
        {
            std::array<std::byte, ReadBufferBytes> Buffer{};
            while (!State->IsComplete())
            {
                const auto Read = co_await State->ClientCarrier->ReadSome(Buffer);
                ++State->ClientReadCalls;
                if (Read.Failure.Failed() || Read.Bytes == 0U)
                {
                    if (!State->IsComplete())
                        State->Fail("manual H2 client carrier closed before all streams completed");
                    break;
                }
                const auto Input = std::span(Buffer).first(Read.Bytes);
                if (!ObserveFrames(*State, Input, State->Incoming))
                    break;
                std::error_code FeedError;
                if (!State->ClientSession->Feed(Input, FeedError) || FeedError)
                {
                    State->Fail("manual H2 client failed to feed the shared carrier");
                    break;
                }
                if (!co_await FlushClientFrames(State))
                    break;
            }
        }
        catch (...)
        {
            State->Fail("manual H2 client pump threw an exception");
        }
        (void)State->ClientDone.try_send(boost::system::error_code{});
    }

    auto WriteServerStream(std::shared_ptr<PerfState> State, std::shared_ptr<H2Mux::Http2Stream> Stream,
        const std::size_t Bytes) -> Net::awaitable<void>
    {
        try
        {
            const auto Accepted = co_await Stream->AcceptRequest();
            if (!Accepted)
            {
                State->Fail("H2Mux stream response commit failed");
            }
            else
            {
                if (State->SerialWriters)
                    co_await State->WriterTurn.async_receive(Net::use_awaitable);
                std::array<std::byte, DataBlockBytes> Payload{};
                Payload.fill(PayloadByte);
                std::size_t Sent = 0U;
                while (Sent < Bytes)
                {
                    const auto Count = (std::min)(Payload.size(), Bytes - Sent);
                    const auto Written =
                        co_await Stream->WriteExact(std::span<const std::byte>(Payload).first(Count));
                    if (Written.Failure.Failed() || Written.Bytes != Count)
                    {
                        State->Fail("H2Mux stream DATA write failed");
                        break;
                    }
                    Sent += Count;
                }
                if (Sent == Bytes)
                {
                    const auto Shutdown = co_await Stream->WriteShutdown();
                    if (!Shutdown)
                        State->Fail("H2Mux stream END_STREAM flush failed");
                }
            }
        }
        catch (...)
        {
            State->Fail("H2Mux stream writer threw an exception");
        }
        (void)Stream->Close();
        if (State->SerialWriters)
            (void)State->WriterTurn.try_send(boost::system::error_code{});
        (void)State->WriterDone.try_send(boost::system::error_code{});
    }

    auto ConnectCarrier(std::shared_ptr<PerfState> State) -> Net::awaitable<bool>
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
            State->Fail("real TCP loopback connection setup failed");
            co_return false;
        }
        State->ClientCarrier = Prism::Transport::MakeReliable(std::move(State->Peer));
        State->Counter =
            std::make_shared<CountingTransport>(Prism::Transport::MakeReliable(std::move(*State->Accepted)));
        State->ServerCarrier = State->Counter;
        co_return true;
    }

    auto OpenClientStreams(std::shared_ptr<PerfState> State) -> Net::awaitable<bool>
    {
        State->ClientSession = std::make_unique<H2::Session>(State->ClientCarrier->Executor(), false,
            H2::ReceiveCreditPolicy::Deferred);
        const auto Weak = std::weak_ptr<PerfState>(State);
        State->ClientSession->OnData = [Weak](const std::int32_t Id, const std::span<const std::byte> Data)
        { HandleClientData(Weak, Id, Data); };
        State->ClientSession->OnStreamClose = [Weak](const H2::StreamReceiveClosure& Closure)
        { HandleClientClose(Weak, Closure); };
        State->ClientSession->SendSettings();
        for (std::size_t Index = 0U; Index < State->Streams; ++Index)
        {
            const auto Id = State->ClientSession->OpenStream(
                H2::HeaderList{{":method", "CONNECT"}, {":authority", "h2mux.t290:443"}}, false);
            if (!Id)
            {
                State->Fail("client failed to open an H2Mux stream");
                co_return false;
            }
            State->StreamIds.push_back(*Id);
            State->StreamStates.emplace(*Id,
                StreamRecord{.Id = *Id, .ExpectedBytes = State->BytesPerStream, .LastData = Clock::now()});
        }
        if (!co_await FlushClientFrames(State))
            co_return false;
        co_return true;
    }

    auto AcceptServerStreams(std::shared_ptr<PerfState> State) -> Net::awaitable<bool>
    {
        for (std::size_t Index = 0U; Index < State->Streams; ++Index)
        {
            auto Stream = co_await State->Server->AcceptStream();
            if (!Stream)
            {
                State->Fail("H2Mux server failed to accept the expected stream");
                co_return false;
            }
            State->ServerStreams.push_back(std::move(Stream));
        }
        co_return State->ServerStreams.size() == State->Streams;
    }

    auto StartWriters(std::shared_ptr<PerfState> State) -> void
    {
        State->CpuBefore = ReadProcessCpu();
        State->Started = Clock::now();
        State->Counter->Reset();
        State->Incoming = {};
        State->Outgoing = {};
        if (State->SerialWriters)
            (void)State->WriterTurn.try_send(boost::system::error_code{});
        for (std::size_t Index = 0U; Index < State->Streams; ++Index)
        {
            Net::co_spawn(State->Context.get_executor(),
                WriteServerStream(State, State->ServerStreams[Index], State->BytesPerStream),
                [State](std::exception_ptr Error)
                {
                    if (Error)
                        State->Fail("H2Mux stream writer completion reported an exception");
                });
        }
    }

    auto FinishStreamMetrics(std::shared_ptr<PerfState> State) -> void
    {
        State->CpuAfter = ReadProcessCpu();
        State->WallSeconds = std::chrono::duration<double>(Clock::now() - State->Started).count();
        State->EndStreams = static_cast<std::size_t>(std::count_if(State->StreamStates.begin(),
            State->StreamStates.end(), [](const auto& Entry) { return Entry.second.Closed; }));
        State->MinimumStreamMilliseconds = std::numeric_limits<double>::max();
        State->MaximumStreamMilliseconds = 0.0;
        for (const auto& [Id, Record] : State->StreamStates)
        {
            (void)Id;
            State->MinimumStreamMilliseconds =
                (std::min)(State->MinimumStreamMilliseconds, Record.CompletedMilliseconds);
            State->MaximumStreamMilliseconds =
                (std::max)(State->MaximumStreamMilliseconds, Record.CompletedMilliseconds);
        }
        if (State->MinimumStreamMilliseconds > 0.0)
            State->FairnessRatio = State->MaximumStreamMilliseconds / State->MinimumStreamMilliseconds;
    }

    auto DrainState(std::shared_ptr<PerfState> State) -> Net::awaitable<void>
    {
        for (const auto& Stream : State->ServerStreams)
            if (Stream)
                (void)Stream->Close();
        if (State->Server)
            State->Server->Close();
        if (State->ClientCarrier)
            (void)State->ClientCarrier->Close();
        if (State->Counter)
            (void)State->Counter->Close();
        if (!State->ServerRunFinished)
            co_await State->ServerRunDone.async_receive(Net::use_awaitable);
        if (State->ClientCarrier)
        {
            const auto Drained = co_await State->ClientCarrier->Activity()->Drain();
            if (!Drained)
                State->Fail("client carrier activity did not drain");
        }
        if (State->Server && !State->Server->IsRetired())
            State->Fail("H2Mux server owner was not retired");
    }

    auto RunScenario(std::shared_ptr<PerfState> State) -> Net::awaitable<void>
    {
        try
        {
            if (!co_await ConnectCarrier(State))
                co_return;
            State->Server = std::make_shared<H2Mux::Http2Server>(State->ServerCarrier, State->Streams + 1U);
            Net::co_spawn(State->Server->Executor(), State->Server->Run(),
                [State](std::exception_ptr Error, const std::expected<void, Prism::Fault::Failure> Result)
                { HandleServerRun(State, std::move(Error), Result); });
            if (!co_await OpenClientStreams(State))
            {
                co_await DrainState(State);
                co_return;
            }
            Net::co_spawn(State->Context.get_executor(), PumpClient(State), Net::detached);
            if (!co_await AcceptServerStreams(State))
            {
                co_await DrainState(State);
                co_return;
            }
            StartWriters(State);
            for (std::size_t Index = 0U; Index < State->Streams; ++Index)
                co_await State->WriterDone.async_receive(Net::use_awaitable);
            co_await State->ClientDone.async_receive(Net::use_awaitable);
            FinishStreamMetrics(State);
        }
        catch (...)
        {
            State->Fail("H2Mux multi-stream scenario threw an exception");
        }
        co_await DrainState(State);
    }

    [[nodiscard]] auto Quantile(std::vector<double> Values, const double Percentile) -> double
    {
        if (Values.empty())
            return 0.0;
        std::sort(Values.begin(), Values.end());
        const auto Index = static_cast<std::size_t>(Percentile * static_cast<double>(Values.size() - 1U));
        return Values[Index];
    }

    auto RunCase(const std::size_t Streams) -> void
    {
        Net::io_context Context;
        auto State = std::make_shared<PerfState>(Context, Streams);
        State->SerialWriters = SerialWritersEnabled() && Streams > 1U;
        State->TotalBytes = ReadTotalBytes();
        const auto AlignmentBytes = Streams * DataBlockBytes;
        State->TotalBytes -= State->TotalBytes % AlignmentBytes;
        if (State->TotalBytes < MinimumTotalBytes)
        {
            FAIL() << "aligned total bytes are below the minimum";
            return;
        }
        State->BytesPerStream = State->TotalBytes / Streams;
        Net::steady_timer Watchdog(Context, std::chrono::seconds(45));
        Watchdog.async_wait(
            [State](const boost::system::error_code& Error)
            {
                if (!Error)
                {
                    State->TimedOut = true;
                    State->Fail("H2Mux multi-stream benchmark watchdog expired");
                    State->Stop();
                }
            });
        Net::co_spawn(Context, RunScenario(State),
            [State, &Watchdog](std::exception_ptr Error)
            {
                if (Error)
                    State->Fail("H2Mux multi-stream top-level coroutine threw");
                (void)Watchdog.cancel();
            });
        Context.run();
        EXPECT_FALSE(State->TimedOut);
        EXPECT_TRUE(State->Failure.empty()) << State->Failure;
        EXPECT_FALSE(State->ServerRunFailure.empty() && !State->ServerRunSucceeded)
            << State->ServerRunFailure;
        EXPECT_EQ(State->EndStreams, Streams);
        EXPECT_TRUE(State->ServerStreams.size() == Streams);
        for (const auto& [Id, Record] : State->StreamStates)
        {
            EXPECT_EQ(Record.Bytes, Record.ExpectedBytes) << "stream=" << Id;
            EXPECT_TRUE(Record.PayloadValid) << "stream=" << Id;
            EXPECT_TRUE(Record.Closed) << "stream=" << Id;
        }
        if (FrameCountsEnabled())
            EXPECT_EQ(State->Incoming.Counts.DataPayloadBytes, State->TotalBytes);
        EXPECT_GT(State->Counter->WriteRequests(), 0U);
        EXPECT_GT(State->ClientReadCalls, 0U);
        std::vector<double> Gaps;
        for (const auto& [Id, Record] : State->StreamStates)
        {
            (void)Id;
            Gaps.insert(Gaps.end(), Record.GapsMilliseconds.begin(), Record.GapsMilliseconds.end());
        }
        const auto Cpu = CpuSeconds(State->CpuBefore, State->CpuAfter);
        const auto Throughput = State->WallSeconds > 0.0
            ? static_cast<double>(State->TotalBytes) / (1024.0 * 1024.0) / State->WallSeconds
            : 0.0;
        const auto CpuPerGiB = State->TotalBytes == 0U
            ? 0.0
            : Cpu / (static_cast<double>(State->TotalBytes) / (1024.0 * 1024.0 * 1024.0));
        std::printf(
            "t290-h2mux-multistream streams=%zu total_bytes=%zu bytes_per_stream=%zu "
            "wall_seconds=%.6f mib_per_second=%.3f cpu_seconds=%.6f cpu_seconds_per_gib=%.6f "
            "server_write_requests=%zu server_write_bytes=%zu client_read_calls=%zu "
            "data_frames=%zu data_payload_bytes=%zu window_update_frames=%zu headers_frames=%zu "
            "settings_frames=%zu outgoing_window_update_frames=%zu credit_consume_calls=%zu "
            "credit_consume_queued=%zu endstreams=%zu gap_p50_ms=%.6f gap_p95_ms=%.6f gap_p99_ms=%.6f "
            "gap_max_ms=%.6f stream_min_ms=%.6f stream_max_ms=%.6f fairness_ratio=%.6f\n",
            Streams, State->TotalBytes, State->BytesPerStream, State->WallSeconds, Throughput, Cpu, CpuPerGiB,
            State->Counter->WriteRequests(), State->Counter->WriteBytes(), State->ClientReadCalls,
            State->Incoming.Counts.Data, State->Incoming.Counts.DataPayloadBytes,
            State->Incoming.Counts.WindowUpdate, State->Incoming.Counts.Headers,
            State->Incoming.Counts.Settings, State->Outgoing.Counts.WindowUpdate, State->CreditConsumeCalls,
            State->CreditConsumeQueued, State->EndStreams, Quantile(Gaps, 0.50), Quantile(Gaps, 0.95),
            Quantile(Gaps, 0.99), Gaps.empty() ? 0.0 : *std::max_element(Gaps.begin(), Gaps.end()),
            State->MinimumStreamMilliseconds, State->MaximumStreamMilliseconds, State->FairnessRatio);
        std::fflush(stdout);
    }

    TEST(H2MuxMultiStreamPerf, Download1)
    {
        RunCase(1U);
    }

    TEST(H2MuxMultiStreamPerf, Download2)
    {
        RunCase(2U);
    }

    TEST(H2MuxMultiStreamPerf, Download3)
    {
        RunCase(3U);
    }

    TEST(H2MuxMultiStreamPerf, Download4)
    {
        RunCase(4U);
    }

    TEST(H2MuxMultiStreamPerf, Download8)
    {
        RunCase(8U);
    }
} // namespace
