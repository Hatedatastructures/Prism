/**
 * @file SingleCandidateLatencyPerf.cpp
 * @brief Compares raw, single-candidate Dialer and StreamEgress loopback connects.
 */

#include <Prism/Net/Dialer/Dialer.hpp>
#include <Prism/Net/Services/StreamEgress.hpp>
#include <Prism/Net/Tcp/SocketExecutorTransfer.hpp>
#include <Prism/Transport/Reliable.hpp>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <psapi.h>
#include <windows.h>
#endif

#include <boost/asio/awaitable.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/write.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <expected>
#include <memory>
#include <numeric>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Dial = Prism::Network::Dialer;
    namespace Network = Prism::Network;
    using Tcp = Net::ip::tcp;
    using Clock = std::chrono::steady_clock;
    using Code = Prism::Fault::Code;

    inline constexpr std::size_t WarmupSamples = 64U;
    inline constexpr std::size_t MeasuredSamples = 512U;
    inline constexpr std::size_t ShortRequestWarmups = 256U;
    inline constexpr std::size_t ShortRequestSamples = 4096U;
    inline constexpr std::size_t ShortRequestPayloadBytes = 64U * 1024U;
    inline constexpr std::size_t CrossExecutorWarmups = 64U;
    inline constexpr std::size_t CrossExecutorSamples = 512U;
    inline constexpr std::size_t CrossExecutorPayloadBytes = 4U * 1024U;

    enum class Arm
    {
        Raw,
        Dialer,
        StreamEgress,
        ShortRequest,
    };

    struct ArmMetric final
    {
        Arm ArmValue{Arm::Raw};
        std::vector<double> TotalMs;
        std::vector<double> KernelMs;
        double CpuMs{0.0};
        std::uint64_t CpuCycles{0};
        std::uint64_t PeakPrivateBytes{0};
    };

    struct ShortRequestClientRequest final
    {
        Dial::Dialer& Value;
        const Network::Target& Target;
        Tcp::acceptor& Acceptor;
        std::vector<double>& Samples;
    };

    enum class CrossArm
    {
        SameEgress,
        SharedEgress,
        ManualTransfer,
    };

    struct CrossMetric final
    {
        CrossArm ArmValue{CrossArm::SameEgress};
        std::vector<double> TotalMs;
        std::vector<double> ControlDialMs;
        std::vector<double> ExecutorHopMs;
        std::vector<double> TransferMs;
        std::size_t Echoed{0};
        std::size_t ServerFailures{0};
    };

    struct CrossClientRequest final
    {
        CrossArm ArmValue{CrossArm::SameEgress};
        Network::Target Target;
        Net::any_io_executor Control;
        Net::any_io_executor Worker;
        std::atomic<std::size_t>& Echoed;
    };

    struct ProcessCost final
    {
        std::uint64_t Cpu100Nanoseconds{0};
        std::uint64_t CpuCycles{0};
        std::uint64_t PeakPrivateBytes{0};
    };

    [[nodiscard]] inline auto ReadProcessCost() noexcept -> ProcessCost
    {
#ifdef _WIN32
        FILETIME Creation{};
        FILETIME Exit{};
        FILETIME Kernel{};
        FILETIME User{};
        if (!::GetProcessTimes(::GetCurrentProcess(), &Creation, &Exit, &Kernel, &User))
            return {};

        ULONGLONG CpuCycles = 0;
        const bool CyclesValid = ::QueryProcessCycleTime(::GetCurrentProcess(), &CpuCycles) != FALSE;
        PROCESS_MEMORY_COUNTERS_EX Memory{};
        Memory.cb = sizeof(Memory);
        const bool MemoryValid =
            ::GetProcessMemoryInfo(::GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&Memory),
                sizeof(Memory)) != FALSE;
        const ULARGE_INTEGER KernelTime{.LowPart = Kernel.dwLowDateTime, .HighPart = Kernel.dwHighDateTime};
        const ULARGE_INTEGER UserTime{.LowPart = User.dwLowDateTime, .HighPart = User.dwHighDateTime};
        return ProcessCost{.Cpu100Nanoseconds = KernelTime.QuadPart + UserTime.QuadPart,
            .CpuCycles = CyclesValid ? CpuCycles : 0U,
            .PeakPrivateBytes = MemoryValid ? Memory.PeakPagefileUsage : 0U};
#else
        return {};
#endif
    }

    [[nodiscard]] inline auto ArmName(const Arm Value) noexcept -> std::string_view
    {
        switch (Value)
        {
        case Arm::Raw:
            return "raw";
        case Arm::Dialer:
            return "dialer-one";
        case Arm::StreamEgress:
            return "stream-egress";
        case Arm::ShortRequest:
            return "short-request";
        }
        return "unknown";
    }

    [[nodiscard]] inline auto Milliseconds(const Clock::time_point Begin, const Clock::time_point End)
        -> double
    {
        return std::chrono::duration<double, std::milli>(End - Begin).count();
    }

    [[nodiscard]] inline auto Median(std::vector<double> Values) -> double
    {
        if (Values.empty())
            return 0.0;
        std::sort(Values.begin(), Values.end());
        const auto Middle = Values.size() / 2U;
        if (Values.size() % 2U == 0U)
            return (Values[Middle - 1U] + Values[Middle]) / 2.0;
        return Values[Middle];
    }

    [[nodiscard]] inline auto Percentile(std::vector<double> Values, const double PercentileValue) -> double
    {
        if (Values.empty())
            return 0.0;
        std::sort(Values.begin(), Values.end());
        const auto Index =
            static_cast<std::size_t>(PercentileValue * static_cast<double>(Values.size() - 1U));
        return Values[Index];
    }

    [[nodiscard]] inline auto MakeTarget(const std::uint16_t Port) -> Network::Target
    {
        const Network::Ipv4Bytes Loopback{{{127U, 0U, 0U, 1U}}};
        return Network::Target{.Host = Network::Host(Loopback),
            .Port = Port,
            .Route = Network::RouteKind::Reverse};
    }

    [[nodiscard]] inline auto RunAcceptLoop(Tcp::acceptor& Acceptor, const std::size_t Count)
        -> Net::awaitable<void>
    {
        for (std::size_t Index = 0U; Index < Count; ++Index)
        {
            Tcp::socket Accepted(co_await Net::this_coro::executor);
            boost::system::error_code Error;
            co_await Acceptor.async_accept(Accepted, Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                co_return;
            Accepted.close(Error);
        }
    }

    [[nodiscard]] inline auto RunRaw(const Net::any_io_executor Executor, const Network::Target& Target)
        -> Net::awaitable<double>
    {
        Tcp::socket Socket(Executor);
        boost::system::error_code Error;
        const auto Begin = Clock::now();
        co_await Socket.async_connect(Tcp::endpoint(*Network::IpAddress(Target.Host), Target.Port),
            Net::redirect_error(Net::use_awaitable, Error));
        const auto End = Clock::now();
        EXPECT_FALSE(Error);
        Socket.close(Error);
        co_return Milliseconds(Begin, End);
    }

    [[nodiscard]] inline auto RunDialer(Dial::Dialer& Value, const Network::Target& Target,
        std::vector<double>& KernelTimes) -> Net::awaitable<double>
    {
        const auto KernelCount = KernelTimes.size();
        const auto Begin = Clock::now();
        auto Result = co_await Value.Connect(Target);
        const auto End = Clock::now();
        EXPECT_TRUE(Result.has_value());
        if (Result)
        {
            boost::system::error_code Error;
            Result->close(Error);
            EXPECT_FALSE(Error);
        }
        else
        {
            KernelTimes.resize(KernelCount);
        }
        co_return Milliseconds(Begin, End);
    }

    [[nodiscard]] inline auto RunStreamEgress(Network::StreamEgress& Egress, const Network::Target& Target)
        -> Net::awaitable<double>
    {
        const auto Begin = Clock::now();
        auto Result = co_await Egress.Connect(Target);
        const auto End = Clock::now();
        EXPECT_TRUE(Result.has_value());
        if (Result)
        {
            auto Owner = std::move(*Result);
            const auto Closed = Owner->Close();
            EXPECT_TRUE(Closed.has_value());
            if (const auto Activity = Owner->Activity())
            {
                Activity->Seal();
                EXPECT_TRUE(co_await Activity->Drain());
            }
            Owner.reset();
        }
        co_return Milliseconds(Begin, End);
    }

    [[nodiscard]] inline auto CrossArmName(const CrossArm Value) noexcept -> std::string_view
    {
        switch (Value)
        {
        case CrossArm::SameEgress:
            return "same-egress";
        case CrossArm::SharedEgress:
            return "shared-control-egress";
        case CrossArm::ManualTransfer:
            return "manual-transfer";
        }
        return "unknown";
    }

    [[nodiscard]] inline auto CloseAndDrain(const Prism::SharedTransmission& Transport)
        -> Net::awaitable<bool>
    {
        // 使用 socket 默认的正常关闭，确保已写入的 ACK 能送达服务端。
        const bool Closed = static_cast<bool>(Transport->Close());
        bool Drained = true;
        if (const auto Activity = Transport->Activity())
        {
            Activity->Seal();
            Drained = (co_await Activity->Drain()).has_value();
        }
        co_return Closed && Drained;
    }

    [[nodiscard]] inline auto EchoAndClose(const Prism::SharedTransmission& Transport) -> Net::awaitable<bool>
    {
        std::array<std::byte, CrossExecutorPayloadBytes> Payload{};
        std::array<std::byte, CrossExecutorPayloadBytes> Received{};
        Payload.fill(std::byte{0x5A});
        const auto Written = co_await Transport->WriteExact(std::span<const std::byte>(Payload));
        const auto Read = co_await Transport->ReadExact(std::span<std::byte>(Received));
        const bool Matched = Payload == Received;
        constexpr std::array<std::byte, 1> Ack{std::byte{0xA5}};
        const auto Acked = co_await Transport->WriteExact(std::span<const std::byte>(Ack));
        const bool Closed = co_await CloseAndDrain(Transport);
        if (Written.Failure.Failed() || Read.Failure.Failed() || Acked.Failure.Failed() || !Closed)
        {
            std::fprintf(stderr, "cross-echo write=%d/%zu read=%d/%zu ack=%d/%zu close=%d\n",
                Written.Failure.Native.value(), Written.Bytes, Read.Failure.Native.value(), Read.Bytes,
                Acked.Failure.Native.value(), Acked.Bytes, static_cast<int>(Closed));
        }
        co_return Written.Failure.Succeeded() && Written.Bytes == Payload.size() &&
            Read.Failure.Succeeded() && Read.Bytes == Received.size() &&
            Matched&& Acked.Failure.Succeeded() && Acked.Bytes == Ack.size() && Closed;
    }

    [[nodiscard]] inline auto RunCrossExecutorServer(Tcp::acceptor& Acceptor, const std::size_t Count,
        std::atomic<std::size_t>& Failures) -> Net::awaitable<void>
    {
        std::array<std::byte, CrossExecutorPayloadBytes> Payload{};
        for (std::size_t Index = 0U; Index < Count; ++Index)
        {
            boost::system::error_code AcceptError;
            Tcp::socket Accepted(co_await Net::this_coro::executor);
            co_await Acceptor.async_accept(Accepted, Net::redirect_error(Net::use_awaitable, AcceptError));
            if (AcceptError)
            {
                std::fprintf(stderr, "cross-server index=%zu accept=%d\n", Index, AcceptError.value());
                Failures.fetch_add(1U, std::memory_order_relaxed);
                co_return;
            }
            boost::system::error_code ReadError;
            const auto Read = co_await Net::async_read(Accepted, Net::buffer(Payload),
                Net::redirect_error(Net::use_awaitable, ReadError));
            boost::system::error_code WriteError;
            if (!ReadError)
            {
                co_await Net::async_write(Accepted, Net::buffer(Payload, Read),
                    Net::redirect_error(Net::use_awaitable, WriteError));
            }
            std::array<std::byte, 1> Ack{};
            boost::system::error_code AckError;
            std::size_t AckBytes = 0;
            if (!ReadError && !WriteError)
            {
                AckBytes = co_await Net::async_read(Accepted, Net::buffer(Ack),
                    Net::redirect_error(Net::use_awaitable, AckError));
            }
            boost::system::error_code LingerError;
            boost::system::error_code CloseError;
            Accepted.set_option(Net::socket_base::linger(true, 0), LingerError);
            Accepted.close(CloseError);
            const bool AckValid = AckBytes == Ack.size() && Ack.front() == std::byte{0xA5};
            if (ReadError || WriteError || AckError || LingerError || CloseError || !AckValid)
            {
                std::fprintf(stderr, "cross-server index=%zu read=%d/%zu write=%d ack=%d/%zu "
                                     "ack_valid=%d linger=%d close=%d\n",
                    Index, ReadError.value(), Read, WriteError.value(), AckError.value(), AckBytes,
                    static_cast<int>(AckValid), LingerError.value(), CloseError.value());
                Failures.fetch_add(1U, std::memory_order_relaxed);
            }
        }
    }

    [[nodiscard]] inline auto RunControlDial(Dial::Dialer& Value, const Network::Target& Target,
        double& ControlDialMs)
        -> Net::awaitable<std::optional<std::expected<Tcp::socket, Prism::Fault::Failure>>>
    {
        const auto Begin = Clock::now();
        auto Result = co_await Value.Connect(Target);
        ControlDialMs = Milliseconds(Begin, Clock::now());
        co_return std::optional<std::expected<Tcp::socket, Prism::Fault::Failure>>(std::move(Result));
    }

    [[nodiscard]] inline auto RunCrossExecutorClient(CrossClientRequest Request)
        -> Net::awaitable<CrossMetric>
    {
        CrossMetric Metric{.ArmValue = Request.ArmValue};
        Metric.TotalMs.reserve(CrossExecutorSamples);
        Metric.ControlDialMs.reserve(CrossExecutorSamples);
        Metric.ExecutorHopMs.reserve(CrossExecutorSamples);
        Metric.TransferMs.reserve(CrossExecutorSamples);

        std::optional<Network::StreamEgress> Egress;
        if (Request.ArmValue == CrossArm::SameEgress)
            Egress.emplace(Network::StreamEgressOptions{Request.Worker, {}, std::chrono::seconds(1)});
        else if (Request.ArmValue == CrossArm::SharedEgress)
            Egress.emplace(Network::StreamEgressOptions{Request.Control, {}, std::chrono::seconds(1)});

        Dial::DialOptions Options;
        Options.Timeout = std::chrono::seconds(1);
        Options.EnableIpv6 = false;
        std::optional<Dial::Dialer> ControlDial;
        if (Request.ArmValue == CrossArm::ManualTransfer)
            ControlDial.emplace(Request.Control, std::move(Options));

        for (std::size_t Index = 0U; Index < CrossExecutorWarmups + CrossExecutorSamples; ++Index)
        {
            Prism::SharedTransmission Transport;
            double ControlDialMs = 0.0;
            double ExecutorHopMs = 0.0;
            double TransferMs = 0.0;
            const auto Begin = Clock::now();
            if (Egress)
            {
                auto Dialed = co_await Egress->Connect(Request.Target);
                EXPECT_TRUE(Dialed.has_value());
                if (Dialed)
                    Transport = std::move(*Dialed);
                else
                    std::fprintf(stderr, "cross-egress index=%zu code=%d native=%d\n", Index,
                        static_cast<int>(Dialed.error().Code), Dialed.error().Native.value());
            }
            else
            {
                auto Dialed = co_await Net::co_spawn(Request.Control,
                    RunControlDial(*ControlDial, Request.Target, ControlDialMs), Net::use_awaitable);
                const auto AfterHop = Clock::now();
                ExecutorHopMs = (std::max)(0.0, Milliseconds(Begin, AfterHop) - ControlDialMs);
                EXPECT_TRUE(Dialed.has_value() && Dialed->has_value());
                if (Dialed && *Dialed)
                {
                    const auto TransferBegin = Clock::now();
                    auto Transferred = Network::Tcp::MoveAcceptedSocket(std::move(**Dialed), Request.Worker);
                    TransferMs = Milliseconds(TransferBegin, Clock::now());
                    EXPECT_TRUE(Transferred.has_value());
                    if (Transferred)
                        Transport = std::make_shared<Prism::Transport::Reliable>(std::move(*Transferred));
                }
            }
            const auto End = Clock::now();
            EXPECT_TRUE(Transport != nullptr);
            if (!Transport)
                continue;
            if (co_await EchoAndClose(Transport))
                Request.Echoed.fetch_add(1U, std::memory_order_relaxed);
            if (Index >= CrossExecutorWarmups)
            {
                Metric.TotalMs.push_back(Milliseconds(Begin, End));
                Metric.ControlDialMs.push_back(ControlDialMs);
                Metric.ExecutorHopMs.push_back(ExecutorHopMs);
                Metric.TransferMs.push_back(TransferMs);
            }
        }
        co_return Metric;
    }

    inline auto PrintCrossMetric(const CrossMetric& Result) -> void
    {
        const auto Name = CrossArmName(Result.ArmValue);
        std::printf("t397-cross arm=%.*s samples=%zu total_median_ms=%.6f total_p95_ms=%.6f "
                    "total_p99_ms=%.6f echoed=%zu server_failures=%zu",
            static_cast<int>(Name.size()), Name.data(), Result.TotalMs.size(), Median(Result.TotalMs),
            Percentile(Result.TotalMs, 0.95), Percentile(Result.TotalMs, 0.99), Result.Echoed,
            Result.ServerFailures);
        if (Result.ArmValue == CrossArm::ManualTransfer)
        {
            std::printf(" control_dial_median_ms=%.6f executor_hop_median_ms=%.6f "
                        "transfer_median_ms=%.6f transfer_p95_ms=%.6f",
                Median(Result.ControlDialMs), Median(Result.ExecutorHopMs), Median(Result.TransferMs),
                Percentile(Result.TransferMs, 0.95));
        }
        std::printf("\n");
    }

    inline auto RunCrossExecutorCase(const CrossArm Value) -> CrossMetric
    {
        Net::io_context ControlContext;
        Net::io_context WorkerContext;
        const auto Control = Net::make_strand(ControlContext);
        const auto Worker = Net::make_strand(WorkerContext);
        Tcp::acceptor Acceptor(ControlContext, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        const auto Target = MakeTarget(Acceptor.local_endpoint().port());
        auto ControlWork = Net::make_work_guard(ControlContext);
        std::atomic<std::size_t> Echoed{0};
        std::atomic<std::size_t> ServerFailures{0};
        std::optional<CrossMetric> ClientResult;
        std::exception_ptr ClientFailure;
        std::exception_ptr ServerFailure;

        Net::co_spawn(Control,
            RunCrossExecutorServer(Acceptor, CrossExecutorWarmups + CrossExecutorSamples, ServerFailures),
            [&ServerFailure](const std::exception_ptr Failure) { ServerFailure = Failure; });
        std::thread ControlThread([&ControlContext] { ControlContext.run(); });
        Net::co_spawn(Worker,
            RunCrossExecutorClient(CrossClientRequest{Value, Target, Control, Worker, Echoed}),
            [&ClientResult, &ClientFailure](const std::exception_ptr Failure, CrossMetric Result)
            {
                ClientFailure = Failure;
                ClientResult.emplace(std::move(Result));
            });
        WorkerContext.run();
        if (Echoed.load(std::memory_order_relaxed) != CrossExecutorWarmups + CrossExecutorSamples)
        {
            Net::post(Control, [&Acceptor]
                {
                    boost::system::error_code Error;
                    Acceptor.cancel(Error);
                    Acceptor.close(Error);
                });
        }
        ControlWork.reset();
        ControlThread.join();
        boost::system::error_code CloseError;
        Acceptor.close(CloseError);

        if (ClientFailure)
            std::rethrow_exception(ClientFailure);
        if (ServerFailure)
            std::rethrow_exception(ServerFailure);
        EXPECT_TRUE(ClientResult.has_value());
        CrossMetric Result = ClientResult ? std::move(*ClientResult) : CrossMetric{.ArmValue = Value};
        Result.Echoed = Echoed.load(std::memory_order_relaxed);
        Result.ServerFailures = ServerFailures.load(std::memory_order_relaxed);
        PrintCrossMetric(Result);
        return Result;
    }

    [[nodiscard]] inline auto RunShortRequestServer(Tcp::acceptor& Acceptor, const std::size_t Count)
        -> Net::awaitable<void>
    {
        std::array<std::byte, ShortRequestPayloadBytes> Payload{};
        Payload.fill(std::byte{0x5A});
        for (std::size_t Index = 0U; Index < Count; ++Index)
        {
            boost::system::error_code Error;
            Tcp::socket Socket(co_await Net::this_coro::executor);
            co_await Acceptor.async_accept(Socket, Net::redirect_error(Net::use_awaitable, Error));
            if (Error)
                co_return;
            const auto Read = co_await Net::async_read(Socket, Net::buffer(Payload),
                Net::redirect_error(Net::use_awaitable, Error));
            if (!Error)
            {
                co_await Net::async_write(Socket, Net::buffer(Payload, Read),
                    Net::redirect_error(Net::use_awaitable, Error));
            }
            Socket.close();
        }
    }

    [[nodiscard]] inline auto RunShortRequestClient(ShortRequestClientRequest Request) -> Net::awaitable<void>
    {
        Request.Samples.reserve(ShortRequestSamples);
        std::array<std::byte, ShortRequestPayloadBytes> Payload{};
        Payload.fill(std::byte{0x5A});
        for (std::size_t Index = 0U; Index < ShortRequestWarmups + ShortRequestSamples; ++Index)
        {
            const auto Begin = Clock::now();
            auto Result = co_await Request.Value.Connect(Request.Target);
            EXPECT_TRUE(Result.has_value());
            if (Result)
            {
                boost::system::error_code Error;
                co_await Net::async_write(*Result, Net::buffer(Payload),
                    Net::redirect_error(Net::use_awaitable, Error));
                const auto Read = co_await Net::async_read(*Result, Net::buffer(Payload),
                    Net::redirect_error(Net::use_awaitable, Error));
                EXPECT_FALSE(Error);
                EXPECT_EQ(Read, Payload.size());
                Result->close(Error);
                EXPECT_FALSE(Error);
            }
            else
            {
                Request.Acceptor.close();
                co_return;
            }
            if (Index >= ShortRequestWarmups)
                Request.Samples.push_back(Milliseconds(Begin, Clock::now()));
        }
        boost::system::error_code CloseError;
        Request.Acceptor.close(CloseError);
    }

    [[nodiscard]] inline auto RunArm(const Arm Value, const Net::any_io_executor Executor,
        const Network::Target& Target) -> Net::awaitable<ArmMetric>
    {
        ArmMetric Metric{.ArmValue = Value};
        Metric.TotalMs.reserve(MeasuredSamples);
        Metric.KernelMs.reserve(MeasuredSamples);
        const auto ProcessBegin = ReadProcessCost();
        Dial::DialOptions Options;
        Options.Timeout = std::chrono::seconds(1);
        Options.EnableIpv6 = false;
        Options.Connect = [&Metric](Dial::DialOptions::ConnectRequest Request,
                              Net::cancellation_slot Slot) -> Net::awaitable<boost::system::error_code>
        {
            const auto Begin = Clock::now();
            boost::system::error_code Error;
            co_await Request.Socket.async_connect(Request.Endpoint,
                Net::bind_cancellation_slot(Slot, Net::redirect_error(Net::use_awaitable, Error)));
            Metric.KernelMs.push_back(Milliseconds(Begin, Clock::now()));
            co_return Error;
        };
        std::optional<Dial::Dialer> DialValue;
        if (Value == Arm::Dialer)
            DialValue.emplace(Executor, std::move(Options));
        std::optional<Network::StreamEgress> EgressValue;
        if (Value == Arm::StreamEgress)
            EgressValue.emplace(Network::StreamEgressOptions{Executor, {}, std::chrono::seconds(1)});
        for (std::size_t Index = 0U; Index < WarmupSamples + MeasuredSamples; ++Index)
        {
            double Elapsed = 0.0;
            switch (Value)
            {
            case Arm::Raw:
                Elapsed = co_await RunRaw(Executor, Target);
                break;
            case Arm::Dialer: {
                const auto KernelCount = Metric.KernelMs.size();
                Elapsed = co_await RunDialer(*DialValue, Target, Metric.KernelMs);
                if (Index < WarmupSamples)
                    Metric.KernelMs.resize(KernelCount);
                break;
            }
            case Arm::StreamEgress:
                Elapsed = co_await RunStreamEgress(*EgressValue, Target);
                break;
            case Arm::ShortRequest:
                break;
            }
            if (Index >= WarmupSamples)
                Metric.TotalMs.push_back(Elapsed);
        }
        const auto ProcessEnd = ReadProcessCost();
        Metric.CpuMs =
            static_cast<double>(ProcessEnd.Cpu100Nanoseconds - ProcessBegin.Cpu100Nanoseconds) / 10000.0;
        Metric.CpuCycles = ProcessEnd.CpuCycles - ProcessBegin.CpuCycles;
        Metric.PeakPrivateBytes = ProcessEnd.PeakPrivateBytes;
        co_return Metric;
    }

    inline auto PrintMetric(const ArmMetric& Result) -> void
    {
        const auto Name = ArmName(Result.ArmValue);
        std::printf("t396-dial arm=%.*s samples=%zu total_median_ms=%.6f total_p95_ms=%.6f "
                    "total_p99_ms=%.6f total_max_ms=%.6f cpu_ms=%.6f cpu_us_per_sample=%.6f "
                    "cpu_cycles=%llu cpu_cycles_per_sample=%.6f peak_private_bytes=%llu",
            static_cast<int>(Name.size()), Name.data(), Result.TotalMs.size(), Median(Result.TotalMs),
            Percentile(Result.TotalMs, 0.95), Percentile(Result.TotalMs, 0.99),
            *std::max_element(Result.TotalMs.begin(), Result.TotalMs.end()), Result.CpuMs,
            Result.CpuMs * 1000.0 / static_cast<double>(Result.TotalMs.size()),
            static_cast<unsigned long long>(Result.CpuCycles),
            static_cast<double>(Result.CpuCycles) / static_cast<double>(Result.TotalMs.size()),
            static_cast<unsigned long long>(Result.PeakPrivateBytes));
        if (Result.ArmValue == Arm::Dialer)
        {
            std::vector<double> PostKernel;
            PostKernel.reserve(MeasuredSamples);
            for (std::size_t Index = 0U; Index < MeasuredSamples; ++Index)
                PostKernel.push_back(Result.TotalMs[Index] - Result.KernelMs[Index]);
            std::printf(" kernel_median_ms=%.6f kernel_p95_ms=%.6f post_kernel_median_ms=%.6f "
                        "post_kernel_p95_ms=%.6f",
                Median(Result.KernelMs), Percentile(Result.KernelMs, 0.95), Median(PostKernel),
                Percentile(PostKernel, 0.95));
        }
        std::printf("\n");
    }

    inline auto RunShortRequestCase() -> ArmMetric
    {
        Net::io_context Context;
        Tcp::acceptor Acceptor(Context, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        const auto Target = MakeTarget(Acceptor.local_endpoint().port());
        Dial::DialOptions Options;
        Options.Timeout = std::chrono::seconds(1);
        Options.EnableIpv6 = false;
        Dial::Dialer DialValue(Context.get_executor(), std::move(Options));
        auto Samples = std::make_shared<std::vector<double>>();
        std::exception_ptr Failure;
        const auto ProcessBegin = ReadProcessCost();
        Net::co_spawn(Context, RunShortRequestServer(Acceptor, ShortRequestWarmups + ShortRequestSamples),
            Net::detached);
        Net::co_spawn(Context,
            RunShortRequestClient(ShortRequestClientRequest{DialValue, Target, Acceptor, *Samples}),
            [&Failure](const std::exception_ptr Error) { Failure = Error; });
        Context.run();
        if (Failure)
            std::rethrow_exception(Failure);
        const auto ProcessEnd = ReadProcessCost();
        return ArmMetric{.ArmValue = Arm::ShortRequest,
            .TotalMs = std::move(*Samples),
            .CpuMs =
                static_cast<double>(ProcessEnd.Cpu100Nanoseconds - ProcessBegin.Cpu100Nanoseconds) / 10000.0,
            .CpuCycles = ProcessEnd.CpuCycles - ProcessBegin.CpuCycles,
            .PeakPrivateBytes = ProcessEnd.PeakPrivateBytes};
    }

    inline auto RunCase(const Arm Value) -> void
    {
        if (Value == Arm::ShortRequest)
        {
            auto Result = RunShortRequestCase();
            ASSERT_EQ(Result.TotalMs.size(), ShortRequestSamples);
            PrintMetric(Result);
            const auto TotalMilliseconds = std::accumulate(Result.TotalMs.begin(), Result.TotalMs.end(), 0.0);
            const auto Qps = TotalMilliseconds > 0.0
                ? static_cast<double>(Result.TotalMs.size()) * 1000.0 / TotalMilliseconds
                : 0.0;
            const auto Gibibytes =
                static_cast<double>(Result.TotalMs.size() * ShortRequestPayloadBytes * 2U) /
                static_cast<double>(1024ULL * 1024ULL * 1024ULL);
            std::printf("t396-short samples=%zu elapsed_ms=%.6f qps=%.6f p95_ms=%.6f p99_ms=%.6f "
                        "cpu_ms_per_gib=%.6f cpu_cycles_per_gib=%.6f peak_private_bytes=%llu\n",
                Result.TotalMs.size(), TotalMilliseconds, Qps, Percentile(Result.TotalMs, 0.95),
                Percentile(Result.TotalMs, 0.99), Result.CpuMs / Gibibytes,
                static_cast<double>(Result.CpuCycles) / Gibibytes,
                static_cast<unsigned long long>(Result.PeakPrivateBytes));
            return;
        }
        Net::io_context Context;
        Tcp::acceptor Acceptor(Context, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        const auto Target = MakeTarget(Acceptor.local_endpoint().port());
        Net::co_spawn(Context, RunAcceptLoop(Acceptor, WarmupSamples + MeasuredSamples), Net::detached);

        std::optional<ArmMetric> Result;
        std::exception_ptr Failure;
        Net::co_spawn(Context, RunArm(Value, Context.get_executor(), Target),
            [&Result, &Failure](const std::exception_ptr Error, ArmMetric Value)
            {
                Failure = Error;
                Result = std::move(Value);
            });
        Context.run();
        Acceptor.close();
        if (Failure)
            std::rethrow_exception(Failure);
        ASSERT_TRUE(Result.has_value());
        ASSERT_EQ(Result->TotalMs.size(), MeasuredSamples);
        PrintMetric(*Result);
        EXPECT_TRUE(Result->TotalMs.empty() == false);
    }

    inline auto RunAndVerifyCrossCase(const CrossArm Value) -> void
    {
        const auto Result = RunCrossExecutorCase(Value);
        ASSERT_EQ(Result.TotalMs.size(), CrossExecutorSamples);
        EXPECT_EQ(Result.Echoed, CrossExecutorWarmups + CrossExecutorSamples);
        EXPECT_EQ(Result.ServerFailures, 0U);
        EXPECT_FALSE(Result.TotalMs.empty());
        if (Value == CrossArm::ManualTransfer)
        {
            EXPECT_EQ(Result.ControlDialMs.size(), CrossExecutorSamples);
            EXPECT_EQ(Result.ExecutorHopMs.size(), CrossExecutorSamples);
            EXPECT_EQ(Result.TransferMs.size(), CrossExecutorSamples);
        }
    }

    TEST(DialerLatencyPerf, RawLoopback)
    {
        RunCase(Arm::Raw);
    }

    TEST(DialerLatencyPerf, SingleCandidate)
    {
        RunCase(Arm::Dialer);
    }

    TEST(DialerLatencyPerf, StreamEgressSameExecutor)
    {
        RunCase(Arm::StreamEgress);
    }

    TEST(DialerLatencyPerf, ShortRequest)
    {
        RunCase(Arm::ShortRequest);
    }

    TEST(DialerLatencyPerf, CrossExecutorSameEgress)
    {
        RunAndVerifyCrossCase(CrossArm::SameEgress);
    }

    TEST(DialerLatencyPerf, CrossExecutorSharedControlEgress)
    {
        RunAndVerifyCrossCase(CrossArm::SharedEgress);
    }

    TEST(DialerLatencyPerf, CrossExecutorManualTransfer)
    {
        RunAndVerifyCrossCase(CrossArm::ManualTransfer);
    }
} // namespace
