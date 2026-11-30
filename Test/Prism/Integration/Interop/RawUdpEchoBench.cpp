/**
 * @file RawUdpEchoBench.cpp
 * @brief 与 SS2022 UDP 外部基准同形的 raw loopback 控制。
 * @details 每次 exchange 新建 socket，测量 open/send/receive/close 并校验回显。
 */

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "RawUdpQpcTrace.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Qpc = Prism::Testing::RawUdpQpcTrace;
    using Udp = Net::ip::udp;
    using Clock = std::chrono::steady_clock;

    struct Options final
    {
        std::uint16_t TargetPort{0};
        std::size_t WarmupPackets{256};
        std::size_t MeasuredPackets{16384};
        std::size_t PayloadBytes{512};
        std::size_t TraceStride{64};
        std::chrono::milliseconds Timeout{2000};
        std::string TraceFile;
        bool Connected{false};
        bool Bound{false};
    };

    struct ReceiveResult final
    {
        std::size_t Bytes{0};
        boost::system::error_code Error;
        Udp::endpoint Peer;
    };

    struct Measurement final
    {
        std::vector<std::chrono::nanoseconds> RoundTrips;
        std::uint64_t ElapsedNanoseconds{0};
    };

    [[nodiscard]] auto ParseInteger(const std::string_view Text, std::uint64_t& Value) -> bool
    {
        const auto* End = Text.data() + Text.size();
        const auto Result = std::from_chars(Text.data(), End, Value);
        return Result.ec == std::errc{} && Result.ptr == End;
    }

    [[nodiscard]] auto RequireValue(int& Index, const int Argc, char* Argv[]) -> std::string_view
    {
        if (Index + 1 >= Argc)
            throw std::invalid_argument("missing raw UDP benchmark option value");
        return Argv[++Index];
    }

    [[nodiscard]] auto ParseOptions(const int Argc, char* Argv[]) -> std::optional<Options>
    {
        Options Result;
        for (int Index = 1; Index < Argc; ++Index)
        {
            const std::string_view Argument = Argv[Index];
            std::uint64_t Value = 0;
            if (Argument == "--target-port")
            {
                if (!ParseInteger(RequireValue(Index, Argc, Argv), Value) || Value == 0 || Value > 65535)
                    return std::nullopt;
                Result.TargetPort = static_cast<std::uint16_t>(Value);
            }
            else if (Argument == "--warmup-packets")
            {
                if (!ParseInteger(RequireValue(Index, Argc, Argv), Value))
                    return std::nullopt;
                Result.WarmupPackets = static_cast<std::size_t>(Value);
            }
            else if (Argument == "--packets")
            {
                if (!ParseInteger(RequireValue(Index, Argc, Argv), Value) || Value == 0)
                    return std::nullopt;
                Result.MeasuredPackets = static_cast<std::size_t>(Value);
            }
            else if (Argument == "--payload-bytes")
            {
                if (!ParseInteger(RequireValue(Index, Argc, Argv), Value) || Value == 0 || Value > 65507)
                    return std::nullopt;
                Result.PayloadBytes = static_cast<std::size_t>(Value);
            }
            else if (Argument == "--timeout-ms")
            {
                if (!ParseInteger(RequireValue(Index, Argc, Argv), Value) || Value == 0 ||
                    Value > static_cast<std::uint64_t>(std::numeric_limits<std::int32_t>::max()))
                    return std::nullopt;
                Result.Timeout = std::chrono::milliseconds(Value);
            }
            else if (Argument == "--trace-stride")
            {
                if (!ParseInteger(RequireValue(Index, Argc, Argv), Value) || Value == 0)
                    return std::nullopt;
                Result.TraceStride = static_cast<std::size_t>(Value);
            }
            else if (Argument == "--trace-file")
                Result.TraceFile = RequireValue(Index, Argc, Argv);
            else if (Argument == "--connected")
                Result.Connected = true;
            else if (Argument == "--bound")
                Result.Bound = true;
            else
                return std::nullopt;
        }
        if (Result.TargetPort == 0 || Result.TraceFile.empty() || (Result.Connected && Result.Bound))
            return std::nullopt;
        return Result;
    }

    [[nodiscard]] auto MakePayload(const std::size_t PacketIndex, const std::size_t Size)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Payload(Size);
        for (std::size_t Offset = 0; Offset < Payload.size(); ++Offset)
        {
            Payload[Offset] =
                static_cast<std::uint8_t>((PacketIndex * 131U + Offset * 17U + (PacketIndex >> 7U)) & 0xFFU);
        }
        return Payload;
    }

    [[nodiscard]] auto Elapsed(const Clock::time_point Started) -> std::uint64_t
    {
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - Started).count());
    }

    [[nodiscard]] auto ReceiveOne(Udp::socket& Socket, Net::steady_timer& Deadline,
        const std::span<std::uint8_t> Buffer, const std::chrono::milliseconds Timeout, const bool Connected,
        const Udp::endpoint Target) -> Net::awaitable<ReceiveResult>
    {
        Udp::endpoint Peer;
        boost::system::error_code ReceiveError;
        boost::system::error_code TimerError;
        Deadline.expires_after(Timeout);
        using Net::experimental::awaitable_operators::operator||;
        if (Connected)
        {
            const auto Result = co_await (Socket.async_receive(Net::buffer(Buffer.data(), Buffer.size()),
                                              Net::redirect_error(Net::use_awaitable, ReceiveError)) ||
                Deadline.async_wait(Net::redirect_error(Net::use_awaitable, TimerError)));
            if (Result.index() == 1)
                co_return ReceiveResult{0, Net::error::timed_out, {}};
            Deadline.cancel();
            co_return ReceiveResult{std::get<0>(Result), ReceiveError, Target};
        }
        const auto Result = co_await (Socket.async_receive_from(Net::buffer(Buffer.data(), Buffer.size()),
                                          Peer, Net::redirect_error(Net::use_awaitable, ReceiveError)) ||
            Deadline.async_wait(Net::redirect_error(Net::use_awaitable, TimerError)));
        if (Result.index() == 1)
            co_return ReceiveResult{0, Net::error::timed_out, {}};
        Deadline.cancel();
        co_return ReceiveResult{std::get<0>(Result), ReceiveError, Peer};
    }

    [[nodiscard]] auto Quantile(const std::vector<std::chrono::nanoseconds>& Values, const double Q)
        -> std::uint64_t
    {
        if (Values.empty())
            return 0;
        auto Sorted = Values;
        std::sort(Sorted.begin(), Sorted.end());
        const auto Index = std::min(Sorted.size() - 1,
            static_cast<std::size_t>(std::ceil(static_cast<double>(Sorted.size()) * Q)) - 1);
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(Sorted[Index]).count());
    }

    [[nodiscard]] auto Run(const Options& OptionsValue) -> Measurement
    {
        std::FILE* Trace = std::fopen(OptionsValue.TraceFile.c_str(), "wb");
        if (Trace == nullptr)
            throw std::runtime_error("raw UDP trace file open failed");
        Net::io_context Io;
        Net::steady_timer Deadline(Io);
        const Udp::endpoint Target(Net::ip::address_v4::loopback(), OptionsValue.TargetPort);
        std::vector<std::uint8_t> Response(OptionsValue.PayloadBytes);
        Measurement Result;
        Result.RoundTrips.reserve(OptionsValue.MeasuredPackets);
        const auto TotalPackets = OptionsValue.WarmupPackets + OptionsValue.MeasuredPackets;
        const auto TotalStarted = Clock::now();
        auto MeasuredStarted = TotalStarted;

        auto Operation = [&]() -> Net::awaitable<void>
        {
            for (std::size_t Index = 0; Index < TotalPackets; ++Index)
            {
                if (Index == OptionsValue.WarmupPackets)
                    MeasuredStarted = Clock::now();
                const auto PacketIndex = Index + 1;
                auto Payload = MakePayload(PacketIndex, OptionsValue.PayloadBytes);
                const auto IsTraceSample =
                    Index >= OptionsValue.WarmupPackets && Index % OptionsValue.TraceStride == 0;
                std::uint64_t ClientSendStartQpc = 0;
                if (IsTraceSample)
                {
                    ClientSendStartQpc = Qpc::Now();
                    Qpc::WriteClientHeader(Payload, PacketIndex, ClientSendStartQpc);
                }
                const auto PacketStarted = Clock::now();
                Udp::socket Socket(Io);
                boost::system::error_code Error;
                const auto OpenStarted = Clock::now();
                Socket.open(Target.protocol(), Error);
                const auto OpenNs = Elapsed(OpenStarted);
                if (Error)
                    throw std::runtime_error("raw UDP socket open failed: " + Error.message());

                std::uint64_t BindNs = 0;
                if (OptionsValue.Bound)
                {
                    const auto BindStarted = Clock::now();
                    Socket.bind(Udp::endpoint(Target.protocol(), 0), Error);
                    if (Error)
                        throw std::runtime_error("raw UDP socket bind failed: " + Error.message());
                    BindNs = Elapsed(BindStarted);
                }

                std::uint64_t ConnectNs = 0;
                if (OptionsValue.Connected)
                {
                    const auto ConnectStarted = Clock::now();
                    Socket.connect(Target, Error);
                    if (Error)
                        throw std::runtime_error("raw UDP socket connect failed: " + Error.message());
                    ConnectNs = Elapsed(ConnectStarted);
                }

                const auto SendStarted = Clock::now();
                std::size_t Sent = 0;
                if (OptionsValue.Connected)
                {
                    Sent = co_await Socket.async_send(Net::buffer(Payload),
                        Net::redirect_error(Net::use_awaitable, Error));
                }
                else
                {
                    Sent = co_await Socket.async_send_to(Net::buffer(Payload), Target,
                        Net::redirect_error(Net::use_awaitable, Error));
                }
                const auto SendNs = Elapsed(SendStarted);
                const auto ClientSendCompletionQpc = IsTraceSample ? Qpc::Now() : 0;
                if (Error || Sent != Payload.size())
                    throw std::runtime_error("raw UDP send failed");

                const auto ReceiveStarted = Clock::now();
                const auto Received = co_await ReceiveOne(Socket, Deadline, Response, OptionsValue.Timeout,
                    OptionsValue.Connected, Target);
                const auto ReceiveNs = Elapsed(ReceiveStarted);
                const auto ClientReceiveCompletionQpc = IsTraceSample ? Qpc::Now() : 0;
                if (Received.Error)
                    throw std::runtime_error("raw UDP receive failed: " + Received.Error.message());
                const auto PayloadOffset = IsTraceSample ? Qpc::HeaderBytes : 0;
                if (Received.Peer != Target || Received.Bytes != Payload.size() ||
                    !std::equal(Payload.begin() + PayloadOffset, Payload.end(),
                        Response.begin() + PayloadOffset))
                {
                    throw std::runtime_error("raw UDP response mismatch");
                }
                std::optional<Qpc::TargetClock> TargetClock;
                if (IsTraceSample)
                {
                    TargetClock = Qpc::ReadTargetClock(Response);
                    if (!TargetClock || TargetClock->Sequence != PacketIndex ||
                        TargetClock->ClientSendStart != ClientSendStartQpc ||
                        TargetClock->TargetReceive < TargetClock->ClientSendStart ||
                        TargetClock->TargetSendStart < TargetClock->TargetReceive)
                    {
                        throw std::runtime_error("raw UDP QPC trace response is invalid");
                    }
                }

                const auto CloseStarted = Clock::now();
                Socket.close(Error);
                const auto CloseNs = Elapsed(CloseStarted);
                const auto TotalNs = Elapsed(PacketStarted);
                if (Error)
                    throw std::runtime_error("raw UDP socket close failed");
                if (Index >= OptionsValue.WarmupPackets)
                {
                    Result.RoundTrips.push_back(
                        std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - PacketStarted));
                    if (IsTraceSample)
                    {
                        const auto SendToTargetNs =
                            Qpc::DeltaNanoseconds(ClientSendStartQpc, TargetClock->TargetReceive);
                        const auto SendCompletionAfterTargetReceiveNs =
                            Qpc::DeltaNanoseconds(TargetClock->TargetReceive, ClientSendCompletionQpc);
                        const auto TargetProcessNs =
                            Qpc::DeltaNanoseconds(TargetClock->TargetReceive, TargetClock->TargetSendStart);
                        const auto SendCompletionAfterTargetSendNs =
                            Qpc::DeltaNanoseconds(TargetClock->TargetSendStart, ClientSendCompletionQpc);
                        const auto TargetSendToClientReceiveNs =
                            Qpc::DeltaNanoseconds(TargetClock->TargetSendStart, ClientReceiveCompletionQpc);
                        (void)std::fprintf(Trace,
                            "{\"sequence\":%zu,\"qpc_frequency\":%llu,"
                            "\"client_send_start_qpc\":%llu,"
                            "\"target_receive_qpc\":%llu,\"target_send_start_qpc\":%llu,"
                            "\"client_send_completion_qpc\":%llu,"
                            "\"client_receive_completion_qpc\":%llu,"
                            "\"send_to_target_ns\":%llu,"
                            "\"send_completion_after_target_receive_ns\":%lld,"
                            "\"target_process_ns\":%llu,"
                            "\"send_completion_after_target_send_ns\":%lld,"
                            "\"target_send_to_client_receive_ns\":%lld,"
                            "\"exchange_total_ns\":%llu,\"open_ns\":%llu,"
                            "\"bind_ns\":%llu,\"connect_ns\":%llu,"
                            "\"send_ns\":%llu,\"receive_ns\":%llu,\"close_ns\":%llu,"
                            "\"connected\":%s,\"bound\":%s,"
                            "\"failed\":false}\n",
                            PacketIndex, static_cast<unsigned long long>(Qpc::Frequency()),
                            static_cast<unsigned long long>(ClientSendStartQpc),
                            static_cast<unsigned long long>(TargetClock->TargetReceive),
                            static_cast<unsigned long long>(TargetClock->TargetSendStart),
                            static_cast<unsigned long long>(ClientSendCompletionQpc),
                            static_cast<unsigned long long>(ClientReceiveCompletionQpc),
                            static_cast<unsigned long long>(SendToTargetNs),
                            static_cast<long long>(SendCompletionAfterTargetReceiveNs),
                            static_cast<unsigned long long>(TargetProcessNs),
                            static_cast<long long>(SendCompletionAfterTargetSendNs),
                            static_cast<long long>(TargetSendToClientReceiveNs),
                            static_cast<unsigned long long>(TotalNs), static_cast<unsigned long long>(OpenNs),
                            static_cast<unsigned long long>(BindNs),
                            static_cast<unsigned long long>(ConnectNs),
                            static_cast<unsigned long long>(SendNs),
                            static_cast<unsigned long long>(ReceiveNs),
                            static_cast<unsigned long long>(CloseNs),
                            OptionsValue.Connected ? "true" : "false", OptionsValue.Bound ? "true" : "false");
                        (void)std::fflush(Trace);
                    }
                }
            }
        };

        std::exception_ptr Failure;
        Net::co_spawn(Io, Operation(), [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        (void)std::fclose(Trace);
        if (Failure)
            std::rethrow_exception(Failure);
        Result.ElapsedNanoseconds = Elapsed(MeasuredStarted);
        if (Result.RoundTrips.size() != OptionsValue.MeasuredPackets)
            throw std::runtime_error("raw UDP measured packet count mismatch");
        return Result;
    }
} // namespace

auto main(const int Argc, char* Argv[]) -> int
{
    try
    {
        const auto OptionsValue = ParseOptions(Argc, Argv);
        if (!OptionsValue)
        {
            std::fprintf(stderr, "invalid raw UDP benchmark arguments\n");
            return 2;
        }
        const auto Result = Run(*OptionsValue);
        const auto MeasuredPayload = static_cast<std::uint64_t>(OptionsValue->MeasuredPackets) *
            static_cast<std::uint64_t>(OptionsValue->PayloadBytes);
        const auto Seconds = static_cast<double>(Result.ElapsedNanoseconds) / 1'000'000'000.0;
        const auto MiBPerSecond =
            Seconds > 0 ? static_cast<double>(MeasuredPayload * 2U) / Seconds / 1'048'576.0 : 0.0;
        std::printf("RESULT status=complete packets=%zu warmup=%zu payload_bytes=%zu "
                    "effective_bytes=%llu elapsed_ns=%llu mib_per_second=%.9f "
                    "rtt_p50_ns=%llu rtt_p95_ns=%llu rtt_p99_ns=%llu qpc_frequency=%llu "
                    "mode=%s\n",
            OptionsValue->MeasuredPackets, OptionsValue->WarmupPackets, OptionsValue->PayloadBytes,
            static_cast<unsigned long long>(MeasuredPayload * 2U),
            static_cast<unsigned long long>(Result.ElapsedNanoseconds), MiBPerSecond,
            static_cast<unsigned long long>(Quantile(Result.RoundTrips, 0.50)),
            static_cast<unsigned long long>(Quantile(Result.RoundTrips, 0.95)),
            static_cast<unsigned long long>(Quantile(Result.RoundTrips, 0.99)),
            static_cast<unsigned long long>(Qpc::Frequency()),
            OptionsValue->Connected ? "connected" : (OptionsValue->Bound ? "bound" : "baseline"));
        return 0;
    }
    catch (const std::exception& Error)
    {
        std::fprintf(stderr, "RESULT status=failed reason=%s\n", Error.what());
        return 1;
    }
}
