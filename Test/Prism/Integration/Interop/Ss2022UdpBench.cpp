/**
 * @file Ss2022UdpBench.cpp
 * @brief 外部 SS2022 UDP 往返、单飞和固定 offered-rate 容量基准客户端。
 * @details 使用唯一 nonce 逐包发送带目标的 SIP022 数据报，校验服务端响应、
 *          回显来源、客户端 session 与完整载荷，并分别记录背压、发送、
 *          完成、超时、迟到/重复响应以及 RTT 和事件间隔。
 */

#include <Prism/Foundation/Utility/Crypto/Base64.hpp>
#include <Prism/Protocols/Shadowsocks2022/Shadowsocks2022.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <functional>
#include <limits>
#include <optional>
#include <queue>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "RawUdpQpcTrace.hpp"
#include "Ss2022UdpBenchSupport.hpp"

namespace
{
    namespace BenchDetail = Prism::Testing::Ss2022UdpBenchDetail;
    namespace Net = boost::asio;
    namespace Qpc = Prism::Testing::RawUdpQpcTrace;
    namespace Ss = Prism::Shadowsocks2022;
    using Udp = Net::ip::udp;
    using Clock = std::chrono::steady_clock;

    inline constexpr std::uint64_t MaximumOfferedPps = 1'000'000'000;

    struct Options final
    {
        std::uint16_t ServerPort{0};
        std::uint16_t TargetPort{0};
        std::array<std::uint8_t, 16> Psk{};
        std::size_t WarmupPackets{128}, MeasuredPackets{16384};
        std::size_t PayloadBytes{512}, InFlight{1};
        std::uint64_t OfferedPps{0};
        std::size_t TraceStride{0};
        std::chrono::milliseconds Timeout{2000};
        std::chrono::milliseconds LateWindow{100};
        std::string TraceFile;
    };
    struct BatchResult final
    {
        std::vector<std::chrono::nanoseconds> RoundTrips;
        std::vector<std::chrono::nanoseconds> SendIntervals;
        std::vector<std::chrono::nanoseconds> CompletionIntervals;
        std::uint64_t ElapsedNanoseconds{0};
        std::uint64_t OfferedScheduleNanoseconds{0};
        std::size_t Offered{0}, Accepted{0}, Completed{0}, Timeouts{0};
        std::size_t Duplicates{0}, WindowRejected{0}, SendFailures{0}, MaxInFlight{0};
    };
    struct Measurement final
    {
        BatchResult Batch;
        std::uint64_t TotalElapsedNanoseconds{0};
    };
    struct ReceiveResult final
    {
        std::size_t Bytes{0};
        Udp::endpoint Peer;
        boost::system::error_code Error;
    };
    struct ReceiveInput final
    {
        Udp::socket& Socket;
        Net::steady_timer& Deadline;
        std::span<std::uint8_t> Buffer;
        Clock::time_point DeadlineAt;
    };
    struct PendingRequest final
    {
        std::vector<std::uint8_t> Payload;
        Clock::time_point Started;
        std::size_t Sequence{0};
        std::uint64_t ClientSendStartQpc{0};
        bool Traced{false};
    };
    struct BatchInput final
    {
        std::size_t FirstPacketIndex{0};
        std::size_t Count{0};
        bool Record{false};
    };
    struct BatchState final
    {
        std::unordered_map<std::uint64_t, PendingRequest> Pending;
        std::unordered_set<std::uint64_t> KnownKeys;
        std::priority_queue<std::tuple<Clock::time_point, std::uint64_t>,
            std::vector<std::tuple<Clock::time_point, std::uint64_t>>, std::greater<>>
            Deadlines;
        std::optional<Clock::time_point> LastAccepted;
        std::optional<Clock::time_point> LastCompleted;
        std::vector<std::chrono::nanoseconds> RoundTrips;
        std::vector<std::chrono::nanoseconds> SendIntervals;
        std::vector<std::chrono::nanoseconds> CompletionIntervals;
        Clock::time_point ScheduleStart;
        Clock::time_point NextDue;
        std::uint64_t ElapsedNanoseconds{0};
        std::uint64_t OfferedScheduleNanoseconds{0};
        std::size_t Total{0}, Offered{0}, Accepted{0}, Completed{0};
        std::size_t Timeouts{0}, Duplicates{0}, WindowRejected{0};
        std::size_t SendFailures{0}, MaxInFlight{0};
        bool Record{false};
    };
    struct RunContext final
    {
        const Options& OptionsValue;
        Udp::socket& Socket;
        Net::steady_timer& Deadline;
        std::span<std::uint8_t> ResponseBuffer;
        std::span<const std::uint8_t> SessionId;
        const Udp::endpoint& Server;
        const Ss::Address& Target;
        std::FILE* ClientTrace{nullptr};
    };
    struct TraceOwner final
    {
        explicit TraceOwner(const std::string& Path)
        {
            if (!Path.empty())
            {
                Handle_ = std::fopen(Path.c_str(), "wb");
                if (Handle_ == nullptr)
                {
                    throw std::runtime_error("SS2022 UDP client trace file open failed");
                }
            }
        }
        ~TraceOwner()
        {
            if (Handle_ != nullptr)
            {
                (void)std::fclose(Handle_);
            }
        }
        TraceOwner(const TraceOwner&) = delete;
        TraceOwner& operator=(const TraceOwner&) = delete;
        std::FILE* Handle_{nullptr};
    };

    [[nodiscard]] auto ParseInteger(std::string_view Text, std::uint64_t& Value) -> bool
    {
        const auto* Begin = Text.data();
        const auto* End = Begin + Text.size();
        const auto Result = std::from_chars(Begin, End, Value);
        return Result.ec == std::errc{} && Result.ptr == End;
    }
    [[nodiscard]] auto RequireValue(int& Index, int Argc, char* Argv[]) -> std::string_view
    {
        if (Index + 1 >= Argc)
        {
            throw std::invalid_argument("missing benchmark option value");
        }
        return Argv[++Index];
    }
    [[nodiscard]] auto ParseOptions(int Argc, char* Argv[]) -> std::optional<Options>
    {
        Options Result;
        std::string_view PskText;
        for (int Index = 1; Index < Argc; ++Index)
        {
            const std::string_view Argument = Argv[Index];
            std::uint64_t Value = 0;
            if (Argument == "--server-port" || Argument == "--target-port")
            {
                if (!ParseInteger(RequireValue(Index, Argc, Argv), Value) || Value == 0 || Value > 65535)
                {
                    return std::nullopt;
                }
                if (Argument == "--server-port")
                {
                    Result.ServerPort = static_cast<std::uint16_t>(Value);
                }
                else
                {
                    Result.TargetPort = static_cast<std::uint16_t>(Value);
                }
            }
            else if (Argument == "--psk")
            {
                PskText = RequireValue(Index, Argc, Argv);
            }
            else if (Argument == "--warmup-packets" || Argument == "--packets" ||
                Argument == "--trace-stride")
            {
                const auto AllowsZero = Argument == "--warmup-packets";
                if (!ParseInteger(RequireValue(Index, Argc, Argv), Value) || (!AllowsZero && Value == 0) ||
                    Value > std::numeric_limits<std::size_t>::max())
                {
                    return std::nullopt;
                }
                if (Argument == "--warmup-packets")
                {
                    Result.WarmupPackets = static_cast<std::size_t>(Value);
                }
                else if (Argument == "--packets")
                {
                    Result.MeasuredPackets = static_cast<std::size_t>(Value);
                }
                else
                {
                    Result.TraceStride = static_cast<std::size_t>(Value);
                }
            }
            else if (Argument == "--payload-bytes")
            {
                if (!ParseInteger(RequireValue(Index, Argc, Argv), Value) || Value == 0 ||
                    Value > Ss::MaxUdpPayload)
                {
                    return std::nullopt;
                }
                Result.PayloadBytes = static_cast<std::size_t>(Value);
            }
            else if (Argument == "--in-flight")
            {
                if (!ParseInteger(RequireValue(Index, Argc, Argv), Value) || Value == 0 || Value > 256)
                {
                    return std::nullopt;
                }
                Result.InFlight = static_cast<std::size_t>(Value);
            }
            else if (Argument == "--offered-pps")
            {
                if (!ParseInteger(RequireValue(Index, Argc, Argv), Value) || Value > MaximumOfferedPps)
                {
                    return std::nullopt;
                }
                Result.OfferedPps = Value;
            }
            else if (Argument == "--trace-file")
            {
                Result.TraceFile = RequireValue(Index, Argc, Argv);
            }
            else if (Argument == "--timeout-ms" || Argument == "--late-window-ms")
            {
                const auto AllowsZero = Argument == "--late-window-ms";
                if (!ParseInteger(RequireValue(Index, Argc, Argv), Value) || (!AllowsZero && Value == 0) ||
                    Value > static_cast<std::uint64_t>(std::numeric_limits<std::int32_t>::max()))
                {
                    return std::nullopt;
                }
                if (Argument == "--timeout-ms")
                {
                    Result.Timeout = std::chrono::milliseconds(Value);
                }
                else
                {
                    Result.LateWindow = std::chrono::milliseconds(Value);
                }
            }
            else
            {
                return std::nullopt;
            }
        }
        if (Result.ServerPort == 0 || Result.TargetPort == 0 || PskText.empty() ||
            (Result.TraceStride == 0) != Result.TraceFile.empty() ||
            (Result.TraceStride != 0 && Result.PayloadBytes < Qpc::HeaderBytes + sizeof(std::uint64_t)))
        {
            return std::nullopt;
        }
        if (!BenchDetail::HasUniquePayloadIdentity(Result.PayloadBytes, Result.WarmupPackets,
                Result.MeasuredPackets))
        {
            return std::nullopt;
        }
        const auto DecodedPsk = Prism::Crypto::Base64Decode(PskText);
        if (DecodedPsk.size() != Result.Psk.size())
        {
            return std::nullopt;
        }
        std::memcpy(Result.Psk.data(), DecodedPsk.data(), Result.Psk.size());
        return Result;
    }
    [[nodiscard]] auto ReceiveOne(const ReceiveInput Input) -> Net::awaitable<ReceiveResult>
    {
        Udp::endpoint Peer;
        boost::system::error_code ReceiveError;
        boost::system::error_code TimerError;
        Input.Deadline.expires_at(Input.DeadlineAt);
        using Net::experimental::awaitable_operators::operator||;
        const auto Result =
            co_await (Input.Socket.async_receive_from(Net::buffer(Input.Buffer.data(), Input.Buffer.size()),
                          Peer, Net::redirect_error(Net::use_awaitable, ReceiveError)) ||
                Input.Deadline.async_wait(Net::redirect_error(Net::use_awaitable, TimerError)));
        if (Result.index() == 1)
        {
            Input.Deadline.cancel();
            // 默认 error_code 表示成功，timer 分支必须显式标记超时。
            co_return ReceiveResult{0, {}, Net::error::timed_out};
        }
        Input.Deadline.cancel();
        co_return ReceiveResult{std::get<0>(Result), std::move(Peer), ReceiveError};
    }
    [[nodiscard]] auto DecodeResponse(const Options& Request, std::span<const std::uint8_t> Response,
        std::span<const std::uint8_t> ClientSessionId) -> std::vector<std::uint8_t>
    {
        Ss::Address Source;
        std::vector<std::uint8_t> Payload;
        std::array<std::uint8_t, Ss::SessionIdLen> RemoteSessionId{};
        std::uint8_t HeaderType = 0;
        if (Ss::ParseUdpPacket(Ss::UdpParseInput{Request.Psk, Response, &Source, &Payload, nullptr, nullptr,
                nullptr, &HeaderType, &RemoteSessionId}) != Prism::Error::None)
        {
            throw std::runtime_error("SS2022 UDP response decode failed");
        }
        if (HeaderType != Ss::HeaderTypeServer || Source.Type != Ss::AddressType::Ipv4 ||
            Source.Host != "127.0.0.1" || Source.Port != Request.TargetPort)
        {
            throw std::runtime_error("SS2022 UDP response source mismatch");
        }
        if (ClientSessionId.size() != RemoteSessionId.size() ||
            !std::equal(ClientSessionId.begin(), ClientSessionId.end(), RemoteSessionId.begin()))
        {
            throw std::runtime_error("SS2022 UDP response client session mismatch");
        }
        return Payload;
    }

    void UpdateInterval(std::optional<Clock::time_point>& Last, const Clock::time_point Now,
        std::vector<std::chrono::nanoseconds>& Values)
    {
        if (Last)
        {
            Values.push_back(std::chrono::duration_cast<std::chrono::nanoseconds>(Now - *Last));
        }
        Last = Now;
    }

    void ExpirePending(RunContext& Context, BatchState& State, const Clock::time_point Now)
    {
        while (!State.Deadlines.empty() && std::get<0>(State.Deadlines.top()) <= Now)
        {
            const auto Entry = State.Deadlines.top();
            State.Deadlines.pop();
            const auto Found = State.Pending.find(std::get<1>(Entry));
            if (Found == State.Pending.end())
            {
                continue;
            }
            if (Found->second.Traced && Context.ClientTrace != nullptr)
            {
                (void)std::fprintf(Context.ClientTrace,
                    "{\"schema\":\"PrismT363Ss2022UdpTrace/1\",\"kind\":\"client_timeout\","
                    "\"sequence\":%llu,\"qpc_frequency\":%llu,\"send_start\":%llu,"
                    "\"deadline_complete\":%llu}\n",
                    static_cast<unsigned long long>(Found->second.Sequence),
                    static_cast<unsigned long long>(Qpc::Frequency()),
                    static_cast<unsigned long long>(Found->second.ClientSendStartQpc),
                    static_cast<unsigned long long>(Qpc::Now()));
                (void)std::fflush(Context.ClientTrace);
            }
            State.Pending.erase(Found);
            ++State.Timeouts;
        }
    }

    void SendRequest(RunContext& Context, BatchState& State, const std::size_t PacketIndex)
    {
        auto Payload = BenchDetail::MakePayload(PacketIndex, Context.OptionsValue.PayloadBytes);
        const auto IsTraceSample =
            Context.OptionsValue.TraceStride != 0 && PacketIndex % Context.OptionsValue.TraceStride == 0;
        std::uint64_t ClientSendStartQpc = 0;
        if (IsTraceSample)
        {
            ClientSendStartQpc = Qpc::Now();
            Qpc::WriteClientHeader(Payload, PacketIndex, ClientSendStartQpc);
        }
        const auto Wire = Ss::BuildUdpPacket(Ss::UdpBuildInput{Context.OptionsValue.Psk, PacketIndex,
            &Context.Target, Payload, Context.SessionId});
        if (Wire.empty())
        {
            throw std::runtime_error("SS2022 UDP request encode failed");
        }
        const auto PayloadOffset = IsTraceSample ? Qpc::HeaderBytes : 0;
        const auto Key = BenchDetail::Fingerprint(Payload, PayloadOffset);
        if (State.KnownKeys.contains(Key))
        {
            throw std::runtime_error("SS2022 UDP pending payload fingerprint collision");
        }
        ++State.Offered;
        const auto PacketStarted = Clock::now();
        boost::system::error_code SendError;
        Context.Socket.send_to(Net::buffer(Wire), Context.Server, 0, SendError);
        if (SendError)
        {
            ++State.SendFailures;
            if (IsTraceSample && Context.ClientTrace != nullptr)
            {
                (void)std::fprintf(Context.ClientTrace,
                    "{\"schema\":\"PrismT363Ss2022UdpTrace/1\",\"kind\":\"client_send_failed\","
                    "\"sequence\":%llu,\"qpc_frequency\":%llu,\"send_start\":%llu,"
                    "\"error_value\":%d}\n",
                    static_cast<unsigned long long>(PacketIndex),
                    static_cast<unsigned long long>(Qpc::Frequency()),
                    static_cast<unsigned long long>(ClientSendStartQpc), SendError.value());
                (void)std::fflush(Context.ClientTrace);
            }
            return;
        }
        if (IsTraceSample && Context.ClientTrace != nullptr)
        {
            const auto ClientPort = Context.Socket.local_endpoint().port();
            (void)std::fprintf(Context.ClientTrace,
                "{\"schema\":\"PrismT363Ss2022UdpTrace/1\",\"kind\":\"client_send\","
                "\"sequence\":%llu,\"qpc_frequency\":%llu,\"client_port\":%u,\"send_start\":%llu,"
                "\"send_submit_complete\":%llu}\n",
                static_cast<unsigned long long>(PacketIndex),
                static_cast<unsigned long long>(Qpc::Frequency()), static_cast<unsigned>(ClientPort),
                static_cast<unsigned long long>(ClientSendStartQpc),
                static_cast<unsigned long long>(Qpc::Now()));
            (void)std::fflush(Context.ClientTrace);
        }
        ++State.Accepted;
        State.KnownKeys.insert(Key);
        const auto [Found, Inserted] = State.Pending.emplace(Key,
            PendingRequest{
                .Payload = std::move(Payload),
                .Started = PacketStarted,
                .Sequence = PacketIndex,
                .ClientSendStartQpc = ClientSendStartQpc,
                .Traced = IsTraceSample,
            });
        if (!Inserted)
        {
            throw std::runtime_error("SS2022 UDP pending payload key already exists");
        }
        State.Deadlines.emplace(Found->second.Started + Context.OptionsValue.Timeout, Key);
        State.MaxInFlight = std::max(State.MaxInFlight, State.Pending.size());
        if (State.Record)
        {
            UpdateInterval(State.LastAccepted, PacketStarted, State.SendIntervals);
        }
    }

    void HandleResponse(RunContext& Context, BatchState& State, const ReceiveResult& Received)
    {
        const auto ReceivedAt = Clock::now();
        const auto ClientReceiveCompletionQpc = Context.OptionsValue.TraceStride != 0 ? Qpc::Now() : 0;
        ExpirePending(Context, State, ReceivedAt);
        if (Received.Peer != Context.Server)
        {
            throw std::runtime_error("SS2022 UDP response endpoint mismatch expected=" +
                Context.Server.address().to_string() + ":" + std::to_string(Context.Server.port()) +
                " actual=" + Received.Peer.address().to_string() + ":" +
                std::to_string(Received.Peer.port()));
        }
        auto ResponsePayload = DecodeResponse(Context.OptionsValue,
            std::span<const std::uint8_t>(Context.ResponseBuffer).first(Received.Bytes), Context.SessionId);
        const auto PrimaryKey = BenchDetail::Fingerprint(ResponsePayload);
        auto ResponseOffset = std::size_t{0};
        auto Key = PrimaryKey;
        auto Found = State.Pending.find(Key);
        if (Found == State.Pending.end() && Qpc::HasHeader(ResponsePayload))
        {
            ResponseOffset = Qpc::HeaderBytes;
            Key = BenchDetail::Fingerprint(ResponsePayload, ResponseOffset);
            Found = State.Pending.find(Key);
        }
        if (Found == State.Pending.end())
        {
            if (State.KnownKeys.contains(PrimaryKey) || State.KnownKeys.contains(Key))
            {
                if (Context.ClientTrace != nullptr && Qpc::HasHeader(ResponsePayload))
                {
                    const auto TargetClock = Qpc::ReadTargetClock(ResponsePayload);
                    (void)std::fprintf(Context.ClientTrace,
                        "{\"schema\":\"PrismT363Ss2022UdpTrace/1\","
                        "\"kind\":\"client_response_after_pending\","
                        "\"sequence\":%llu,\"qpc_frequency\":%llu,"
                        "\"target_receive\":%llu,\"target_send\":%llu,"
                        "\"receive_complete\":%llu}\n",
                        static_cast<unsigned long long>(TargetClock->Sequence),
                        static_cast<unsigned long long>(Qpc::Frequency()),
                        static_cast<unsigned long long>(TargetClock->TargetReceive),
                        static_cast<unsigned long long>(TargetClock->TargetSendStart),
                        static_cast<unsigned long long>(ClientReceiveCompletionQpc));
                    (void)std::fflush(Context.ClientTrace);
                }
                ++State.Duplicates;
                return;
            }
            throw std::runtime_error("SS2022 UDP response payload fingerprint is unknown");
        }
        if (Found->second.Payload.size() < ResponseOffset || ResponsePayload.size() < ResponseOffset ||
            Found->second.Payload.size() != ResponsePayload.size() ||
            !std::equal(Found->second.Payload.begin() + static_cast<std::ptrdiff_t>(ResponseOffset),
                Found->second.Payload.end(),
                ResponsePayload.begin() + static_cast<std::ptrdiff_t>(ResponseOffset)))
        {
            throw std::runtime_error("SS2022 UDP response payload mismatch");
        }
        if (Found->second.Traced)
        {
            const auto TargetClock = Qpc::ReadTargetClock(ResponsePayload);
            if (!TargetClock || TargetClock->Sequence != Found->second.Sequence ||
                TargetClock->ClientSendStart != Found->second.ClientSendStartQpc ||
                TargetClock->TargetReceive < TargetClock->ClientSendStart ||
                TargetClock->TargetSendStart < TargetClock->TargetReceive)
            {
                throw std::runtime_error("SS2022 UDP QPC response is invalid");
            }
            (void)std::fprintf(Context.ClientTrace,
                "{\"schema\":\"PrismT363Ss2022UdpTrace/1\",\"kind\":\"client_receive\","
                "\"sequence\":%llu,\"qpc_frequency\":%llu,"
                "\"send_submit\":%llu,\"target_receive\":%llu,"
                "\"target_send\":%llu,\"receive_complete\":%llu}\n",
                static_cast<unsigned long long>(Found->second.Sequence),
                static_cast<unsigned long long>(Qpc::Frequency()),
                static_cast<unsigned long long>(Found->second.ClientSendStartQpc),
                static_cast<unsigned long long>(TargetClock->TargetReceive),
                static_cast<unsigned long long>(TargetClock->TargetSendStart),
                static_cast<unsigned long long>(ClientReceiveCompletionQpc));
            (void)std::fflush(Context.ClientTrace);
        }
        if (State.Record)
        {
            State.RoundTrips.push_back(
                std::chrono::duration_cast<std::chrono::nanoseconds>(ReceivedAt - Found->second.Started));
            UpdateInterval(State.LastCompleted, ReceivedAt, State.CompletionIntervals);
        }
        State.Pending.erase(Found);
        ++State.Completed;
    }

    [[nodiscard]] auto WaitForEvent(RunContext& Context, BatchState& State)
        -> Net::awaitable<std::optional<ReceiveResult>>
    {
        auto DeadlineAt = State.NextDue;
        if (State.Offered < State.Total && Context.OptionsValue.OfferedPps != 0)
        {
            if (!State.Deadlines.empty())
            {
                DeadlineAt = std::min(DeadlineAt, std::get<0>(State.Deadlines.top()));
            }
        }
        else if (!State.Deadlines.empty())
        {
            DeadlineAt = std::get<0>(State.Deadlines.top());
        }
        const auto Received = co_await ReceiveOne(
            ReceiveInput{Context.Socket, Context.Deadline, Context.ResponseBuffer, DeadlineAt});
        if (Received.Error == Net::error::timed_out)
        {
            co_return std::nullopt;
        }
        if (Received.Error)
        {
            throw std::runtime_error("SS2022 UDP receive failed: " + Received.Error.message());
        }
        co_return Received;
    }

    [[nodiscard]] auto DrainLateResponses(RunContext& Context, BatchState& State) -> Net::awaitable<void>
    {
        if (Context.OptionsValue.LateWindow.count() == 0)
        {
            co_return;
        }
        const auto DeadlineAt = Clock::now() + Context.OptionsValue.LateWindow;
        while (Clock::now() < DeadlineAt)
        {
            const auto Received = co_await ReceiveOne(
                ReceiveInput{Context.Socket, Context.Deadline, Context.ResponseBuffer, DeadlineAt});
            if (Received.Error == Net::error::timed_out)
            {
                co_return;
            }
            if (Received.Error)
            {
                throw std::runtime_error(
                    "SS2022 UDP late-response receive failed: " + Received.Error.message());
            }
            HandleResponse(Context, State, Received);
        }
    }

    [[nodiscard]] auto RunBatch(RunContext& Context, const BatchInput Input) -> Net::awaitable<BatchResult>
    {
        BatchState State;
        State.Total = Input.Count;
        State.Record = Input.Record;
        State.ScheduleStart = Clock::now();
        State.NextDue = State.ScheduleStart;
        if (State.Record)
        {
            State.RoundTrips.reserve(Input.Count);
            State.SendIntervals.reserve(Input.Count);
            State.CompletionIntervals.reserve(Input.Count);
        }
        while (State.Offered < State.Total || !State.Pending.empty())
        {
            const auto Now = Clock::now();
            const auto HasOfferRemaining = State.Offered < State.Total;
            const auto IsOfferDue = Context.OptionsValue.OfferedPps == 0
                ? State.Pending.size() < Context.OptionsValue.InFlight
                : Now >= State.NextDue;
            if (HasOfferRemaining && IsOfferDue)
            {
                if (State.Pending.size() >= Context.OptionsValue.InFlight)
                {
                    ++State.Offered;
                    ++State.WindowRejected;
                }
                else
                {
                    SendRequest(Context, State, Input.FirstPacketIndex + State.Offered);
                }
                if (Context.OptionsValue.OfferedPps != 0)
                {
                    State.NextDue = State.ScheduleStart +
                        BenchDetail::ScheduleOffset(State.Offered, Context.OptionsValue.OfferedPps);
                }
                continue;
            }

            ExpirePending(Context, State, Clock::now());
            if (State.Offered == State.Total && State.Pending.empty())
            {
                break;
            }
            if (const auto Received = co_await WaitForEvent(Context, State); Received)
            {
                HandleResponse(Context, State, *Received);
            }
        }

        State.ElapsedNanoseconds = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - State.ScheduleStart).count());
        if (Context.OptionsValue.OfferedPps != 0 && State.Total > 1)
        {
            State.OfferedScheduleNanoseconds = static_cast<std::uint64_t>(
                BenchDetail::ScheduleOffset(State.Total - 1, Context.OptionsValue.OfferedPps).count());
        }
        co_await DrainLateResponses(Context, State);
        co_return BatchResult{
            .RoundTrips = std::move(State.RoundTrips),
            .SendIntervals = std::move(State.SendIntervals),
            .CompletionIntervals = std::move(State.CompletionIntervals),
            .ElapsedNanoseconds = State.ElapsedNanoseconds,
            .OfferedScheduleNanoseconds = State.OfferedScheduleNanoseconds,
            .Offered = State.Offered,
            .Accepted = State.Accepted,
            .Completed = State.Completed,
            .Timeouts = State.Timeouts,
            .Duplicates = State.Duplicates,
            .WindowRejected = State.WindowRejected,
            .SendFailures = State.SendFailures,
            .MaxInFlight = State.MaxInFlight,
        };
    }

    [[nodiscard]] auto Run(const Options& OptionsValue) -> Measurement
    {
        TraceOwner ClientTrace(OptionsValue.TraceFile);
        Net::io_context Io;
        Udp::socket Socket(Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        Net::steady_timer Deadline(Io);
        const Udp::endpoint Server(Net::ip::address_v4::loopback(), OptionsValue.ServerPort);
        const Ss::Address Target{Ss::AddressType::Ipv4, "127.0.0.1", OptionsValue.TargetPort};
        std::array<std::uint8_t, Ss::SessionIdLen> SessionId{};
        for (std::size_t Index = 0; Index < SessionId.size(); ++Index)
        {
            SessionId[Index] = static_cast<std::uint8_t>((Index + 1U) * 37U);
        }
        std::array<std::uint8_t, Ss::MaxUdpPayload + Ss::SeparateHdrLen + Ss::UdpTsLen + 64> ResponseBuffer{};
        RunContext Context{OptionsValue, Socket, Deadline, std::span<std::uint8_t>(ResponseBuffer),
            std::span<const std::uint8_t>(SessionId), Server, Target, ClientTrace.Handle_};

        const auto TotalStarted = Clock::now();
        std::optional<BatchResult> Measured;
        std::exception_ptr Failure;
        auto RunOperation = [&]() -> Net::awaitable<void>
        {
            if (OptionsValue.WarmupPackets != 0)
            {
                (void)co_await RunBatch(Context, {1, OptionsValue.WarmupPackets, false});
            }
            Measured = co_await RunBatch(Context,
                {OptionsValue.WarmupPackets + 1, OptionsValue.MeasuredPackets, true});
        };
        Net::co_spawn(Io, RunOperation(),
            [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
        if (!Measured || Measured->Offered != OptionsValue.MeasuredPackets)
        {
            throw std::runtime_error("SS2022 UDP measured offered packet count mismatch");
        }
        const auto Finished = Clock::now();
        return Measurement{
            .Batch = std::move(*Measured),
            .TotalElapsedNanoseconds = static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(Finished - TotalStarted).count()),
        };
    }

    [[nodiscard]] auto Quantile(const std::vector<std::chrono::nanoseconds>& Values, double QuantileValue)
        -> std::uint64_t
    {
        if (Values.empty())
        {
            return 0;
        }
        auto Sorted = Values;
        std::sort(Sorted.begin(), Sorted.end());
        const auto Index = std::min(Sorted.size() - 1,
            static_cast<std::size_t>(std::ceil(static_cast<double>(Sorted.size()) * QuantileValue)) - 1);
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(Sorted[Index]).count());
    }

    [[nodiscard]] auto PerSecond(const std::size_t Count, const std::uint64_t ElapsedNanoseconds) -> double
    {
        if (ElapsedNanoseconds == 0)
        {
            return 0.0;
        }
        return static_cast<double>(Count) * 1'000'000'000.0 / static_cast<double>(ElapsedNanoseconds);
    }
} // namespace

auto main(int Argc, char* Argv[]) -> int
{
    try
    {
        const auto OptionsValue = ParseOptions(Argc, Argv);
        if (!OptionsValue)
        {
            std::fprintf(stderr, "invalid SS2022 UDP benchmark arguments\n");
            return 2;
        }
        const auto Result = Run(*OptionsValue);
        const auto& Batch = Result.Batch;
        const auto Loss = Batch.Accepted - Batch.Completed;
        const auto MeasuredPayload = static_cast<std::uint64_t>(OptionsValue->MeasuredPackets) *
            static_cast<std::uint64_t>(OptionsValue->PayloadBytes);
        const auto CompletedEffectiveBytes = static_cast<std::uint64_t>(Batch.Completed) *
            static_cast<std::uint64_t>(OptionsValue->PayloadBytes) * 2U;
        const auto Seconds = static_cast<double>(Batch.ElapsedNanoseconds) / 1'000'000'000.0;
        const auto MiBPerSecond =
            Seconds > 0 ? static_cast<double>(CompletedEffectiveBytes) / Seconds / 1'048'576.0 : 0.0;
        const auto LossRatio =
            Batch.Accepted == 0 ? 0.0 : static_cast<double>(Loss) / static_cast<double>(Batch.Accepted);
        const auto Status = Batch.Accepted == Batch.Completed && Batch.Accepted == Batch.Offered
            ? "complete"
            : "complete_with_loss";
        std::printf("RESULT status=%s packets=%zu warmup=%zu payload_bytes=%zu "
                    "measured_payload_bytes=%llu effective_bytes=%llu elapsed_ns=%llu "
                    "total_elapsed_ns=%llu mib_per_second=%.9f "
                    "rtt_p50_ns=%llu rtt_p95_ns=%llu rtt_p99_ns=%llu "
                    "in_flight=%zu max_in_flight=%zu "
                    "schema=PrismSs2022UdpBench/2 offered_pps=%llu offered=%zu accepted=%zu "
                    "completed=%zu lost=%zu timeouts=%zu duplicates=%zu window_rejected=%zu "
                    "send_failures=%zu offered_schedule_ns=%llu offered_attempt_pps=%.9f "
                    "accepted_pps=%.9f completed_pps=%.9f loss_ratio=%.9f "
                    "send_interval_p95_ns=%llu send_interval_p99_ns=%llu "
                    "completion_interval_p95_ns=%llu completion_interval_p99_ns=%llu "
                    "payload_identity_mismatches=0 target_identity_mismatches=0 late_window_ms=%lld\n",
            Status, OptionsValue->MeasuredPackets, OptionsValue->WarmupPackets, OptionsValue->PayloadBytes,
            static_cast<unsigned long long>(MeasuredPayload),
            static_cast<unsigned long long>(CompletedEffectiveBytes),
            static_cast<unsigned long long>(Batch.ElapsedNanoseconds),
            static_cast<unsigned long long>(Result.TotalElapsedNanoseconds), MiBPerSecond,
            static_cast<unsigned long long>(Quantile(Batch.RoundTrips, 0.50)),
            static_cast<unsigned long long>(Quantile(Batch.RoundTrips, 0.95)),
            static_cast<unsigned long long>(Quantile(Batch.RoundTrips, 0.99)), OptionsValue->InFlight,
            Batch.MaxInFlight, static_cast<unsigned long long>(OptionsValue->OfferedPps), Batch.Offered,
            Batch.Accepted, Batch.Completed, Loss, Batch.Timeouts, Batch.Duplicates, Batch.WindowRejected,
            Batch.SendFailures, static_cast<unsigned long long>(Batch.OfferedScheduleNanoseconds),
            PerSecond(Batch.Offered, Batch.ElapsedNanoseconds),
            PerSecond(Batch.Accepted, Batch.ElapsedNanoseconds),
            PerSecond(Batch.Completed, Batch.ElapsedNanoseconds), LossRatio,
            static_cast<unsigned long long>(Quantile(Batch.SendIntervals, 0.95)),
            static_cast<unsigned long long>(Quantile(Batch.SendIntervals, 0.99)),
            static_cast<unsigned long long>(Quantile(Batch.CompletionIntervals, 0.95)),
            static_cast<unsigned long long>(Quantile(Batch.CompletionIntervals, 0.99)),
            static_cast<long long>(OptionsValue->LateWindow.count()));
        return 0;
    }
    catch (const std::exception& Error)
    {
        std::fprintf(stderr, "RESULT status=failed reason=%s\n", Error.what());
        return 1;
    }
}
