#include <Prism/Net/Services/StreamEgress.hpp>
#include <Prism/Protocols/Socks5/Socks5.hpp>
#include <Prism/Runtime/Listener.hpp>
#include <Prism/Runtime/Session.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <TestSupport/Fixtures/RuntimeTestHelpers.hpp>
#include <TestSupport/Prism/ProviderBindings.hpp>
#include <utility>
#include <vector>

#include "UdpE2ETestSupport.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Socks5 = Prism::Socks5;
    namespace Socks5Support = Socks5UdpTestSupport;
    using Udp = Net::ip::udp;
    using Clock = std::chrono::steady_clock;

    inline constexpr std::uint16_t SlowMarkerPort = 54001;
    inline constexpr std::uint16_t FastMarkerPort = 54002;

    struct BenchmarkConfig final
    {
        std::size_t FastPackets;
        std::size_t PayloadBytes;
        std::size_t WarmupPackets;
        std::size_t Repeats;
        std::chrono::milliseconds SlowDelay;
        std::chrono::milliseconds PacketTimeout;
    };

    struct BenchmarkResult final
    {
        std::size_t Repeats{0};
        std::size_t FastPackets{0};
        std::size_t ReceivedFast{0};
        bool ReceivedSlow{false};
        double FastMakespanSeconds{0.0};
        double FastThroughputPacketsPerSecond{0.0};
        double FastP50Us{0.0};
        double FastP95Us{0.0};
        double FastP99Us{0.0};
        double SlowCompletionUs{0.0};
        std::uint64_t PayloadHash{0};
    };

    struct EnvironmentSizeSpec final
    {
        const char* Name;
        std::size_t Fallback;
        std::size_t Minimum;
        std::size_t Maximum;
    };

    [[nodiscard]] auto ReadEnvironmentSize(const EnvironmentSizeSpec Spec) -> std::size_t
    {
        const char* Text = std::getenv(Spec.Name);
        if (!Text || *Text == '\0')
        {
            return Spec.Fallback;
        }
        char* End = nullptr;
        const auto Value = std::strtoull(Text, &End, 10);
        if (End == Text || *End != '\0' || Value < Spec.Minimum || Value > Spec.Maximum)
        {
            throw std::runtime_error(std::string("invalid benchmark environment: ") + Spec.Name);
        }
        return static_cast<std::size_t>(Value);
    }

    [[nodiscard]] auto ReadConfig() -> BenchmarkConfig
    {
        return {.FastPackets =
                    ReadEnvironmentSize(EnvironmentSizeSpec{"PRISM_T359_FAST_PACKETS", 64U, 1U, 4096U}),
            .PayloadBytes =
                ReadEnvironmentSize(EnvironmentSizeSpec{"PRISM_T359_PAYLOAD_BYTES", 512U, 16U, 65487U}),
            .WarmupPackets =
                ReadEnvironmentSize(EnvironmentSizeSpec{"PRISM_T359_WARMUP_PACKETS", 16U, 0U, 4096U}),
            .Repeats = ReadEnvironmentSize(EnvironmentSizeSpec{"PRISM_T359_REPEATS", 8U, 1U, 64U}),
            .SlowDelay = std::chrono::milliseconds(
                ReadEnvironmentSize(EnvironmentSizeSpec{"PRISM_T359_SLOW_DELAY_MS", 100U, 1U, 5000U})),
            .PacketTimeout = std::chrono::milliseconds(
                ReadEnvironmentSize(EnvironmentSizeSpec{"PRISM_T359_PACKET_TIMEOUT_MS", 5000U, 1U, 60000U}))};
    }

    [[nodiscard]] auto MakePayload(const std::size_t Sequence, const std::size_t Size)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Payload(Size);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
        {
            Payload[Index] = static_cast<std::uint8_t>((Index * 131U + Sequence * 17U + 23U) & 0xFFU);
        }
        if (Payload.size() >= sizeof(std::uint64_t))
        {
            const auto Value = static_cast<std::uint64_t>(Sequence);
            for (std::size_t Index = 0; Index < sizeof(Value); ++Index)
            {
                Payload[Index] = static_cast<std::uint8_t>(Value >> (Index * 8U));
            }
        }
        return Payload;
    }

    [[nodiscard]] auto ReadSequence(const std::span<const std::uint8_t> Payload) -> std::uint64_t
    {
        if (Payload.size() < sizeof(std::uint64_t))
        {
            return UINT64_MAX;
        }
        std::uint64_t Value = 0;
        for (std::size_t Index = 0; Index < sizeof(Value); ++Index)
        {
            Value |= static_cast<std::uint64_t>(Payload[Index]) << (Index * 8U);
        }
        return Value;
    }

    [[nodiscard]] auto HashPayloads(const std::vector<std::vector<std::uint8_t>>& Payloads) -> std::uint64_t
    {
        std::uint64_t Hash = 14695981039346656037ULL;
        for (const auto& Payload : Payloads)
        {
            for (const auto Value : Payload)
            {
                Hash ^= Value;
                Hash *= 1099511628211ULL;
            }
        }
        return Hash;
    }

    [[nodiscard]] auto Percentile(const std::vector<double>& Sorted, const double Fraction) -> double
    {
        if (Sorted.empty())
        {
            return 0.0;
        }
        const auto Index = static_cast<std::size_t>(
            std::min<double>(Sorted.size() - 1U, std::ceil(Sorted.size() * Fraction) - 1.0));
        return Sorted[Index];
    }

    [[nodiscard]] auto AggregateResults(const std::vector<BenchmarkResult>& Results) -> BenchmarkResult
    {
        if (Results.empty())
        {
            throw std::runtime_error("T359 aggregate requires at least one round");
        }

        BenchmarkResult Aggregate;
        Aggregate.Repeats = Results.size();
        Aggregate.PayloadHash = Results.front().PayloadHash;
        Aggregate.ReceivedSlow = true;
        double MakespanSeconds = 0.0;
        double P50Us = 0.0;
        double P95Us = 0.0;
        double P99Us = 0.0;
        double SlowCompletionUs = 0.0;
        for (const auto& Result : Results)
        {
            if (Result.PayloadHash != Aggregate.PayloadHash || !Result.ReceivedSlow ||
                Result.ReceivedFast != Result.FastPackets)
            {
                throw std::runtime_error("T359 round result invariant failed");
            }
            Aggregate.FastPackets += Result.FastPackets;
            Aggregate.ReceivedFast += Result.ReceivedFast;
            MakespanSeconds += Result.FastMakespanSeconds;
            P50Us += Result.FastP50Us;
            P95Us += Result.FastP95Us;
            P99Us += Result.FastP99Us;
            SlowCompletionUs += Result.SlowCompletionUs;
        }
        const auto Rounds = static_cast<double>(Results.size());
        Aggregate.FastMakespanSeconds = MakespanSeconds;
        Aggregate.FastThroughputPacketsPerSecond =
            MakespanSeconds > 0.0 ? static_cast<double>(Aggregate.FastPackets) / MakespanSeconds : 0.0;
        Aggregate.FastP50Us = P50Us / Rounds;
        Aggregate.FastP95Us = P95Us / Rounds;
        Aggregate.FastP99Us = P99Us / Rounds;
        Aggregate.SlowCompletionUs = SlowCompletionUs / Rounds;
        return Aggregate;
    }

    struct TargetObservation final
    {
        explicit TargetObservation(Net::io_context& Io)
            : SlowSeen(Io.get_executor(), 1), SlowDone(Io.get_executor(), 1), FastDone(Io.get_executor(), 1)
        {
        }

        Net::experimental::channel<void(boost::system::error_code)> SlowSeen;
        Net::experimental::channel<void(boost::system::error_code)> SlowDone;
        Net::experimental::channel<void(boost::system::error_code)> FastDone;
        std::vector<std::uint8_t> SlowPayload;
        std::exception_ptr SlowFailure;
        std::exception_ptr FastFailure;
    };

    [[nodiscard]] auto IsAbort(const boost::system::error_code ErrorCode) -> bool
    {
        return ErrorCode == Net::error::make_error_code(Net::error::operation_aborted);
    }

    auto RunSlowTarget(std::shared_ptr<Udp::socket> Socket, std::shared_ptr<TargetObservation> Observation,
        const std::chrono::milliseconds Delay) -> Net::awaitable<void>
    {
        std::array<std::byte, 65535> Buffer{};
        Udp::endpoint Source;
        boost::system::error_code ErrorCode;
        const auto Received = co_await Socket->async_receive_from(Net::buffer(Buffer), Source,
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        if (ErrorCode)
        {
            throw boost::system::system_error(ErrorCode);
        }
        Observation->SlowPayload.assign(reinterpret_cast<const std::uint8_t*>(Buffer.data()),
            reinterpret_cast<const std::uint8_t*>(Buffer.data()) + Received);
        (void)Observation->SlowSeen.try_send(boost::system::error_code{});
        Net::steady_timer Timer(Socket->get_executor());
        Timer.expires_after(Delay);
        co_await Timer.async_wait(Net::use_awaitable);
        co_await Socket->async_send_to(Net::buffer(Buffer, Received), Source,
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        if (ErrorCode)
        {
            throw boost::system::system_error(ErrorCode);
        }
    }

    auto RunFastTarget(std::shared_ptr<Udp::socket> Socket, std::shared_ptr<TargetObservation> Observation)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 65535> Buffer{};
        while (true)
        {
            Udp::endpoint Source;
            boost::system::error_code ErrorCode;
            const auto Received = co_await Socket->async_receive_from(Net::buffer(Buffer), Source,
                Net::redirect_error(Net::use_awaitable, ErrorCode));
            if (ErrorCode)
            {
                if (IsAbort(ErrorCode))
                {
                    co_return;
                }
                throw boost::system::system_error(ErrorCode);
            }
            co_await Socket->async_send_to(Net::buffer(Buffer, Received), Source,
                Net::redirect_error(Net::use_awaitable, ErrorCode));
            if (ErrorCode)
            {
                if (IsAbort(ErrorCode))
                {
                    co_return;
                }
                throw boost::system::system_error(ErrorCode);
            }
        }
    }

    auto StartTargets(Net::io_context& Io, std::shared_ptr<Udp::socket> Slow,
        std::shared_ptr<Udp::socket> Fast, std::shared_ptr<TargetObservation> Observation,
        const std::chrono::milliseconds SlowDelay) -> void
    {
        Net::co_spawn(Io, RunSlowTarget(std::move(Slow), Observation, SlowDelay),
            [Observation](std::exception_ptr Exception)
            {
                Observation->SlowFailure = std::move(Exception);
                (void)Observation->SlowDone.try_send(boost::system::error_code{});
            });
        Net::co_spawn(Io, RunFastTarget(std::move(Fast), Observation),
            [Observation](std::exception_ptr Exception)
            {
                Observation->FastFailure = std::move(Exception);
                (void)Observation->FastDone.try_send(boost::system::error_code{});
            });
    }

    auto CloseTargets(const std::shared_ptr<Udp::socket>& Slow,
        const std::shared_ptr<Udp::socket>& Fast) noexcept -> void
    {
        boost::system::error_code ErrorCode;
        if (Slow->is_open())
        {
            Slow->cancel(ErrorCode);
            Slow->close(ErrorCode);
        }
        ErrorCode.clear();
        if (Fast->is_open())
        {
            Fast->cancel(ErrorCode);
            Fast->close(ErrorCode);
        }
    }

    auto AwaitTargets(std::shared_ptr<TargetObservation> Observation) -> Net::awaitable<void>
    {
        (void)co_await Observation->SlowDone.async_receive(Net::use_awaitable);
        (void)co_await Observation->FastDone.async_receive(Net::use_awaitable);
        if (Observation->SlowFailure)
        {
            std::rethrow_exception(Observation->SlowFailure);
        }
        if (Observation->FastFailure)
        {
            std::rethrow_exception(Observation->FastFailure);
        }
    }

    struct Reply final
    {
        Socks5::Address Source;
        std::span<const std::uint8_t> Payload;
    };

    auto ReceiveReply(Udp::socket& Client, std::span<std::byte> Buffer,
        const std::chrono::milliseconds Timeout) -> Net::awaitable<std::optional<Reply>>
    {
        Udp::endpoint Source;
        boost::system::error_code ErrorCode;
        Net::steady_timer Timer(Client.get_executor());
        Timer.expires_after(Timeout);
        auto Receive = Client.async_receive_from(Net::buffer(Buffer), Source,
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        auto Wait = Timer.async_wait(Net::use_awaitable);
        auto Result =
            co_await Net::experimental::awaitable_operators::operator||(std::move(Receive), std::move(Wait));
        if (Result.index() == 1U || ErrorCode)
        {
            co_return std::nullopt;
        }
        const auto Received = std::get<0>(Result);
        Socks5::Address ReplySource;
        std::span<const std::uint8_t> Payload;
        const auto Data = reinterpret_cast<const std::uint8_t*>(Buffer.data());
        if (Socks5::ParseUdpDatagram(std::span<const std::uint8_t>(Data, Received), ReplySource, Payload) !=
            Prism::Error::None)
        {
            co_return std::nullopt;
        }
        co_return Reply{std::move(ReplySource), Payload};
    }

    [[nodiscard]] auto SourceMatches(const Socks5::Address& Source, const Udp::endpoint& Endpoint) -> bool
    {
        return Source.Type == Socks5::AddressType::Ipv4 && Source.Host == Endpoint.address().to_string() &&
            Source.Port == Endpoint.port();
    }

    auto Warmup(Udp::socket& Client, const Udp::endpoint& ProxyEndpoint, const Udp::endpoint& FastEndpoint,
        const BenchmarkConfig Config) -> Net::awaitable<void>
    {
        std::vector<std::byte> Buffer(65535U);
        for (std::size_t Index = 0; Index < Config.WarmupPackets; ++Index)
        {
            const auto Payload = MakePayload(Index, Config.PayloadBytes);
            const auto Frame = Socks5::BuildUdpDatagram(
                Socks5::Address{Socks5::AddressType::Ipv4, "127.0.0.1", FastMarkerPort}, Payload);
            boost::system::error_code ErrorCode;
            co_await Client.async_send_to(Net::buffer(Frame), ProxyEndpoint,
                Net::redirect_error(Net::use_awaitable, ErrorCode));
            auto Reply = co_await ReceiveReply(Client, Buffer, Config.PacketTimeout);
            if (ErrorCode || !Reply || !SourceMatches(Reply->Source, FastEndpoint) ||
                !std::equal(Reply->Payload.begin(), Reply->Payload.end(), Payload.begin(), Payload.end()))
            {
                throw std::runtime_error("T359 warmup failed");
            }
        }
    }

    struct ScenarioContext final
    {
        Net::io_context& Io;
        Prism::Runtime::TcpListener& Listener;
        std::shared_ptr<Udp::socket> SlowTarget;
        std::shared_ptr<Udp::socket> FastTarget;
        std::shared_ptr<TargetObservation> TargetObservationValue;
        Udp::endpoint SlowEndpoint;
        Udp::endpoint FastEndpoint;
        BenchmarkConfig Config;
    };

    auto RunScenario(ScenarioContext Context) -> Net::awaitable<BenchmarkResult>
    {
        if (co_await Context.Listener.Start(Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0)) !=
            Prism::Fault::Code::Success)
        {
            throw std::runtime_error("T359 listener start failed");
        }
        Prism::Network::StreamEgress Dialer({Context.Io.get_executor(), {}, std::chrono::seconds(5)});
        auto Dialed = co_await Dialer.Connect(
            {*Prism::Network::ParseHost("127.0.0.1"), Context.Listener.LocalEndpoint().port()});
        if (!Dialed || !*Dialed)
        {
            co_await Context.Listener.Shutdown();
            throw std::runtime_error("T359 control connect failed");
        }
        auto Connected = co_await Socks5::Connect({std::move(*Dialed), Socks5::ClientConfig{},
            Socks5::Address{Socks5::AddressType::Ipv4, "127.0.0.1", 0}, Socks5::Command::UdpAssociate});
        if (!Connected || !*Connected)
        {
            co_await Context.Listener.Shutdown();
            throw std::runtime_error("T359 UDP_ASSOCIATE failed");
        }
        auto Connection = std::move(*Connected);
        const auto Bind = Connection->BindEndpoint();
        const Udp::endpoint ProxyEndpoint(Net::ip::make_address(Bind.Host), Bind.Port);
        Udp::socket Client(Context.Io.get_executor());
        boost::system::error_code ErrorCode;
        Client.open(Udp::v4(), ErrorCode);
        Client.set_option(Net::socket_base::receive_buffer_size(1 << 20), ErrorCode);
        ErrorCode.clear();
        Client.bind(Udp::endpoint(Net::ip::make_address("127.0.0.1"), 0), ErrorCode);
        if (ErrorCode)
        {
            (void)Connection->Close();
            co_await Context.Listener.Shutdown();
            throw std::runtime_error("T359 client bind failed");
        }

        StartTargets(Context.Io, Context.SlowTarget, Context.FastTarget, Context.TargetObservationValue,
            Context.Config.SlowDelay);
        co_await Warmup(Client, ProxyEndpoint, Context.FastEndpoint, Context.Config);

        const auto SlowPayload = MakePayload(UINT64_MAX - 1U, Context.Config.PayloadBytes);
        const auto SlowFrame = Socks5::BuildUdpDatagram(
            Socks5::Address{Socks5::AddressType::Ipv4, "127.0.0.1", SlowMarkerPort}, SlowPayload);
        const auto SlowSentAt = Clock::now();
        co_await Client.async_send_to(Net::buffer(SlowFrame), ProxyEndpoint,
            Net::redirect_error(Net::use_awaitable, ErrorCode));
        if (ErrorCode)
        {
            throw std::runtime_error("T359 slow send failed");
        }
        (void)co_await Context.TargetObservationValue->SlowSeen.async_receive(Net::use_awaitable);

        std::vector<std::vector<std::uint8_t>> FastPayloads;
        std::vector<std::vector<std::uint8_t>> FastFrames;
        std::vector<Clock::time_point> SendTimes;
        FastPayloads.reserve(Context.Config.FastPackets);
        FastFrames.reserve(Context.Config.FastPackets);
        SendTimes.reserve(Context.Config.FastPackets);
        for (std::size_t Index = 0; Index < Context.Config.FastPackets; ++Index)
        {
            FastPayloads.push_back(MakePayload(Index, Context.Config.PayloadBytes));
            FastFrames.push_back(Socks5::BuildUdpDatagram(
                Socks5::Address{Socks5::AddressType::Ipv4, "127.0.0.1", FastMarkerPort},
                FastPayloads.back()));
        }

        const auto WorkloadStart = Clock::now();
        for (std::size_t Index = 0; Index < FastFrames.size(); ++Index)
        {
            SendTimes.push_back(Clock::now());
            co_await Client.async_send_to(Net::buffer(FastFrames[Index]), ProxyEndpoint,
                Net::redirect_error(Net::use_awaitable, ErrorCode));
            if (ErrorCode)
            {
                throw std::runtime_error("T359 fast send failed");
            }
        }

        BenchmarkResult ResultValue;
        ResultValue.Repeats = 1U;
        ResultValue.FastPackets = Context.Config.FastPackets;
        ResultValue.PayloadHash = HashPayloads(FastPayloads);
        std::vector<double> FastLatenciesUs;
        FastLatenciesUs.reserve(Context.Config.FastPackets);
        std::vector<bool> SeenFast(Context.Config.FastPackets, false);
        std::vector<std::byte> ReceiveBuffer(65535U);
        Clock::time_point FastCompletedAt = WorkloadStart;
        while (ResultValue.ReceivedFast < Context.Config.FastPackets || !ResultValue.ReceivedSlow)
        {
            auto Reply = co_await ReceiveReply(Client, ReceiveBuffer, Context.Config.PacketTimeout);
            const auto ReceivedAt = Clock::now();
            if (!Reply)
            {
                throw std::runtime_error("T359 reply timeout");
            }
            if (SourceMatches(Reply->Source, Context.SlowEndpoint))
            {
                if (!std::equal(Reply->Payload.begin(), Reply->Payload.end(), SlowPayload.begin(),
                        SlowPayload.end()))
                {
                    throw std::runtime_error("T359 slow payload mismatch");
                }
                ResultValue.ReceivedSlow = true;
                ResultValue.SlowCompletionUs =
                    std::chrono::duration<double, std::micro>(ReceivedAt - SlowSentAt).count();
                continue;
            }
            if (!SourceMatches(Reply->Source, Context.FastEndpoint))
            {
                throw std::runtime_error("T359 unexpected reply source");
            }
            const auto Sequence = ReadSequence(Reply->Payload);
            if (Sequence >= FastPayloads.size() ||
                !std::equal(Reply->Payload.begin(), Reply->Payload.end(), FastPayloads[Sequence].begin(),
                    FastPayloads[Sequence].end()))
            {
                throw std::runtime_error("T359 fast payload mismatch");
            }
            if (SeenFast[Sequence])
            {
                throw std::runtime_error("T359 duplicate fast reply");
            }
            SeenFast[Sequence] = true;
            FastLatenciesUs.push_back(
                std::chrono::duration<double, std::micro>(ReceivedAt - SendTimes[Sequence]).count());
            FastCompletedAt = std::max(FastCompletedAt, ReceivedAt);
            ++ResultValue.ReceivedFast;
        }

        ResultValue.FastMakespanSeconds =
            std::chrono::duration<double>(FastCompletedAt - WorkloadStart).count();
        ResultValue.FastThroughputPacketsPerSecond = ResultValue.FastMakespanSeconds > 0.0
            ? static_cast<double>(ResultValue.FastPackets) / ResultValue.FastMakespanSeconds
            : 0.0;
        std::sort(FastLatenciesUs.begin(), FastLatenciesUs.end());
        ResultValue.FastP50Us = Percentile(FastLatenciesUs, 0.50);
        ResultValue.FastP95Us = Percentile(FastLatenciesUs, 0.95);
        ResultValue.FastP99Us = Percentile(FastLatenciesUs, 0.99);

        Client.close();
        (void)Connection->Close();
        co_await Context.Listener.Shutdown();
        CloseTargets(Context.SlowTarget, Context.FastTarget);
        co_await AwaitTargets(Context.TargetObservationValue);
        co_return ResultValue;
    }

    [[nodiscard]] auto MakeBoundSocket(Net::io_context& Io, Udp::endpoint& Endpoint)
        -> std::shared_ptr<Udp::socket>
    {
        auto Socket = std::make_shared<Udp::socket>(Io.get_executor());
        boost::system::error_code ErrorCode;
        Socket->open(Udp::v4(), ErrorCode);
        Socket->set_option(Net::socket_base::send_buffer_size(1 << 20), ErrorCode);
        ErrorCode.clear();
        Socket->bind(Udp::endpoint(Net::ip::make_address("127.0.0.1"), 0), ErrorCode);
        if (ErrorCode)
        {
            throw std::runtime_error("T359 target bind failed");
        }
        Endpoint = Socket->local_endpoint();
        return Socket;
    }

    [[nodiscard]] auto RunRound(const BenchmarkConfig Config) -> BenchmarkResult
    {
        Net::io_context Io;
        Udp::endpoint SlowEndpoint;
        Udp::endpoint FastEndpoint;
        auto SlowTarget = MakeBoundSocket(Io, SlowEndpoint);
        auto FastTarget = MakeBoundSocket(Io, FastEndpoint);
        auto TargetObservationValue = std::make_shared<TargetObservation>(Io);
        const auto Resolve = [SlowEndpoint, FastEndpoint](Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Udp::endpoint, Prism::Fault::Failure>>
        { co_return Target.Port == SlowMarkerPort ? SlowEndpoint : FastEndpoint; };
        Prism::Runtime::TcpListener Listener(Prism::Runtime::TcpListener::Options{.Executor =
                                                                                      Io.get_executor(),
            .Factory = Socks5Support::Socks5UdpSessionFactory{0, std::chrono::seconds(30), {}, Resolve},
            .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(Prism::GenerationId{359})});
        ScenarioContext Context{Io, Listener, SlowTarget, FastTarget, TargetObservationValue, SlowEndpoint,
            FastEndpoint, Config};
        BenchmarkResult ResultValue{};
        Prism::Testing::RunCoro(Io, [&Context, &ResultValue]() -> Net::awaitable<void>
            { ResultValue = co_await RunScenario(Context); }());
        return ResultValue;
    }

    TEST(T359Socks5Udp, AssociationBench)
    {
        const auto Config = ReadConfig();
        std::vector<BenchmarkResult> Rounds;
        Rounds.reserve(Config.Repeats);
        for (std::size_t Index = 0; Index < Config.Repeats; ++Index)
        {
            auto Round = RunRound(Config);
            std::printf("T359_ROUND {\"round\":%zu,\"fast_packets\":%zu,\"received_fast\":%zu,"
                        "\"received_slow\":%s,\"fast_makespan_s\":%.9f,\"fast_pps\":%.3f,"
                        "\"fast_p50_us\":%.3f,\"fast_p95_us\":%.3f,\"fast_p99_us\":%.3f,"
                        "\"slow_completion_us\":%.3f,\"payload_hash\":\"%016llx\"}\n",
                Index + 1U, Round.FastPackets, Round.ReceivedFast, Round.ReceivedSlow ? "true" : "false",
                Round.FastMakespanSeconds, Round.FastThroughputPacketsPerSecond, Round.FastP50Us,
                Round.FastP95Us, Round.FastP99Us, Round.SlowCompletionUs,
                static_cast<unsigned long long>(Round.PayloadHash));
            Rounds.push_back(std::move(Round));
        }
        const auto ResultValue = AggregateResults(Rounds);
        std::printf("T359_RESULT {\"fast_packets\":%zu,\"received_fast\":%zu,\"received_slow\":%s,"
                    "\"repeats\":%zu,\"fast_makespan_s\":%.9f,\"fast_pps\":%.3f,\"fast_p50_us\":%.3f,"
                    "\"fast_p95_us\":%.3f,\"fast_p99_us\":%.3f,\"slow_completion_us\":%.3f,"
                    "\"payload_bytes\":%zu,\"payload_hash\":\"%016llx\"}\n",
            ResultValue.FastPackets, ResultValue.ReceivedFast, ResultValue.ReceivedSlow ? "true" : "false",
            ResultValue.Repeats, ResultValue.FastMakespanSeconds, ResultValue.FastThroughputPacketsPerSecond,
            ResultValue.FastP50Us, ResultValue.FastP95Us, ResultValue.FastP99Us, ResultValue.SlowCompletionUs,
            Config.PayloadBytes, static_cast<unsigned long long>(ResultValue.PayloadHash));
        EXPECT_EQ(ResultValue.Repeats, Config.Repeats);
        EXPECT_EQ(ResultValue.ReceivedFast, ResultValue.FastPackets);
        EXPECT_TRUE(ResultValue.ReceivedSlow);
        EXPECT_GT(ResultValue.FastThroughputPacketsPerSecond, 0.0);
        EXPECT_GE(ResultValue.FastP99Us, ResultValue.FastP95Us);
        EXPECT_GE(ResultValue.FastP95Us, ResultValue.FastP50Us);
    }
} // namespace
