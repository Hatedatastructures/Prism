/**
 * @file T214Socks5UdpScatterBench.cpp
 * @brief SOCKS5 UDP 连续回程与 header/payload scatter 回程的真实 loopback 对照。
 * @details 两种候选共用 TCP 控制链路、UDP_ASSOCIATE 握手、echo target、payload
 *          和逐包一次回显；测试仅在编译时替换 UdpAssoc 生产实现。
 */
#include <Prism/Net/Services/StreamEgress.hpp>
#include <Prism/Protocols/Socks5/Socks5.hpp>
#include <Prism/Runtime/Listener.hpp>
#include <Prism/Runtime/Session.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <expected>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <TestSupport/Fixtures/RuntimeTestHelpers.hpp>
#include <TestSupport/Prism/ProviderBindings.hpp>
#include <vector>

#include "UdpE2ETestSupport.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Socks5 = Prism::Socks5;
    namespace Socks5Support = Socks5UdpTestSupport;
    using Udp = Net::ip::udp;

    struct BenchmarkConfig final
    {
        std::size_t PacketCount;
        std::size_t PayloadBytes;
        std::size_t WarmupPackets;
    };

    struct BenchmarkResult final
    {
        std::chrono::duration<double> Wall;
        std::uint64_t PayloadHash;
        std::size_t TrafficCalls;
        std::size_t TrafficUpload;
        std::size_t TrafficDownload;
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
            return Spec.Fallback;
        char* End = nullptr;
        const auto Value = std::strtoull(Text, &End, 10);
        if (End == Text || *End != '\0' || Value < Spec.Minimum || Value > Spec.Maximum)
            throw std::runtime_error(std::string("invalid benchmark environment: ") + Spec.Name);
        return static_cast<std::size_t>(Value);
    }

    [[nodiscard]] auto ReadConfig() -> BenchmarkConfig
    {
        return {.PacketCount =
                    ReadEnvironmentSize(EnvironmentSizeSpec{"PRISM_T214_PACKETS", 4096U, 1U, 1'000'000U}),
            .PayloadBytes =
                ReadEnvironmentSize(EnvironmentSizeSpec{"PRISM_T214_PAYLOAD_BYTES", 32768U, 1U, 65496U}),
            .WarmupPackets =
                ReadEnvironmentSize(EnvironmentSizeSpec{"PRISM_T214_WARMUP_PACKETS", 64U, 0U, 1'000'000U})};
    }

    [[nodiscard]] auto MakePayload(const std::size_t Size) -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Payload(Size);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            Payload[Index] = static_cast<std::uint8_t>((Index * 131U + 17U) & 0xFFU);
        return Payload;
    }

    [[nodiscard]] auto HashPayload(const std::span<const std::uint8_t> Payload) -> std::uint64_t
    {
        std::uint64_t Hash = 14695981039346656037ULL;
        for (const auto Value : Payload)
        {
            Hash ^= Value;
            Hash *= 1099511628211ULL;
        }
        return Hash;
    }

    [[nodiscard]] auto IsExpectedSource(const Socks5::Address& Source, const Udp::endpoint& EchoEndpoint)
        -> bool
    {
        return Source.Type == Socks5::AddressType::Ipv4 &&
            Source.Host == EchoEndpoint.address().to_string() && Source.Port == EchoEndpoint.port();
    }

    struct RoundtripContext final
    {
        Udp::socket& Client;
        const Udp::endpoint& BindEndpoint;
        const std::vector<std::uint8_t>& Frame;
        const std::vector<std::uint8_t>& Payload;
        const Udp::endpoint& EchoEndpoint;
        std::span<std::byte> ReceiveBuffer;
    };

    auto Roundtrip(const RoundtripContext Context) -> Net::awaitable<bool>
    {
        boost::system::error_code ErrorCode;
        const auto Sent = co_await Context.Client.async_send_to(Net::buffer(Context.Frame),
            Context.BindEndpoint, Net::redirect_error(Net::use_awaitable, ErrorCode));
        if (ErrorCode || Sent != Context.Frame.size())
            co_return false;

        Udp::endpoint ReceivedFrom;
        const auto Received = co_await Context.Client.async_receive_from(Net::buffer(Context.ReceiveBuffer),
            ReceivedFrom, Net::redirect_error(Net::use_awaitable, ErrorCode));
        if (ErrorCode || ReceivedFrom != Context.BindEndpoint)
            co_return false;

        Socks5::Address Source;
        std::span<const std::uint8_t> ReceivedPayload;
        if (Socks5::ParseUdpDatagram(
                std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(Context.ReceiveBuffer.data()), Received),
                Source, ReceivedPayload) != Prism::Error::None ||
            !IsExpectedSource(Source, Context.EchoEndpoint) ||
            ReceivedPayload.size() != Context.Payload.size())
        {
            co_return false;
        }
        co_return std::equal(ReceivedPayload.begin(), ReceivedPayload.end(), Context.Payload.begin(),
            Context.Payload.end());
    }

    auto RunOperation(Net::io_context& Io, const BenchmarkConfig Config) -> Net::awaitable<BenchmarkResult>
    {
        Udp::socket EchoSocket(Io.get_executor());
        boost::system::error_code ErrorCode;
        EchoSocket.open(Udp::v4(), ErrorCode);
        EchoSocket.bind(Udp::endpoint(Net::ip::address_v4::loopback(), 0), ErrorCode);
        if (ErrorCode)
            throw std::runtime_error("SOCKS5 UDP benchmark echo bind failed");
        const auto EchoEndpoint = EchoSocket.local_endpoint();
        auto UpstreamFailure = std::make_shared<std::exception_ptr>();
        Net::co_spawn(Io.get_executor(), Prism::Testing::UdpEchoServer(std::move(EchoSocket)),
            [UpstreamFailure](const std::exception_ptr& Failure)
            {
                if (Failure)
                    *UpstreamFailure = Failure;
            });

        auto Resolver =
            [EchoEndpoint](
                Prism::Network::Target) -> Net::awaitable<std::expected<Udp::endpoint, Prism::Fault::Failure>>
        { co_return EchoEndpoint; };
        auto Traffic = std::make_shared<Prism::Testing::TrafficRecorder>();
        Prism::Runtime::TcpListener Listener(
            Prism::Runtime::TcpListener::Options{.Executor = Io.get_executor(),
                .Factory = Socks5Support::Socks5UdpSessionFactory{0, std::chrono::seconds(30), Traffic,
                    std::move(Resolver)},
                .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(Prism::GenerationId{1})});
        if (co_await Listener.Start(Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0)) !=
            Prism::Fault::Code::Success)
        {
            throw std::runtime_error("SOCKS5 UDP benchmark listener start failed");
        }

        Prism::Network::StreamEgress Dialer({Io.get_executor(), {}, std::chrono::seconds(10)});
        auto Dialed = co_await Dialer.Connect(
            {*Prism::Network::ParseHost("127.0.0.1"), Listener.LocalEndpoint().port()});
        if (!Dialed || !*Dialed)
        {
            co_await Listener.Shutdown();
            throw std::runtime_error("SOCKS5 UDP benchmark control connect failed");
        }
        auto ConnectResult = co_await Socks5::Connect({std::move(*Dialed), Socks5::ClientConfig{},
            Socks5::Address{Socks5::AddressType::Ipv4, "127.0.0.1", 0}, Socks5::Command::UdpAssociate});
        if (!ConnectResult || !*ConnectResult)
        {
            co_await Listener.Shutdown();
            throw std::runtime_error("SOCKS5 UDP benchmark associate failed");
        }
        auto Connection = std::move(*ConnectResult);
        const auto Bind = Connection->BindEndpoint();
        const Udp::endpoint BindEndpoint(Net::ip::make_address(Bind.Host), Bind.Port);

        Udp::socket Client(Io.get_executor());
        Client.open(Udp::v4(), ErrorCode);
        Client.bind(Udp::endpoint(Net::ip::address_v4::loopback(), 0), ErrorCode);
        if (ErrorCode)
            throw std::runtime_error("SOCKS5 UDP benchmark client bind failed");

        const auto Payload = MakePayload(Config.PayloadBytes);
        const auto Frame = Socks5::BuildUdpDatagram(
            Socks5::Address{Socks5::AddressType::Domain, "example.com", 53}, Payload);
        std::vector<std::byte> ReceiveBuffer(65535U);
        for (std::size_t Index = 0; Index < Config.WarmupPackets; ++Index)
        {
            if (!co_await Roundtrip(
                    RoundtripContext{Client, BindEndpoint, Frame, Payload, EchoEndpoint, ReceiveBuffer}))
            {
                throw std::runtime_error("SOCKS5 UDP benchmark warmup failed");
            }
        }

        const auto Start = std::chrono::steady_clock::now();
        for (std::size_t Index = 0; Index < Config.PacketCount; ++Index)
        {
            if (!co_await Roundtrip(
                    RoundtripContext{Client, BindEndpoint, Frame, Payload, EchoEndpoint, ReceiveBuffer}))
            {
                throw std::runtime_error("SOCKS5 UDP benchmark roundtrip failed");
            }
        }
        const auto Wall = std::chrono::steady_clock::now() - Start;

        Client.close();
        (void)Connection->Close();
        co_await Listener.Shutdown();
        if (*UpstreamFailure)
            std::rethrow_exception(*UpstreamFailure);
        co_return BenchmarkResult{.Wall = Wall,
            .PayloadHash = HashPayload(Payload),
            .TrafficCalls = static_cast<std::size_t>(Traffic->Calls),
            .TrafficUpload = Traffic->Up,
            .TrafficDownload = Traffic->Down};
    }

    TEST(T214Socks5Udp, DISABLED_ScatterResponseBench)
    {
        const auto Config = ReadConfig();
        Net::io_context Io;
        BenchmarkResult Result{};
        Prism::Testing::RunCoro(Io, [&Io, &Config, &Result]() -> Net::awaitable<void>
            { Result = co_await RunOperation(Io, Config); }());
        const auto EffectiveBytes = Config.PacketCount * Config.PayloadBytes * 2U;
        const auto MiBPerSecond =
            (static_cast<double>(EffectiveBytes) / (1024.0 * 1024.0)) / Result.Wall.count();
        std::printf("T214_SOCKS5_UDP packets=%zu payload_bytes=%zu warmup_packets=%zu "
                    "effective_bytes=%zu wall_s=%.6f mib_s=%.3f payload_hash=%016llx "
                    "traffic_calls=%zu traffic_up=%zu traffic_down=%zu\n",
            Config.PacketCount, Config.PayloadBytes, Config.WarmupPackets, EffectiveBytes,
            Result.Wall.count(), MiBPerSecond, static_cast<unsigned long long>(Result.PayloadHash),
            Result.TrafficCalls, Result.TrafficUpload, Result.TrafficDownload);
        EXPECT_GT(Result.Wall.count(), 0.0);
        EXPECT_GT(Result.TrafficCalls, 0U);
        EXPECT_GT(Result.TrafficUpload, 0U);
        EXPECT_GT(Result.TrafficDownload, 0U);
    }
} // namespace
