/**
 * @file T215UdpDirectReadBench.cpp
 * @brief VLESS UDP 普通长度帧真实 TCP 承载基准。
 */

#include <Prism/Contract/Services/Datagram.hpp>
#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Fault/Handling.hpp>
#include <Prism/Net/Dialer/Dialer.hpp>
#include <Prism/Protocols/Vless/IngressFactory.hpp>
#include <Prism/Runtime/Listener.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <Prism/Transport/Transmission.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <exception>
#include <expected>
#include <memory>
#include <stdexcept>
#include <string_view>
#include <Test/Prism/Runtime/Session/AdmissionSupport.hpp>
#include <TestSupport/Fixtures/RuntimeTestHelpers.hpp>
#include <TestSupport/Prism/Protocol/Ingress.hpp>
#include <utility>
#include <vector>

#if defined(_WIN32)
#include <psapi.h>
#include <windows.h>
#endif

namespace
{
    namespace Net = boost::asio;
    namespace Runtime = Prism::Runtime;
    namespace Network = Prism::Network;
    namespace Vless = Prism::Vless;
    namespace Fault = Prism::Fault;
    using Tcp = Net::ip::tcp;
    using Udp = Net::ip::udp;
    using UdpEchoDone = Net::experimental::channel<void(boost::system::error_code, bool)>;

    constexpr std::size_t PayloadSize = 16U * 1024U;
    constexpr std::size_t WarmupPackets = 16U;
    constexpr std::size_t MeasuredPackets = 65536U;

    struct EchoOwner final
    {
        std::shared_ptr<Udp::socket> Socket;
        std::shared_ptr<UdpEchoDone> Done;
        std::shared_ptr<std::exception_ptr> Failure;
        boost::system::error_code OpenError;
    };

    struct BulkResult final
    {
        std::size_t Packets{0};
        std::size_t PayloadBytes{0};
        std::size_t WireBytes{0};
        double Seconds{0.0};
        double CpuSeconds{0.0};
        std::uint64_t PeakPrivateBytes{0};
        std::uint64_t SampleHash{1469598103934665603ULL};
    };

    [[nodiscard]] auto ReadPeakPrivateBytes() noexcept -> std::uint64_t
    {
#if defined(_WIN32)
        PROCESS_MEMORY_COUNTERS_EX Counters{};
        Counters.cb = sizeof(Counters);
        if (::GetProcessMemoryInfo(::GetCurrentProcess(),
                reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&Counters), sizeof(Counters)) == FALSE)
            return 0U;
        return static_cast<std::uint64_t>(Counters.PeakPagefileUsage);
#else
        return 0U;
#endif
    }

    struct ExchangeState final
    {
        Vless::SharedDgram Proxy;
        std::vector<std::uint8_t> Payload;
        std::vector<std::uint8_t> Reply;
    };

    struct BulkScenario final
    {
        Net::io_context& Io;
        Runtime::TcpListener& Listener;
        EchoOwner& Echo;
        std::uint16_t EchoPort;
        std::shared_ptr<Prism::Testing::TrafficRecorder> Recorder;
        std::shared_ptr<BulkResult> Output;
    };

    auto RunEchoServer(const EchoOwner& Owner) -> Net::awaitable<void>
    {
        std::array<std::byte, PayloadSize> Buffer{};
        for (;;)
        {
            Udp::endpoint Source;
            boost::system::error_code ErrorCode;
            const auto Size = co_await Owner.Socket->async_receive_from(Net::buffer(Buffer), Source,
                Net::redirect_error(Net::use_awaitable, ErrorCode));
            if (ErrorCode)
                co_return;
            co_await Owner.Socket->async_send_to(Net::buffer(Buffer.data(), Size), Source,
                Net::redirect_error(Net::use_awaitable, ErrorCode));
            if (ErrorCode)
                co_return;
        }
    }

    auto StartEcho(Net::io_context& Io) -> EchoOwner
    {
        EchoOwner Owner;
        Owner.Socket = std::make_shared<Udp::socket>(Io.get_executor());
        Owner.Socket->open(Udp::v4(), Owner.OpenError);
        Owner.Socket->bind(Udp::endpoint(Net::ip::make_address("127.0.0.1"), 0), Owner.OpenError);
        Owner.Done = std::make_shared<UdpEchoDone>(Io.get_executor(), 1);
        Owner.Failure = std::make_shared<std::exception_ptr>();
        Net::co_spawn(Io.get_executor(), RunEchoServer(Owner),
            [Owner](const std::exception_ptr& Error)
            {
                if (Error && !*Owner.Failure)
                    *Owner.Failure = Error;
                (void)Owner.Done->try_send(boost::system::error_code{}, true);
            });
        return Owner;
    }

    auto StopEcho(EchoOwner& Owner) -> Net::awaitable<void>
    {
        boost::system::error_code ErrorCode;
        Owner.Socket->close(ErrorCode);
        (void)co_await Owner.Done->async_receive(Net::use_awaitable);
        if (*Owner.Failure)
            std::rethrow_exception(*Owner.Failure);
    }

    auto StartListener(Runtime::TcpListener& Listener) -> Net::awaitable<bool>
    {
        const auto Result = co_await Listener.Start(Tcp::endpoint(Tcp::v4(), 0));
        co_return Result == Fault::Code::Success;
    }

    auto DialListener(Net::io_context& Io, Runtime::TcpListener& Listener)
        -> Net::awaitable<std::expected<Prism::SharedTransmission, Fault::Failure>>
    {
        Network::Dialer::Dialer Dialer(Io.get_executor());
        auto Dialed = co_await Dialer.Connect(
            {*Prism::Network::ParseHost("127.0.0.1"), Listener.LocalEndpoint().port()});
        if (!Dialed)
            co_return std::unexpected(Dialed.error());
        co_return std::make_shared<Prism::Transport::Reliable>(std::move(*Dialed));
    }

    auto MakeAccept(Prism::Contract::DatagramServices Datagrams,
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState, Net::any_io_executor Executor)
        -> std::shared_ptr<Prism::Contract::StreamFactory>
    {
        Vless::ServerConfig Configuration;
        Configuration.uuid = Prism::Testing::MakeUuid();
        Configuration.EnableUdp = true;
        return Prism::Testing::MakeVlessIngress(std::move(Configuration),
            Prism::Testing::ProtocolIngressResources{std::move(Datagrams), std::move(UseState),
                std::move(Executor)},
            Prism::Vless::IngressRoute{});
    }

    struct SessionFactory final
    {
        std::uint16_t EchoPort;
        std::shared_ptr<Prism::Testing::TrafficRecorder> Recorder;

        auto operator()(Runtime::SessionAdmission Admission) const -> Runtime::SessionAdmissionResult
        {
            Prism::Contract::DatagramServices Services;
            Services.IdleTimeout = std::chrono::seconds(5);
            Services.Traffic = Recorder;
            Services.Resolve =
                [EchoPort = EchoPort](
                    Prism::Network::Target) -> Net::awaitable<std::expected<Udp::endpoint, Fault::Failure>>
            { co_return Udp::endpoint(Net::ip::address_v4::loopback(), EchoPort); };

            auto Inbound = std::move(Admission.Inbound);
            Runtime::SessionOptions Options;
            Options.Services->Bytes =
                std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8});
            auto UseState = Prism::Testing::MakeProtocolIngressUseState();
            Options.Services->GenerationUseState = UseState;
            Options.Services->AcceptProtocol = MakeAccept(std::move(Services), UseState, Inbound->Executor());
            return Runtime::SessionAdmissionResult{std::make_shared<Runtime::Session>(std::move(Options))};
        }
    };

    auto MixSampleHash(std::uint64_t Hash, const std::span<const std::uint8_t> Payload,
        std::size_t Packet) noexcept -> std::uint64_t
    {
        const auto Mix = [&Hash](const std::uint8_t Value) noexcept
        {
            Hash ^= Value;
            Hash *= 1099511628211ULL;
        };
        Mix(static_cast<std::uint8_t>(Packet));
        Mix(static_cast<std::uint8_t>(Packet >> 8U));
        for (std::size_t Index = 0; Index < 16U; ++Index)
            Mix(Payload[Index]);
        for (std::size_t Index = Payload.size() - 16U; Index < Payload.size(); ++Index)
            Mix(Payload[Index]);
        return Hash;
    }

    auto ExchangeOne(ExchangeState& State, std::size_t Packet) -> Net::awaitable<std::size_t>
    {
        const auto Sent = co_await State.Proxy->AsyncSendDatagram(State.Payload);
        if (!Sent.Succeeded() || Sent.PayloadBytes != State.Payload.size())
            throw std::runtime_error("VLESS UDP send failed");
        State.Reply.clear();
        const auto Received = co_await State.Proxy->AsyncReceiveDatagram(State.Reply);
        if (!Received.Succeeded() || State.Reply.size() != State.Payload.size())
            throw std::runtime_error("VLESS UDP receive failed");
        const auto SampleMatches =
            std::equal(State.Payload.begin(), State.Payload.begin() + 16, State.Reply.begin()) &&
            std::equal(State.Payload.end() - 16, State.Payload.end(), State.Reply.end() - 16);
        if (!SampleMatches)
            throw std::runtime_error("VLESS UDP payload mismatch");
        co_return Received.WireBytes;
    }

    auto RunBulk(BulkScenario& Scenario) -> Net::awaitable<void>
    {
        if (!co_await StartListener(Scenario.Listener))
            throw std::runtime_error("VLESS UDP listener failed");
        auto Raw = co_await DialListener(Scenario.Io, Scenario.Listener);
        if (!Raw)
            throw std::runtime_error("VLESS TCP dial failed");

        Vless::ClientConfig Configuration;
        Configuration.uuid = Prism::Testing::MakeUuid();
        auto Connected = co_await Vless::ConnectPacket(std::move(*Raw), Configuration,
            Vless::Address{Vless::AddressType::Ipv4, "127.0.0.1", Scenario.EchoPort});
        if (!Connected || !*Connected)
            throw std::runtime_error("VLESS UDP handshake failed");

        ExchangeState Exchange{std::move(*Connected), std::vector<std::uint8_t>(PayloadSize, 0x5AU), {}};
        const auto TotalPackets = WarmupPackets + MeasuredPackets;
        for (std::size_t Packet = 0; Packet < WarmupPackets; ++Packet)
        {
            std::memcpy(Exchange.Payload.data(), &Packet, sizeof(Packet));
            (void)co_await ExchangeOne(Exchange, Packet);
        }

        std::size_t WireBytes = 0;
        std::uint64_t Hash = Scenario.Output->SampleHash;
        const auto CpuStarted = std::clock();
        const auto Started = std::chrono::steady_clock::now();
        for (std::size_t Index = 0; Index < MeasuredPackets; ++Index)
        {
            const auto Packet = WarmupPackets + Index;
            std::memcpy(Exchange.Payload.data(), &Packet, sizeof(Packet));
            WireBytes += co_await ExchangeOne(Exchange, Packet);
            Hash = MixSampleHash(Hash, Exchange.Reply, Packet);
        }
        const auto Completed = std::chrono::steady_clock::now();
        const auto CpuCompleted = std::clock();
        Scenario.Output->Packets = MeasuredPackets;
        Scenario.Output->PayloadBytes = PayloadSize * MeasuredPackets;
        Scenario.Output->WireBytes = WireBytes;
        Scenario.Output->Seconds = std::chrono::duration<double>(Completed - Started).count();
        Scenario.Output->CpuSeconds =
            static_cast<double>(CpuCompleted - CpuStarted) / static_cast<double>(CLOCKS_PER_SEC);
        Scenario.Output->PeakPrivateBytes = ReadPeakPrivateBytes();
        Scenario.Output->SampleHash = Hash;

        if (Scenario.Recorder->Up != PayloadSize * TotalPackets ||
            Scenario.Recorder->Down != PayloadSize * TotalPackets)
            throw std::runtime_error("VLESS UDP traffic accounting mismatch");
        (void)Exchange.Proxy->Close();
    }

    auto Finish(EchoOwner& Echo, Runtime::TcpListener& Listener) -> Net::awaitable<void>
    {
        std::exception_ptr Failure;
        try
        {
            co_await StopEcho(Echo);
        }
        catch (...)
        {
            Failure = std::current_exception();
        }
        try
        {
            co_await Listener.Shutdown();
        }
        catch (...)
        {
            if (!Failure)
                Failure = std::current_exception();
        }
        if (Failure)
            std::rethrow_exception(Failure);
    }

    auto RunScenario(BulkScenario& Scenario) -> Net::awaitable<void>
    {
        std::exception_ptr Failure;
        try
        {
            co_await RunBulk(Scenario);
        }
        catch (...)
        {
            Failure = std::current_exception();
        }
        try
        {
            co_await Finish(Scenario.Echo, Scenario.Listener);
        }
        catch (...)
        {
            if (!Failure)
                Failure = std::current_exception();
        }
        if (Failure)
            std::rethrow_exception(Failure);
    }
} // namespace

TEST(VlessUdpDirectReadBench, RealTcpCarrier)
{
    Net::io_context Io;
    auto Echo = StartEcho(Io);
    ASSERT_FALSE(Echo.OpenError);
    const auto EchoPort = Echo.Socket->local_endpoint().port();
    auto Recorder = std::make_shared<Prism::Testing::TrafficRecorder>();
    Runtime::TcpListener Listener(Runtime::TcpListener::Options{.Executor = Io.get_executor(),
        .Factory = SessionFactory{EchoPort, Recorder},
        .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(Prism::GenerationId{215})});
    auto Output = std::make_shared<BulkResult>();
    BulkScenario Scenario{Io, Listener, Echo, EchoPort, Recorder, Output};

    Prism::Testing::RunCoro(Io, RunScenario(Scenario));

    ASSERT_GT(Output->Seconds, 0.0);
    ASSERT_GT(Output->CpuSeconds, 0.0);
    ASSERT_GT(Output->PeakPrivateBytes, 0U);
    ASSERT_EQ(Output->Packets, MeasuredPackets);
    ASSERT_EQ(Output->PayloadBytes, PayloadSize * MeasuredPackets);
    ASSERT_EQ(Output->WireBytes, Output->PayloadBytes + 2U * MeasuredPackets);
    const auto MiBPerSecond = static_cast<double>(Output->PayloadBytes) / (1024.0 * 1024.0 * Output->Seconds);
    const auto CpuSecondsPerGiB =
        Output->CpuSeconds / (static_cast<double>(Output->PayloadBytes) / (1024.0 * 1024.0 * 1024.0));
    std::printf("T215_RESULT packets=%zu payload_size=%zu payload_bytes=%zu "
                "wire_bytes=%zu seconds=%.9f cpu_seconds=%.9f "
                "cpu_seconds_per_gib=%.9f mib_per_second=%.9f peak_private_bytes=%llu "
                "sample_hash=%016llX\n",
        Output->Packets, PayloadSize, Output->PayloadBytes, Output->WireBytes, Output->Seconds,
        Output->CpuSeconds, CpuSecondsPerGiB, MiBPerSecond,
        static_cast<unsigned long long>(Output->PeakPrivateBytes),
        static_cast<unsigned long long>(Output->SampleHash));
    std::fflush(stdout);
    EXPECT_EQ(Recorder->Calls, 1U);
    EXPECT_EQ(Recorder->ByteCalls, 2U * (WarmupPackets + MeasuredPackets));
}
