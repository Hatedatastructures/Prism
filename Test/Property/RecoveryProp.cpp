/**
 * @file RecoveryProp.cpp
 * @brief 连接终态、进程失败清理及空闲存储的回归验证。
 */
#include <Prism/Application/Assembly/Network.hpp>
#include <Prism/Application/Commands/Query/Admin.hpp>
#include <Prism/Application/Commands/Startup.hpp>
#include <Prism/Application/Shutdown/Shutdown.hpp>
#include <Prism/Application/Startup/State.hpp>
#include <Prism/Application/Startup/Tasks/Operations.hpp>
#include <Prism/Contracts/Services/Quic.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Memory/Pool/Idle.hpp>
#include <Prism/Network/Dns/Detail/Upstream/PacketLink.hpp>
#include <Prism/Network/Dns/TryExpiry.hpp>
#include <Prism/Network/Dns/Upstream/Upstream.hpp>
#include <Prism/Protocols/Multiplex/H2Mux/Server.hpp>
#include <Prism/Protocols/Multiplex/Session/State.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Detail/Admission.hpp>
#include <Prism/Protocols/Proxy/Tuic/Detail/Types.hpp>
#include <Prism/Protocols/Quic/Session/State.hpp>
#include <Prism/Protocols/Restls/WireIo.hpp>
#include <Prism/Telemetry/Diagnostic/Context/LogMessage.hpp>
#include <Prism/Telemetry/Diagnostic/Context/Storage.hpp>

#include <TestSupport/Fixtures/Runtime/RunHelp.hpp>
#include <TestSupport/Fixtures/Stream/MemStream.hpp>
#include <TestSupport/Prism/Ingress/ProvAcct.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/use_future.hpp>
#include <boost/asio/write.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <span>
#include <string>
#include <system_error>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using AppState = Prism::Application::App::AppState;
    using Prism::Fault::Code;
    using Prism::Fault::Failure;
    using Prism::Mux::H2Mux::Http2Server;

    class PendingResource final : public Prism::Executor::ClosingResource
    {
    public:
        auto RequestRetirement()
            -> void override
        {
            // 接受关闭请求，等待测试显式完成底层 I/O。
        }

        [[nodiscard]] auto IsRetired() const noexcept
            -> bool override
        {
            return Retired;
        }

        [[nodiscard]] auto IsDispatchUnavailable() const noexcept
            -> bool override
        {
            return false;
        }

        bool Retired{false};
    };

    TEST(RecoveryPropertyTest, AuditRetainsPublishedGenerationUntilControlDelivery)
    {
        namespace Operations = Prism::Application::Startup::OperationsPhase;
        auto State = std::make_shared<AppState>(AppState::Options{});
        const auto Callback = Operations::MakeAuditCallback(State);
        const auto Publisher = State->GenerationPublisher;
        for (std::uint64_t Id = 1U; Id <= 2U; ++Id)
        {
            auto Candidate = std::make_shared<Prism::Testing::ProviderGeneration>(Prism::GenerationId{Id});
            auto Token = Publisher->Prepare(Publisher->Current(), Candidate, {});
            ASSERT_TRUE(Token.has_value());
            ASSERT_TRUE(Publisher->Publish(*Token));
            std::jthread Management(
                [&Callback] { Callback({.Kind = Prism::Operations::AuthAuditKind::LoggedOut}); });
            Management.join();
        }
        ASSERT_TRUE(Publisher->Clear());
        EXPECT_TRUE(State->Events->Snapshot().empty());
        State->Io.run();
        const auto Events = State->Events->Snapshot();
        ASSERT_EQ(Events.size(), 2U);
        EXPECT_EQ(Events[0].Generation, Prism::GenerationId{1U});
        EXPECT_EQ(Events[1].Generation, Prism::GenerationId{2U});
        EXPECT_EQ(Events[0].Process, State->Process->Id());
        EXPECT_EQ(Events[1].Kind, Prism::Statistics::EventKind::OperationCompleted);
        State.reset();
        Callback({.Kind = Prism::Operations::AuthAuditKind::LoggedOut});
    }

    TEST(RecoveryPropertyTest, RollbackDisarmsSignalsBeforeFinalizingRetainedState)
    {
        namespace Application = Prism::Application;
        auto State = std::make_shared<AppState>(AppState::Options{});
        ASSERT_TRUE(Application::OperationsStartup::ArmSignals(State));
        ASSERT_TRUE(State->SignalsArmed.load(std::memory_order_acquire));
        std::size_t Canceled = 0U;
        State->Signals.async_wait(
            [&Canceled](boost::system::error_code Error, int)
            {
                EXPECT_EQ(Error, Net::error::operation_aborted);
                ++Canceled;
            });
        Application::Shutdown::RunStartupRollback(State);
        EXPECT_TRUE(State->StopCompleted.load(std::memory_order_acquire));
        EXPECT_TRUE(State->ResourcesFinalized.load(std::memory_order_acquire));
        EXPECT_FALSE(State->SignalsArmed.load(std::memory_order_acquire));
        EXPECT_EQ(Canceled, 1U);
        Application::Shutdown::RunStartupRollback(State);
        EXPECT_EQ(Canceled, 1U);
        EXPECT_FALSE(State->ShutdownFailure.has_value());
    }

    TEST(RecoveryPropertyTest, FailureOwnerDoesNotReenterCloseStoreDuringCollection)
    {
        auto State = std::make_shared<AppState>(AppState::Options{});
        const auto Store = State->ClosingResources;
        const auto Before = Store->Pending();
        const auto Cause = State->RecordShutdownFailure(Failure{Code::IoError});
        EXPECT_EQ(Cause.Code, Code::IoError);
        EXPECT_EQ(State->ExitCode, 1);
        State->FinalizeFailedShutdown();
        Store->Collect();
        EXPECT_TRUE(State->FailedOwner->IsRetired());
        EXPECT_EQ(Store->Pending(), Before);
        EXPECT_EQ(State->RecordShutdownFailure(Failure{Code::Blocked}).Code, Code::IoError);
        Store->RetryDependents();
        EXPECT_EQ(Store->Pending(), Before);
    }

    TEST(RecoveryPropertyTest, PendingTransportPinsFailureOwnerUntilRetry)
    {
        auto State = std::make_shared<AppState>(AppState::Options{});
        auto Pending = std::make_shared<PendingResource>();
        const auto Store = State->ClosingResources;
        const auto Before = Store->Pending();
        Store->Retain(Pending);
        (void)State->RecordShutdownFailure(Failure{Code::Timeout});
        State->FinalizeFailedShutdown();
        Store->Collect();
        EXPECT_FALSE(State->FailedOwner->IsRetired());
        EXPECT_EQ(Store->Pending(), Before + 2U);
        Pending->Retired = true;
        Store->RetryDependents();
        EXPECT_TRUE(State->FailedOwner->IsRetired());
        EXPECT_EQ(Store->Pending(), Before);
    }

    class TerminalStream final : public Prism::MemStream
    {
    public:
        using Prism::MemStream::MemStream;

        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), Prism::IoResult{0U, ReadFailure});
        }

        auto StartWrite(const std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            auto Written = Buffer.size();
            if (WriteFailure.Failed())
            {
                Written = 0U;
            }
            PostResult(Executor(), std::move(Handler), Prism::IoResult{Written, WriteFailure});
        }

        Prism::Fault::Failure ReadFailure{Code::ConnectionReset,
            std::make_error_code(std::errc::connection_reset)};
        Prism::Fault::Failure WriteFailure{};
    };

    [[nodiscard]] auto RunToCompletion(Net::io_context& Io, auto Operation)
    {
        Io.restart();
        auto Future = Net::co_spawn(Io, std::move(Operation), Net::use_future);
        Io.run();
        return Future.get();
    }

    TEST(RecoveryPropertyTest, PeerResetRetainsNativeErrorAndAllowsRepeatedHttp2Drain)
    {
        Net::io_context Io;
        auto Stream = std::make_shared<TerminalStream>(Io.get_executor());
        auto Server = std::make_shared<Http2Server>(Stream, 2U);
        const auto Outcome = RunToCompletion(Io, Server->Run());
        EXPECT_TRUE(Outcome.has_value());
        EXPECT_EQ(Server->ConnectionTerminal().Code, Code::ConnectionReset);
        EXPECT_EQ(Server->ConnectionTerminal().Native, Stream->ReadFailure.Native);
        EXPECT_TRUE(RunToCompletion(Io, Server->Drain()).has_value());
        EXPECT_TRUE(RunToCompletion(Io, Server->Drain()).has_value());
        EXPECT_TRUE(Server->IsRetired());
        EXPECT_FALSE(Stream->IsOpen());
        EXPECT_TRUE(Stream->Activity()->IsRetired());
    }

    TEST(RecoveryPropertyTest, OnlyIdleZeroByteFrameResetIsInformational)
    {
        using Prism::Diagnose::LogLevel;
        using Prism::Mux::FrameHeaderLogLevel;
        const Failure Reset{Code::ConnectionReset};
        EXPECT_EQ(FrameHeaderLogLevel({0U, Reset}, 0U), LogLevel::Info);
        EXPECT_EQ(FrameHeaderLogLevel({0U, Reset}, 1U), LogLevel::Warn);
        EXPECT_EQ(FrameHeaderLogLevel({1U, Reset}, 0U), LogLevel::Warn);
        EXPECT_EQ(FrameHeaderLogLevel({1U, {Code::Eof}}, 0U), LogLevel::Warn);
        EXPECT_EQ(FrameHeaderLogLevel({0U, {Code::Eof}}, 0U), LogLevel::Debug);
        EXPECT_EQ(FrameHeaderLogLevel({0U, {Code::Canceled}}, 0U), LogLevel::Debug);
        EXPECT_EQ(FrameHeaderLogLevel({0U, {Code::ProtocolError}}, 0U), LogLevel::Warn);
    }

    TEST(RecoveryPropertyTest, Http2ProtocolFailureSurvivesRetirement)
    {
        Net::io_context Io;
        auto Stream = std::make_shared<TerminalStream>(Io.get_executor());
        Stream->ReadFailure = {Code::ProtocolError};
        auto Server = std::make_shared<Http2Server>(Stream, 2U);
        const auto Outcome = RunToCompletion(Io, Server->Run());
        ASSERT_FALSE(Outcome.has_value());
        EXPECT_EQ(Outcome.error().Code, Code::ProtocolError);
        const auto Drained = RunToCompletion(Io, Server->Drain());
        ASSERT_FALSE(Drained.has_value());
        EXPECT_EQ(Drained.error().Code, Code::ProtocolError);
        EXPECT_TRUE(Server->IsRetired());
    }

    TEST(RecoveryPropertyTest, Http2SettingsWriteResetIsStillAnError)
    {
        Net::io_context Io;
        auto Stream = std::make_shared<TerminalStream>(Io.get_executor());
        Stream->WriteFailure = Stream->ReadFailure;
        auto Server = std::make_shared<Http2Server>(Stream, 2U);
        const auto Outcome = RunToCompletion(Io, Server->Run());
        ASSERT_FALSE(Outcome.has_value());
        EXPECT_EQ(Outcome.error().Code, Code::ConnectionReset);
        EXPECT_TRUE(Server->IsRetired());
    }

    TEST(RecoveryPropertyTest, UpstreamSendsExactlyOneEdnsRecordOnTheWire)
    {
        namespace Dns = Prism::Network::Dns;
        using Udp = Net::ip::udp;
        Net::io_context Io;
        Udp::socket Socket(Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        Dns::Server Server;
        Server.Address = "127.0.0.1";
        Server.Port = Socket.local_endpoint().port();
        Server.TimeoutMs = 1000U;
        Dns::Upstream Upstream(Io.get_executor());
        Upstream.SetServers({Server});
        std::array<std::uint8_t, 512> Wire{};
        Udp::endpoint Peer;
        std::size_t Received = 0U;
        Socket.async_receive_from(Net::buffer(Wire), Peer,
            [&](const boost::system::error_code Error, const std::size_t Size)
            {
                ASSERT_FALSE(Error);
                ASSERT_GE(Size, 23U);
                Received = Size;
                Wire[2] = 0x81U;
                Wire[3] = 0x80U;
                EXPECT_EQ(Socket.send_to(Net::buffer(Wire.data(), Size), Peer), Size);
            });
        auto Result = Net::co_spawn(Io, Upstream.Resolve("probe.invalid", Dns::QType::A), Net::use_future);
        Io.run_for(std::chrono::seconds{2});
        Socket.close();
        Io.restart();
        Io.run();
        ASSERT_GE(Received, 23U);
        EXPECT_EQ(Wire[10], 0U);
        EXPECT_EQ(Wire[11], 1U);
        EXPECT_EQ(Wire[Received - 11U], 0U);
        EXPECT_EQ(Wire[Received - 10U], 0U);
        EXPECT_EQ(Wire[Received - 9U], 41U);
        EXPECT_EQ(Wire[Received - 8U], 4U);
        EXPECT_EQ(Wire[Received - 7U], 0xd0U);
        EXPECT_TRUE(Result.get().Error.Succeeded());
    }

    auto ReplyWithOneAddress(std::array<std::uint8_t, 512>& Packet, const std::size_t Size)
        -> std::size_t
    {
        constexpr std::array<std::uint8_t, 16> Address{
            0xc0U, 0x0cU, 0U, 1U, 0U, 1U, 0U, 0U, 0U, 60U, 0U, 4U, 192U, 0U, 2U, 1U};
        Packet[2] = 0x81U;
        Packet[3] = 0x80U;
        Packet[7] = 1U;
        Packet[11] = 0U;
        const auto Offset = Size - 11U;
        std::copy(Address.begin(), Address.end(), Packet.data() + Offset);
        return Offset + Address.size();
    }

    /**
     * @brief 保持传输对象存活，分别验证一次收包和到期返回后的句柄状态。
     * @param Peer 由测试持有并在超时时关闭的回环套接字。
     * @return 等待单次应答和过期路径结束，传输异常由测试读取。
     */
    [[nodiscard]] auto CheckDnsSocketRelease(Net::ip::udp::socket& Peer)
        -> Net::awaitable<void>
    {
        namespace Dns = Prism::Network::Dns;
        using Dns::Detail::TryExpiry;
        const auto Deadline = TryExpiry::FromBudget(std::chrono::seconds{1});
        const auto Endpoint = Peer.local_endpoint();
        Dns::Server Server;
        Dns::UdpLink Link(Peer.get_executor());
        const auto ConnectError = co_await Link.Connect(Endpoint, Server, Deadline);
        EXPECT_FALSE(ConnectError);
        if (ConnectError)
            co_return;
        const std::array<std::uint8_t, 1> Payload{0x42U};
        const auto SendError = co_await Link.Send(Payload, Deadline);
        EXPECT_FALSE(SendError);
        if (SendError)
            co_return;
        Net::ip::udp::endpoint Client;
        std::array<std::uint8_t, 1> Buffer{};
        co_await Peer.async_receive_from(Net::buffer(Buffer), Client, Net::use_awaitable);
        co_await Peer.async_send_to(Net::buffer(Buffer), Client, Net::use_awaitable);
        EXPECT_TRUE(Link.IsOpen());
        const auto Reply = co_await Link.Receive(Deadline);
        EXPECT_TRUE(Reply && Reply->size() == Payload.size() && Reply->front() == Payload.front());
        EXPECT_FALSE(Link.IsOpen());

        const auto ReconnectError = co_await Link.Connect(Endpoint, Server, Deadline);
        EXPECT_FALSE(ReconnectError);
        EXPECT_TRUE(Link.IsOpen());
        const auto Expired = co_await Link.Receive(TryExpiry::FromBudget(std::chrono::milliseconds{0}));
        EXPECT_TRUE(!Expired && Expired.error() == Prism::make_error_code(Prism::Error::Timeout));
        EXPECT_FALSE(Link.IsOpen());
    }

    TEST(RecoveryPropertyTest, DnsSingleReceiveClosesSocketBeforeReturning)
    {
        Net::io_context Io;
        Net::ip::udp::socket Peer(Io, {Net::ip::address_v4::loopback(), 0});
        auto Done = Net::co_spawn(Io, CheckDnsSocketRelease(Peer), Net::use_future);
        Io.run_for(std::chrono::seconds{2});
        Peer.close();
        Io.restart();
        Io.run();
        Done.get();
    }

    /**
     * @brief 在回环上返回截断提示，验证后续 TCP 查询并通过 TCP 送回应答。
     * @param Datagram 持有到测试结束的 UDP 服务端套接字。
     * @param Listener 与 UDP 服务使用相同端口的 TCP 监听器。
     * @return 等待 TCP 查询的响应写完，传输异常由测试读取。
     */
    [[nodiscard]] auto ServeDnsFallback(Net::ip::udp::socket& Datagram, Net::ip::tcp::acceptor& Listener)
        -> Net::awaitable<void>
    {
        std::array<std::uint8_t, 512> Packet{};
        Net::ip::udp::endpoint Client;
        const auto Size = co_await Datagram.async_receive_from(Net::buffer(Packet), Client, Net::use_awaitable);
        EXPECT_GE(Size, 23U);
        if (Size < 23U)
            co_return;
        Packet[2] = 0x83U;
        Packet[3] = 0x80U;
        co_await Datagram.async_send_to(Net::buffer(Packet.data(), Size), Client, Net::use_awaitable);

        auto Stream = co_await Listener.async_accept(Net::use_awaitable);
        std::array<std::uint8_t, 2> Length{};
        co_await Net::async_read(Stream, Net::buffer(Length), Net::use_awaitable);
        const auto Count = static_cast<std::size_t>(Length[0]) * 256U + Length[1];
        EXPECT_EQ(Count, Size);
        if (Count != Size || Count > Packet.size() - 5U)
            co_return;
        co_await Net::async_read(Stream, Net::buffer(Packet.data(), Count), Net::use_awaitable);
        const auto Bytes = ReplyWithOneAddress(Packet, Count);
        Length[0] = static_cast<std::uint8_t>(Bytes >> 8U);
        Length[1] = static_cast<std::uint8_t>(Bytes & 0xffU);
        const std::array Buffers{Net::buffer(Length), Net::buffer(Packet.data(), Bytes)};
        co_await Net::async_write(Stream, Buffers, Net::use_awaitable);
    }

    TEST(RecoveryPropertyTest, DnsTruncatedDatagramFallsBackToTcp)
    {
        namespace Dns = Prism::Network::Dns;
        Net::io_context Io;
        const auto Address = Net::ip::address_v4::loopback();
        Net::ip::udp::socket Datagram(Io);
        Net::ip::tcp::acceptor Listener(Io);
        // 先按端口 0 申请，若 Windows Hyper-V 连续 100 端口排除段重叠则按大步长跳出排除段。
        boost::system::error_code BindError;
        const auto Seed = static_cast<std::uint16_t>(
            std::chrono::steady_clock::now().time_since_epoch().count() & 0x3FFFU);
        for (std::size_t Try = 0U; Try < 64U; ++Try)
        {
            std::uint16_t Candidate = 0U;
            if (Try >= 4U)
            {
                Candidate = static_cast<std::uint16_t>(
                    20000U + ((static_cast<std::size_t>(Seed) + Try * 257U) % 40000U));
            }
            Listener.open(Net::ip::tcp::v4());
            Listener.bind({Address, Candidate}, BindError);
            if (!BindError)
            {
                Datagram.open(Net::ip::udp::v4());
                Datagram.bind({Address, Listener.local_endpoint().port()}, BindError);
            }
            if (!BindError)
                break;
            ASSERT_TRUE(BindError == Net::error::address_in_use || BindError == Net::error::access_denied)
                << BindError.value();
            if (Datagram.is_open())
                Datagram.close();
            if (Listener.is_open())
                Listener.close();
        }
        ASSERT_FALSE(BindError) << BindError.value();
        Listener.listen();
        Dns::Server Server;
        Server.Address = "127.0.0.1";
        Server.Port = Listener.local_endpoint().port();
        Server.TimeoutMs = 1000U;
        Dns::Upstream Upstream(Io.get_executor());
        Upstream.SetServers({Server});
        auto Served = Net::co_spawn(Io, ServeDnsFallback(Datagram, Listener), Net::use_future);
        auto Result = Net::co_spawn(Io, Upstream.Resolve("fallback.invalid", Dns::QType::A), Net::use_future);
        Io.run_for(std::chrono::seconds{2});
        Datagram.close();
        Listener.close();
        Io.restart();
        Io.run();
        Served.get();
        const auto Outcome = Result.get();
        EXPECT_TRUE(Outcome.Error.Succeeded());
        ASSERT_EQ(Outcome.Response.Ips.Size(), 1U);
        EXPECT_EQ(Outcome.Response.Ips[0], Net::ip::make_address("192.0.2.1"));
    }

    TEST(RecoveryPropertyTest, ApplicationDnsCancelsSilentUpstreamAfterValidAnswer)
    {
        namespace Dns = Prism::Network::Dns;
        using Udp = Net::ip::udp;
        Net::io_context Io;
        const Udp::endpoint Local(Net::ip::address_v4::loopback(), 0);
        Udp::socket Silent(Io, Local);
        Udp::socket Ready(Io, Local);
        Prism::Application::Configuration::DnsConfiguration Input;
        Input.Timeout = 4000U;
        Input.Servers.push_back("127.0.0.1:" + std::to_string(Silent.local_endpoint().port()));
        Input.Servers.push_back("127.0.0.1:" + std::to_string(Ready.local_endpoint().port()));
        const auto Config = Prism::Application::Assembly::MakeDnsConfig(Input, false, false);
        Dns::UpstreamOptions Options;
        Options.Servers = Config.Servers;
        Options.QueryMode = Config.QueryMode;
        Options.DefaultTimeout = std::chrono::milliseconds{Config.TimeoutMs};
        auto Upstream = std::make_shared<Dns::Upstream>(Io.get_executor(), std::move(Options));
        std::array<std::uint8_t, 512> Packet{};
        Udp::endpoint Peer;
        Ready.async_receive_from(Net::buffer(Packet), Peer,
            [&](const boost::system::error_code Error, const std::size_t Size)
            {
                ASSERT_FALSE(Error);
                ASSERT_GE(Size, 23U);
                ASSERT_LE(Size, Packet.size() - 5U);
                const auto Bytes = ReplyWithOneAddress(Packet, Size);
                EXPECT_EQ(Ready.send_to(Net::buffer(Packet.data(), Bytes), Peer), Bytes);
            });
        auto Result = Net::co_spawn(Io, Upstream->Resolve("probe.invalid", Dns::QType::A), Net::use_future);
        Io.run_for(std::chrono::seconds{2});
        EXPECT_TRUE(Io.stopped());
        Ready.close();
        Silent.close();
        Io.restart();
        Io.run();
        const auto Outcome = Result.get();
        EXPECT_TRUE(Outcome.Error.Succeeded());
        EXPECT_FALSE(Outcome.Response.Ips.Empty());
    }

    TEST(RecoveryPropertyTest, ProtocolCountersFollowTheInstanceBuiltin)
    {
        using Prism::Application::OperationsManagementQueries::ProtocolTypeForBuiltin;
        using Prism::Contract::ProtocolType;
        const auto Key = ProtocolTypeForBuiltin("ss2022");
        ASSERT_TRUE(Key.has_value());
        EXPECT_EQ(*Key, static_cast<std::uint64_t>(ProtocolType::Shadowsocks));
        EXPECT_EQ(ProtocolTypeForBuiltin("shadowsocks2022"), Key);
        EXPECT_EQ(ProtocolTypeForBuiltin("tuic"), static_cast<std::uint64_t>(ProtocolType::Tuic));
        EXPECT_FALSE(ProtocolTypeForBuiltin("native"));
        EXPECT_FALSE(ProtocolTypeForBuiltin("not-an-instance"));
    }

    TEST(RecoveryPropertyTest, RestlsPreservesPolicyAndNativeCausesSeparately)
    {
        const auto Denied = Prism::Restls::Detail::WireFailure(Failure{Code::Forbidden}, 7U);
        const auto Policy = Prism::Restls::ToFaultFailure(Denied);
        EXPECT_EQ(Policy.Code, Code::Forbidden);
        EXPECT_FALSE(Policy.Native);
        EXPECT_EQ(Denied.Bytes, 7U);
        const auto Reset = std::make_error_code(std::errc::connection_reset);
        const auto Wire = Prism::Restls::Detail::WireFailure(Failure{Code::ConnectionReset, Reset});
        const auto Returned = Prism::Restls::ToFaultFailure(Wire);
        EXPECT_EQ(Returned.Code, Code::ConnectionReset);
        EXPECT_EQ(Returned.Native, Reset);
        EXPECT_EQ(Prism::Restls::ProtocolFailure(Prism::Error::BadLength).Code, Code::BadMessage);
    }

    TEST(RecoveryPropertyTest, QuicStopAfterDeliveredPayloadCancelsOnlyShutdown)
    {
        Net::io_context Io;
        Prism::Quic::Detail::StreamState Stream(Io.get_executor(), 4);
        Stream.SentOffset = 102U;
        Stream.RecordPeerStop(0U);
        EXPECT_EQ(Stream.PeerShutdownFailure().Code, Code::IoError);
        Stream.PeerFin = true;
        const auto Shutdown = Stream.PeerShutdownFailure();
        EXPECT_EQ(Shutdown.Code, Code::Canceled);
        EXPECT_EQ(Shutdown.Native, std::make_error_code(std::errc::broken_pipe));
        EXPECT_EQ(Stream.PeerWriteFailure, Shutdown.Native);
        EXPECT_EQ(Stream.LocalWriteFailure.Code, Code::IoError);
        EXPECT_TRUE(Stream.LocalWriteClosed);
        EXPECT_FALSE(Stream.FinAcknowledged);
        EXPECT_FALSE(Stream.FinSenderDrained);
        Stream.PeerReset = true;
        EXPECT_EQ(Stream.PeerShutdownFailure().Code, Code::IoError);
        Stream.PeerReset = false;
        Stream.StreamCloseFailure = Failure{Code::Blocked};
        EXPECT_EQ(Stream.PeerShutdownFailure().Code, Code::Blocked);
    }

    TEST(RecoveryPropertyTest, QuicCloseCannotTurnUnconfirmedWritesIntoDelivery)
    {
        using Prism::Quic::Detail::StreamState;
        Net::io_context Io;
        StreamState Pending(Io.get_executor(), 4);
        Pending.SentOffset = 103U;
        Pending.SentBuffers.push_back(std::make_shared<Prism::Quic::Detail::SentStreamData>());
        Pending.RecordPeerStop(0U);
        Pending.SentBuffers.clear();
        Pending.PeerFin = true;
        Pending.Closed = true;
        EXPECT_EQ(Pending.PeerShutdownFailure().Code, Code::IoError);
        StreamState Rejected(Io.get_executor(), 8);
        Rejected.SentOffset = 103U;
        Rejected.PeerFin = true;
        Rejected.RecordPeerStop(268U);
        EXPECT_EQ(Rejected.PeerShutdownFailure().Code, Code::IoError);
        StreamState Empty(Io.get_executor(), 12);
        Empty.PeerFin = true;
        Empty.RecordPeerStop(0U);
        EXPECT_EQ(Empty.PeerShutdownFailure().Code, Code::IoError);
        StreamState Broken(Io.get_executor(), 16);
        Broken.SentOffset = 103U;
        Broken.PeerFin = true;
        Broken.LocalWriteFailure = Failure{Code::ResourceUnavailable};
        Broken.RecordPeerStop(0U);
        EXPECT_EQ(Broken.PeerShutdownFailure().Code, Code::ResourceUnavailable);
        StreamState Late(Io.get_executor(), 20);
        Late.SentOffset = 103U;
        Late.PeerFin = true;
        Late.RecordPeerStop(0U);
        Late.LocalWriteFailure = Failure{Code::Timeout};
        EXPECT_EQ(Late.PeerShutdownFailure().Code, Code::Timeout);
    }

    TEST(RecoveryPropertyTest, UnusedQuicDatagramChannelsDoNotCountAsSessions)
    {
        auto Sink = std::make_shared<Prism::Testing::TrafficRecorder>();
        Prism::Contract::QuicBindingServices Services;
        Services.Traffic = Sink;
        const auto Hysteria = Prism::Hysteria2::BindServices(Services);
        const auto Tuic = Prism::Tuic::BindServices(Services, "127.0.0.1");
        const Failure PeerClose{Code::IoError, Prism::make_error_code(Prism::Error::BrokenPipe)};
        for (const auto Reason : {Failure{}, Failure{Code::Canceled}, Failure{Code::Eof}, PeerClose})
        {
            Hysteria.ReportDatagram({.Failure = Reason});
            Tuic.ReportDatagramSession({.Failure = Reason});
        }
        EXPECT_EQ(Sink->Calls, 0);
        Hysteria.ReportDatagram({.ValidDatagrams = 1U});
        Hysteria.ReportDatagram({.MalformedDatagrams = 1U, .Failure = PeerClose});
        EXPECT_EQ(Sink->Calls, 2);
        EXPECT_EQ(Sink->LastEvent.Failure.Native, PeerClose.Native);
        Tuic.ReportDatagramSession({.DatagramCount = 1U});
        Tuic.ReportDatagramSession({.DroppedDatagrams = 1U});
        EXPECT_EQ(Sink->Calls, 4);
        EXPECT_EQ(Sink->LastEvent.PayloadLayer, Prism::Foundation::TrafficPayloadLayer::Datagram);
        Hysteria.ReportDatagram({.Failure = Failure{Code::Timeout}});
        EXPECT_EQ(Sink->LastEvent.Failure.Code, Code::Timeout);
        Tuic.ReportDatagramSession({.Failure = Failure{Code::IoError}});
        EXPECT_EQ(Sink->LastEvent.Failure.Code, Code::IoError);
        EXPECT_EQ(Sink->Calls, 6);
        using Prism::Foundation::TrafficEventKind;
        Hysteria.ReportDatagram({.UploadedBytes = 11U, .Kind = TrafficEventKind::Bytes});
        Tuic.ReportDatagramSession({.DownloadedBytes = 13U, .Kind = TrafficEventKind::Bytes});
        Hysteria.ReportDatagram({.UploadedBytes = 11U});
        Tuic.ReportDatagramSession({.DownloadedBytes = 13U});
        EXPECT_EQ(Sink->Calls, 8);
        EXPECT_EQ(Sink->ByteCalls, 2);
        EXPECT_EQ(Sink->Up, 11U);
        EXPECT_EQ(Sink->Down, 13U);
    }

    TEST(RecoveryPropertyTest, IdleMaintenanceDoesNotInvalidateLiveBytes)
    {
        Prism::Memory::BytePoolOptions Options;
        Options.InitialBlockCount = 4U;
        Options.GrowthBlockCount = 8U;
        Options.BlockCount = 64U;
        Prism::Memory::BytePool Pool(Options);
        EXPECT_EQ(Pool.CapacityBytes(), 0U);
        {
            auto Part = Pool.TryAcquireCompact(4096U);
            ASSERT_TRUE(Part.has_value());
            auto Other = Pool.TryAcquireCompact(4096U);
            ASSERT_TRUE(Other.has_value());
            Part->WritableBytes().front() = std::byte{0x51};
            Other->WritableBytes().front() = std::byte{0x73};
            std::vector<Prism::Memory::OwnedBytes> Whole;
            for (std::size_t Index = 0; Index < 20U; ++Index)
            {
                auto Block = Pool.TryAcquire(Options.BlockSize);
                ASSERT_TRUE(Block.has_value());
                Whole.push_back(std::move(*Block));
            }
            const auto Capacity = Pool.CapacityBytes();
            EXPECT_GT(Capacity, Options.InitialBlockCount * Options.BlockSize);
            Whole.clear();
            Pool.ReclaimIdle();
            Pool.ReclaimIdle();
            EXPECT_EQ(Pool.UsedBytes(), Options.BlockSize);
            EXPECT_LT(Pool.CapacityBytes(), Capacity);
            EXPECT_EQ(Part->Bytes().front(), std::byte{0x51});
            EXPECT_EQ(Other->Bytes().front(), std::byte{0x73});
        }
        Pool.ReclaimIdle();
        EXPECT_EQ(Pool.UsedBytes(), 0U);
        EXPECT_EQ(Pool.CapacityBytes(), 0U);
        EXPECT_TRUE(Pool.TryAcquire(Options.BlockSize).has_value());
    }

    TEST(RecoveryPropertyTest, PmrReleasesOnlyAfterLastOwner)
    {
        Prism::Memory::IdlePool Pool;
        auto* Memory = Pool.allocate(256U);
        EXPECT_FALSE(Pool.ReclaimIdle());
        EXPECT_TRUE(Pool.NeedsReclamation());
        Pool.deallocate(Memory, 256U);
        EXPECT_TRUE(Pool.ReclaimIdle());
        EXPECT_FALSE(Pool.NeedsReclamation());
        EXPECT_FALSE(Pool.ReclaimIdle());
    }

    TEST(RecoveryPropertyTest, DiagnosticOverflowReturnsItsFullQuotaAcrossThreads)
    {
        using Pool = Prism::Diagnose::Detail::ContextPool;
        auto Storage = std::make_unique<Pool>();
        for (int Round = 0; Round < 2; ++Round)
        {
            std::vector<Pool::Slot*> Slots;
            Slots.reserve(Pool::Capacity);
            for (std::size_t Index = 0U; Index < Pool::Capacity; ++Index)
            {
                auto* Slot = Storage->TryAcquire();
                ASSERT_NE(Slot, nullptr);
                Slots.push_back(Slot);
            }
            EXPECT_EQ(Storage->TryAcquire(), nullptr);
            std::thread Releaser(
                [&]
                {
                    for (auto* Slot : Slots)
                    {
                        Storage->Release(Slot);
                    }
                });
            Releaser.join();
        }
    }

    TEST(RecoveryPropertyTest, DelayedMessagesKeepTypedArgumentsAndBoundedRender)
    {
        Prism::Diagnose::Detail::DelayMsg Message;
        int Count = 17;
        std::string Tag{"worker"};
        ASSERT_TRUE((Message.Capture<std::string, int>("{}-{}", std::tie(Tag, Count), {}).Succeeded()));
        Tag.clear();
        Count = 1;
        EXPECT_EQ(Message.Render().Text, "worker-17");
        ASSERT_TRUE(Message.Capture<int>("{0:22000}{0:22000}{0:22000}", std::tie(Count), {})
                        .Succeeded());
        const auto Text = Message.Render();
        EXPECT_TRUE(Text.Truncated);
        EXPECT_LE(Text.Text.size(), Prism::Diagnose::Detail::DelayMsg::RenderBytes);
        Message.Reset();
        EXPECT_TRUE(Message.Render().Text.empty());
    }
} // namespace
