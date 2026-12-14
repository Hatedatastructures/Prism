/**
 * @file RecoveryProp.cpp
 * @brief 连接终态、进程失败清理及空闲存储的回归验证。
 */
#include <Prism/Application/Admin/Web/Loader.hpp>
#include <Prism/Application/Admin/Web/Response.hpp>
#include <Prism/Application/Assembly/Network.hpp>
#include <Prism/Application/Commands/Query/Admin.hpp>
#include <Prism/Application/Startup/State.hpp>
#include <Prism/Contracts/Services/Quic.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Memory/Pool/Idle.hpp>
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

#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/use_future.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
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

    TEST(RecoveryPropertyTest, WebServesOnlyTheValidatedBytesAfterStartup)
    {
        namespace Web = Prism::Operations::Web;
        namespace Fs = std::filesystem;
        const auto Stamp = std::chrono::steady_clock::now().time_since_epoch().count();
        const auto Root = Fs::current_path() / ("PrismWebCheck-" + std::to_string(Stamp));
        ASSERT_TRUE(Fs::create_directory(Root));
        struct OwnedCatalog final
        {
            const Fs::path& Directory;

            ~OwnedCatalog()
            {
                std::error_code Ignored;
                Fs::remove(Directory / "index.html", Ignored);
                Fs::remove(Directory / "catalog.json", Ignored);
                Fs::remove(Directory, Ignored);
            }
        } Cleanup{Root};
        std::ofstream(Root / "index.html", std::ios::binary) << "hello";
        std::ofstream(Root / "catalog.json")
            << R"({"version":1,"assets":[{"path":"index.html","content_type":"text/html; charset=utf-8",)"
            << R"("sha256":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",)"
            << R"("size":5,"immutable":false}]})";
        auto Resources = Web::LoadCatalog(Root);
        ASSERT_TRUE(Resources.has_value());
        const auto Original = Web::MakeResourceResponse(**Resources, "/workers");
        ASSERT_TRUE(Original.has_value());
        EXPECT_TRUE(Original->ends_with("\r\n\r\nhello"));
        EXPECT_FALSE(Web::MakeResourceResponse(**Resources, "/Operations/Metadata"));
        EXPECT_FALSE(Web::MakeResourceResponse(**Resources, "/../index.html"));
        std::ofstream(Root / "index.html", std::ios::binary) << "world";
        const auto Changed = Web::MakeResourceResponse(**Resources, "/");
        ASSERT_TRUE(Changed.has_value());
        EXPECT_TRUE(Changed->starts_with("HTTP/1.1 503"));
        EXPECT_EQ(Changed->find("world"), std::string::npos);
        EXPECT_FALSE(Web::LoadCatalog(Root));
        ASSERT_TRUE(Fs::remove(Root / "index.html"));
        const auto Missing = Web::MakeResourceResponse(**Resources, "/index.html");
        ASSERT_TRUE(Missing.has_value());
        EXPECT_TRUE(Missing->starts_with("HTTP/1.1 503"));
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
