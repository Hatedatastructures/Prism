/**
 * @file T159UdpAssociationBench.cpp
 * @brief SS2022 raw UDP production-default gateway session 的真实 loopback 吞吐基准。
 * @details 默认禁用。真实 Gateway 使用一个持久 DatagramAssociation 承载全部请求与多回复。
 */
#include <Prism/Account/Store.hpp>
#include <Prism/Boundary/Datagram/Listener.hpp>
#include <Prism/Foundation/Executor/ClosingStorage.hpp>
#include <Prism/Foundation/Executor/ContextOwner.hpp>
#include <Prism/Net/Datagram/Association.hpp>
#include <Prism/Net/Dns/Resolver.hpp>
#include <Prism/Protocols/Shadowsocks2022/ResponseCodec.hpp>
#include <Prism/Protocols/Shadowsocks2022/Shadowsocks2022.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <memory>
#include <span>
#include <stdexcept>
#include <string_view>
#include <TestSupport/Fixtures/RuntimeTestHelpers.hpp>
#include <TestSupport/Prism/Account/Admission.hpp>
#include <TestSupport/Prism/ProviderBindings.hpp>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Ss = Prism::Shadowsocks2022;
    using Udp = Net::ip::udp;

    constexpr std::size_t PacketCount = 16'384U;
    constexpr std::size_t PayloadBytes = 512U;
    constexpr std::size_t EffectiveBytes = PacketCount * PayloadBytes * 2U;
    constexpr auto WholeRunWatchdog = std::chrono::seconds{120};

    enum class RunPhase
    {
        Idle,
        SessionPacket,
        BindingDrain,
        Completed
    };

    struct SessionProgress final
    {
        RunPhase Phase{RunPhase::Idle};
        std::size_t PacketIndex{0U};
        std::size_t CompletedPackets{0U};
        bool GatewayConsumed{false};
        bool EchoReceived{false};
        bool EchoCompleted{false};
        bool ReplyReceived{false};
        bool ReplyCompleted{false};
        bool TimedOut{false};
    };

    struct RunState final
    {
        SessionProgress Progress;
        double WallSeconds{0.0};
        std::exception_ptr Failure;
    };

    struct Fixture final
    {
        std::shared_ptr<Prism::Executor::ClosingStorage> Storage =
            std::make_shared<Prism::Executor::ClosingStorage>();
        std::shared_ptr<Prism::Executor::ContextOwner> Context =
            Prism::Executor::ContextOwner::Create(Storage);
        Net::io_context& Io = Context->Io;
        Udp::socket Echo{Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0)};
        Udp::socket Client{Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0)};
        std::shared_ptr<Udp::socket> Listener =
            std::make_shared<Udp::socket>(Io, Udp::endpoint(Net::ip::address_v4::loopback(), 0));
        Prism::Foundation::GenerationPin Pin = Prism::Testing::ProviderPin();
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState =
            std::make_shared<Prism::Foundation::GenerationUseState>();
        std::shared_ptr<Prism::Account::AccountStore> Accounts =
            std::make_shared<Prism::Account::AccountStore>();
        std::array<std::uint8_t, 16> Key{};
        std::array<std::uint8_t, Ss::SessionIdLen> Session{};
        std::shared_ptr<Ss::Binding> Binding;
        std::shared_ptr<Prism::Contract::RawDatagramIngress> Gateway;
        std::vector<std::uint8_t> Payload;

        Fixture()
        {
            Key.fill(0x32);
            Session.fill(0x41);
            Payload.resize(PayloadBytes);
            for (std::size_t Index = 0; Index < Payload.size(); ++Index)
            {
                Payload[Index] = static_cast<std::uint8_t>((Index * 31U + 7U) & 0xFFU);
            }
            PrepareAccount();
            const auto Resolver = std::make_shared<Prism::Network::Dns::Resolver>(Io.get_executor());
            auto Associations = std::make_shared<Prism::Network::DatagramAssociationFactory>(Resolver);
            auto Prepared =
                Ss::Prepare({"raw", Pin, {.RawUdp = true, .PeerIdleTimeout = std::chrono::seconds(60)}},
                    {Io.get_executor(),
                        {Pin, Credentials, std::make_shared<Prism::DirectoryAuthenticator>(Credentials)},
                        std::move(Associations), std::make_shared<Prism::Boundary::DatagramSender>(Listener),
                        {}});
            if (!Prepared)
            {
                throw std::runtime_error("SS2022 UDP benchmark prepare failed");
            }
            auto Bound = Ss::Bind(std::move(*Prepared), {});
            if (!Bound)
            {
                throw std::runtime_error("SS2022 UDP benchmark bind failed");
            }
            Binding = std::move(*Bound);
            Gateway = Binding->RawIngress();
        }

        auto Packet(const std::uint64_t Id) -> Prism::Contract::DatagramPacket
        {
            const Ss::Address Target{Ss::AddressType::Ipv4, "127.0.0.1", Echo.local_endpoint().port()};
            auto Wire = Ss::BuildUdpPacket(Ss::UdpBuildInput{.SessionKey = Key,
                .PacketId = Id,
                .Target = &Target,
                .payload = Payload,
                .SessionId = Session});
            Prism::Contract::DatagramPacket Result{
                {reinterpret_cast<const std::byte*>(Wire.data()),
                    reinterpret_cast<const std::byte*>(Wire.data() + Wire.size())},
                Client.local_endpoint(), Id};
            auto Lease = UseState->Acquire();
            if (!Lease)
            {
                throw std::runtime_error("SS2022 UDP benchmark generation lease failed");
            }
            Result.GenerationUse = std::move(*Lease);
            return Result;
        }

        auto EchoOnce(RunState& State) -> Net::awaitable<void>
        {
            std::vector<std::uint8_t> Bytes(PayloadBytes);
            Udp::endpoint Peer;
            const auto Size = co_await Echo.async_receive_from(Net::buffer(Bytes), Peer, Net::use_awaitable);
            State.Progress.EchoReceived = true;
            if (Size != Payload.size() ||
                !std::equal(Bytes.begin(), Bytes.begin() + Size, Payload.begin(), Payload.end()))
            {
                throw std::runtime_error("SS2022 UDP benchmark outbound payload mismatch");
            }
            (void)co_await Echo.async_send_to(Net::buffer(Bytes.data(), Size), Peer, Net::use_awaitable);
            State.Progress.EchoCompleted = true;
        }

        auto ReceiveOnce(RunState& State) -> Net::awaitable<void>
        {
            std::array<std::uint8_t, 4096> Wire{};
            Udp::endpoint Peer;
            const auto Size = co_await Client.async_receive_from(Net::buffer(Wire), Peer, Net::use_awaitable);
            State.Progress.ReplyReceived = true;
            if (Peer != Listener->local_endpoint())
            {
                throw std::runtime_error("SS2022 UDP benchmark reply source mismatch");
            }
            Ss::Address Target;
            std::vector<std::uint8_t> Received;
            std::uint8_t Type = 0;
            const auto Parsed = Ss::ParseUdpPacket(Ss::UdpParseInput{.SessionKey = Key,
                .packet = std::span<const std::uint8_t>(Wire).first(Size),
                .Target = &Target,
                .payload = &Received,
                .HeaderType = &Type});
            const auto EchoEndpoint = Echo.local_endpoint();
            const bool HasExpectedTarget = Target.Type == Ss::AddressType::Ipv4 &&
                Target.Host == EchoEndpoint.address().to_string() && Target.Port == EchoEndpoint.port();
            if (Parsed != Prism::Error::None || Type != Ss::HeaderTypeServer || !HasExpectedTarget ||
                Received != Payload)
            {
                throw std::runtime_error("SS2022 UDP benchmark reply validation failed");
            }
            State.Progress.ReplyCompleted = true;
        }

        auto Run() -> double
        {
            double WallSeconds = 0;
            ApplicationRun(WallSeconds);
            return WallSeconds;
        }

    private:
        Prism::Account::CredentialIndexView Credentials;

        auto PrepareAccount() -> void
        {
            std::vector<Prism::Account::CredentialMaterial> Materials;
            Materials.push_back({Prism::Account::CredentialScope{1U}, {},
                Prism::Account::Credential::Psk(
                    std::string_view(reinterpret_cast<const char*>(Key.data()), Key.size()))});
            auto Owned = std::make_shared<const Prism::Account::AccountMaterials>(
                Prism::Account::AccountMaterials::CreateRequest{Prism::AccountId{1U}, "t159-ss2022-udp",
                    std::move(Materials)});
            auto Prepared = Accounts->PrepareUpsert(
                Prism::Account::AccountDefinition{std::move(Owned), {.Quota = {.MaxConnections = 1}}});
            if (!Prepared || !Accounts->Commit(*Prepared))
            {
                throw std::runtime_error("SS2022 UDP benchmark account setup failed");
            }
            const auto Authority =
                Prism::Testing::AttachAccountAdmissionAuthority(Accounts->RuntimeRegistry());
            if (!Authority)
            {
                throw std::runtime_error("SS2022 UDP benchmark account authority failed");
            }
            auto View = Accounts->CompileScope(Prism::Account::CredentialScope{1U});
            if (!View)
            {
                throw std::runtime_error("SS2022 UDP benchmark credential view failed");
            }
            Credentials = std::move(*View);
        }

        auto ApplicationRun(double& WallSeconds) -> void
        {
            auto State = std::make_shared<RunState>();
            Net::steady_timer Watchdog(Io, WholeRunWatchdog);
            Watchdog.async_wait([this, State](const boost::system::error_code WatchdogError)
                { HandleWatchdog(*State, WatchdogError); });
            Net::co_spawn(Io, ThroughputOperation(State),
                [this, State](std::exception_ptr Error)
                {
                    State->Failure = std::move(Error);
                    Io.stop();
                });
            Io.run();
            (void)Watchdog.cancel();
            if (State->Progress.TimedOut)
            {
                throw std::runtime_error("SS2022 UDP benchmark exceeded its bounded whole-run watchdog");
            }
            if (State->Failure)
                std::rethrow_exception(State->Failure);
            WallSeconds = State->WallSeconds;
        }

        auto HandleWatchdog(RunState& State, const boost::system::error_code WatchdogError) -> void
        {
            if (WatchdogError)
                return;
            State.Progress.TimedOut = true;
            ReportTimeout(State);
            boost::system::error_code Ignored;
            Echo.close(Ignored);
            Client.close(Ignored);
            Io.stop();
        }

        auto ThroughputOperation(const std::shared_ptr<RunState>& State) -> Net::awaitable<void>
        {
            using Net::experimental::awaitable_operators::operator&&;
            const auto Start = std::chrono::steady_clock::now();
            for (std::size_t Index = 0; Index < PacketCount; ++Index)
            {
                const auto CompletedPackets = State->Progress.CompletedPackets;
                State->Progress = {};
                State->Progress.CompletedPackets = CompletedPackets;
                State->Progress.Phase = RunPhase::SessionPacket;
                State->Progress.PacketIndex = Index + 1U;
                Gateway->Consume(Packet(Index + 1U));
                State->Progress.GatewayConsumed = true;
                co_await (EchoOnce(*State) && ReceiveOnce(*State));
                State->Progress.CompletedPackets = Index + 1U;
            }
            State->Progress.Phase = RunPhase::BindingDrain;
            Binding->Close();
            if (!co_await Binding->Drain())
            {
                throw std::runtime_error("SS2022 UDP benchmark gateway drain failed");
            }
            State->Progress.Phase = RunPhase::Completed;
            State->WallSeconds =
                std::chrono::duration<double>(std::chrono::steady_clock::now() - Start).count();
        }

        [[nodiscard]] static auto PendingBranch(const SessionProgress& Progress) noexcept -> const char*
        {
            if (Progress.Phase == RunPhase::BindingDrain)
                return "BindingDrain";
            if (Progress.Phase != RunPhase::SessionPacket)
                return "none";
            if (!Progress.EchoCompleted && !Progress.ReplyCompleted)
                return "EchoOnce+ReceiveOnce";
            if (!Progress.EchoCompleted)
                return "EchoOnce";
            if (!Progress.ReplyCompleted)
                return "ReceiveOnce";
            return "post-session-packet";
        }

        auto ReportTimeout(const RunState& State) const -> void
        {
            const auto& Progress = State.Progress;
            std::fprintf(stderr,
                "T159_SS2022_UDP_RESULT status=timeout path=session implementation=production-default "
                "packet=%zu completed_packets=%zu "
                "gateway_consumed=%d echo_received=%d echo_completed=%d reply_received=%d "
                "reply_completed=%d pending=%s watchdog_s=%lld\n",
                Progress.PacketIndex, Progress.CompletedPackets, Progress.GatewayConsumed ? 1 : 0,
                Progress.EchoReceived ? 1 : 0, Progress.EchoCompleted ? 1 : 0, Progress.ReplyReceived ? 1 : 0,
                Progress.ReplyCompleted ? 1 : 0, PendingBranch(Progress),
                static_cast<long long>(WholeRunWatchdog.count()));
            std::fflush(stderr);
        }
    };

    auto RunBenchmark() -> void
    {
        Fixture Benchmark;
        const auto WallSeconds = Benchmark.Run();
        const auto MiBPerSecond = (static_cast<double>(EffectiveBytes) / (1024.0 * 1024.0)) / WallSeconds;
        std::printf("T159_SS2022_UDP_RESULT status=complete path=session implementation=production-default "
                    "packets=%zu payload_bytes=%zu effective_bytes=%zu wall_s=%.6f mib_s=%.3f\n",
            PacketCount, PayloadBytes, EffectiveBytes, WallSeconds, MiBPerSecond);
    }

    TEST(Ss2022Gateway, DISABLED_UdpProductionDefaultSessionBench)
    {
        RunBenchmark();
    }
} // namespace
