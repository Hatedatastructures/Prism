/**
 * @file SecurityProp.cpp
 * @brief 出站 SSRF 过滤、源 IP 防护、配置安全校验、Operations 限流与 Reality 回落测试。
 */
#include <Prism/Application/Admin/Http/Router.hpp>
#include <Prism/Application/Admin/Http/Server.hpp>
#include <Prism/Application/Admin/Models.hpp>
#include <Prism/Application/Assembly/Network.hpp>
#include <Prism/Application/Composition/Recognition/Transport/TlsAdmission.hpp>
#include <Prism/Application/Configuration/Model/Config.hpp>
#include <Prism/Application/Configuration/Parser.hpp>
#include <Prism/Application/RestartPolicy.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Support/IngressGuard.hpp>
#include <Prism/Network/AddressPolicy.hpp>
#include <Prism/Network/Dialer/Dialer.hpp>
#include <Prism/Network/Dns/Rules.hpp>
#include <Prism/Network/HostText.hpp>
#include <Prism/Network/Packet/AssociationFactory.hpp>
#include <Prism/Network/Packet/Egress.hpp>
#include <Prism/Network/Target.hpp>
#include <Prism/Network/Transport/Reliable.hpp>
#include <Prism/Protocols/Reality.hpp>
#include <Prism/Runtime/Recognition/Tls.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_future.hpp>
#include <boost/asio/write.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <future>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Configuration = Prism::Application::Configuration;
    using Tcp = Net::ip::tcp;
    using Prism::Fault::Code;

    template <typename Awaitable>
    auto RunCoro(Net::io_context& Ioc, Awaitable Coro)
    {
        using ValueType = typename Awaitable::value_type;
        if constexpr (std::is_void_v<ValueType>)
        {
            auto Future = Net::co_spawn(Net::make_strand(Ioc.get_executor()), std::move(Coro),
                Net::use_future);
            Ioc.restart();
            Ioc.run();
            Future.get();
            return;
        }
        else
        {
            std::optional<ValueType> Result;
            auto Future = Net::co_spawn(
                Net::make_strand(Ioc.get_executor()),
                [&Result, Inner = std::move(Coro)]() mutable -> Net::awaitable<void>
                { Result.emplace(co_await std::move(Inner)); },
                Net::use_future);
            Ioc.restart();
            Ioc.run();
            Future.get();
            return std::move(*Result);
        }
    }

    auto FindDefaultConfigPath()
        -> std::filesystem::path;

    /** @brief RAII 守卫工作线程与 work guard，确保断言失败或异常退出时也能先撤销守卫再等待线程。 */
    class ScopedIoThread final
    {
    public:
        explicit ScopedIoThread(Net::io_context& Io)
            : Io_(Io), Work_(Net::make_work_guard(Io)), Thread_([&Io] { Io.run(); })
        {
        }

        ~ScopedIoThread() noexcept
        {
            if (!Joined_)
            {
                Work_.reset();
                Io_.stop();
                if (Thread_.joinable())
                {
                    Thread_.join();
                }
                Joined_ = true;
            }
        }

        ScopedIoThread(const ScopedIoThread&) = delete;
        auto operator=(const ScopedIoThread&) -> ScopedIoThread& = delete;

        /** @brief 正常结束时释放 work guard 并等待 I/O 线程自然排空退出。 */
        auto Finish()
            -> void
        {
            if (Joined_)
            {
                return;
            }
            Work_.reset();
            if (Thread_.joinable())
            {
                Thread_.join();
            }
            Joined_ = true;
        }

        /** @brief 异常或超时路径释放守卫、停止循环并回收线程。 */
        auto StopAndJoin()
            -> void
        {
            if (Joined_)
            {
                return;
            }
            Work_.reset();
            Io_.stop();
            if (Thread_.joinable())
            {
                Thread_.join();
            }
            Joined_ = true;
        }

    private:
        Net::io_context& Io_;
        Net::executor_work_guard<Net::io_context::executor_type> Work_;
        std::jthread Thread_;
        bool Joined_{false};
    };

    auto FindDefaultConfigPath()
        -> std::filesystem::path
    {
        auto Current = std::filesystem::current_path();
        for (int Depth = 0; Depth < 6; ++Depth)
        {
            const auto Candidate = Current / "Include/Prism/Application/Configuration/Prism.json";
            std::error_code Error;
            if (std::filesystem::is_regular_file(Candidate, Error))
            {
                return Candidate;
            }
            if (!Current.has_parent_path() || Current.parent_path() == Current)
            {
                break;
            }
            Current = Current.parent_path();
        }
        return "Include/Prism/Application/Configuration/Prism.json";
    }

    auto MakeTarget(const std::string_view HostText, const std::uint16_t Port)
        -> Prism::Network::Target
    {
        const auto Host = Prism::Network::ParseHost(HostText);
        EXPECT_TRUE(Host.has_value());
        return Prism::Network::Target{*Host, Port};
    }

    auto ExchangeHttp(Net::io_context& Io, const Tcp::endpoint Endpoint, const std::string& RawReq)
        -> Net::awaitable<std::string>
    {
        Tcp::socket Client(Io);
        boost::system::error_code Error;
        co_await Client.async_connect(Endpoint, Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            co_return std::string{};
        }
        co_await Net::async_write(Client, Net::buffer(RawReq), Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            co_return std::string{};
        }
        std::string Response;
        std::array<char, 1024> Buf{};
        while (true)
        {
            const auto Read = co_await Client.async_read_some(Net::buffer(Buf),
                Net::redirect_error(Net::use_awaitable, Error));
            if (Read > 0U)
            {
                Response.append(Buf.data(), Read);
            }
            if (Error)
            {
                break;
            }
        }
        co_return Response;
    }

    auto RunFakeUpstream(Tcp::acceptor& Acceptor, std::vector<std::uint8_t>& ReceivedHello,
        const std::string& Banner)
        -> Net::awaitable<void>
    {
        Tcp::socket Socket(Acceptor.get_executor());
        co_await Acceptor.async_accept(Socket, Net::use_awaitable);
        co_await Net::async_read(Socket, Net::buffer(ReceivedHello), Net::use_awaitable);
        co_await Net::async_write(Socket, Net::buffer(Banner), Net::use_awaitable);
        boost::system::error_code Ignore;
        Socket.shutdown(Tcp::socket::shutdown_both, Ignore);
        Socket.close(Ignore);
    }

    auto RunFallbackProbeClient(const Tcp::endpoint Endpoint, const std::vector<std::uint8_t>& FakeHello,
        std::string& ReceivedBanner)
        -> Net::awaitable<void>
    {
        Tcp::socket Client(co_await Net::this_coro::executor);
        co_await Client.async_connect(Endpoint, Net::use_awaitable);
        co_await Net::async_write(Client, Net::buffer(FakeHello), Net::use_awaitable);
        std::array<char, 128> Buf{};
        boost::system::error_code Error;
        while (true)
        {
            const auto Read = co_await Client.async_read_some(Net::buffer(Buf),
                Net::redirect_error(Net::use_awaitable, Error));
            if (Read > 0U)
            {
                ReceivedBanner.append(Buf.data(), Read);
            }
            if (Error)
            {
                break;
            }
        }
    }

    struct RealityServerRunArgs final
    {
        Net::io_context& Io;
        Tcp::acceptor& Acceptor;
        Prism::Composition::Recognition::CarrierAcceptPreparedFn AcceptCallback;
        std::shared_ptr<const Prism::Recognition::ClientHelloFeatures> Features;
        Prism::Recognition::TransportAcceptResult& Result;
    };

    auto RunRealityFallbackServer(RealityServerRunArgs Args)
        -> Net::awaitable<void>
    {
        Tcp::socket ServerSocket(Net::make_strand(Args.Io.get_executor()));
        co_await Args.Acceptor.async_accept(ServerSocket, Net::use_awaitable);
        auto Transport = std::make_shared<Prism::Transport::Reliable>(std::move(ServerSocket));
        Prism::Recognition::CarrierAcceptPreparedInput Input;
        Input.Inbound = std::move(Transport);
        Input.PreparedState = std::move(Args.Features);
        Args.Result = co_await Args.AcceptCallback(std::move(Input));
    }

    auto DialTestTarget(Net::io_context& Io, const Prism::Network::Target Target)
        -> Net::awaitable<std::expected<Prism::Network::DialStream, Prism::Fault::Failure>>
    {
        const auto Ip = Prism::Network::IpAddress(Target.Host);
        if (!Ip)
        {
            co_return std::unexpected(Prism::Fault::Failure{Code::InvalidArgument});
        }
        Tcp::socket OutSocket(Net::make_strand(Io.get_executor()));
        boost::system::error_code Error;
        co_await OutSocket.async_connect(Tcp::endpoint(*Ip, Target.Port),
            Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
        }
        co_return Prism::Network::DialStream{std::move(OutSocket)};
    }

    TEST(SecurityPropertyTest, AddressPolicyBlocksPrivateLoopbackMetadataAndMappedIpv6)
    {
        const std::array<std::string_view, 23> Blocked = {
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.1",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
        };
        for (const auto Text : Blocked)
        {
            const auto Addr = Net::ip::make_address(Text);
            EXPECT_FALSE(Prism::Network::IsPublicAddress(Addr)) << Text;
            EXPECT_FALSE(Prism::Network::IsAllowedOutboundAddress(Addr,
                Prism::Network::OutboundPolicy::PublicOnly))
                << Text;
            EXPECT_TRUE(Prism::Network::IsAllowedOutboundAddress(Addr,
                Prism::Network::OutboundPolicy::AllowAll))
                << Text;
        }

        const std::array<std::string_view, 8> Allowed = {
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.63.255.254",
            "100.128.0.1",
            "172.32.0.1",
            "2606:4700:4700::1111",
            "::ffff:1.1.1.1",
        };
        for (const auto Text : Allowed)
        {
            const auto Addr = Net::ip::make_address(Text);
            EXPECT_TRUE(Prism::Network::IsPublicAddress(Addr)) << Text;
            EXPECT_TRUE(Prism::Network::IsAllowedOutboundAddress(Addr,
                Prism::Network::OutboundPolicy::PublicOnly))
                << Text;
        }

        Prism::Network::Dns::RulesOptions DnsOptions;
        Prism::Network::PopulatePrivateBlacklists(DnsOptions.BlacklistV4, DnsOptions.BlacklistV6);
        Prism::Network::Dns::RulesEngine Engine(std::move(DnsOptions));
        EXPECT_TRUE(Engine.IsBlacklisted(Net::ip::make_address("127.0.0.1")));
        EXPECT_TRUE(Engine.IsBlacklisted(Net::ip::make_address("169.254.169.254")));
        EXPECT_TRUE(Engine.IsBlacklisted(Net::ip::make_address("10.0.0.1")));
        EXPECT_TRUE(Engine.IsBlacklisted(Net::ip::make_address("fc00::1")));
        EXPECT_TRUE(Engine.IsBlacklisted(Net::ip::make_address("::1")));
        EXPECT_FALSE(Engine.IsBlacklisted(Net::ip::make_address("1.1.1.1")));
    }

    TEST(SecurityPropertyTest, DialerUdpEgressAndAssocFactoryEnforceOutboundPolicy)
    {
        Net::io_context Ioc;
        Prism::Network::Dialer::Dialer RestrictedDialer(Ioc.get_executor(),
            Prism::Network::Dialer::DialOptions{.Timeout = std::chrono::seconds{2},
                .EnableIpv6 = true,
                .Resolver = {},
                .Outbound = Prism::Network::OutboundPolicy::PublicOnly});
        const auto DialLoopback =
            RunCoro(Ioc, RestrictedDialer.Connect(MakeTarget("127.0.0.1", 8080)));
        ASSERT_FALSE(DialLoopback.has_value());
        EXPECT_EQ(DialLoopback.error().Code, Code::Forbidden);

        const auto DialMetadata =
            RunCoro(Ioc, RestrictedDialer.Connect(MakeTarget("169.254.169.254", 80)));
        ASSERT_FALSE(DialMetadata.has_value());
        EXPECT_EQ(DialMetadata.error().Code, Code::Forbidden);

        const auto DialMapped =
            RunCoro(Ioc, RestrictedDialer.Connect(MakeTarget("::ffff:127.0.0.1", 8080)));
        ASSERT_FALSE(DialMapped.has_value());
        EXPECT_EQ(DialMapped.error().Code, Code::Forbidden);

        Prism::Network::UdpEgress RestrictedUdp(nullptr, Prism::Network::OutboundPolicy::PublicOnly);
        Prism::Contract::DatagramExchangeRequest UdpReq;
        UdpReq.Target = MakeTarget("169.254.169.254", 53);
        UdpReq.Payload = {std::uint8_t{1}};
        UdpReq.Timeout = std::chrono::seconds{2};
        const auto UdpResult = RunCoro(Ioc, RestrictedUdp.Exchange(std::move(UdpReq)));
        EXPECT_EQ(UdpResult.Failure.Code, Code::Forbidden);

        Prism::Network::AssocFactory RestrictedAssoc(nullptr, Prism::Network::OutboundPolicy::PublicOnly);
        const auto ResolvedAssoc =
            RunCoro(Ioc, RestrictedAssoc.Resolve(MakeTarget("192.168.1.10", 5353)));
        ASSERT_FALSE(ResolvedAssoc.has_value());
        EXPECT_EQ(ResolvedAssoc.error().Code, Code::Forbidden);

        auto Opened = RestrictedAssoc.Open(Ioc.get_executor(),
            Prism::Contract::DatagramAssociationLimits{1200U, 4U});
        ASSERT_TRUE(Opened.has_value());
        const auto SendBlocked = (*Opened)->TrySend(
            Net::ip::udp::endpoint(Net::ip::make_address("127.0.0.1"), 9999),
            std::vector<std::uint8_t>{0x42U});
        EXPECT_EQ(SendBlocked.Failure.Code, Code::Forbidden);
        (void)(*Opened)->Close();
        (void)RunCoro(Ioc, (*Opened)->Drain());

        const auto ResolvedAssembly = RunCoro(Ioc, Prism::Application::Assembly::ResolveUdpTarget(nullptr,
            MakeTarget("10.0.0.2", 53), Prism::Network::OutboundPolicy::PublicOnly));
        ASSERT_FALSE(ResolvedAssembly.has_value());
        EXPECT_EQ(ResolvedAssembly.error().Code, Code::Forbidden);
    }

    TEST(SecurityPropertyTest, IngressGuardEnforcesConcurrencyRateBanAndBoundedEviction)
    {
        auto Guard = Prism::Foundation::IngressGuard::Create(Prism::Foundation::IngressGuardConfig{
            .MaxConcurrentPerIp = 2U,
            .RatePerSecondPerIp = 2U,
            .BurstPerIp = 2U,
            .AuthFailureThreshold = 2U,
            .AuthBanDuration = std::chrono::seconds{30},
            .MaxTrackedIps = 128U,
            .IdleEntryTtl = std::chrono::seconds{60},
        });
        const auto T0 = std::chrono::steady_clock::now();
        const auto V4Client = Net::ip::make_address("198.51.100.10");

        auto L1 = Guard->TryAdmitAt(V4Client, T0);
        auto L2 = Guard->TryAdmitAt(V4Client, T0);
        ASSERT_TRUE(L1.has_value());
        ASSERT_TRUE(L2.has_value());
        const auto ConcurrencyRejected = Guard->TryAdmitAt(V4Client, T0);
        ASSERT_FALSE(ConcurrencyRejected.has_value());
        EXPECT_EQ(ConcurrencyRejected.error(), Code::ResourceUnavailable);

        L1->Release();
        // 令牌突发为 2，前两次已消耗，同一时刻第三次仍受速率限制
        const auto RateRejected = Guard->TryAdmitAt(V4Client, T0);
        ASSERT_FALSE(RateRejected.has_value());
        EXPECT_EQ(RateRejected.error(), Code::ResourceUnavailable);

        // 1 秒后补充 2 个令牌
        auto L3 = Guard->TryAdmitAt(V4Client, T0 + std::chrono::seconds{1});
        ASSERT_TRUE(L3.has_value());
        L2->Release();
        L3->Release();

        // 同一个 /64 IPv6 前缀共享限制，IPv4-mapped 与纯 IPv4 共享桶
        const auto V6A = Net::ip::make_address("2001:db8:abcd:1::1");
        const auto V6B = Net::ip::make_address("2001:db8:abcd:1::dead:beef");
        auto V6Lease1 = Guard->TryAdmitAt(V6A, T0);
        auto V6Lease2 = Guard->TryAdmitAt(V6B, T0);
        ASSERT_TRUE(V6Lease1.has_value());
        ASSERT_TRUE(V6Lease2.has_value());
        EXPECT_FALSE(Guard->TryAdmitAt(Net::ip::make_address("2001:db8:abcd:1::9999"), T0).has_value());
        V6Lease1->Release();
        V6Lease2->Release();

        // 连续认证失败触发临时封禁并在冷却到期后自动恢复
        const auto BadClient = Net::ip::make_address("203.0.113.5");
        EXPECT_FALSE(Guard->RecordFailureAt(BadClient, T0));
        EXPECT_TRUE(Guard->RecordFailureAt(BadClient, T0));
        EXPECT_TRUE(Guard->IsBannedAt(BadClient, T0 + std::chrono::seconds{5}));
        const auto BannedAdmit = Guard->TryAdmitAt(BadClient, T0 + std::chrono::seconds{5});
        ASSERT_FALSE(BannedAdmit.has_value());
        EXPECT_EQ(BannedAdmit.error(), Code::Forbidden);
        EXPECT_FALSE(Guard->IsBannedAt(BadClient, T0 + std::chrono::seconds{31}));

        // 显式小突发不被静默抬高到速率值，且活跃封禁条目不因分片满被提前逐出
        auto ExplicitBurstGuard = Prism::Foundation::IngressGuard::Create(Prism::Foundation::IngressGuardConfig{
            .RatePerSecondPerIp = 10U,
            .BurstPerIp = 1U,
            .AuthFailureThreshold = 1U,
            .AuthBanDuration = std::chrono::seconds{30},
            .MaxTrackedIps = 64U,
        });
        const auto TightClient = Net::ip::make_address("198.51.100.99");
        EXPECT_TRUE(ExplicitBurstGuard->TryAdmitAt(TightClient, T0).has_value());
        EXPECT_FALSE(ExplicitBurstGuard->TryAdmitAt(TightClient, T0).has_value());

        EXPECT_TRUE(ExplicitBurstGuard->RecordFailureAt(BadClient, T0));
        EXPECT_TRUE(ExplicitBurstGuard->IsBannedAt(BadClient, T0 + std::chrono::seconds{1}));
        const auto FloodResult = ExplicitBurstGuard->TryAdmitAt(TightClient, T0 + std::chrono::seconds{2});
        EXPECT_TRUE(ExplicitBurstGuard->IsBannedAt(BadClient, T0 + std::chrono::seconds{2}));
        (void)FloodResult;

        // 大量不同 IP 探测不得触发无限增长
        for (std::uint32_t Index = 1; Index <= 1000U; ++Index)
        {
            const Net::ip::address_v4 Attacker(0xC6336400U + Index);
            auto Lease = Guard->TryAdmitAt(Attacker, T0 + std::chrono::seconds{40});
            EXPECT_TRUE(Lease.has_value());
        }
    }

    TEST(SecurityPropertyTest, IngressGuardCountsExplicitProtocolAuthenticationFailures)
    {
        auto Guard = Prism::Foundation::IngressGuard::Create({.AuthFailureThreshold = 3U});
        const auto Source = Net::ip::make_address("192.0.2.20");
        EXPECT_TRUE(Guard->TryAdmit(Source).has_value());
        EXPECT_FALSE(Guard->RecordAuthentication(Source, Code::AuthFailed));
        EXPECT_FALSE(Guard->RecordAuthentication(Source, Code::Unauth));
        EXPECT_FALSE(Guard->RecordAuthentication(Source, Code::Timeout));
        EXPECT_FALSE(Guard->IsBanned(Source));
        EXPECT_FALSE(Guard->RecordAuthentication(Source, Code::Success));
        EXPECT_FALSE(Guard->RecordAuthentication(Source, Code::Socks5Authfail));
        EXPECT_FALSE(Guard->RecordAuthentication(Net::ip::make_address("::ffff:192.0.2.20"), Code::AuthFailed));
        EXPECT_FALSE(Guard->IsBanned(Source));
        EXPECT_TRUE(Guard->RecordAuthentication(Source, Code::Unauth));
        EXPECT_TRUE(Guard->IsBanned(Source));
    }

    TEST(SecurityPropertyTest, SessionDialUsesApplicationOutboundPolicy)
    {
        Net::io_context Io;
        Tcp::acceptor Acceptor(Io, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        const auto Destination = MakeTarget("127.0.0.1", Acceptor.local_endpoint().port());
        auto Config = Configuration::ConfigParser::LoadFile({.Path = FindDefaultConfigPath()});
        ASSERT_TRUE(Config.has_value()) << Config.error().Message;
        const auto Restricted = Prism::Application::Assembly::MakeSessionDial(Io.get_executor(), *Config, {});
        const auto Denied = RunCoro(Io, Restricted(Destination));
        ASSERT_FALSE(Denied.has_value());
        EXPECT_EQ(Denied.error().Code, Code::Forbidden);

        Config->Runtime.AllowPrivateOutbound = true;
        const auto Allowed = Prism::Application::Assembly::MakeSessionDial(Io.get_executor(), *Config, {});
        const auto Connected = RunCoro(Io, Allowed(Destination));
        EXPECT_TRUE(Connected.has_value());
    }

    TEST(SecurityPropertyTest, ConfigValidationRejectsWeakTlsAndDefaultsOperationsOff)
    {
        auto Loaded = Prism::Application::Configuration::ConfigParser::LoadFile(
            Prism::Application::Configuration::LoadRequest{.Path = FindDefaultConfigPath()});
        ASSERT_TRUE(Loaded.has_value()) << Loaded.error().Message;
        auto Config = std::move(*Loaded);
        Config.NativeTls.MinVersion = "TLS1.3";
        const auto Serialized = Prism::Application::Configuration::ConfigParser::SerializeJson(Config);
        ASSERT_TRUE(Serialized.has_value());
        const auto Reparsed = Prism::Application::Configuration::ConfigParser::ParseJson(*Serialized);
        ASSERT_TRUE(Reparsed.has_value()) << Reparsed.error().Message;
        EXPECT_FALSE(Reparsed->Runtime.AllowPrivateOutbound);
        EXPECT_FALSE(Reparsed->Operations.Enabled);
        EXPECT_FALSE(Reparsed->Operations.ExposeBootstrapToken);
        EXPECT_EQ(Reparsed->NativeTls.MinVersion, "TLS1.3");

        auto WeakTls = Config;
        WeakTls.NativeTls.MinVersion = "TLS1.0";
        const auto WeakTlsJson = Prism::Application::Configuration::ConfigParser::SerializeJson(WeakTls);
        ASSERT_TRUE(WeakTlsJson.has_value());
        EXPECT_FALSE(Prism::Application::Configuration::ConfigParser::ParseJson(*WeakTlsJson).has_value());

        const Configuration::OperationsConfiguration Operations;
        EXPECT_FALSE(Operations.Enabled);
        EXPECT_FALSE(Operations.ExposeBootstrapToken);
        const Configuration::RuntimeConfiguration Runtime;
        EXPECT_FALSE(Runtime.AllowPrivateOutbound);
        EXPECT_EQ(Runtime.MaxConnections, Config.Runtime.MaxConnections);
        EXPECT_EQ(Runtime.MaxConnectionsPerIp, Config.Runtime.MaxConnectionsPerIp);
        EXPECT_EQ(Runtime.MaxAdmissionsPerIpPerSecond, Config.Runtime.MaxAdmissionsPerIpPerSecond);
        EXPECT_EQ(Runtime.IngressBurstPerIp, Config.Runtime.IngressBurstPerIp);
        EXPECT_EQ(Runtime.AuthFailureThreshold, Config.Runtime.AuthFailureThreshold);
    }

    TEST(SecurityPropertyTest, ConfigValidationChecksCredentialsOnNonLoopbackListeners)
    {
        auto Config = Configuration::ConfigParser::LoadFile({.Path = FindDefaultConfigPath()});
        ASSERT_TRUE(Config.has_value()) << Config.error().Message;
        ASSERT_FALSE(Config->Accounts.empty());
        Config->Accounts.front().Credential = "security-fixture-credential";
        Config->Accounts.front().Credentials.emplace("trojan", "password");
        const auto Loopback = Configuration::ConfigParser::SerializeJson(*Config);
        ASSERT_TRUE(Loopback.has_value());
        EXPECT_TRUE(Configuration::ConfigParser::ParseJson(*Loopback).has_value());

        Config->Listeners.Tcp.front().Address = "::";
        const auto Public = Configuration::ConfigParser::SerializeJson(*Config);
        ASSERT_TRUE(Public.has_value());
        const auto Rejected = Configuration::ConfigParser::ParseJson(*Public);
        ASSERT_FALSE(Rejected.has_value());
        EXPECT_EQ(Rejected.error().Path, "Accounts[0].Credentials.trojan");

        Config->Accounts.front().Credentials.clear();
        Config->Accounts.front().SecretRef = "fixture-reference";
        Config->Secrets["fixture-reference"] = "change-me";
        const auto Referenced = Configuration::ConfigParser::SerializeJson(*Config);
        ASSERT_TRUE(Referenced.has_value());
        const auto SecretRejected = Configuration::ConfigParser::ParseJson(*Referenced);
        ASSERT_FALSE(SecretRejected.has_value());
        EXPECT_EQ(SecretRejected.error().Path, "Accounts[0].SecretRef");
    }

    TEST(SecurityPropertyTest, ConfigValidationChecksCarrierPasswordFromSecrets)
    {
        auto Config = Configuration::ConfigParser::LoadFile({.Path = FindDefaultConfigPath()});
        ASSERT_TRUE(Config.has_value()) << Config.error().Message;
        Config->Listeners.Tcp.front().Address = "0.0.0.0";
        Config->Secrets["fixture-carrier"] = "password";
        Config->Carriers.emplace_back(Prism::Contract::TransportConfig{
            .Id = "fixture-carrier",
            .Name = "fixture-carrier",
            .Builtin = "shadowtls",
            .Options = Prism::Contract::ShadowTlsOptions{
                .PasswordSecretRef = "fixture-carrier",
                .HandshakeDest = "example.com:443",
                .ServerNames = {"example.com"}}});
        const auto Json = Configuration::ConfigParser::SerializeJson(*Config);
        ASSERT_TRUE(Json.has_value());
        const auto Rejected = Configuration::ConfigParser::ParseJson(*Json);
        ASSERT_FALSE(Rejected.has_value());
        EXPECT_EQ(Rejected.error().Path, "Carriers[0].Options.PasswordSecretRef");
    }

    TEST(SecurityPropertyTest, ReloadRequiresRestartForLiveIngressAndManagementLimits)
    {
        using Prism::Application::Reload::RestartPolicy::RestartRequiredFields;
        const Configuration::PrismConfig Current;
        auto Candidate = Current;
        Candidate.Runtime.AllowPrivateOutbound = true;
        Candidate.NativeTls.MinVersion = "TLS1.3";
        EXPECT_TRUE(RestartRequiredFields({Current, Candidate}).empty());

        Candidate.Runtime.MaxConnectionsPerIp = 20;
        Candidate.Runtime.MaxAdmissionsPerIpPerSecond = 10;
        Candidate.Runtime.IngressBurstPerIp = 10;
        Candidate.Runtime.AuthFailureThreshold = 2;
        Candidate.Runtime.AuthBanSeconds = 30;
        Candidate.Operations.Timeout = 2000;
        Candidate.Operations.MaxConnections = 16;
        Candidate.Operations.ExposeBootstrapToken = true;
        EXPECT_EQ(RestartRequiredFields({Current, Candidate}), (std::vector<std::string>{
            "Runtime.MaxConnectionsPerIp", "Runtime.MaxAdmissionsPerIpPerSecond", "Runtime.IngressBurstPerIp",
            "Runtime.AuthFailureThreshold", "Runtime.AuthBanSeconds", "Operations.Timeout",
            "Operations.MaxConnections", "Operations.ExposeBootstrapToken"}));
    }

    TEST(SecurityPropertyTest, OperationsDisablesBootstrapTokenAndBansBruteForceFailures)
    {
        Net::io_context Ioc;
        ScopedIoThread IoScope(Ioc);

        Prism::Operations::Router Router(Ioc.get_executor());
        Prism::Operations::BootstrapIdentity::Options IdentityOptions;
        IdentityOptions.Process = Prism::ProcessId{1};
        IdentityOptions.InstanceKey = "sec-prop";
        IdentityOptions.Token.fill(0x5AU);
        auto Identity = std::make_shared<const Prism::Operations::BootstrapIdentity>(std::move(IdentityOptions));

        auto AdminGuard = Prism::Foundation::IngressGuard::Create(Prism::Foundation::IngressGuardConfig{
            .MaxConcurrentPerIp = 4U,
            .RatePerSecondPerIp = 50U,
            .BurstPerIp = 50U,
            .AuthFailureThreshold = 2U,
            .AuthBanDuration = std::chrono::seconds{60},
        });

        Prism::Operations::HttpServer::Options ServerOptions{
            .Executor = Ioc.get_executor(),
            .BindEndpoint = Tcp::endpoint(Net::ip::address_v4::loopback(), 0),
            .OperationsRouter = Router,
            .Bootstrap = Identity,
            .MaxConnections = 4U,
            .Ingress = AdminGuard,
        };

        Prism::Operations::HttpServer Server(ServerOptions);
        auto Bound = Net::co_spawn(Ioc.get_executor(), Server.Start(), Net::use_future).get();
        ASSERT_TRUE(Bound.has_value());

        const std::string HostHeader = "127.0.0.1:" + std::to_string(Bound->port());
        const auto MetadataRes = Net::co_spawn(Ioc.get_executor(),
            ExchangeHttp(Ioc, *Bound,
                "GET /Operations/Metadata HTTP/1.1\r\nHost: " + HostHeader + "\r\nConnection: close\r\n\r\n"),
            Net::use_future)
                                     .get();
        EXPECT_NE(MetadataRes.find("200"), std::string::npos);
        EXPECT_EQ(MetadataRes.find("command_token"), std::string::npos);

        const auto BootstrapRes = Net::co_spawn(Ioc.get_executor(),
            ExchangeHttp(Ioc, *Bound,
                "GET /Operations/Bootstrap HTTP/1.1\r\nHost: " + HostHeader + "\r\nConnection: close\r\n\r\n"),
            Net::use_future)
                                      .get();
        EXPECT_NE(BootstrapRes.find("403"), std::string::npos);
        EXPECT_EQ(BootstrapRes.find("command_token"), std::string::npos);

        const std::string BadHost = "GET /Operations/Overview HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n";
        for (int Attempt = 0; Attempt < 3; ++Attempt)
        {
            const auto RejectedHost =
                Net::co_spawn(Ioc.get_executor(), ExchangeHttp(Ioc, *Bound, BadHost), Net::use_future).get();
            EXPECT_NE(RejectedHost.find("403"), std::string::npos);
        }
        EXPECT_FALSE(AdminGuard->IsBanned(Net::ip::address_v4::loopback()));

        const std::string BadPost = "POST /Operations/Reload HTTP/1.1\r\nHost: " + HostHeader +
            "\r\nAuthorization: Bearer wrong-token\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        const auto Fail1 =
            Net::co_spawn(Ioc.get_executor(), ExchangeHttp(Ioc, *Bound, BadPost), Net::use_future).get();
        const auto Fail2 =
            Net::co_spawn(Ioc.get_executor(), ExchangeHttp(Ioc, *Bound, BadPost), Net::use_future).get();
        EXPECT_NE(Fail1.find("403"), std::string::npos);
        EXPECT_NE(Fail2.find("403"), std::string::npos);
        EXPECT_TRUE(AdminGuard->IsBanned(Net::ip::address_v4::loopback()));

        // 已封禁 IP 的后续连接被立即拒绝关闭
        const auto PostBan = Net::co_spawn(Ioc.get_executor(),
            ExchangeHttp(Ioc, *Bound,
                "GET /Operations/Overview HTTP/1.1\r\nHost: " + HostHeader + "\r\nConnection: close\r\n\r\n"),
            Net::use_future)
                                 .get();
        EXPECT_TRUE(PostBan.empty());

        const auto Drain = Net::co_spawn(Ioc.get_executor(),
            Server.Drain(std::chrono::steady_clock::now() + std::chrono::seconds{5}), Net::use_future)
                               .get();
        EXPECT_TRUE(Drain.Failure.Succeeded());
        IoScope.Finish();
    }

    TEST(SecurityPropertyTest, RealityUnauthorizedClientHelloRelaysToHandshakeTarget)
    {
        auto Owner = Prism::Executor::IoContextOwner::Create();
        auto& Ioc = Owner->Io;
        ScopedIoThread IoScope(Ioc);

        Tcp::acceptor UpstreamAcceptor(Ioc, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));
        Tcp::acceptor InboundAcceptor(Ioc, Tcp::endpoint(Net::ip::address_v4::loopback(), 0));

        const std::string ServerBanner = "SERVER_HELLO_PASSTHROUGH";
        std::vector<std::uint8_t> FakeHello(64U, 0x16U);

        auto Config = Prism::Reality::Prepare(Prism::Reality::PrepRequest{
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            std::array<std::string, 1>{"01020304"},
            std::array<std::string, 1>{"example.com"}});
        ASSERT_TRUE(Config.has_value());

        auto Features = std::make_shared<Prism::Recognition::ClientHelloFeatures>();
        Features->HasX25519 = true;
        Features->ServerName = "example.com";
        Features->RawRecord = FakeHello;
        Features->RawMessage = FakeHello;
        Features->ConsumedBytes = FakeHello.size();
        Features->X25519Key.fill(0x22U);
        Features->Random.fill(0x33U);
        Features->SessionId.assign(32U, 0x44U);

        Prism::Network::DialStreamFn Dial = [&Ioc](Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Prism::Network::DialStream, Prism::Fault::Failure>>
        { co_return co_await DialTestTarget(Ioc, std::move(Target)); };

        auto AcceptCallback = Prism::Composition::Recognition::MakeRealityServerAccept(
            *Config, Prism::Composition::Recognition::RealityFallbackOptions{
                         std::move(Dial),
                         "127.0.0.1:" + std::to_string(UpstreamAcceptor.local_endpoint().port())});

        std::string ReceivedFromServer;
        std::vector<std::uint8_t> ReceivedByUpstream(FakeHello.size(), 0U);
        Prism::Recognition::TransportAcceptResult AcceptResult;

        auto UpstreamFut = Net::co_spawn(Ioc,
            RunFakeUpstream(UpstreamAcceptor, ReceivedByUpstream, ServerBanner), Net::use_future);
        auto ClientFut = Net::co_spawn(Ioc,
            RunFallbackProbeClient(InboundAcceptor.local_endpoint(), FakeHello, ReceivedFromServer),
            Net::use_future);
        auto ServerFut = Net::co_spawn(Ioc,
            RunRealityFallbackServer(RealityServerRunArgs{
                Ioc, InboundAcceptor, std::move(AcceptCallback), Features, AcceptResult}),
            Net::use_future);

        const auto UpStatus = UpstreamFut.wait_for(std::chrono::seconds{5});
        const auto ClStatus = ClientFut.wait_for(std::chrono::seconds{5});
        const auto SvStatus = ServerFut.wait_for(std::chrono::seconds{5});
        if (UpStatus != std::future_status::ready || ClStatus != std::future_status::ready ||
            SvStatus != std::future_status::ready)
        {
            IoScope.StopAndJoin();
        }
        else
        {
            IoScope.Finish();
        }
        ASSERT_EQ(UpStatus, std::future_status::ready);
        ASSERT_EQ(ClStatus, std::future_status::ready);
        ASSERT_EQ(SvStatus, std::future_status::ready);
        UpstreamFut.get();
        ClientFut.get();
        ServerFut.get();

        EXPECT_EQ(AcceptResult.Code, Code::Unauth);
        EXPECT_FALSE(AcceptResult.Transport);
        EXPECT_EQ(ReceivedByUpstream, FakeHello);
        EXPECT_EQ(ReceivedFromServer, ServerBanner);
    }
} // namespace
