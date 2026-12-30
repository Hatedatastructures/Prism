/**
 * @file AdminAuth.cpp
 * @brief 管理 API scrypt 认证、防暴破、会话隔离与 Fail-Closed 回归测试。
 */

#include <Prism/Application/Admin/Http/Router.hpp>
#include <Prism/Application/Admin/Http/Server.hpp>
#include <Prism/Application/Admin/Models.hpp>
#include <Prism/Application/Admin/SessionStore.hpp>
#include <Prism/Application/App.hpp>
#include <Prism/Application/Configuration/Parser.hpp>
#include <Prism/Application/OperationsConfig.hpp>
#include <Prism/Infra/Crypto/PasswordHash.hpp>
#include <Prism/Infra/Text/Hex.hpp>
#include <Prism/Infra/Text/Redaction.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_future.hpp>
#include <boost/asio/write.hpp>
#include <glaze/glaze.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    namespace Crypto = Prism::Crypto;
    namespace Ops = Prism::Operations;
    namespace Config = Prism::Application::Configuration;
    using Tcp = Net::ip::tcp;

    /** @brief 测试用最低合规 scrypt 参数，保持单元测试确定且快速。 */
    constexpr Crypto::ScryptParams FastTestScrypt{Crypto::MinScryptN, Crypto::MinScryptR, Crypto::MinScryptP};
    /** @brief 测试用强管理员密码。 */
    constexpr std::string_view StrongPassword{"Correct-Horse-Battery-Staple#2026!"};

    /** @brief RAII 驱动后台 io_context 线程并在析构前安全停止。 */
    class ScopedIoRunner final
    {
    public:
        explicit ScopedIoRunner(Net::io_context& Io)
            : Io_(Io), Work_(Net::make_work_guard(Io)), Thread_([&Io] { Io.run(); })
        {
        }

        ~ScopedIoRunner() noexcept
        {
            if (!Finished_)
            {
                Work_.reset();
                Io_.stop();
                if (Thread_.joinable())
                {
                    Thread_.join();
                }
                Finished_ = true;
            }
        }

        ScopedIoRunner(const ScopedIoRunner&) = delete;
        auto operator=(const ScopedIoRunner&) -> ScopedIoRunner& = delete;

        /** @brief 正常退出循环并回收工作线程。 */
        auto Finish()
            -> void
        {
            if (Finished_)
            {
                return;
            }
            Work_.reset();
            if (Thread_.joinable())
            {
                Thread_.join();
            }
            Finished_ = true;
        }

    private:
        Net::io_context& Io_;
        Net::executor_work_guard<Net::io_context::executor_type> Work_;
        std::jthread Thread_;
        bool Finished_{false};
    };

    /** @brief 发送原始 HTTP 请求并读取完整响应。 */
    [[nodiscard]] auto SendRawHttp(Net::io_context& Io, const Tcp::endpoint Endpoint,
        const std::string& Raw)
        -> Net::awaitable<std::string>
    {
        Tcp::socket Socket(Io);
        boost::system::error_code Error;
        co_await Socket.async_connect(Endpoint, Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            co_return std::string{};
        }
        co_await Net::async_write(Socket, Net::buffer(Raw), Net::redirect_error(Net::use_awaitable, Error));
        if (Error)
        {
            co_return std::string{};
        }
        std::string Response;
        std::array<char, 2048> Buffer{};
        while (true)
        {
            const auto Read = co_await Socket.async_read_some(Net::buffer(Buffer),
                Net::redirect_error(Net::use_awaitable, Error));
            if (Read > 0U)
            {
                Response.append(Buffer.data(), Read);
            }
            if (Error)
            {
                break;
            }
        }
        co_return Response;
    }

    /** @brief 从完整 HTTP 响应中提取正文部分。 */
    [[nodiscard]] auto ExtractHttpBody(const std::string_view Response)
        -> std::string_view
    {
        const auto Split = Response.find("\r\n\r\n");
        if (Split == std::string_view::npos)
        {
            return {};
        }
        return Response.substr(Split + 4U);
    }

    /** @brief 查找仓库默认 Prism.json 路径。 */
    [[nodiscard]] auto FindDefaultConfig()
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

    TEST(OperationsAdminAuth, PasswordHashEnforcesStrengthBoundsAndConstantTimeVerify)
    {
        EXPECT_TRUE(Crypto::IsWeakAdminPassword("short"));
        EXPECT_TRUE(Crypto::IsWeakAdminPassword("password1234"));
        EXPECT_TRUE(Crypto::IsWeakAdminPassword("aaaaaaaaaaaa"));
        EXPECT_TRUE(Crypto::IsWeakAdminPassword("valid-length\nnewline"));
        EXPECT_TRUE(Crypto::IsWeakAdminPassword(std::string(Crypto::MaxAdminPasswordBytes + 1U, 'x')));
        EXPECT_FALSE(Crypto::IsWeakAdminPassword(StrongPassword));

        const auto Encoded = Crypto::HashPassword(StrongPassword, FastTestScrypt);
        ASSERT_TRUE(Encoded.has_value());
        EXPECT_TRUE(Encoded->starts_with("scrypt$16384$8$1$"));

        const auto Parsed = Crypto::ParsePasswordHash(*Encoded);
        ASSERT_TRUE(Parsed.has_value());
        EXPECT_TRUE(Crypto::VerifyPassword(*Parsed, StrongPassword));
        EXPECT_FALSE(Crypto::VerifyPassword(*Parsed, "Wrong-Horse-Battery-Staple#2026!"));
        EXPECT_FALSE(Crypto::VerifyPassword(*Parsed, ""));

        EXPECT_FALSE(Crypto::ParsePasswordHash("scrypt$8192$8$1$00112233445566778899aabbccddeeff$"
                                               "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
                         .has_value());
        EXPECT_FALSE(Crypto::ParsePasswordHash("scrypt$20000$8$1$00112233445566778899aabbccddeeff$"
                                               "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
                         .has_value());
        EXPECT_FALSE(Crypto::ParsePasswordHash("scrypt$16384$8$1$00112233445566778899AABBCCDDEEFF$"
                                               "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
                         .has_value());
    }

    TEST(OperationsAdminAuth, ApplicationBindsLoopbackAndDrainsWithManagementEnabled)
    {
        const auto Loaded = Config::ConfigParser::PrepareFile({.Path = FindDefaultConfig()});
        ASSERT_TRUE(Loaded.has_value());
        auto Document = Loaded->Configuration();
        ASSERT_EQ(Document.Listeners.Tcp.size(), 1U);
        ASSERT_EQ(Document.Listeners.Udp.size(), 1U);
        ASSERT_TRUE(Document.Listeners.Quic.empty());
        ASSERT_EQ(Document.Accounts.size(), 1U);
        ASSERT_EQ(Document.Listeners.Tcp.front().Address, "127.0.0.1");
        ASSERT_EQ(Document.Listeners.Udp.front().Address, "127.0.0.1");

        // 业务配置要求非零端口，先借用系统分配的回环端口，启动前归还。
        Net::io_context Io;
        const auto Loopback = Net::ip::address_v4::loopback();
        Tcp::acceptor TcpProbe(Io, {Loopback, 0});
        Net::ip::udp::socket UdpProbe(Io, {Loopback, 0});
        Document.Listeners.Tcp.front().Port = TcpProbe.local_endpoint().port();
        Document.Listeners.Udp.front().Port = UdpProbe.local_endpoint().port();
        Document.Operations.Enabled = true;
        Document.Operations.Endpoint = "127.0.0.1:0";
        Document.Operations.Auth.PasswordSecretRef = "test-admin";
        Document.Accounts.front().Credential.clear();
        Document.Accounts.front().Credentials.clear();
        Document.Accounts.front().SecretRef = "test-account";
        Document.Secrets.clear();

        const auto Directory = std::filesystem::current_path() /
            ("PrismLoopback-" + std::to_string(TcpProbe.local_endpoint().port()));
        ASSERT_TRUE(std::filesystem::create_directory(Directory));
        /** @brief 仅清理本次成功创建的目录，等待应用对象先析构。 */
        struct FixtureFiles final
        {
            /** @brief 本测试独占的目录。 */
            const std::filesystem::path& Path_;

            /** @brief 删除临时配置、数据库和日志，断言没有残留文件句柄。 */
            ~FixtureFiles()
            {
                std::error_code Error;
                std::filesystem::remove_all(Path_, Error);
                EXPECT_FALSE(Error);
            }
        } Files{Directory};
        Document.Logging.Directory = (Directory / "logs").string();
        Document.Storage.Directory = "state";
        const auto Json = Config::ConfigParser::SerializeJson(Document);
        ASSERT_TRUE(Json.has_value());
        const auto Path = Directory / "Prism.json";
        std::ofstream File(Path, std::ios::binary);
        File << *Json;
        File.close();
        ASSERT_TRUE(File.good());

        std::ostringstream Output;
        Prism::Application::App Service(Prism::Application::Options{.ConfigurationPath = Path,
            .Output = &Output,
            .SecretResolver = [](std::string_view) { return std::optional<std::string>{StrongPassword}; }});
        TcpProbe.close();
        UdpProbe.close();
        const auto Ready = Service.Start();
        ASSERT_TRUE(Ready.has_value()) << static_cast<unsigned>(Ready.error().Code);
        EXPECT_TRUE(Service.IsReady());
        ASSERT_EQ(Ready->TcpPorts.size(), 1U);
        EXPECT_EQ(Ready->TcpPorts.front(), Document.Listeners.Tcp.front().Port);
        EXPECT_TRUE(Ready->UdpSocketReady);
        EXPECT_EQ(Ready->UdpPort, Document.Listeners.Udp.front().Port);
        EXPECT_FALSE(Ready->QuicReady);
        ASSERT_NE(Ready->OperationsPort, 0U);
        const std::string Request = "GET /Operations/Metadata HTTP/1.1\r\nHost: 127.0.0.1:" +
            std::to_string(Ready->OperationsPort) + "\r\nConnection: close\r\n\r\n";
        auto Exchange = Net::co_spawn(Io, SendRawHttp(Io, {Loopback, Ready->OperationsPort}, Request),
            Net::use_future);
        Io.run();
        const auto Response = Exchange.get();
        EXPECT_NE(Response.find("401 Unauthorized"), std::string::npos);
        EXPECT_NE(Response.find("Cache-Control: no-store"), std::string::npos);
        Service.Stop();
        Service.Stop();
        EXPECT_EQ(Service.Run(), 0);
        EXPECT_TRUE(Service.IsStopped());
        EXPECT_FALSE(Service.IsReady());
    }

    TEST(OperationsAdminAuth, OnlyLoopbackEndpointsAreAcceptedWithValidAuthentication)
    {
        const auto Loaded = Config::ConfigParser::PrepareFile({.Path = FindDefaultConfig()});
        ASSERT_TRUE(Loaded.has_value());
        auto Document = Loaded->Configuration();
        EXPECT_FALSE(Document.Operations.Enabled);
        EXPECT_FALSE(Document.Runtime.AllowPrivateOutbound);
        const auto Hash = Crypto::HashPassword(StrongPassword, FastTestScrypt);
        ASSERT_TRUE(Hash.has_value());
        Document.Operations.Enabled = true;
        Document.Operations.Auth.PasswordHash = *Hash;
        for (const auto Endpoint : {"127.0.0.1:0", "[::1]:0", "localhost:0"})
        {
            Document.Operations.Endpoint = Endpoint;
            const auto Json = Config::ConfigParser::SerializeJson(Document);
            ASSERT_TRUE(Json.has_value());
            EXPECT_TRUE(Config::ConfigParser::Parse({.Json = *Json}).has_value());
        }
        for (const auto Endpoint : {"0.0.0.0:0", "[::]:0", "management.invalid:0"})
        {
            Document.Operations.Endpoint = Endpoint;
            const auto Json = Config::ConfigParser::SerializeJson(Document);
            ASSERT_TRUE(Json.has_value());
            const auto Parsed = Config::ConfigParser::Parse({.Json = *Json});
            ASSERT_FALSE(Parsed.has_value());
            EXPECT_EQ(Parsed.error().Path, "Operations.Endpoint");
        }
    }

    TEST(OperationsAdminAuth, ConfigurationFailClosedAndRedactsPasswordHash)
    {
        auto Loaded = Config::ConfigParser::PrepareFile({.Path = FindDefaultConfig()});
        ASSERT_TRUE(Loaded.has_value()) << Loaded.error().Message;
        auto Base = Loaded->Configuration();

        // 启用 Operations 但未配置任何管理员密码源必须拒绝。
        auto MissingAuth = Base;
        MissingAuth.Operations.Enabled = true;
        const auto MissingJson = Config::ConfigParser::SerializeJson(MissingAuth);
        ASSERT_TRUE(MissingJson.has_value());
        const auto MissingResult = Config::ConfigParser::Parse({.Json = *MissingJson});
        ASSERT_FALSE(MissingResult.has_value());
        EXPECT_EQ(MissingResult.error().Path, "Operations.Auth");

        // 同时配置 PasswordHash 与 PasswordSecretRef 必须拒绝。
        const auto Hash = Crypto::HashPassword(StrongPassword, FastTestScrypt);
        ASSERT_TRUE(Hash.has_value());
        auto BothAuth = Base;
        BothAuth.Operations.Enabled = true;
        BothAuth.Operations.Auth.PasswordHash = *Hash;
        BothAuth.Operations.Auth.PasswordSecretRef = "admin_pass";
        const auto BothJson = Config::ConfigParser::SerializeJson(BothAuth);
        ASSERT_TRUE(BothJson.has_value());
        EXPECT_FALSE(Config::ConfigParser::Parse({.Json = *BothJson}).has_value());

        // 禁止将管理员密码塞进 JSON 内联 Secrets 映射。
        auto InlineSecret = Base;
        InlineSecret.Operations.Enabled = true;
        InlineSecret.Operations.Auth.PasswordSecretRef = "admin_pass";
        InlineSecret.Secrets["admin_pass"] = std::string(StrongPassword);
        const auto InlineJson = Config::ConfigParser::SerializeJson(InlineSecret);
        ASSERT_TRUE(InlineJson.has_value());
        const auto InlineResult = Config::ConfigParser::Parse({.Json = *InlineJson});
        ASSERT_FALSE(InlineResult.has_value());
        EXPECT_EQ(InlineResult.error().Path, "Operations.Auth.PasswordSecretRef");

        // 合法 PasswordHash 通过校验，且 PublicView 绝不泄露 PasswordHash。
        auto ValidHash = Base;
        ValidHash.Operations.Enabled = true;
        ValidHash.Operations.Auth.PasswordHash = *Hash;
        const auto ValidJson = Config::ConfigParser::SerializeJson(ValidHash);
        ASSERT_TRUE(ValidJson.has_value());
        EXPECT_TRUE(Config::ConfigParser::Parse({.Json = *ValidJson}).has_value());

        const auto PublicJson = Prism::Application::OperationsConfiguration::SerializePublicConfiguration(ValidHash);
        ASSERT_TRUE(PublicJson.has_value());
        EXPECT_EQ(PublicJson->find(*Hash), std::string::npos);
        EXPECT_EQ(PublicJson->find("PasswordHash"), std::string::npos);

        // 重载解析公开视图并通过 MergeExistingSecretSources 保留原有哈希。
        auto ReloadParsed = Config::ConfigParser::ParseForOperationsReload(*PublicJson);
        ASSERT_TRUE(ReloadParsed.has_value()) << ReloadParsed.error().Message;
        EXPECT_TRUE(ReloadParsed->Operations.Auth.PasswordHash.empty());
        Prism::Application::OperationsConfiguration::MergeExistingSecretSources(ValidHash, *ReloadParsed);
        EXPECT_EQ(ReloadParsed->Operations.Auth.PasswordHash, *Hash);

        // 敏感文本脱敏必须覆盖新增管理字段。
        const auto Redacted = Prism::Text::RedactSensitiveText(
            "password_hash=scrypt$16384$8$1$aa$bb session_token=abcdef csrf_token=12345 cookie=sid=99");
        EXPECT_EQ(Redacted.find("scrypt$"), std::string::npos);
        EXPECT_EQ(Redacted.find("abcdef"), std::string::npos);
        EXPECT_EQ(Redacted.find("12345"), std::string::npos);
        EXPECT_EQ(Redacted.find("sid=99"), std::string::npos);
    }

    TEST(OperationsAdminAuth, SessionStoreEnforcesBackoffGlobalLockoutIpBindingAndExpiry)
    {
        auto Verifier = Crypto::MakePasswordVerifier(StrongPassword, FastTestScrypt);
        ASSERT_TRUE(Verifier.has_value());

        std::vector<Ops::AuthAuditEvent> Audits;
        Ops::SessionPolicy Policy;
        Policy.IdleTimeout = std::chrono::seconds{60};
        Policy.MaxLifetime = std::chrono::seconds{300};
        Policy.MaxActiveSessions = 2U;
        Policy.MaxAuthFailures = 2U;
        Policy.AuthBanDuration = std::chrono::seconds{30};
        Policy.GlobalLockThreshold = 3U;
        Policy.GlobalLockDuration = std::chrono::seconds{120};

        Ops::SessionStore Store(Ops::SessionStore::Options{
            .Verifier = std::move(*Verifier),
            .Policy = Policy,
            .OnAudit = [&Audits](const Ops::AuthAuditEvent& Event) { Audits.push_back(Event); },
        });

        const auto T0 = std::chrono::steady_clock::now();
        const auto PeerA = Net::ip::make_address("127.0.0.1");
        const auto PeerB = Net::ip::make_address("198.51.100.10");

        // 第 1 次失败触发 1s 渐进退避，冷却期内返回 RateLimited。
        const auto Fail1 = Store.LoginAt("Wrong-Password-Attempt#1", PeerA, T0);
        EXPECT_EQ(Fail1.Status, Ops::LoginStatus::Unauthorized);
        const auto Cooldown = Store.LoginAt(StrongPassword, PeerA, T0 + std::chrono::milliseconds{200});
        EXPECT_EQ(Cooldown.Status, Ops::LoginStatus::RateLimited);
        EXPECT_GE(Cooldown.RetryAfterSeconds, 1ULL);

        // 第 2 次失败达到 MaxAuthFailures 触发 30s 硬封禁。
        const auto Fail2 = Store.LoginAt("Wrong-Password-Attempt#2", PeerA, T0 + std::chrono::seconds{2});
        EXPECT_EQ(Fail2.Status, Ops::LoginStatus::Unauthorized);
        const auto Banned = Store.LoginAt(StrongPassword, PeerA, T0 + std::chrono::seconds{10});
        EXPECT_EQ(Banned.Status, Ops::LoginStatus::RateLimited);
        EXPECT_GE(Banned.RetryAfterSeconds, 20ULL);

        // 另一来源第 3 次失败触发全局锁定（GlobalLockThreshold = 3）。
        const auto Fail3 = Store.LoginAt("Wrong-Password-Attempt#3", PeerB, T0 + std::chrono::seconds{12});
        EXPECT_EQ(Fail3.Status, Ops::LoginStatus::Unauthorized);
        const auto GlobalBlocked = Store.LoginAt(StrongPassword, Net::ip::make_address("198.51.100.11"),
            T0 + std::chrono::seconds{15});
        EXPECT_EQ(GlobalBlocked.Status, Ops::LoginStatus::RateLimited);
        EXPECT_GE(GlobalBlocked.RetryAfterSeconds, 100ULL);

        // 全局锁定结束后登录成功，且会话绑定源 IP、检查空闲与绝对过期。
        const auto TAfterLock = T0 + std::chrono::seconds{140};
        const auto Ok = Store.LoginAt(StrongPassword, PeerA, TAfterLock);
        ASSERT_EQ(Ok.Status, Ops::LoginStatus::Ok);
        ASSERT_EQ(Ok.SessionToken.size(), 64U);
        ASSERT_EQ(Ok.SessionId.size(), 32U);

        EXPECT_TRUE(Store.AuthenticateAt(Ok.SessionToken, PeerA, TAfterLock + std::chrono::seconds{10}).has_value());
        EXPECT_FALSE(Store.AuthenticateAt(Ok.SessionToken, PeerB, TAfterLock + std::chrono::seconds{10}).has_value());
        EXPECT_FALSE(Store.AuthenticateAt(Ok.SessionToken, PeerA, TAfterLock + std::chrono::seconds{71}).has_value());

        // 验证绝对过期与 RevokeAll。
        const auto Ok2 = Store.LoginAt(StrongPassword, PeerA, TAfterLock + std::chrono::seconds{80});
        ASSERT_EQ(Ok2.Status, Ops::LoginStatus::Ok);
        EXPECT_FALSE(Store.AuthenticateAt(Ok2.SessionToken, PeerA, TAfterLock + std::chrono::seconds{381}).has_value());

        const auto Ok3 = Store.LoginAt(StrongPassword, PeerA, TAfterLock + std::chrono::seconds{400});
        ASSERT_EQ(Ok3.Status, Ops::LoginStatus::Ok);
        EXPECT_EQ(Store.RevokeAll(PeerA), 1U);
        EXPECT_FALSE(Store.AuthenticateAt(Ok3.SessionToken, PeerA, TAfterLock + std::chrono::seconds{401}).has_value());
        EXPECT_FALSE(Audits.empty());
    }

    TEST(OperationsAdminAuth, HttpServerEnforcesUniversalAuthLoginLogoutRevokeAndIncarnation)
    {
        Net::io_context Ioc;
        ScopedIoRunner IoScope(Ioc);

        Ops::Router Router(Ioc.get_executor());
        Ops::BootstrapIdentity::Options IdentityOptions;
        IdentityOptions.Process = Prism::ProcessId{1};
        IdentityOptions.InstanceKey = "auth-e2e";
        IdentityOptions.ProcessIncarnation.fill(0x2AU);
        auto Identity = std::make_shared<const Ops::BootstrapIdentity>(std::move(IdentityOptions));

        // Fail-Closed：缺少 SessionStore 时 HttpServer 拒绝启动。
        {
            Ops::HttpServer::Options MissingSessions{
                .Executor = Ioc.get_executor(),
                .BindEndpoint = Tcp::endpoint(Net::ip::address_v4::loopback(), 0),
                .OperationsRouter = Router,
                .Bootstrap = Identity,
                .Sessions = nullptr,
            };
            Ops::HttpServer Broken(MissingSessions);
            const auto Started = Net::co_spawn(Ioc.get_executor(), Broken.Start(), Net::use_future).get();
            EXPECT_FALSE(Started.has_value());
        }

        auto Verifier = Crypto::MakePasswordVerifier(StrongPassword, FastTestScrypt);
        ASSERT_TRUE(Verifier.has_value());
        auto Sessions = std::make_shared<Ops::SessionStore>(
            Ops::SessionStore::Options{.Verifier = std::move(*Verifier)});

        Ops::HttpServer::Options ServerOptions{
            .Executor = Ioc.get_executor(),
            .BindEndpoint = Tcp::endpoint(Net::ip::address_v4::loopback(), 0),
            .OperationsRouter = Router,
            .Bootstrap = Identity,
            .Sessions = Sessions,
            .MaxConnections = 16U,
        };
        Ops::HttpServer Server(ServerOptions);
        const auto Bound = Net::co_spawn(Ioc.get_executor(), Server.Start(), Net::use_future).get();
        ASSERT_TRUE(Bound.has_value());

        const std::string Host = "127.0.0.1:" + std::to_string(Bound->port());
        const auto Exchange = [&](const std::string& Raw)
        { return Net::co_spawn(Ioc.get_executor(), SendRawHttp(Ioc, *Bound, Raw), Net::use_future).get(); };

        // 1. 未认证查询全部返回 401，且携带严格安全头。
        const auto Unauth = Exchange("GET /Operations/Metadata HTTP/1.1\r\nHost: " + Host +
            "\r\nConnection: close\r\n\r\n");
        EXPECT_NE(Unauth.find("401 Unauthorized"), std::string::npos);
        EXPECT_NE(Unauth.find("Cache-Control: no-store"), std::string::npos);
        EXPECT_NE(Unauth.find("X-Content-Type-Options: nosniff"), std::string::npos);
        EXPECT_NE(Unauth.find("X-Frame-Options: DENY"), std::string::npos);
        EXPECT_NE(Unauth.find("Content-Security-Policy: default-src 'none'; frame-ancestors 'none'"),
            std::string::npos);

        // 2. 登录成功获取一次性会话令牌。
        const std::string LoginBody = std::string("{\"password\":\"") + std::string(StrongPassword) + "\"}";
        const auto LoginResp = Exchange("POST /Operations/Auth/Login HTTP/1.1\r\nHost: " + Host +
            "\r\nOrigin: http://" + Host + "\r\nContent-Type: application/json\r\nContent-Length: " +
            std::to_string(LoginBody.size()) + "\r\nConnection: close\r\n\r\n" + LoginBody);
        ASSERT_NE(LoginResp.find("200 OK"), std::string::npos);

        glz::generic ParsedLogin;
        ASSERT_FALSE(glz::read_json(ParsedLogin, ExtractHttpBody(LoginResp)));
        const std::string Token = ParsedLogin["session_token"].get<std::string>();
        const std::string Incarnation = ParsedLogin["process_incarnation"].get<std::string>();
        ASSERT_EQ(Token.size(), 64U);
        ASSERT_EQ(Incarnation.size(), 32U);

        // 3. 携带有效令牌访问 Metadata、Auth/Session 成功，已移除的 Bootstrap 返回 404。
        const auto MetaResp = Exchange("GET /Operations/Metadata HTTP/1.1\r\nHost: " + Host +
            "\r\nAuthorization: Bearer " + Token + "\r\nConnection: close\r\n\r\n");
        EXPECT_NE(MetaResp.find("200 OK"), std::string::npos);
        EXPECT_EQ(MetaResp.find("command_token"), std::string::npos);

        const auto SessionResp = Exchange("GET /Operations/Auth/Session HTTP/1.1\r\nHost: " + Host +
            "\r\nAuthorization: Bearer " + Token + "\r\nConnection: close\r\n\r\n");
        EXPECT_NE(SessionResp.find("200 OK"), std::string::npos);
        EXPECT_NE(SessionResp.find("idle_expires_in"), std::string::npos);

        const auto RemovedBoot = Exchange("GET /Operations/Bootstrap HTTP/1.1\r\nHost: " + Host +
            "\r\nAuthorization: Bearer " + Token + "\r\nConnection: close\r\n\r\n");
        EXPECT_NE(RemovedBoot.find("404 Not Found"), std::string::npos);

        // 4. 运维 POST 缺少或错配 X-Prism-Incarnation 返回 409 防重放拒绝。
        const auto MissingIncarnation = Exchange("POST /Operations/Drain HTTP/1.1\r\nHost: " + Host +
            "\r\nAuthorization: Bearer " + Token + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        EXPECT_NE(MissingIncarnation.find("409 Conflict"), std::string::npos);
        EXPECT_NE(MissingIncarnation.find("incarnation_mismatch"), std::string::npos);

        // 5. 注销后同一令牌立即失效返回 401。
        const auto LogoutResp = Exchange("POST /Operations/Auth/Logout HTTP/1.1\r\nHost: " + Host +
            "\r\nAuthorization: Bearer " + Token + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        EXPECT_NE(LogoutResp.find("200 OK"), std::string::npos);

        const auto AfterLogout = Exchange("GET /Operations/Metadata HTTP/1.1\r\nHost: " + Host +
            "\r\nAuthorization: Bearer " + Token + "\r\nConnection: close\r\n\r\n");
        EXPECT_NE(AfterLogout.find("401 Unauthorized"), std::string::npos);

        const auto Drain = Net::co_spawn(Ioc.get_executor(),
            Server.Drain(std::chrono::steady_clock::now() + std::chrono::seconds{5}), Net::use_future).get();
        EXPECT_TRUE(Drain.Failure.Succeeded());
        IoScope.Finish();
    }

} // namespace
