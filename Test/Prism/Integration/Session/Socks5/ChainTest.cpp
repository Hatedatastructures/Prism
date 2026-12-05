#include <Prism/Net/Services/DialEgress.hpp>
#include <TestSupport/Prism/ProvBind.hpp>
/**
 * @file ChainTest.cpp
 * @brief SOCKS5 真实监听和回环上游的纵向测试。
 * @details 覆盖认证、半关闭、空闲及流量统计。
 */

#include <gtest/gtest.h>
#include <Test/Prism/Runtime/Session/AdmitHelp.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/system_executor.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

#include <Prism/Protocols/Anytls/Ingress.hpp>
#include <Prism/Protocols/Vless/Ingress.hpp>
#include <Prism/Protocols/Trojan/IngressFac.hpp>
#include <Prism/Protocols/Vmess/IngressFac.hpp>
#include <Prism/Account/Account.hpp>
#include <Prism/Foundation/Fault/Code.hpp>
#include <Prism/Foundation/Memory/BytePool.hpp>
#include <Prism/Protocols/Socks5/Binding.hpp>
#include <Prism/Protocols/Socks5/Socks5.hpp>
#include <Prism/Runtime/TcpListen.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Transport/IoCarrier.hpp>
#include <TestSupport/Fixtures/RunHelp.hpp>

namespace
{

    namespace Net = boost::asio;

    [[nodiscard]] auto SelectConnectCode(
        const std::expected<Prism::Socks5::SharedConn, Prism::Fault::Failure> &Result)
        -> Prism::Fault::Code
    {
        if (Result)
        {
            return Prism::Fault::Code::Success;
        }
        return Result.error().Code;
    }

    [[nodiscard]] auto TakeConnection(
        std::expected<Prism::Socks5::SharedConn, Prism::Fault::Failure> &Result)
        -> Prism::Socks5::SharedConn
    {
        if (Result)
        {
            return std::move(*Result);
        }
        return Prism::Socks5::SharedConn{};
    }

    /** @brief 配置 SOCKS5 监听场景的执行器、认证、回显端口和资源。 */
    struct ListenerFixture
    {
        Net::any_io_executor Executor;
        std::uint16_t EchoPort{0};
        bool RequireAuth{false};
        std::shared_ptr<Prism::Testing::TrafficRecorder> Recorder{};
        std::chrono::milliseconds IdleTimeout{std::chrono::seconds(2)};
        std::shared_ptr<Prism::Memory::BytePool> Bytes{
            std::make_shared<Prism::Memory::BytePool>(
                Prism::Memory::BytePoolOptions{64U * 1024U, 64U})};
    };

    /** @brief 持有纵向测试的 TCP 回显监听器和异常状态。 */
    struct Socks5LongitudinalEchoFixture final
    {
        std::shared_ptr<Net::ip::tcp::acceptor> Acceptor;
        std::shared_ptr<std::exception_ptr> Failure;
    };

    auto RunSocks5LongitudinalEchoLoop(
        Socks5LongitudinalEchoFixture Fixture,
        Net::io_context &Io)
        -> Net::awaitable<void>
    {
        while (true)
        {
            boost::system::error_code ErrorCode;
            auto Socket = co_await Fixture.Acceptor->async_accept(
                Net::redirect_error(Net::use_awaitable, ErrorCode));
            if (ErrorCode)
            {
                co_return;
            }
            auto Failure = Fixture.Failure;
            Net::co_spawn(
                Io.get_executor(), Prism::Testing::TcpEchoServer(std::move(Socket)),
                [Failure](const std::exception_ptr &ErrorValue)
                {
                    if (ErrorValue && !*Failure)
                    {
                        *Failure = ErrorValue;
                    }
                });
        }
    }

    auto StartSocks5LongitudinalEcho(Net::io_context &Io)
        -> Socks5LongitudinalEchoFixture
    {
        Socks5LongitudinalEchoFixture Fixture;
        Fixture.Acceptor = std::make_shared<Net::ip::tcp::acceptor>(
            Io, Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        Fixture.Failure = std::make_shared<std::exception_ptr>();
        Net::co_spawn(
            Io.get_executor(), RunSocks5LongitudinalEchoLoop(Fixture, Io),
            [Failure = Fixture.Failure](const std::exception_ptr &ErrorValue)
            {
                if (ErrorValue && !*Failure)
                {
                    *Failure = ErrorValue;
                }
            });
        return Fixture;
    }

    /** @brief 使用测试配置拨号到本地回显端。 */
    struct Socks5LongitudinalDial final
    {
        ListenerFixture Fixture;

        auto operator()(const Prism::Network::Target &)
            -> Net::awaitable<std::expected<Prism::Network::DialStream,
                Prism::Fault::Failure>>
        {
            std::error_code Error;
            Prism::Network::DialEgress Dialer({Fixture.Executor, {}, std::chrono::seconds(10)});
            auto Dialed = co_await Dialer.Connect({*Prism::Network::ParseHost("127.0.0.1"), Fixture.EchoPort});
            Prism::SharedIoCarrier Upstream;
            if (Dialed)
            {
                Upstream = std::move(*Dialed);
                Error.clear();
            }
            else
            {
                Error = Prism::Fault::ToNative(Dialed.error());
            }
            if (Error || !Upstream)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Unreachable});
            }
            co_return Prism::Network::DialStream{std::move(Upstream)};
        }
    };

    auto BuildSession(const ListenerFixture &Fixture,
        Prism::Runtime::SessionAdmission Admission)
        -> std::shared_ptr<Prism::Runtime::Session>
    {
        Prism::Runtime::SessionOptions Options;
        Options.SourceIp = Admission.SourceIp;
        const auto Generation = Admission.Generation;
        if (!Generation)
        {
            throw std::runtime_error("SOCKS5 listener admission has no generation pin");
        }
        Options.Services->Generation = Generation;
        Options.Services->Bytes = Fixture.Bytes;
        Options.Services->RelayIdleTimeout = Fixture.IdleTimeout;

        // 复用 listener admission pin，避免 binding 与账户认证各自生成不同代次。
        auto Accounts = Prism::Testing::ProviderAccount(
            Prism::Testing::ProviderAccountInput{
                Prism::AccountId{1U},
                Prism::Account::Credential::Password("secret"),
                "alice",
                "alice",
                {}},
            Generation);
        Prism::Socks5::ServerConfig Config;
        Config.EnableTcp = true;
        Config.EnableUdp = false;
        Config.EnableAuth = Fixture.RequireAuth;
        Config.Authenticator = Accounts->Authenticator;
        auto Prepared = Prism::Socks5::Prepare(
            Prism::Socks5::Preparation{"socks5-longitudinal", Generation,
                std::move(Config)},
            Prism::Socks5::BindingServices{boost::asio::system_executor(),
                {Generation, Accounts->Credentials, Accounts->Authenticator}, {}});
        if (!Prepared)
        {
            throw std::runtime_error("SOCKS5 longitudinal binding prepare failed");
        }
        auto Binding = Prism::Socks5::Bind(std::move(*Prepared), {});
        if (!Binding)
        {
            throw std::runtime_error("SOCKS5 longitudinal binding creation failed");
        }
        Options.Services->AcceptProtocol = std::move(*Binding);
        Options.Services->Dial = Socks5LongitudinalDial{Fixture};
        Options.Services->Traffic = Fixture.Recorder;
        return std::make_shared<Prism::Runtime::Session>(std::move(Options));
    }

    auto MakeListener(Net::io_context &Io, const ListenerFixture &Fixture)
        -> Prism::Runtime::TcpListen
    {
        return Prism::Runtime::TcpListen(Prism::Runtime::TcpListen::Options{
            .Executor = Io.get_executor(),
            .Factory = [Fixture](Prism::Runtime::SessionAdmission Admission)
                -> std::shared_ptr<Prism::Runtime::Session>
            {
                return BuildSession(Fixture, std::move(Admission));
            },
            .Publication = Prism::Testing::Runtime::MakeListenerTestPublication(
                Prism::GenerationId{1})});
    }

    auto ReadClose(Prism::SharedIoCarrier Connection, std::chrono::milliseconds Timeout)
        -> Net::awaitable<bool>
    {
        std::array<std::byte, 1> Buffer{};
        std::error_code Error;
        Net::steady_timer Timer(Connection->Executor());
        Timer.expires_after(Timeout);
        auto Read = Connection->ReadSome(Buffer);
        auto Wait = Timer.async_wait(Net::use_awaitable);
        const auto Race = co_await Net::experimental::awaitable_operators::operator||(
            std::move(Read), std::move(Wait));
        if (Race.index() != 0)
        {
            co_return false;
        }
        const auto Result = std::get<0>(Race);
        Error = Prism::Fault::ToNative(Result.Failure);
        co_return Result.Bytes == 0 || static_cast<bool>(Error);
    }

    /** @brief 保存认证场景的状态码和回显结果。 */
    struct AuthResult
    {
        Prism::Fault::Code Code{Prism::Fault::Code::Success};
        std::string Echo;
    };

    /** @brief 组织认证场景；借用对象须保持至协程结束。 */
    struct Socks5AuthFlow final
    {
        Net::io_context &Io;
        Prism::Runtime::TcpListen &Listener;
        const Socks5LongitudinalEchoFixture &Echo;
        bool CorrectPassword;
        AuthResult &Result;
    };

    /** @brief 驱动 SOCKS5 UserPass 认证与真实回显。 */
    auto RunSocks5AuthFlow(Socks5AuthFlow Flow)
        -> Net::awaitable<void>
    {
        const auto StartError = co_await Flow.Listener.Start(
            Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        EXPECT_EQ(StartError, Prism::Fault::Code::Success);
        if (StartError != Prism::Fault::Code::Success)
        {
            boost::system::error_code CloseError;
            Flow.Echo.Acceptor->close(CloseError);
            co_await Flow.Listener.Shutdown();
            co_return;
        }
        Prism::Network::DialEgress Dialer({Flow.Io.get_executor(), {}, std::chrono::seconds(10)});
        std::error_code ConnectError;
        auto Dialed = co_await Dialer.Connect({*Prism::Network::ParseHost("127.0.0.1"), Flow.Listener.LocalEndpoint().port()});
        Prism::SharedIoCarrier Raw;
        if (Dialed)
        {
            Raw = std::move(*Dialed);
            ConnectError.clear();
        }
        else
        {
            ConnectError = Prism::Fault::ToNative(Dialed.error());
        }
        EXPECT_FALSE(ConnectError);
        EXPECT_NE(Raw, nullptr);
        if (ConnectError || !Raw)
        {
            boost::system::error_code CloseError;
            Flow.Echo.Acceptor->close(CloseError);
            co_await Flow.Listener.Shutdown();
            co_return;
        }
        Prism::Socks5::ClientConfig Config;
        Config.EnableAuth = true;
        Config.Username = "alice";
        if (Flow.CorrectPassword)
        {
            Config.Password = "secret";
        }
        else
        {
            Config.Password = "wrong";
        }
        const Prism::Socks5::Address Target{
            Prism::Socks5::AddressType::Domain, "example.com", 443};
        auto ConnectResult = co_await Prism::Socks5::Connect(
            Prism::Socks5::ConnectParameters{std::move(Raw), Config, Target});
        Flow.Result.Code = SelectConnectCode(ConnectResult);
        if (ConnectResult)
        {
            auto Connection = std::move(*ConnectResult);
            const std::string Payload = "socks5-auth-runtime";
            std::error_code IoError;
            const auto Write = co_await Connection->WriteExact(
                std::span<const std::byte>(
                    reinterpret_cast<const std::byte *>(Payload.data()), Payload.size()));
            IoError = Prism::Fault::ToNative(Write.Failure);
            std::array<std::byte, 64> Buffer{};
            const auto EchoRead = co_await Connection->ReadExact(
                std::span<std::byte>(Buffer).first(Payload.size()));
            IoError = Prism::Fault::ToNative(EchoRead.Failure);
            const auto Read = EchoRead.Bytes;
            Flow.Result.Echo.assign(
                reinterpret_cast<const char *>(Buffer.data()), Read);
            (void)Connection->Close();
        }
        boost::system::error_code CloseError;
        Flow.Echo.Acceptor->close(CloseError);
        co_await Flow.Listener.Shutdown();
    }

    auto RunAuthCase(bool CorrectPassword)
        -> AuthResult
    {
        Net::io_context Io;
        const auto Echo = StartSocks5LongitudinalEcho(Io);
        const auto EchoPort = Echo.Acceptor->local_endpoint().port();
        ListenerFixture Fixture{Io.get_executor(), EchoPort, true, nullptr,
                                std::chrono::seconds(2)};
        auto Listener = MakeListener(Io, Fixture);
        AuthResult Result;
        Prism::Testing::RunCoro(Io, RunSocks5AuthFlow(
            Socks5AuthFlow{Io, Listener, Echo, CorrectPassword, Result}));
        EXPECT_FALSE(*Echo.Failure);
        return Result;
    }

    /** @brief 组织半关闭场景；借用对象须保持至协程结束。 */
    struct Socks5HalfCloseFlow final
    {
        Net::io_context &Io;
        Prism::Runtime::TcpListen &Listener;
        const Socks5LongitudinalEchoFixture &EchoOwner;
        std::string &Echo;
    };

    /** @brief 驱动 SOCKS5 下游半关闭并等待 relay drain。 */
    auto RunSocks5HalfCloseFlow(Socks5HalfCloseFlow Flow)
        -> Net::awaitable<void>
    {
        const auto StartError = co_await Flow.Listener.Start(
            Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        EXPECT_EQ(StartError, Prism::Fault::Code::Success);
        if (StartError != Prism::Fault::Code::Success)
        {
            boost::system::error_code CloseError;
            Flow.EchoOwner.Acceptor->close(CloseError);
            co_await Flow.Listener.Shutdown();
            co_return;
        }
        Prism::Network::DialEgress Dialer({Flow.Io.get_executor(), {}, std::chrono::seconds(10)});
        std::error_code ErrorCode;
        auto Dialed = co_await Dialer.Connect({*Prism::Network::ParseHost("127.0.0.1"), Flow.Listener.LocalEndpoint().port()});
        Prism::SharedIoCarrier Raw;
        if (Dialed)
        {
            Raw = std::move(*Dialed);
            ErrorCode.clear();
        }
        else
        {
            ErrorCode = Prism::Fault::ToNative(Dialed.error());
        }
        EXPECT_FALSE(ErrorCode);
        EXPECT_NE(Raw, nullptr);
        if (ErrorCode || !Raw)
        {
            boost::system::error_code CloseError;
            Flow.EchoOwner.Acceptor->close(CloseError);
            co_await Flow.Listener.Shutdown();
            co_return;
        }
        const auto Config = Prism::Socks5::ClientConfig{};
        const Prism::Socks5::Address Target{
            Prism::Socks5::AddressType::Domain, "example.com", 443};
        auto ConnectResult = co_await Prism::Socks5::Connect(
            Prism::Socks5::ConnectParameters{std::move(Raw), Config, Target});
        const auto ConnectError = SelectConnectCode(ConnectResult);
        auto Connection = TakeConnection(ConnectResult);
        EXPECT_EQ(ConnectError, Prism::Fault::Code::Success);
        EXPECT_NE(Connection, nullptr);
        if (ConnectError != Prism::Fault::Code::Success || !Connection)
        {
            boost::system::error_code CloseError;
            Flow.EchoOwner.Acceptor->close(CloseError);
            co_await Flow.Listener.Shutdown();
            co_return;
        }
        const std::string Payload = "socks5-half-close";
        const auto PayloadWrite = co_await Connection->WriteExact(
            std::span<const std::byte>(
                reinterpret_cast<const std::byte *>(Payload.data()), Payload.size()));
        ErrorCode = Prism::Fault::ToNative(PayloadWrite.Failure);
        (void)co_await Connection->WriteShutdown();
        std::array<std::byte, 64> Buffer{};
        const auto EchoRead = co_await Connection->ReadExact(
            std::span<std::byte>(Buffer).first(Payload.size()));
        ErrorCode = Prism::Fault::ToNative(EchoRead.Failure);
        const auto Read = EchoRead.Bytes;
        Flow.Echo.assign(reinterpret_cast<const char *>(Buffer.data()), Read);
        (void)Connection->Close();
        Net::steady_timer Drain(Flow.Io.get_executor());
        Drain.expires_after(std::chrono::milliseconds(50));
        co_await Drain.async_wait(Net::use_awaitable);
        boost::system::error_code CloseError;
        Flow.EchoOwner.Acceptor->close(CloseError);
        co_await Flow.Listener.Shutdown();
    }

    TEST(Socks5Longitudinal, UserPassAuthenticationSuccess)
    {
        const auto Result = RunAuthCase(true);
        EXPECT_EQ(Result.Code, Prism::Fault::Code::Success);
        EXPECT_EQ(Result.Echo, "socks5-auth-runtime");
    }

    TEST(Socks5Longitudinal, UserPassAuthenticationFailure)
    {
        const auto Result = RunAuthCase(false);
        EXPECT_EQ(Result.Code, Prism::Fault::Code::AuthFailed);
        EXPECT_TRUE(Result.Echo.empty());
    }

    TEST(Socks5Longitudinal, HalfCloseKeepsDownstreamAndReportsTraffic)
    {
        Net::io_context Io;
        const auto EchoFixture = StartSocks5LongitudinalEcho(Io);
        const auto EchoPort = EchoFixture.Acceptor->local_endpoint().port();
        auto Recorder = std::make_shared<Prism::Testing::TrafficRecorder>();
        ListenerFixture Fixture{Io.get_executor(), EchoPort, false, Recorder,
                                std::chrono::seconds(2)};
        auto Listener = MakeListener(Io, Fixture);
        std::string Echo;
        Prism::Testing::RunCoro(Io, RunSocks5HalfCloseFlow(
            Socks5HalfCloseFlow{Io, Listener, EchoFixture, Echo}));
        EXPECT_FALSE(*EchoFixture.Failure);
        EXPECT_EQ(Echo, "socks5-half-close");
        EXPECT_GT(Recorder->Calls, 0);
        EXPECT_GE(Recorder->Up, std::string_view{"socks5-half-close"}.size());
        EXPECT_GE(Recorder->Down, std::string_view{"socks5-half-close"}.size());
    }

    /** @brief 组织空闲关闭场景；借用对象须保持至协程结束。 */
    struct Socks5IdleFlow final
    {
        Net::io_context &Io;
        Prism::Runtime::TcpListen &Listener;
        const Socks5LongitudinalEchoFixture &EchoOwner;
        bool &Closed;
    };

    /** @brief 驱动 SOCKS5 relay 空闲超时并验证控制连接关闭。 */
    auto RunSocks5IdleFlow(Socks5IdleFlow Flow)
        -> Net::awaitable<void>
    {
        const auto StartError = co_await Flow.Listener.Start(
            Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        EXPECT_EQ(StartError, Prism::Fault::Code::Success);
        if (StartError != Prism::Fault::Code::Success)
        {
            boost::system::error_code CloseError;
            Flow.EchoOwner.Acceptor->close(CloseError);
            co_await Flow.Listener.Shutdown();
            co_return;
        }
        Prism::Network::DialEgress Dialer({Flow.Io.get_executor(), {}, std::chrono::seconds(10)});
        std::error_code ErrorCode;
        auto Dialed = co_await Dialer.Connect({*Prism::Network::ParseHost("127.0.0.1"), Flow.Listener.LocalEndpoint().port()});
        Prism::SharedIoCarrier Raw;
        if (Dialed)
        {
            Raw = std::move(*Dialed);
            ErrorCode.clear();
        }
        else
        {
            ErrorCode = Prism::Fault::ToNative(Dialed.error());
        }
        EXPECT_FALSE(ErrorCode);
        EXPECT_NE(Raw, nullptr);
        if (ErrorCode || !Raw)
        {
            boost::system::error_code CloseError;
            Flow.EchoOwner.Acceptor->close(CloseError);
            co_await Flow.Listener.Shutdown();
            co_return;
        }
        const auto Config = Prism::Socks5::ClientConfig{};
        const Prism::Socks5::Address Target{
            Prism::Socks5::AddressType::Domain, "example.com", 443};
        auto ConnectResult = co_await Prism::Socks5::Connect(
            Prism::Socks5::ConnectParameters{std::move(Raw), Config, Target});
        const auto ConnectError = SelectConnectCode(ConnectResult);
        auto Connection = TakeConnection(ConnectResult);
        EXPECT_EQ(ConnectError, Prism::Fault::Code::Success);
        EXPECT_NE(Connection, nullptr);
        if (ConnectError != Prism::Fault::Code::Success || !Connection)
        {
            boost::system::error_code CloseError;
            Flow.EchoOwner.Acceptor->close(CloseError);
            co_await Flow.Listener.Shutdown();
            co_return;
        }
        Net::steady_timer Idle(Flow.Io.get_executor());
        Idle.expires_after(std::chrono::milliseconds(350));
        co_await Idle.async_wait(Net::use_awaitable);
        Flow.Closed = co_await ReadClose(
            Connection, std::chrono::milliseconds(300));
        (void)Connection->Close();
        boost::system::error_code CloseError;
        Flow.EchoOwner.Acceptor->close(CloseError);
        co_await Flow.Listener.Shutdown();
    }

    TEST(Socks5Longitudinal, IdleTimeoutClosesRelay)
    {
        Net::io_context Io;
        const auto EchoFixture = StartSocks5LongitudinalEcho(Io);
        const auto EchoPort = EchoFixture.Acceptor->local_endpoint().port();
        ListenerFixture Fixture{Io.get_executor(), EchoPort, false, nullptr,
                                std::chrono::milliseconds(120)};
        auto Listener = MakeListener(Io, Fixture);
        bool Closed = false;
        Prism::Testing::RunCoro(Io, RunSocks5IdleFlow(
            Socks5IdleFlow{Io, Listener, EchoFixture, Closed}));
        EXPECT_FALSE(*EchoFixture.Failure);
        EXPECT_TRUE(Closed);
    }

    /** @brief 组织上游中止场景；借用对象须保持至协程结束。 */
    struct Socks5UpstreamAbortFlow final
    {
        Net::io_context &Io;
        Prism::Runtime::TcpListen &Listener;
        Net::ip::tcp::acceptor &Upstream;
        bool &Closed;
    };

    /** @brief 驱动 SOCKS5 上游立即 EOF 并观察客户端收口。 */
    auto RunSocks5UpstreamAbortFlow(Socks5UpstreamAbortFlow Flow)
        -> Net::awaitable<void>
    {
        const auto StartError = co_await Flow.Listener.Start(
            Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        EXPECT_EQ(StartError, Prism::Fault::Code::Success);
        if (StartError != Prism::Fault::Code::Success)
        {
            co_await Flow.Listener.Shutdown();
            co_return;
        }
        Prism::Network::DialEgress Dialer({Flow.Io.get_executor(), {}, std::chrono::seconds(10)});
        std::error_code ErrorCode;
        auto Dialed = co_await Dialer.Connect({*Prism::Network::ParseHost("127.0.0.1"), Flow.Listener.LocalEndpoint().port()});
        Prism::SharedIoCarrier Raw;
        if (Dialed)
        {
            Raw = std::move(*Dialed);
            ErrorCode.clear();
        }
        else
        {
            ErrorCode = Prism::Fault::ToNative(Dialed.error());
        }
        EXPECT_FALSE(ErrorCode);
        EXPECT_NE(Raw, nullptr);
        if (ErrorCode || !Raw)
        {
            co_await Flow.Listener.Shutdown();
            co_return;
        }
        const auto Config = Prism::Socks5::ClientConfig{};
        const Prism::Socks5::Address Target{
            Prism::Socks5::AddressType::Domain, "example.com", 443};
        auto ConnectResult = co_await Prism::Socks5::Connect(
            Prism::Socks5::ConnectParameters{std::move(Raw), Config, Target});
        const auto ConnectError = SelectConnectCode(ConnectResult);
        auto Connection = TakeConnection(ConnectResult);
        EXPECT_EQ(ConnectError, Prism::Fault::Code::Success);
        EXPECT_NE(Connection, nullptr);
        if (ConnectError != Prism::Fault::Code::Success || !Connection)
        {
            co_await Flow.Listener.Shutdown();
            co_return;
        }
        Flow.Closed = co_await ReadClose(
            Connection, std::chrono::milliseconds(500));
        (void)Connection->Close();
        co_await Flow.Listener.Shutdown();
        boost::system::error_code CloseError;
        Flow.Upstream.close(CloseError);
    }

    TEST(Socks5Longitudinal, UpstreamAbortReachesClient)
    {
        Net::io_context Io;
        Net::ip::tcp::acceptor Upstream(Io, Net::ip::tcp::endpoint(Net::ip::tcp::v4(), 0));
        const auto UpstreamPort = Upstream.local_endpoint().port();
        std::exception_ptr UpstreamError;
        Net::co_spawn(Io.get_executor(), Prism::Testing::AcceptAndClose(Upstream),
                      [&](std::exception_ptr Error) { UpstreamError = std::move(Error); });
        ListenerFixture Fixture{Io.get_executor(), UpstreamPort, false, nullptr,
                                std::chrono::seconds(2)};
        auto Listener = MakeListener(Io, Fixture);
        bool Closed = false;
        Prism::Testing::RunCoro(Io, RunSocks5UpstreamAbortFlow(
            Socks5UpstreamAbortFlow{Io, Listener, Upstream, Closed}));
        EXPECT_EQ(UpstreamError, nullptr);
        EXPECT_TRUE(Closed);
    }

} // namespace
