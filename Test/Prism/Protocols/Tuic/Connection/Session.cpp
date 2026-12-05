/**
 * @file Session.cpp
 * @brief TUIC 流式连接会话测试（Conn 成功与错误路径）
 */

#include <gtest/gtest.h>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Protocols/Tuic/Tuic.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <TestSupport/Prism/ProvBind.hpp>

namespace Net = boost::asio;

namespace
{
    namespace Tuic = Prism::Tuic;

    using Address = Tuic::Address;
    using Error = Prism::Error;
    using ExecutorType = Net::any_io_executor;
    using MemStream = Prism::MemStream;
    using Reliable = Prism::Transport::Reliable;
    using Tcp = Net::ip::tcp;
    using CompletionChannel =
        Net::experimental::channel<void(boost::system::error_code, bool)>;

    template <typename Awaitable>
    auto RunCoroutine(
        Net::io_context &IoContext,
        Awaitable Coroutine)
        -> void
    {
        std::exception_ptr Exception;
        auto Completion =
            [&Exception, &IoContext](std::exception_ptr ErrorValue) -> void
        {
            Exception = ErrorValue;
            IoContext.stop();
        };
        Net::co_spawn(
            IoContext,
            std::move(Coroutine),
            std::move(Completion));
        IoContext.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    [[nodiscard]] auto MakeUuid()
        -> std::array<std::uint8_t, 16>
    {
        std::array<std::uint8_t, 16> Uuid{};
        for (std::size_t Index = 0; Index < Uuid.size(); ++Index)
        {
            Uuid[Index] = static_cast<std::uint8_t>(0x40 + Index);
        }
        return Uuid;
    }

    [[nodiscard]] auto TestExporter(
        std::span<std::uint8_t> Output,
        std::span<const std::uint8_t> Label,
        std::string_view Context)
        -> bool
    {
        std::uint8_t State = 0x5A;
        for (const auto Byte : Label)
        {
            State = static_cast<std::uint8_t>((State * 33U) ^ Byte);
        }
        for (const auto Character : Context)
        {
            State = static_cast<std::uint8_t>(
                (State * 33U) ^ static_cast<std::uint8_t>(Character));
        }
        for (std::size_t Index = 0; Index < Output.size(); ++Index)
        {
            State = static_cast<std::uint8_t>(
                State * 33U + static_cast<std::uint8_t>(Index));
            Output[Index] = State;
        }
        return true;
    }

    [[nodiscard]] auto SpawnTask(
        ExecutorType Executor,
        Net::awaitable<void> Coroutine)
        -> std::shared_ptr<CompletionChannel>
    {
        const auto Done =
            std::make_shared<CompletionChannel>(Executor, 1);
        auto Completion =
            [Done](std::exception_ptr Exception) -> void
        {
            (void)Done->try_send(
                boost::system::error_code{},
                Exception == nullptr);
        };
        Net::co_spawn(
            Executor,
            std::move(Coroutine),
            std::move(Completion));
        return Done;
    }

    enum class CredentialMode
    {
        AcceptStaticCredentialForAnyWireToken,
        RequireStaticCredential,
    };

    /** @brief 记录认证请求并按测试模式检查凭据。 */
    class RecordingDirectoryAuthenticator final : public Prism::AuthPort
    {
    public:
        static auto StaticPassword() noexcept
            -> std::string_view
        {
            return "static-account-password";
        }

        RecordingDirectoryAuthenticator(
            Prism::Account::CredentialIndexView View,
            const CredentialMode Mode)
            : View_(std::move(View)), Mode_(Mode)
        {
        }

        [[nodiscard]] auto InspectCredential(
            const Prism::Account::CredentialView &Credential) const noexcept
            -> std::expected<bool, Prism::Fault::Failure> override
        {
            if (Mode_ == CredentialMode::AcceptStaticCredentialForAnyWireToken)
            {
                return View_.InspectCredential(Prism::Account::CredentialView::Password(
                    StaticPassword()));
            }
            return View_.InspectCredential(Credential);
        }

        [[nodiscard]] auto Authenticate(
            const Prism::AuthenticationRequest &Request) const
            noexcept
            -> Prism::AuthenticationResult override
        {
            ++Calls_;
            LastKind_ = Request.Credential.Kind();
            LastBytes_.assign(
                Request.Credential.Bytes().begin(),
                Request.Credential.Bytes().end());

            const auto StaticCredential =
                Prism::Account::CredentialView::Password(StaticPassword());
            if (Mode_ == CredentialMode::RequireStaticCredential &&
                !Prism::Account::Credential::ConstantTimeEqual(
                    Request.Credential,
                    StaticCredential))
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::AuthFailed});
            }

            return View_.TryAcquire(Prism::AuthenticationRequest{
                .AccountId = {},
                .Identity = {},
                .Credential = StaticCredential,
                .Rate = Request.Rate});
        }

        [[nodiscard]] auto CallCount() const noexcept
            -> std::size_t
        {
            return Calls_;
        }

        [[nodiscard]] auto LastCredential() const noexcept
            -> Prism::Account::CredentialView
        {
            return {LastKind_, std::span<const std::byte>(
                                  LastBytes_.data(),
                                  LastBytes_.size())};
        }

    private:
        Prism::Account::CredentialIndexView View_;
        const CredentialMode Mode_;
        mutable std::size_t Calls_{0};
        mutable Prism::Account::CredentialKind LastKind_{
            Prism::Account::CredentialKind::Unknown};
        mutable std::vector<std::byte> LastBytes_;
    };

    [[nodiscard]] auto MakeStaticAccounts()
        -> std::shared_ptr<Prism::Testing::ProvAcct>
    {
        return Prism::Testing::ProviderAccount(
            Prism::Account::Credential::Password(
                RecordingDirectoryAuthenticator::StaticPassword()),
            Prism::AccountId{8701}, {.MaxConnections = 1});
    }

    [[nodiscard]] auto MakeStaticCredential()
        -> std::shared_ptr<const Prism::Account::Credential>
    {
        return std::make_shared<const Prism::Account::Credential>(
            Prism::Account::Credential::Password(
                RecordingDirectoryAuthenticator::StaticPassword()));
    }

    /** @brief 驱动 TUIC 客户端连接和服务端接入回环测试。 */
    struct ConnectAcceptScenario final
    {
        Net::io_context &IoContext;
        Tcp::acceptor &Acceptor;
        std::uint16_t Port;
        Tuic::ClientConfig ClientConfig;
        Tuic::ServerConfig ServerConfig;
        Address Target;
        std::string Echoed;
        bool ServerAccepted{false};

        auto RunServer()
            -> Net::awaitable<void>
        {
            auto Socket = co_await Acceptor.async_accept(Net::use_awaitable);
            auto ServerTransport = std::make_shared<Reliable>(std::move(Socket));
            auto [ErrorValue, Request, Connection] =
                co_await Tuic::Accept(ServerTransport, ServerConfig);
            if (ErrorValue != Error::None || !Connection)
            {
                co_return;
            }
            ServerAccepted = true;
            std::array<std::byte, 64> Buffer{};
            const auto ReadResult = co_await Connection->ReadSome(
                std::span<std::byte>(Buffer));
            if (!ReadResult.Failure.Failed() && ReadResult.Bytes > 0)
            {
                const auto EchoBuffer = std::span<const std::byte>(
                    Buffer.data(), ReadResult.Bytes);
                const auto WriteResult = co_await Connection->WriteExact(EchoBuffer);
                EXPECT_FALSE(WriteResult.Failure.Failed());
            }
            Connection->Close();
            (void)Request;
        }

        auto Run()
            -> Net::awaitable<void>
        {
            const auto ServerDone = SpawnTask(
                IoContext.get_executor(),
                RunServer());
            Tcp::socket Socket(IoContext.get_executor());
            const auto Endpoint = Tcp::endpoint(
                Net::ip::address_v4::loopback(), Port);
            co_await Socket.async_connect(Endpoint, Net::use_awaitable);
            auto ClientTransport = std::make_shared<Reliable>(std::move(Socket));
            auto [ErrorValue, Connection] = co_await Tuic::Connect(
                ClientTransport, ClientConfig, Target);
            EXPECT_EQ(ErrorValue, Error::None);
            EXPECT_NE(Connection, nullptr);
            if (ErrorValue != Error::None || !Connection)
            {
                co_return;
            }
            const std::string Message = "tuic-Stream";
            const auto MessageBytes =
                Prism::AsBytes(Prism::AsU8(Message));
            const auto WriteResult = co_await Connection->WriteExact(MessageBytes);
            EXPECT_FALSE(WriteResult.Failure.Failed());
            std::array<std::byte, 64> Buffer{};
            const auto ReadResult = co_await Connection->ReadSome(
                std::span<std::byte>(Buffer));
            EXPECT_FALSE(ReadResult.Failure.Failed());
            Echoed.assign(
                reinterpret_cast<const char *>(Buffer.data()), ReadResult.Bytes);
            Connection->Close();
            const auto ServerCompleted = co_await ServerDone->async_receive(
                Net::use_awaitable);
            EXPECT_TRUE(ServerCompleted);
        }
    };

    /**
     * @brief 验证导出密钥认证被拒绝时的服务端结果。
     * @tparam RecordType 账户记录句柄类型。
     */
    template <typename RecordType>
    struct ExporterRejectionScenario final
    {
        Net::io_context &IoContext;
        MemStream ClientStream;
        MemStream ServerStream;
        Tuic::ClientConfig ClientConfig;
        Tuic::ServerConfig ServerConfig;
        RecordType &Record;
        bool ServerRejected{false};

        auto RunServer()
            -> Net::awaitable<void>
        {
            auto [ErrorValue, Request, Connection] = co_await Tuic::Accept(
                std::make_shared<MemStream>(std::move(ServerStream)),
                ServerConfig);
            ServerRejected = ErrorValue == Error::BadAuth && !Connection;
            EXPECT_EQ(ErrorValue, Error::BadAuth);
            EXPECT_FALSE(Connection);
            EXPECT_EQ(Record->Runtime()->ActiveConnections(), 0U);
            if (Connection)
            {
                Connection->Close();
            }
            (void)Request;
        }

        auto Run()
            -> Net::awaitable<void>
        {
            const auto ServerDone = SpawnTask(
                IoContext.get_executor(),
                RunServer());
            auto [ErrorValue, Connection] = co_await Tuic::Connect(
                std::make_shared<MemStream>(std::move(ClientStream)),
                ClientConfig,
                Address{Tuic::AddressType::Domain, "example.com", 443});
            EXPECT_EQ(ErrorValue, Error::None);
            if (Connection)
            {
                Connection->Close();
            }
            const auto ServerCompleted = co_await ServerDone->async_receive(
                Net::use_awaitable);
            EXPECT_TRUE(ServerCompleted);
        }
    };

    /**
     * @brief 验证有效导出密钥的认证流程。
     * @tparam RecordType 账户记录句柄类型。
     */
    template <typename RecordType>
    struct ValidExporterScenario final
    {
        Net::io_context &IoContext;
        MemStream ClientStream;
        MemStream ServerStream;
        Tuic::ClientConfig ClientConfig;
        Tuic::ServerConfig ServerConfig;
        RecordType &Record;
        std::shared_ptr<RecordingDirectoryAuthenticator> Authenticator;
        bool ServerAuthenticated{false};

        auto RunServer()
            -> Net::awaitable<void>
        {
            auto [ErrorValue, Request, Connection] = co_await Tuic::Accept(
                std::make_shared<MemStream>(std::move(ServerStream)),
                ServerConfig);
            ServerAuthenticated = ErrorValue == Error::None &&
                                  static_cast<bool>(Connection);
            EXPECT_EQ(ErrorValue, Error::None);
            EXPECT_TRUE(Connection);
            if (!Authenticator)
            {
                ADD_FAILURE() << "TUIC server scenario must retain its authenticator";
                if (Connection)
                {
                    (void)Connection->Close();
                }
                (void)Request;
                co_return;
            }
            EXPECT_EQ(Authenticator->CallCount(), 1U);
            const auto Received = Authenticator->LastCredential();
            EXPECT_EQ(Received.Kind(), Prism::Account::CredentialKind::Password);
            EXPECT_TRUE(Prism::Account::Credential::ConstantTimeEqual(
                Received,
                Prism::Account::CredentialView::Password(
                    RecordingDirectoryAuthenticator::StaticPassword())));
            if (!Connection)
            {
                (void)Request;
                co_return;
            }
            auto Lease = Connection->TakeAuthLease();
            EXPECT_TRUE(Lease);
            EXPECT_EQ(Record->Runtime()->ActiveConnections(), 1U);
            Lease.Release();
            EXPECT_EQ(Record->Runtime()->ActiveConnections(), 0U);
            Connection->Close();
            (void)Request;
        }

        auto Run()
            -> Net::awaitable<void>
        {
            const auto ServerDone = SpawnTask(
                IoContext.get_executor(),
                RunServer());
            auto [ErrorValue, Connection] = co_await Tuic::Connect(
                std::make_shared<MemStream>(std::move(ClientStream)),
                ClientConfig,
                Address{Tuic::AddressType::Domain, "example.com", 443});
            EXPECT_EQ(ErrorValue, Error::None);
            if (Connection)
            {
                Connection->Close();
            }
            const auto ServerCompleted = co_await ServerDone->async_receive(
                Net::use_awaitable);
            EXPECT_TRUE(ServerCompleted);
        }
    };

    /** @brief 驱动错误密码的连接认证测试。 */
    struct WrongPasswordScenario final
    {
        Net::io_context &IoContext;
        MemStream ClientStream;
        MemStream ServerStream;
        Tuic::ClientConfig ClientConfig;
        Tuic::ServerConfig ServerConfig;

        auto RunServer()
            -> Net::awaitable<void>
        {
            auto [ErrorValue, Request, Connection] = co_await Tuic::Accept(
                std::make_shared<MemStream>(std::move(ServerStream)),
                ServerConfig);
            EXPECT_EQ(ErrorValue, Error::BadAuth);
            EXPECT_FALSE(Connection);
            (void)Request;
        }

        auto Run()
            -> Net::awaitable<void>
        {
            const auto ServerDone = SpawnTask(
                IoContext.get_executor(),
                RunServer());
            auto [ErrorValue, Connection] = co_await Tuic::Connect(
                std::make_shared<MemStream>(std::move(ClientStream)),
                ClientConfig,
                Address{Tuic::AddressType::Domain, "example.com", 443});
            EXPECT_EQ(ErrorValue, Error::None);
            EXPECT_TRUE(Connection);
            if (Connection)
            {
                Connection->Close();
            }
            const auto ServerCompleted = co_await ServerDone->async_receive(
                Net::use_awaitable);
            EXPECT_TRUE(ServerCompleted);
        }
    };

    /** @brief 驱动无效协议帧的服务端拒绝测试。 */
    struct BadFrameScenario final
    {
        Net::io_context &IoContext;
        Tcp::acceptor &Acceptor;
        std::uint16_t Port;
        Tuic::ServerConfig ServerConfig;
        bool AcceptRejected{false};

        auto RunServer()
            -> Net::awaitable<void>
        {
            auto Socket = co_await Acceptor.async_accept(Net::use_awaitable);
            auto Transport = std::make_shared<Reliable>(std::move(Socket));
            auto [ErrorValue, Request, Connection] = co_await Tuic::Accept(
                Transport, ServerConfig);
            AcceptRejected = ErrorValue != Error::None;
            (void)Request;
            (void)Connection;
        }

        auto Run()
            -> Net::awaitable<void>
        {
            const auto ServerDone = SpawnTask(
                IoContext.get_executor(),
                RunServer());
            Tcp::socket Socket(IoContext.get_executor());
            const auto Endpoint = Tcp::endpoint(
                Net::ip::address_v4::loopback(), Port);
            co_await Socket.async_connect(Endpoint, Net::use_awaitable);
            const std::string Garbage = "\xff\xfe\xfd\xfc";
            const auto GarbageBuffer = Net::buffer(Garbage);
            co_await Socket.async_write_some(GarbageBuffer, Net::use_awaitable);
            Socket.close();
            const auto ServerCompleted = co_await ServerDone->async_receive(
                Net::use_awaitable);
            EXPECT_TRUE(ServerCompleted);
        }
    };

    TEST(TuicConnSession, ConnectAcceptRoundtrip)
    {
        Net::io_context IoContext;
        Tcp::acceptor Acceptor(
            IoContext,
            Tcp::endpoint(Tcp::v4(), 0));
        const auto Port = Acceptor.local_endpoint().port();
        auto [AuthClient, AuthServer] =
            Prism::MakeMemoryPair(IoContext.get_executor());

        Tuic::ClientConfig ClientConfig;
        ClientConfig.uuid = MakeUuid();
        ClientConfig.password = "pw";
        ClientConfig.AuthStream = std::make_shared<MemStream>(
            std::move(AuthClient));
        ClientConfig.Exporter = TestExporter;
        Tuic::ServerConfig ServerConfig;
        ServerConfig.uuid = MakeUuid();
        ServerConfig.password = "pw";
        ServerConfig.AuthStream = std::make_shared<MemStream>(
            std::move(AuthServer));
        ServerConfig.Exporter = TestExporter;
        const auto Target = Address{
            Tuic::AddressType::Domain,
            "example.com",
            443};
        ConnectAcceptScenario Scenario{
            IoContext,
            Acceptor,
            Port,
            std::move(ClientConfig),
            std::move(ServerConfig),
            Target};
        RunCoroutine(IoContext, Scenario.Run());
        EXPECT_TRUE(Scenario.ServerAccepted);
        EXPECT_EQ(Scenario.Echoed, "tuic-Stream");
    }

    TEST(TuicConnSession, AuthenticatorAcceptanceCannotBypassExporter)
    {
        Net::io_context IoContext;
        auto [ClientStream, ServerStream] =
            Prism::MakeMemoryPair(IoContext.get_executor());
        auto [AuthClient, AuthServer] =
            Prism::MakeMemoryPair(IoContext.get_executor());
        auto Directory = MakeStaticAccounts();
        const auto Record = Directory->Store->FindById(Prism::AccountId{8701});
        ASSERT_TRUE(Record);
        auto Authenticator = std::make_shared<RecordingDirectoryAuthenticator>(
            Directory->Credentials,
            CredentialMode::AcceptStaticCredentialForAnyWireToken);

        Tuic::ClientConfig ClientConfig;
        ClientConfig.uuid = MakeUuid();
        ClientConfig.password = "wrong-exporter-password";
        ClientConfig.AuthStream = std::make_shared<MemStream>(
            std::move(AuthClient));
        ClientConfig.Exporter = TestExporter;
        Tuic::ServerConfig ServerConfig;
        ServerConfig.uuid = MakeUuid();
        ServerConfig.password = "expected-exporter-password";
        ServerConfig.AuthStream = std::make_shared<MemStream>(
            std::move(AuthServer));
        ServerConfig.Exporter = TestExporter;
        ServerConfig.Credential = MakeStaticCredential();
        ServerConfig.AuthenticatorOwner = Authenticator;

        ExporterRejectionScenario<decltype(Record)> Scenario{
            IoContext,
            std::move(ClientStream),
            std::move(ServerStream),
            std::move(ClientConfig),
            std::move(ServerConfig),
            Record};
        RunCoroutine(IoContext, Scenario.Run());
        EXPECT_TRUE(Scenario.ServerRejected);
        EXPECT_EQ(Record->Runtime()->ActiveConnections(), 0U);
    }

    TEST(TuicConnSession, ValidExporterAuthenticatesWithStaticPasswordLease)
    {
        Net::io_context IoContext;
        auto [ClientStream, ServerStream] =
            Prism::MakeMemoryPair(IoContext.get_executor());
        auto [AuthClient, AuthServer] =
            Prism::MakeMemoryPair(IoContext.get_executor());
        auto Directory = MakeStaticAccounts();
        const auto Record = Directory->Store->FindById(Prism::AccountId{8701});
        ASSERT_TRUE(Record);
        auto Authenticator = std::make_shared<RecordingDirectoryAuthenticator>(
            Directory->Credentials,
            CredentialMode::RequireStaticCredential);

        Tuic::ClientConfig ClientConfig;
        ClientConfig.uuid = MakeUuid();
        ClientConfig.password = "exporter-password";
        ClientConfig.AuthStream = std::make_shared<MemStream>(
            std::move(AuthClient));
        ClientConfig.Exporter = TestExporter;
        Tuic::ServerConfig ServerConfig;
        ServerConfig.uuid = MakeUuid();
        ServerConfig.password = "exporter-password";
        ServerConfig.AuthStream = std::make_shared<MemStream>(
            std::move(AuthServer));
        ServerConfig.Exporter = TestExporter;
        ServerConfig.Credential = MakeStaticCredential();
        ServerConfig.AuthenticatorOwner = Authenticator;

        ValidExporterScenario<decltype(Record)> Scenario{
            IoContext,
            std::move(ClientStream),
            std::move(ServerStream),
            std::move(ClientConfig),
            std::move(ServerConfig),
            Record,
            Authenticator};
        RunCoroutine(IoContext, Scenario.Run());
        EXPECT_TRUE(Scenario.ServerAuthenticated);
        EXPECT_EQ(Record->Runtime()->ActiveConnections(), 0U);
    }

    TEST(TuicConnSession, ExporterAuthenticationRejectsWrongPassword)
    {
        Net::io_context IoContext;
        auto [ClientStream, ServerStream] =
            Prism::MakeMemoryPair(IoContext.get_executor());
        auto [AuthClient, AuthServer] =
            Prism::MakeMemoryPair(IoContext.get_executor());
        Tuic::ClientConfig ClientConfig;
        ClientConfig.uuid = MakeUuid();
        ClientConfig.password = "client-password";
        ClientConfig.AuthStream = std::make_shared<MemStream>(
            std::move(AuthClient));
        ClientConfig.Exporter = TestExporter;
        Tuic::ServerConfig ServerConfig;
        ServerConfig.uuid = MakeUuid();
        ServerConfig.password = "server-password";
        ServerConfig.AuthStream = std::make_shared<MemStream>(
            std::move(AuthServer));
        ServerConfig.Exporter = TestExporter;
        WrongPasswordScenario Scenario{
            IoContext,
            std::move(ClientStream),
            std::move(ServerStream),
            std::move(ClientConfig),
            std::move(ServerConfig)};
        RunCoroutine(IoContext, Scenario.Run());
    }

    TEST(TuicConnSession, BadFrameRejected)
    {
        Net::io_context IoContext;
        Tcp::acceptor Acceptor(
            IoContext,
            Tcp::endpoint(Tcp::v4(), 0));
        const auto Port = Acceptor.local_endpoint().port();
        Tuic::ServerConfig ServerConfig;
        ServerConfig.uuid = MakeUuid();
        ServerConfig.password = "pw";
        BadFrameScenario Scenario{
            IoContext,
            Acceptor,
            Port,
            std::move(ServerConfig)};
        RunCoroutine(IoContext, Scenario.Run());
        EXPECT_TRUE(Scenario.AcceptRejected);
    }
} // namespace
