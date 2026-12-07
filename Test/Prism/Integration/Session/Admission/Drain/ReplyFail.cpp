#include <TestSupport/Prism/Provider/ProvBind.hpp>
/**
 * @file ReplyFail.cpp
 * @brief 验证 PostDial 回执写失败时的错误优先级和资源收口。
 */

#include <Prism/Account/Account.hpp>
#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Application/Composition/Recognition/CandidateFactory.hpp>
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Http/V1/Binding.hpp>
#include <Prism/Protocols/Http/V1/ServerSession.hpp>
#include <Prism/Protocols/Proxy/Socks5/Socks5.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Runtime/Session/Lifecycle/Registry.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <TestSupport/Fixtures/Wire/StreamFact.hpp>
#include <TestSupport/Fixtures/Wire/Transport.hpp>
#include <TestSupport/Prism/Ingress/MockTrans.hpp>
#include <utility>
#include <vector>

#include "RetryIo.hpp"

namespace
{
    namespace Composition = Prism::Composition::Recognition;
    namespace Runtime = Prism::Runtime;

    using MockTransport = Prism::MockTrans;
    using SharedAccountBinding = std::shared_ptr<const Prism::Account::AccountBinding>;
    using SharedIoTransport = Prism::SharedIoTransport;
    using FaultFailure = Prism::Fault::Failure;

    /** @brief 按 fixture 选项创建可由测试持有的出站传输 owner。 */
    auto MakeOptionalOutbound(Net::any_io_executor Executor, bool Provide)
        -> std::shared_ptr<MockTransport>
    {
        if (!Provide)
            return {};
        return std::make_shared<MockTransport>(std::move(Executor));
    }

    auto MakeAccountRecord(Prism::AccountId AccountIdValue, std::string_view Password)
        -> std::shared_ptr<Prism::Testing::ProvAcct>
    {
        return Prism::Testing::ProviderAccount(Prism::Account::Credential::Password(Password), AccountIdValue,
            {.MaxConnections = 1});
    }

    auto MakeSessionInfo(std::uint64_t Id, Prism::AccountId AccountIdValue)
        -> Runtime::SessionInfo
    {
        Runtime::SessionInfo Info;
        Info.Id = Id;
        Info.AccountId = AccountIdValue;
        Info.identity = "account";
        Info.peer = "127.0.0.1";
        Info.Target = "example.com:443";
        Info.Protocol = 1;
        return Info;
    }

    auto MakeSocks5UserPassConnect()
        -> std::vector<std::uint8_t>
    {
        constexpr std::string_view User = "provider-fixture";
        constexpr std::string_view Password = "socks-password";
        constexpr std::string_view Host = "example.com";

        std::vector<std::uint8_t> Wire{0x05, 0x01, 0x02};
        Wire.push_back(0x01);
        Wire.push_back(static_cast<std::uint8_t>(User.size()));
        Wire.insert(Wire.end(), User.begin(), User.end());
        Wire.push_back(static_cast<std::uint8_t>(Password.size()));
        Wire.insert(Wire.end(), Password.begin(), Password.end());
        Wire.insert(Wire.end(), {0x05, 0x01, 0x00, 0x03, static_cast<std::uint8_t>(Host.size())});
        Wire.insert(Wire.end(), Host.begin(), Host.end());
        Wire.insert(Wire.end(), {0x01, 0xbb});
        return Wire;
    }

    auto MakeHttpConnect()
        -> std::vector<std::uint8_t>
    {
        constexpr std::string_view Request = "CONNECT example.com:443 HTTP/1.1\r\n"
                                             "Host: example.com:443\r\n"
                                             "Proxy-Authorization: Basic cHJvdmlkZXItZml4dHVyZTpi\r\n"
                                             "\r\n";
        return std::vector<std::uint8_t>(Request.begin(), Request.end());
    }

    /** @brief 配置拨号后应答写失败场景的身份、请求和出站载体。 */
    struct SessionFixtureOptions final
    {
        std::uint64_t SessionId{0};
        Prism::AccountId AccountIdValue{};
        std::string Password{"socks-password"};
        std::vector<std::uint8_t> Request;
        std::size_t WriteFailAt{1};
        bool ProvideOutbound{false};
    };

    /** @brief 管理应答失败场景的事件循环、会话和模拟载体。 */
    class PostDialFailureFixture final
    {
    public:
        explicit PostDialFailureFixture(SessionFixtureOptions Options)
            : SessionId_(Options.SessionId), AccountId_(Options.AccountIdValue),
              Password_(std::move(Options.Password)),
              Inbound_(std::make_shared<MockTransport>(Io_.get_executor())),
              Outbound_(MakeOptionalOutbound(Io_.get_executor(), Options.ProvideOutbound)),
              Directory_(MakeAccountRecord(AccountId_, Password_)),
              Account_(Directory_->Store->FindById(AccountId_)),
              Control_(std::make_shared<Runtime::SessionControl>(Io_.get_executor()))
        {
            Inbound_->ToRead = std::move(Options.Request);
            Inbound_->EofOnDrain = true;
            Inbound_->WriteFailAt = Options.WriteFailAt;
            if (Outbound_)
            {
                Outbound_->EofOnDrain = true;
            }
            AccountInstalled_ = static_cast<bool>(Account_);
            auto Info = MakeSessionInfo(SessionId_, AccountId_);
            if (Account_)
            {
                Info.AccountRuntime = Account_->Runtime()->RuntimeIdentity();
            }
            Registration_ = Registry_.Register(std::move(Info), Control_);
        }

        [[nodiscard]] auto AccountInstalled() const noexcept
            -> bool
        {
            return AccountInstalled_.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto RegistrationActive() const noexcept
            -> bool
        {
            return static_cast<bool>(Registration_);
        }

        [[nodiscard]] auto RegistrySize() const
            -> std::size_t
        {
            return Registry_.Size();
        }

        [[nodiscard]] auto Inbound() const
            -> std::shared_ptr<MockTransport>
        {
            return Inbound_;
        }

        [[nodiscard]] auto Outbound() const
            -> std::shared_ptr<MockTransport>
        {
            return Outbound_;
        }

        [[nodiscard]] auto Account() const
            -> SharedAccountBinding
        {
            return Account_;
        }

        [[nodiscard]] auto Directory() const
            -> std::shared_ptr<Prism::Testing::ProvAcct>
        {
            return Directory_;
        }

        [[nodiscard]] auto PostDialCalls() const noexcept
            -> std::uint32_t
        {
            return PostDialCalls_.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto PostDialStatus() const noexcept
            -> FaultCode
        {
            return PostDialStatus_.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto PostDialReplyStatus() const noexcept
            -> FaultCode
        {
            return PostDialReplyStatus_.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto PostDialCallbackStatus() const noexcept
            -> FaultCode
        {
            return PostDialCallbackStatus_.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto DialCalled() const noexcept
            -> bool
        {
            return DialCalled_.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto LeaseHeldAtDial() const noexcept
            -> bool
        {
            return LeaseHeldAtDial_.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto OutboundDecoratorCalled() const noexcept
            -> bool
        {
            return OutboundDecoratorCalled_.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto OutboundWasTransferred() const noexcept
            -> bool
        {
            return OutboundTransferred_.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto UntransferredOutboundClosed() const noexcept
            -> bool
        {
            return UntransferredOutboundClose_.Succeeded();
        }

        [[nodiscard]] auto LastOutcome() const noexcept
            -> Prism::Fault::Failure
        {
            return LastOutcome_;
        }

        auto SetDialOutbound(SharedIoTransport Value)
            -> void
        {
            DialOutbound_ = std::move(Value);
        }

        auto ReleaseDialOutbound() noexcept
            -> void
        {
            DialOutbound_.reset();
        }

        auto RetryStoredOwners()
            -> void
        {
            Io_.restart();
            Storage_->Retry();
            Io_.run();
            Storage_->Collect();
        }

        [[nodiscard]] auto PendingOwners() const noexcept
            -> std::size_t
        {
            return Storage_->Pending();
        }

        auto MakeAcceptForAuthenticationFailure()
            -> std::shared_ptr<Prism::Contract::StreamFactory>
        {
            return std::make_shared<Prism::Testing::StreamFact>(
                [this](Prism::Contract::StreamAcceptInput Input)
                { return AcceptAuthenticationFailure(std::move(Input.Inbound)); });
        }

        auto MakeAcceptForStream(const bool IncludeOutboundDecorator)
            -> std::shared_ptr<Prism::Contract::StreamFactory>
        {
            return std::make_shared<Prism::Testing::StreamFact>(
                [this, IncludeOutboundDecorator](Prism::Contract::StreamAcceptInput Input)
                { return AcceptStream(std::move(Input.Inbound), IncludeOutboundDecorator); });
        }

        auto MakeDialFailure(const FaultCode Code)
            -> Prism::Network::DialStreamFn
        {
            return [this, Code](const Prism::Network::Target&)
                       -> Net::awaitable<std::expected<Prism::Network::DialStream, Prism::Fault::Failure>>
            {
                DialCalled_.store(true, std::memory_order_release);
                LeaseHeldAtDial_.store(Account_->Runtime()->ActiveConnections() == 1U,
                    std::memory_order_release);
                co_return std::unexpected(Prism::Fault::Failure{Code});
            };
        }

        auto MakeDialSuccess()
            -> Prism::Network::DialStreamFn
        {
            return [this](const Prism::Network::Target&)
                       -> Net::awaitable<std::expected<Prism::Network::DialStream, Prism::Fault::Failure>>
            {
                RecordSuccessfulDial();
                if (DialOutbound_)
                {
                    co_return Prism::Network::DialStream{DialOutbound_};
                }
                co_return Prism::Network::DialStream{Outbound_};
            };
        }

        auto MakeAcceptForMuxFailure()
            -> std::shared_ptr<Prism::Contract::StreamFactory>
        {
            return std::make_shared<Prism::Testing::StreamFact>(
                [this](Prism::Contract::StreamAcceptInput Input)
                    -> Net::awaitable<Prism::Contract::AcceptOutcome>
                { co_return co_await AcceptMuxFailure(std::move(Input.Inbound)); });
        }

        [[nodiscard]] auto Run(Runtime::SessionOptions Options)
            -> FaultCode
        {
            Options.Control = Control_;
            Options.Services->Bytes =
                std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 8});
            Runtime::Session Session(std::move(Options));
            FaultCode Result = FaultCode::Success;
            bool Completed = false;
            std::exception_ptr Failure;
            Net::co_spawn(Io_, Session.Run(Inbound_),
                [&](std::exception_ptr Error, Prism::Fault::Failure Outcome)
                {
                    Failure = std::move(Error);
                    LastOutcome_ = Outcome;
                    if (!Failure)
                        Result = Outcome.Code;
                    Completed = true;
                    Io_.stop();
                });
            Io_.run();
            if (Outbound_ && !OutboundTransferred_.load(std::memory_order_acquire))
                UntransferredOutboundClose_ = Prism::Testing::DriveClose(Io_, Outbound_);
            if (Failure)
                std::rethrow_exception(Failure);
            if (!Completed)
                throw std::runtime_error("session task returned without completion");
            return Result;
        }

        auto ResetRegistration() noexcept
            -> void
        {
            Registration_.Reset();
        }

        auto OverridePostDialReturnForDecorator(const FaultCode Code) noexcept
            -> void
        {
            PostDialReturnOverride_.store(Code, std::memory_order_release);
        }

    private:
        using PostDialFn = std::function<Net::awaitable<FaultFailure>(SharedIoTransport, FaultFailure)>;

        /** @brief 按顺序记录拨号调用、账户租约和出站移交状态。 */
        auto RecordSuccessfulDial()
            -> void
        {
            DialCalled_.store(true, std::memory_order_release);
            LeaseHeldAtDial_.store(Account_->Runtime()->ActiveConnections() == 1U, std::memory_order_release);
            OutboundTransferred_.store(true, std::memory_order_release);
        }

        auto AcceptAuthenticationFailure(SharedIoTransport Inbound)
            -> Net::awaitable<Prism::Contract::AcceptOutcome>
        {
            const auto Credential = Prism::Account::Credential::Password("wrong-password");
            auto Result = Prism::DirectoryAuthenticator(Directory_->Credentials)
                              .Authenticate(Prism::AuthenticationRequest{.Identity = "provider-fixture",
                                  .Credential = Credential.View(),
                                  .Rate = {}});
            EXPECT_FALSE(static_cast<bool>(Result));
            (void)co_await MakePostDial()(Inbound, FaultFailure{FaultCode::AuthFailed});
            (void)Inbound->Close();
            co_return std::unexpected(Prism::Contract::FailureFromProtocolError(Prism::Error::BadAuth));
        }

        auto AcceptStream(SharedIoTransport Inbound, const bool IncludeOutboundDecorator)
            -> Net::awaitable<Prism::Contract::AcceptOutcome>
        {
            const auto Credential = Prism::Account::Credential::Password(Password_);
            auto Result = Prism::DirectoryAuthenticator(Directory_->Credentials)
                              .Authenticate(Prism::AuthenticationRequest{.Identity = "provider-fixture",
                                  .Credential = Credential.View(),
                                  .Rate = {}});
            if (!Result)
                co_return std::unexpected(Prism::Contract::FailureFromProtocolError(Prism::Error::BadAuth));
            Prism::Contract::ProtocolDataPlane Plane;
            Plane.Root = Prism::Contract::StreamDataPlane{Inbound};
            if (IncludeOutboundDecorator)
            {
                Plane.Stream()->OutboundDecorator = [this](SharedIoTransport) -> SharedIoTransport
                {
                    OutboundDecoratorCalled_.store(true, std::memory_order_release);
                    return {};
                };
            }
            Plane.Target.Host = *Prism::Network::ParseHost("example.com");
            Plane.Target.Port = 443;
            Plane.Identity = "account";
            Plane.DisplayIdentity = "account";
            Plane.AccountId = Result->AccountId();
            Plane.AccountLease = std::move(*Result);
            Plane.ProtocolAuthenticated = true;
            Plane.PostDial = MakePostDial();
            co_return Plane;
        }

        auto AcceptMuxFailure(SharedIoTransport Inbound)
            -> Net::awaitable<Prism::Contract::AcceptOutcome>
        {
            auto Accepted = co_await AcceptStream(Inbound, false);
            if (!Accepted)
                co_return std::move(Accepted);
            auto Owner = std::make_shared<Prism::Testing::MuxSession>(Inbound,
                [this, Inbound](
                    Prism::Contract::MuxRootRequest) -> Net::awaitable<std::expected<void, FaultFailure>>
                {
                    (void)co_await MakePostDial()(Inbound, FaultFailure{FaultCode::BadGateway});
                    co_return std::unexpected(FaultFailure{FaultCode::BadGateway});
                });
            Accepted->Root = Prism::Contract::MuxRootDataPlane{std::move(Inbound), std::move(Owner)};
            Accepted->PostDial = {};
            co_return std::move(Accepted);
        }

        auto RunPostDial(const SharedIoTransport& Client, const FaultFailure Status)
            -> Net::awaitable<FaultFailure>
        {
            PostDialCalls_.fetch_add(1U, std::memory_order_acq_rel);
            PostDialStatus_.store(Status.Code, std::memory_order_release);
            auto Response = Prism::Http11::Status::Ok;
            if (Status.Failed())
                Response = Prism::Http11::Status::BadGateway;
            const auto ReplyStatus = co_await Prism::Http11::SendResponse(Client, Response);
            PostDialReplyStatus_.store(ReplyStatus.Code, std::memory_order_release);
            const auto Override = PostDialReturnOverride_.load(std::memory_order_acquire);
            auto CallbackStatus = ReplyStatus;
            if (Override != FaultCode::Success)
                CallbackStatus = FaultFailure{Override};
            PostDialCallbackStatus_.store(CallbackStatus.Code, std::memory_order_release);
            co_return CallbackStatus;
        }

        auto MakePostDial()
            -> PostDialFn
        {
            return [this](SharedIoTransport Client, const FaultFailure Status) -> Net::awaitable<FaultFailure>
            { co_return co_await RunPostDial(Client, Status); };
        }

        std::uint64_t SessionId_;
        Prism::AccountId AccountId_;
        std::string Password_;
        std::shared_ptr<Prism::Executor::CloseStore> Storage_{
            std::make_shared<Prism::Executor::CloseStore>()};
        std::shared_ptr<Prism::Executor::IoContextOwner> Context_{
            Prism::Executor::IoContextOwner::Create(Storage_)};
        Net::io_context& Io_{Context_->Io};
        std::shared_ptr<MockTransport> Inbound_;
        std::shared_ptr<MockTransport> Outbound_;
        SharedIoTransport DialOutbound_;
        std::shared_ptr<Prism::Testing::ProvAcct> Directory_;
        SharedAccountBinding Account_;
        std::shared_ptr<Runtime::SessionControl> Control_;
        Runtime::SessionRegistry Registry_;
        Runtime::SessionRegistry::Registration Registration_;
        std::atomic<bool> AccountInstalled_{false};
        std::atomic<std::uint32_t> PostDialCalls_{0};
        std::atomic<FaultCode> PostDialStatus_{FaultCode::Success};
        std::atomic<FaultCode> PostDialReplyStatus_{FaultCode::Success};
        std::atomic<FaultCode> PostDialCallbackStatus_{FaultCode::Success};
        std::atomic<FaultCode> PostDialReturnOverride_{FaultCode::Success};
        std::atomic<bool> DialCalled_{false};
        std::atomic<bool> LeaseHeldAtDial_{false};
        std::atomic<bool> OutboundDecoratorCalled_{false};
        std::atomic<bool> OutboundTransferred_{false};
        Prism::Fault::Failure LastOutcome_;
        Prism::Testing::FixtureCloseReceipt UntransferredOutboundClose_;
    };
} // namespace

TEST(PostDialReplyFailure, Socks5UserPassDeferredReplyWriteFailureStopsRelay)
{
    PostDialFailureFixture Fixture(SessionFixtureOptions{.SessionId = 9401,
        .AccountIdValue = Prism::AccountId{9401},
        .Password = "socks-password",
        .Request = MakeSocks5UserPassConnect(),
        .WriteFailAt = 3,
        .ProvideOutbound = true});
    ASSERT_TRUE(Fixture.AccountInstalled());
    ASSERT_TRUE(Fixture.RegistrationActive());
    ASSERT_EQ(Fixture.RegistrySize(), 1U);

    Prism::Socks5::ServerConfig Config;
    Config.EnableTcp = true;
    Config.EnableUdp = false;
    Config.EnableAuth = true;
    Config.DeferConnectReply = true;
    Config.Authenticator = std::make_shared<Prism::DirectoryAuthenticator>(Fixture.Directory()->Credentials);
    auto Binding = Composition::CandidateFactory::MakeSocks5(Composition::CandidateOptions{},
        Prism::Testing::MakeSocks5Binding(std::move(Config)));
    ASSERT_TRUE(Binding.Accept);

    Runtime::SessionOptions Options;
    Options.Services->AcceptProtocol = std::move(Binding.Accept);
    Options.Services->Dial = Fixture.MakeDialSuccess();
    const auto Result = Fixture.Run(std::move(Options));

    EXPECT_TRUE(Fixture.DialCalled());
    EXPECT_TRUE(Fixture.LeaseHeldAtDial());
    EXPECT_NE(Result, Prism::Fault::Code::Success);
    EXPECT_TRUE(Fixture.Inbound()->IsClosed());
    EXPECT_TRUE(Fixture.Outbound()->IsClosed());
    EXPECT_EQ(Fixture.Outbound()->ReadsDone, 0U);
    EXPECT_EQ(Fixture.Inbound()->WritesDone, 3U);
    EXPECT_EQ(Fixture.Account()->Runtime()->ActiveConnections(), 0U);

    // Run 返回前 registration 仍由 owner 持有；此处才模拟 Listener::RunSession 的 Reset。
    EXPECT_EQ(Fixture.RegistrySize(), 1U);
    Fixture.ResetRegistration();
    EXPECT_EQ(Fixture.RegistrySize(), 0U);
}

TEST(PostDialReplyFailure, HttpConnectDeferredReplyWriteFailureStopsRelay)
{
    PostDialFailureFixture Fixture(SessionFixtureOptions{.SessionId = 9402,
        .AccountIdValue = Prism::AccountId{9402},
        .Password = "b",
        .Request = MakeHttpConnect(),
        .ProvideOutbound = true});
    ASSERT_TRUE(Fixture.AccountInstalled());
    ASSERT_TRUE(Fixture.RegistrationActive());
    ASSERT_EQ(Fixture.RegistrySize(), 1U);

    auto Binding = Composition::CandidateFactory::MakeHttp(Composition::CandidateOptions{},
        Prism::Testing::MakeHttp1Binding(Fixture.Directory(), Net::system_executor()));
    ASSERT_TRUE(Binding.Accept);

    Runtime::SessionOptions Options;
    Options.Services->AcceptProtocol = std::move(Binding.Accept);
    Options.Services->Dial = Fixture.MakeDialSuccess();
    const auto Result = Fixture.Run(std::move(Options));

    EXPECT_TRUE(Fixture.DialCalled());
    EXPECT_TRUE(Fixture.LeaseHeldAtDial());
    EXPECT_NE(Result, Prism::Fault::Code::Success);
    EXPECT_TRUE(Fixture.Inbound()->IsClosed());
    EXPECT_TRUE(Fixture.Outbound()->IsClosed());
    EXPECT_EQ(Fixture.Outbound()->ReadsDone, 0U);
    EXPECT_EQ(Fixture.Inbound()->WritesDone, 1U);
    EXPECT_EQ(Fixture.Account()->Runtime()->ActiveConnections(), 0U);

    EXPECT_EQ(Fixture.RegistrySize(), 1U);
    Fixture.ResetRegistration();
    EXPECT_EQ(Fixture.RegistrySize(), 0U);
}

TEST(PostDialReplyFailure, AuthenticationFailureKeepsOriginalErrorWhenReplyFails)
{
    PostDialFailureFixture Fixture(SessionFixtureOptions{.SessionId = 9501,
        .AccountIdValue = Prism::AccountId{9501},
        .Request = MakeHttpConnect()});
    ASSERT_TRUE(Fixture.AccountInstalled());
    ASSERT_TRUE(Fixture.RegistrationActive());
    ASSERT_EQ(Fixture.RegistrySize(), 1U);

    Runtime::SessionOptions Options;
    Options.Services->AcceptProtocol = Fixture.MakeAcceptForAuthenticationFailure();
    Options.Services->Dial = Fixture.MakeDialFailure(FaultCode::ConnectionRefused);

    const auto Result = Fixture.Run(std::move(Options));

    EXPECT_EQ(Result, FaultCode::AuthFailed);
    EXPECT_EQ(Fixture.PostDialCalls(), 1U);
    EXPECT_EQ(Fixture.PostDialStatus(), FaultCode::AuthFailed);
    EXPECT_EQ(Fixture.PostDialReplyStatus(), FaultCode::IoError);
    EXPECT_FALSE(Fixture.DialCalled());
    EXPECT_TRUE(Fixture.Inbound()->IsClosed());
    EXPECT_EQ(Fixture.Inbound()->WritesDone, 1U);
    EXPECT_FALSE(Fixture.Outbound());
    EXPECT_EQ(Fixture.Account()->Runtime()->ActiveConnections(), 0U);
    EXPECT_EQ(Fixture.RegistrySize(), 1U);

    Fixture.ResetRegistration();
    EXPECT_EQ(Fixture.RegistrySize(), 0U);
}

TEST(PostDialReplyFailure, MuxOwnerFailureKeepsOriginalErrorWhenReplyFails)
{
    PostDialFailureFixture Fixture(SessionFixtureOptions{.SessionId = 9502,
        .AccountIdValue = Prism::AccountId{9502},
        .Request = MakeHttpConnect()});
    ASSERT_TRUE(Fixture.AccountInstalled());
    ASSERT_TRUE(Fixture.RegistrationActive());
    ASSERT_EQ(Fixture.RegistrySize(), 1U);

    Runtime::SessionOptions Options;
    Options.Services->AcceptProtocol = Fixture.MakeAcceptForMuxFailure();
    Options.Services->Dial = Fixture.MakeDialFailure(FaultCode::ConnectionRefused);
    Options.Services->GenerationUseState = std::make_shared<Prism::Foundation::GenerationUseState>();

    const auto Result = Fixture.Run(std::move(Options));

    EXPECT_EQ(Result, FaultCode::BadGateway);
    EXPECT_EQ(Fixture.PostDialCalls(), 1U);
    EXPECT_EQ(Fixture.PostDialStatus(), FaultCode::BadGateway);
    EXPECT_EQ(Fixture.PostDialReplyStatus(), FaultCode::IoError);
    EXPECT_FALSE(Fixture.DialCalled());
    EXPECT_TRUE(Fixture.Inbound()->IsClosed());
    EXPECT_EQ(Fixture.Inbound()->WritesDone, 1U);
    EXPECT_FALSE(Fixture.Outbound());
    EXPECT_EQ(Fixture.Account()->Runtime()->ActiveConnections(), 0U);
    EXPECT_EQ(Fixture.RegistrySize(), 1U);

    Fixture.ResetRegistration();
    EXPECT_EQ(Fixture.RegistrySize(), 0U);
}

TEST(PostDialReplyFailure, DialFailureKeepsOriginalErrorWhenReplyFails)
{
    PostDialFailureFixture Fixture(SessionFixtureOptions{.SessionId = 9503,
        .AccountIdValue = Prism::AccountId{9503},
        .Request = MakeHttpConnect(),
        .ProvideOutbound = true});
    ASSERT_TRUE(Fixture.AccountInstalled());
    ASSERT_TRUE(Fixture.RegistrationActive());
    ASSERT_EQ(Fixture.RegistrySize(), 1U);
    ASSERT_TRUE(Fixture.Outbound());

    Runtime::SessionOptions Options;
    Options.Services->AcceptProtocol = Fixture.MakeAcceptForStream(false);
    Options.Services->Dial = Fixture.MakeDialFailure(FaultCode::ConnectionRefused);

    const auto Result = Fixture.Run(std::move(Options));

    EXPECT_EQ(Result, FaultCode::ConnectionRefused);
    EXPECT_EQ(Fixture.PostDialCalls(), 1U);
    EXPECT_EQ(Fixture.PostDialStatus(), FaultCode::ConnectionRefused);
    EXPECT_EQ(Fixture.PostDialReplyStatus(), FaultCode::IoError);
    EXPECT_TRUE(Fixture.DialCalled());
    EXPECT_TRUE(Fixture.LeaseHeldAtDial());
    EXPECT_FALSE(Fixture.OutboundWasTransferred());
    EXPECT_TRUE(Fixture.UntransferredOutboundClosed());
    EXPECT_TRUE(Fixture.Inbound()->IsClosed());
    EXPECT_TRUE(Fixture.Outbound()->IsClosed());
    EXPECT_EQ(Fixture.Outbound()->ReadsDone, 0U);
    EXPECT_EQ(Fixture.Inbound()->WritesDone, 1U);
    EXPECT_EQ(Fixture.Account()->Runtime()->ActiveConnections(), 0U);
    EXPECT_EQ(Fixture.RegistrySize(), 1U);

    Fixture.ResetRegistration();
    EXPECT_EQ(Fixture.RegistrySize(), 0U);
}

TEST(PostDialReplyFailure, OutboundDecoratorFailureKeepsOriginalErrorWhenReplyFails)
{
    PostDialFailureFixture Fixture(SessionFixtureOptions{.SessionId = 9504,
        .AccountIdValue = Prism::AccountId{9504},
        .Request = MakeHttpConnect(),
        .ProvideOutbound = true});
    ASSERT_TRUE(Fixture.AccountInstalled());
    ASSERT_TRUE(Fixture.RegistrationActive());
    ASSERT_EQ(Fixture.RegistrySize(), 1U);
    ASSERT_TRUE(Fixture.Outbound());

    Runtime::SessionOptions Options;
    Options.Services->AcceptProtocol = Fixture.MakeAcceptForStream(true);
    Options.Services->Dial = Fixture.MakeDialSuccess();
    Fixture.OverridePostDialReturnForDecorator(FaultCode::ConnectionRefused);

    const auto Result = Fixture.Run(std::move(Options));

    EXPECT_EQ(Result, FaultCode::IoError);
    EXPECT_EQ(Fixture.PostDialCalls(), 1U);
    EXPECT_EQ(Fixture.PostDialStatus(), FaultCode::IoError);
    EXPECT_EQ(Fixture.PostDialReplyStatus(), FaultCode::IoError);
    EXPECT_EQ(Fixture.PostDialCallbackStatus(), FaultCode::ConnectionRefused);
    EXPECT_TRUE(Fixture.DialCalled());
    EXPECT_TRUE(Fixture.LeaseHeldAtDial());
    EXPECT_TRUE(Fixture.OutboundDecoratorCalled());
    EXPECT_TRUE(Fixture.Inbound()->IsClosed());
    EXPECT_TRUE(Fixture.Outbound()->IsClosed());
    EXPECT_EQ(Fixture.Outbound()->ReadsDone, 0U);
    EXPECT_EQ(Fixture.Inbound()->WritesDone, 1U);
    EXPECT_EQ(Fixture.Account()->Runtime()->ActiveConnections(), 0U);
    EXPECT_EQ(Fixture.RegistrySize(), 1U);

    Fixture.ResetRegistration();
    EXPECT_EQ(Fixture.RegistrySize(), 0U);
}

TEST(PostDialReplyFailure, OutboundDecoratorNativeCloseFailureStaysOwnedUntilRetry)
{
    PostDialFailureFixture Fixture(SessionFixtureOptions{.SessionId = 9505,
        .AccountIdValue = Prism::AccountId{9505},
        .Request = MakeHttpConnect(),
        .ProvideOutbound = true});
    ASSERT_TRUE(Fixture.AccountInstalled());
    ASSERT_TRUE(Fixture.RegistrationActive());
    ASSERT_EQ(Fixture.RegistrySize(), 1U);

    const auto NativeError = std::make_error_code(std::errc::connection_reset);
    auto State = std::make_shared<NativeCloseRetryState>(NativeError);
    auto Outbound = std::make_shared<NativeCloseRetryTransmission>(Fixture.Outbound()->Executor(), State);
    std::weak_ptr<NativeCloseRetryTransmission> WeakOutbound = Outbound;
    Fixture.SetDialOutbound(Outbound);
    Outbound.reset();

    Runtime::SessionOptions Options;
    Options.Services->AcceptProtocol = Fixture.MakeAcceptForStream(true);
    Options.Services->Dial = Fixture.MakeDialSuccess();
    Fixture.OverridePostDialReturnForDecorator(FaultCode::ConnectionRefused);

    const auto Result = Fixture.Run(std::move(Options));
    const auto Outcome = Fixture.LastOutcome();

    EXPECT_EQ(Result, Prism::Fault::FromNative(NativeError).Code);
    EXPECT_EQ(Outcome.Code, Prism::Fault::FromNative(NativeError).Code);
    EXPECT_EQ(Outcome.Native, NativeError);
    EXPECT_EQ(Fixture.PostDialStatus(), FaultCode::IoError);
    EXPECT_EQ(Fixture.PostDialReplyStatus(), FaultCode::IoError);
    EXPECT_EQ(Fixture.PostDialCallbackStatus(), FaultCode::ConnectionRefused);
    EXPECT_TRUE(Fixture.OutboundDecoratorCalled());
    EXPECT_GE(State->CloseAttempts.load(std::memory_order_relaxed), 1U);
    EXPECT_FALSE(State->NativeClosed.load(std::memory_order_acquire));
    EXPECT_GT(Fixture.PendingOwners(), 0U);

    Fixture.ReleaseDialOutbound();
    EXPECT_FALSE(WeakOutbound.expired());
    Fixture.RetryStoredOwners();
    Fixture.RetryStoredOwners();

    EXPECT_GE(State->CloseAttempts.load(std::memory_order_relaxed), 2U);
    EXPECT_TRUE(State->NativeClosed.load(std::memory_order_acquire));
    EXPECT_EQ(Fixture.PendingOwners(), 0U);
    EXPECT_TRUE(WeakOutbound.expired());
    EXPECT_EQ(Fixture.Account()->Runtime()->ActiveConnections(), 0U);
    Fixture.ResetRegistration();
    EXPECT_EQ(Fixture.RegistrySize(), 0U);
}
