/**
 * @file AdmitTest.cpp
 * @brief Hysteria2 admission、stream 子 owner 与 datagram 子 owner 生命周期测试。
 */

#include <Prism/Account/Account.hpp>
#include <Prism/Account/AuthPort.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Hysteria2/ConnAdmit.hpp>
#include <Prism/Protocols/Hysteria2/Codec.hpp>
#include <Prism/Protocols/Hysteria2/Datagram/DgramSess.hpp>
#include <Prism/Protocols/Hysteria2/Datagram/Fragments.hpp>
#include <Prism/Protocols/Hysteria2/Http3Auth.hpp>
#include <Prism/Protocols/Hysteria2/StreamSess.hpp>
#include <TestSupport/Fixtures/MemStream.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <TestSupport/Prism/ProvAcct.hpp>
#include <TestSupport/Prism/Quic/StreamAct.hpp>
#include <utility>
#include <vector>

#include "../Datagram/AssocKit.hpp"

namespace
{

    namespace Net = boost::asio;

    /** @brief 提供预设 QUIC 流输入的测试提供者。 */
    class ScriptedStreamProvider final : public Prism::Quic::StreamProvider
    {
    public:
        ScriptedStreamProvider(Net::any_io_executor Executor, std::vector<std::byte> Wire)
            : Executor_(std::move(Executor)), Chunks_{std::move(Wire)},
              Activity_(std::make_shared<Prism::Testing::Quic::StreamAct>(Executor_))
        {
        }

        [[nodiscard]] auto Executor() const -> Net::any_io_executor override
        {
            return Executor_;
        }

        [[nodiscard]] auto Activity() const noexcept
            -> std::shared_ptr<Prism::Contract::CarrAct> override
        {
            return Activity_;
        }

        [[nodiscard]] auto Read(std::span<std::byte> Buffer, std::error_code& Error)
            -> Net::awaitable<std::size_t> override
        {
            Error.clear();
            if (Chunks_.empty() || Closed_)
            {
                co_return 0;
            }
            const auto Operation = Activity_->BeginOperation();
            if (!Operation)
            {
                Error = std::make_error_code(std::errc::operation_canceled);
                co_return 0;
            }
            const auto Count = (std::min)(Buffer.size(), Chunks_.front().size());
            std::copy_n(Chunks_.front().begin(), Count, Buffer.begin());
            Chunks_.front().erase(Chunks_.front().begin(),
                Chunks_.front().begin() + static_cast<std::ptrdiff_t>(Count));
            if (Chunks_.front().empty())
            {
                Chunks_.erase(Chunks_.begin());
            }
            co_return Count;
        }

        [[nodiscard]] auto Write(std::span<const std::byte> Buffer, std::error_code& Error)
            -> Net::awaitable<std::size_t> override
        {
            Error.clear();
            const auto Operation = Activity_->BeginOperation();
            if (!Operation)
            {
                Error = std::make_error_code(std::errc::operation_canceled);
                co_return 0;
            }
            Writes_.emplace_back(Buffer.begin(), Buffer.end());
            co_return Buffer.size();
        }

        [[nodiscard]] auto Close() -> Prism::Quic::StreamProvider::ControlResult override
        {
            Closed_ = true;
            Activity_->CompleteClose();
            return {};
        }

        auto ShutdownWrite() -> Net::awaitable<Prism::Quic::StreamProvider::ShutdownResult> override
        {
            const auto Operation = Activity_->BeginOperation();
            if (!Operation)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            }
            WriteShutdown_ = true;
            co_return Prism::Quic::StreamProvider::ShutdownResult{};
        }

        auto WaitForWriteAcknowledgement()
            -> Net::awaitable<Prism::Quic::StreamProvider::ShutdownResult> override
        {
            const auto Operation = Activity_->BeginOperation();
            if (!Operation)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Canceled});
            }
            if (!WriteShutdown_)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
            }
            co_return Prism::Quic::StreamProvider::ShutdownResult{};
        }

        [[nodiscard]] auto StreamId() const noexcept -> std::int64_t override
        {
            return StreamId_;
        }

        [[nodiscard]] auto IsClosed() const noexcept -> bool override
        {
            return Closed_;
        }

        std::int64_t StreamId_{1};
        bool Closed_{false};
        bool WriteShutdown_{false};
        std::vector<std::vector<std::byte>> Writes_;

    private:
        Net::any_io_executor Executor_;
        std::vector<std::vector<std::byte>> Chunks_;
        std::shared_ptr<Prism::Testing::Quic::StreamAct> Activity_;
    };

    /** @brief 提供预设终态的数据报测试提供者。 */
    class ScriptedDatagramProvider final : public Prism::Quic::DatagramProvider
    {
    public:
        explicit ScriptedDatagramProvider(Net::any_io_executor Executor, std::error_code Terminal = {})
            : Executor_(std::move(Executor)), Terminal_(Terminal)
        {
        }

        [[nodiscard]] auto Executor() const -> Net::any_io_executor override
        {
            return Executor_;
        }

        [[nodiscard]] auto Receive(std::span<std::byte> Buffer, std::error_code& Error)
            -> Net::awaitable<std::size_t> override
        {
            Error.clear();
            if (Closed_ || Chunks_.empty())
            {
                Error = Terminal_;
                co_return 0;
            }
            const auto Count = (std::min)(Buffer.size(), Chunks_.front().size());
            std::copy_n(Chunks_.front().begin(), Count, Buffer.begin());
            Chunks_.front().erase(Chunks_.front().begin(),
                Chunks_.front().begin() + static_cast<std::ptrdiff_t>(Count));
            if (Chunks_.front().empty())
            {
                Chunks_.erase(Chunks_.begin());
            }
            co_return Count;
        }

        [[nodiscard]] auto Send(std::span<const std::byte> Buffer, std::error_code& Error)
            -> Net::awaitable<std::size_t> override
        {
            Error = SendFailure_;
            if (Error)
                co_return 0;
            Sends_.emplace_back(Buffer.begin(), Buffer.end());
            co_return Buffer.size();
        }

        auto Close() -> void override
        {
            Closed_ = true;
        }

        auto Cancel() -> void override
        {
            Canceled_ = true;
        }

        [[nodiscard]] auto IsClosed() const noexcept -> bool override
        {
            return Closed_;
        }

        Net::any_io_executor Executor_;
        std::error_code Terminal_;
        std::error_code SendFailure_;
        std::vector<std::vector<std::byte>> Chunks_;
        std::vector<std::vector<std::byte>> Sends_;
        bool Closed_{false};
        bool Canceled_{false};
    };

    /** @brief 保存认证测试的账户、会话和绑定。 */
    struct AuthFixture final
    {
        std::shared_ptr<Prism::Testing::ProvAcct> Directory;
        std::shared_ptr<Prism::Hysteria2::Http3Auth> Session;
        std::shared_ptr<const Prism::Account::AcctBind> Record;
    };

    auto MakeAuthFixture(Net::any_io_executor Executor) -> AuthFixture
    {
        auto Directory = Prism::Testing::ProviderAccount(Prism::Account::Credential::Token("secret"),
            Prism::AccountId{42}, {.MaxConnections = 1, .MaxStreams = 1});
        auto Record = Directory->Store->FindById(Prism::AccountId{42});
        EXPECT_TRUE(Record);
        auto Authenticator = Directory->Authenticator;
        return {Directory,
            std::make_shared<Prism::Hysteria2::Http3Auth>(
                Prism::Hysteria2::Http3AuthSessionOptions{Executor, Authenticator}),
            Record};
    }

    auto MakeAuthRequest(std::string_view Secret = "secret", const bool Fin = true)
        -> Prism::Http3::RequestEvent
    {
        auto Owner = std::make_shared<Prism::Memory::SessionResource<>>();
        Prism::Http3::HeaderBlock Headers(Owner);
        Headers.Fields.push_back({":method", "POST"});
        Headers.Fields.push_back({":scheme", "https"});
        Headers.Fields.push_back({":authority", "hysteria"});
        Headers.Fields.push_back({":path", "/auth"});
        Headers.Fields.push_back({"hysteria-auth", std::string(Secret)});
        Headers.Fields.push_back({"hysteria-cc-rx", "0"});
        return Prism::Http3::RequestEvent{0, Prism::Http3::RequestHead{std::move(Headers), Fin}};
    }

    /**
     * @brief 将测试用的 QUIC 变长整数追加到输出。
     * @param Output 接收编码字节的缓冲区。
     * @param Value 待编码的值，须不超过 16383。
     */
    auto AppendVarint(std::vector<std::byte>& Output, const std::uint64_t Value) -> void
    {
        if (Value <= 63)
        {
            Output.push_back(static_cast<std::byte>(Value));
            return;
        }
        Output.push_back(static_cast<std::byte>((Value >> 8U) | 0x40U));
        Output.push_back(static_cast<std::byte>(Value));
    }

    auto MakeRawRequest(std::span<const std::byte> Trailing) -> std::vector<std::byte>
    {
        constexpr std::string_view Target{"example.com:443"};
        std::vector<std::byte> Wire;
        AppendVarint(Wire, 0x401);
        AppendVarint(Wire, Target.size());
        for (const auto Character : Target)
        {
            Wire.push_back(static_cast<std::byte>(static_cast<unsigned char>(Character)));
        }
        AppendVarint(Wire, 0);
        Wire.insert(Wire.end(), Trailing.begin(), Trailing.end());
        return Wire;
    }

    template <typename Operation>
    auto RunIo(Net::io_context& Io, Operation OperationValue) -> void
    {
        std::exception_ptr Failure;
        Io.restart();
        Net::co_spawn(Io, std::move(OperationValue),
            [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
        Io.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    /**
     * @brief 等待 admission 排空并断言结果成功。
     * @param Admission 借用的 owner 指针，须在协程完成前保持有效。
     * @return 排空结果检查结束后完成。
     */
    auto DrainAdmission(const std::shared_ptr<Prism::Hysteria2::ConnAdmit>& Admission)
        -> Net::awaitable<void>
    {
        const auto Result = co_await Admission->Drain();
        EXPECT_TRUE(Result.has_value());
        co_return;
    }

    auto AuthenticateDatagramAdmission(std::shared_ptr<Prism::Hysteria2::ConnAdmit> Admission)
        -> Net::awaitable<void>
    {
        const auto Action = co_await Admission->HandleEvent(MakeAuthRequest());
        EXPECT_TRUE(Action.Response.has_value());
    }

    /** @brief 记录数据报准入终态与排空结果。 */
    struct DatagramTerminalOutcome final
    {
        std::optional<Prism::Fault::Failure> DrainFailure;
        std::optional<Prism::Fault::Failure> ReportFailure;
        std::size_t CompletedReports{0};
        std::size_t CloseCalls{0};
        bool ProviderClosed{false};
    };

    auto RunAdmissionDatagramTerminal(const std::error_code Terminal, const std::error_code SendFailure = {})
        -> DatagramTerminalOutcome
    {
        Net::io_context Io;
        auto Fixture = MakeAuthFixture(Io.get_executor());
        DatagramTerminalOutcome Outcome;
        Prism::Hysteria2::AdmissionServices Services;
        auto Probe = std::make_shared<Prism::Testing::Hysteria2::AssociationProbe>();
        Services.Associations = std::make_shared<Prism::Testing::Hysteria2::AssociationFactory>(Probe);
        Services.ReportDatagram = [&Outcome](Prism::Hysteria2::DatagramSessionReport Report)
        {
            if (Report.Kind == Prism::Foundation::TrafficEventKind::Completed)
            {
                ++Outcome.CompletedReports;
                if (Report.Failure.Failed()) Outcome.ReportFailure = Report.Failure;
            }
        };
        auto Options = Prism::Hysteria2::AdmissionOptions{Io.get_executor(), Fixture.Session, 4U, 1U, {}};
        Options.CloseOwner = [&Outcome]() -> std::expected<void, Prism::Fault::Failure>
        {
            ++Outcome.CloseCalls;
            return {};
        };
        auto Created = Prism::Hysteria2::ConnAdmit::Create(std::move(Options), std::move(Services));
        EXPECT_TRUE(Created.has_value());
        if (!Created) return Outcome;
        auto Admission = std::move(*Created);
        RunIo(Io, AuthenticateDatagramAdmission(Admission));
        auto Provider = std::make_shared<ScriptedDatagramProvider>(Io.get_executor(), Terminal);
        if (SendFailure)
        {
            const std::array<std::uint8_t, 1> Payload{1U};
            std::vector<std::uint8_t> Wire;
            const Prism::Hysteria2::Detail::ReferenceUdpBuildInput Input{
                .SessionId = 7U, .PacketId = 9U, .FragmentId = 0U, .FragmentCount = 1U,
                .Address = "127.0.0.1:443", .Payload = Payload};
            EXPECT_TRUE(Prism::Hysteria2::Detail::BuildReferenceUdpFragment(Input, Wire));
            Provider->Chunks_.emplace_back();
            for (const auto Value : Wire)
                Provider->Chunks_.back().push_back(static_cast<std::byte>(Value));
            Provider->SendFailure_ = SendFailure;
        }
        EXPECT_TRUE(Admission->OnDatagram(Provider).has_value());
        Io.restart();
        Io.run();
        std::exception_ptr Error;
        Io.restart();
        Net::co_spawn(Io, Admission->Drain(),
            [&Outcome, &Error](std::exception_ptr Exception, std::expected<void, Prism::Fault::Failure> Result)
            {
                Error = std::move(Exception);
                if (!Error && !Result) Outcome.DrainFailure = Result.error();
            });
        Io.run();
        EXPECT_FALSE(Error);
        Outcome.ProviderClosed = Provider->IsClosed();
        return Outcome;
    }

    TEST(Hysteria2Admission, DatagramPeerCloseDrainsWithoutPoisoningAdmission)
    {
        const auto Terminal = static_cast<std::error_code>(Prism::make_error_code(Prism::Error::BrokenPipe));
        const auto Outcome = RunAdmissionDatagramTerminal(Terminal);
        EXPECT_FALSE(Outcome.DrainFailure);
        ASSERT_TRUE(Outcome.ReportFailure);
        EXPECT_EQ(Outcome.ReportFailure->Native, Terminal);
        EXPECT_EQ(Outcome.CompletedReports, 1U);
        EXPECT_EQ(Outcome.CloseCalls, 1U);
        EXPECT_TRUE(Outcome.ProviderClosed);
    }

    TEST(Hysteria2Admission, DatagramUnexpectedFailureStillPropagates)
    {
        const auto Terminal = std::make_error_code(std::errc::connection_reset);
        const auto Outcome = RunAdmissionDatagramTerminal(Terminal);
        ASSERT_TRUE(Outcome.DrainFailure);
        EXPECT_EQ(Outcome.DrainFailure->Native, Terminal);
        ASSERT_TRUE(Outcome.ReportFailure);
        EXPECT_EQ(Outcome.ReportFailure->Native, Terminal);
        EXPECT_TRUE(Outcome.ProviderClosed);
    }

    TEST(Hysteria2Admission, DatagramPeerCloseDoesNotMaskSubsequentReplyFailure)
    {
        const auto Terminal = static_cast<std::error_code>(Prism::make_error_code(Prism::Error::BrokenPipe));
        const auto ReplyFailure = std::make_error_code(std::errc::permission_denied);
        const auto Outcome = RunAdmissionDatagramTerminal(Terminal, ReplyFailure);
        ASSERT_TRUE(Outcome.DrainFailure);
        EXPECT_EQ(Outcome.DrainFailure->Native, ReplyFailure);
        ASSERT_TRUE(Outcome.ReportFailure);
        EXPECT_EQ(Outcome.ReportFailure->Native, Terminal);
        EXPECT_EQ(Outcome.CompletedReports, 1U);
        EXPECT_TRUE(Outcome.ProviderClosed);
    }

    /** @brief 保存原始流准入测试的入口和提供者。 */
    struct RawAdmissionRequest final
    {
        std::shared_ptr<Prism::Hysteria2::ConnAdmit> Admission;
        std::shared_ptr<ScriptedStreamProvider> Provider;
    };

    /**
     * @brief 驱动认证和原始流事件，并核对接入模式。
     * @param Request 按值持有的 admission 和流提供者。
     * @return 事件检查结束或认证无响应时提前完成。
     */
    auto RunRawAdmission(RawAdmissionRequest Request) -> Net::awaitable<void>
    {
        auto AuthAction = co_await Request.Admission->HandleEvent(MakeAuthRequest());
        const auto HasResponse = AuthAction.Response.has_value();
        EXPECT_TRUE(HasResponse);
        if (!HasResponse)
        {
            co_return;
        }
        auto RawAction = co_await Request.Admission->HandleEvent(
            Prism::Http3::RawStreamEvent{1, Prism::Http3::StreamDirection::Inbound, Request.Provider});
        EXPECT_EQ(RawAction.Mode, Prism::Http3::StreamMode::Opaque);
    }

    /** @brief 驱动仅 header 认证并发送后续空 FIN。 */
    auto RunHeadersOnly(std::shared_ptr<Prism::Hysteria2::ConnAdmit> Admission)
        -> Net::awaitable<void>
    {
        auto AuthAction = co_await Admission->HandleEvent(MakeAuthRequest("secret", false));
        EXPECT_TRUE(AuthAction.Response.has_value());
        if (!AuthAction.Response)
        {
            co_return;
        }
        EXPECT_FALSE(AuthAction.Response->Fin);
        EXPECT_TRUE(Admission->Authenticated());
        auto EmptyFin = co_await Admission->HandleEvent(Prism::Http3::DataEvent{0, {}, true});
        EXPECT_FALSE(EmptyFin.Response.has_value());
        EXPECT_FALSE(Admission->LastError().has_value());
    }

    /** @brief 驱动错误凭据并验证 unauthorized response。 */
    auto RunBadCredential(std::shared_ptr<Prism::Hysteria2::ConnAdmit> Admission)
        -> Net::awaitable<void>
    {
        auto Action = co_await Admission->HandleEvent(MakeAuthRequest("wrong", false));
        EXPECT_TRUE(Action.Response.has_value());
        if (Action.Response)
        {
            EXPECT_EQ(Action.Response->Status, 401);
            EXPECT_TRUE(Action.Response->Fin);
        }
        EXPECT_FALSE(Admission->Authenticated());
        EXPECT_EQ(Admission->LastError(),
            std::optional<Prism::Hysteria2::AdmissionError>{
                Prism::Hysteria2::AdmissionError::AuthenticationRequired});
    }

    TEST(Hysteria2Admission, AuthLeaseAndStreamQuotaReleaseOnClose)
    {
        Net::io_context Io;
        auto Fixture = MakeAuthFixture(Io.get_executor());
        ASSERT_TRUE(Fixture.Session->HandleRequest(MakeAuthRequest()).has_value());

        auto First = Fixture.Session->AcquireStream();
        ASSERT_TRUE(First.has_value());
        auto Rejected = Fixture.Session->AcquireStream();
        ASSERT_FALSE(Rejected.has_value());
        EXPECT_EQ(Rejected.error(), Prism::Hysteria2::AuthError::StreamQuota);
        First->Release();
        auto Reopened = Fixture.Session->AcquireStream();
        ASSERT_TRUE(Reopened.has_value());
        Reopened->Release();
        EXPECT_EQ(Fixture.Record->Runtime()->ActiveConnections(), 1U);
        Fixture.Session->Close();
        EXPECT_EQ(Fixture.Record->Runtime()->ActiveConnections(), 0U);
    }

    TEST(Hysteria2Admission, RetainsFirstRejectedOwnerCloseReceiptUntilRetryAccepted)
    {
        Net::io_context Io;
        auto Fixture = MakeAuthFixture(Io.get_executor());
        const Prism::Fault::Failure OriginalFailure{Prism::Fault::Code::Blocked,
            std::make_error_code(std::errc::operation_not_permitted)};
        const Prism::Fault::Failure LaterFailure{Prism::Fault::Code::IoError,
            std::make_error_code(std::errc::io_error)};
        std::size_t CloseCalls = 0;
        auto Options = Prism::Hysteria2::AdmissionOptions{Io.get_executor(), Fixture.Session, 4U, 1U, {}};
        Options.CloseOwner = [&CloseCalls, OriginalFailure,
                                 LaterFailure]() -> std::expected<void, Prism::Fault::Failure>
        {
            ++CloseCalls;
            if (CloseCalls == 1U)
                return std::unexpected(OriginalFailure);
            if (CloseCalls == 2U)
                return std::unexpected(LaterFailure);
            return {};
        };
        auto Created = Prism::Hysteria2::ConnAdmit::Create(std::move(Options),
            Prism::Hysteria2::AdmissionServices{});
        ASSERT_TRUE(Created);
        auto Admission = std::move(*Created);
        Admission->Close();
        Io.run();
        ASSERT_EQ(CloseCalls, 1U);

        std::optional<Prism::Fault::Failure> DrainFailure;
        std::exception_ptr DrainException;
        Io.restart();
        Net::co_spawn(Io, Admission->Drain(),
            [&DrainFailure, &DrainException](std::exception_ptr Error,
                std::expected<void, Prism::Fault::Failure> Result)
            {
                DrainException = std::move(Error);
                if (!DrainException && !Result)
                    DrainFailure = Result.error();
            });
        Io.run();
        ASSERT_FALSE(DrainException);
        ASSERT_TRUE(DrainFailure);
        EXPECT_EQ(DrainFailure->Code, OriginalFailure.Code);
        EXPECT_EQ(DrainFailure->Native, OriginalFailure.Native);
        EXPECT_EQ(CloseCalls, 2U);

        Io.restart();
        bool RetrySucceeded = false;
        Net::co_spawn(Io, Admission->Drain(),
            [&RetrySucceeded](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
            { RetrySucceeded = !Error && static_cast<bool>(Result); });
        Io.run();
        EXPECT_TRUE(RetrySucceeded);
        EXPECT_EQ(CloseCalls, 3U);
    }

    TEST(Hysteria2Admission, RetriesWouldBlockOwnerCloseWithoutPersistentFailure)
    {
        Net::io_context Io;
        auto Fixture = MakeAuthFixture(Io.get_executor());
        std::size_t CloseCalls = 0U;
        auto Options = Prism::Hysteria2::AdmissionOptions{Io.get_executor(), Fixture.Session, 4U, 1U, {}};
        Options.CloseOwner = [&CloseCalls]() -> std::expected<void, Prism::Fault::Failure>
        {
            ++CloseCalls;
            if (CloseCalls == 1U)
            {
                return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::WouldBlock});
            }
            return {};
        };
        auto Created = Prism::Hysteria2::ConnAdmit::Create(std::move(Options),
            Prism::Hysteria2::AdmissionServices{});
        ASSERT_TRUE(Created);
        auto Admission = std::move(*Created);

        Admission->Close();
        Io.run();
        ASSERT_EQ(CloseCalls, 1U);

        std::optional<std::expected<void, Prism::Fault::Failure>> DrainResult;
        std::exception_ptr DrainException;
        Io.restart();
        Net::co_spawn(Io, Admission->Drain(),
            [&DrainResult, &DrainException](std::exception_ptr Error,
                std::expected<void, Prism::Fault::Failure> Result)
            {
                DrainException = std::move(Error);
                DrainResult.emplace(std::move(Result));
            });
        Io.run();

        ASSERT_FALSE(DrainException);
        ASSERT_TRUE(DrainResult.has_value());
        EXPECT_TRUE(*DrainResult);
        EXPECT_EQ(CloseCalls, 2U);
    }

    TEST(Hysteria2Admission, AuthRawAdmissionClosesChildrenBeforeOwner)
    {
        Net::io_context Io;
        auto Fixture = MakeAuthFixture(Io.get_executor());
        auto CloseCalls = std::make_shared<std::size_t>(0);
        auto StreamReports = std::make_shared<std::size_t>(0);
        Prism::Hysteria2::AdmissionServices Services;
        Services.ReportStream = [StreamReports](Prism::Hysteria2::StreamReport) { ++*StreamReports; };
        auto Admission = Prism::Hysteria2::ConnAdmit::Create(
            Prism::Hysteria2::AdmissionOptions{Io.get_executor(), Fixture.Session, 4, 1,
                [CloseCalls]
                {
                    ++*CloseCalls;
                    return std::expected<void, Prism::Fault::Failure>{};
                }},
            std::move(Services));
        ASSERT_TRUE(Admission);
        auto Owner = std::move(*Admission);

        auto Provider = std::make_shared<ScriptedStreamProvider>(Io.get_executor(), std::vector<std::byte>{});
        RunIo(Io, RunRawAdmission(RawAdmissionRequest{Owner, Provider}));
        EXPECT_EQ(*StreamReports, 1U);
        Owner->Close();
        RunIo(Io, DrainAdmission(Owner));
        EXPECT_EQ(*CloseCalls, 1U);
        EXPECT_EQ(Fixture.Record->Runtime()->ActiveConnections(), 0U);
    }

    TEST(Hysteria2Admission, HeadersOnlyAuthCompletesOnFollowingEmptyFin)
    {
        Net::io_context Io;
        auto Fixture = MakeAuthFixture(Io.get_executor());
        auto Admission = Prism::Hysteria2::ConnAdmit::Create(
            Prism::Hysteria2::AdmissionOptions{Io.get_executor(), Fixture.Session, 4, 1, {}},
            Prism::Hysteria2::AdmissionServices{});
        ASSERT_TRUE(Admission);
        auto Owner = std::move(*Admission);

        RunIo(Io, RunHeadersOnly(Owner));
        Owner->Close();
        RunIo(Io, DrainAdmission(Owner));
    }

    TEST(Hysteria2Admission, BadCredentialReturnsUnauthorizedResponse)
    {
        Net::io_context Io;
        auto Fixture = MakeAuthFixture(Io.get_executor());
        auto Admission = Prism::Hysteria2::ConnAdmit::Create(
            Prism::Hysteria2::AdmissionOptions{Io.get_executor(), Fixture.Session, 4, 1, {}},
            Prism::Hysteria2::AdmissionServices{});
        ASSERT_TRUE(Admission);
        auto Owner = std::move(*Admission);

        RunIo(Io, RunBadCredential(Owner));
        Owner->Close();
        RunIo(Io, DrainAdmission(Owner));
    }

    TEST(Hysteria2Admission, StreamSessionParsesTrailingPayloadAndReportsOnce)
    {
        Net::io_context Io;
        auto Fixture = MakeAuthFixture(Io.get_executor());
        ASSERT_TRUE(Fixture.Session->HandleRequest(MakeAuthRequest()).has_value());
        auto Lease = Fixture.Session->AcquireStream();
        ASSERT_TRUE(Lease.has_value());

        const std::array<std::byte, 4> Tail{std::byte{0x01}, std::byte{0x02}, std::byte{0x03},
            std::byte{0x04}};
        auto Provider = std::make_shared<ScriptedStreamProvider>(Io.get_executor(), MakeRawRequest(Tail));
        auto MemoryPair = Prism::MakeMemoryPair(Io.get_executor());
        auto OutboundB = std::move(MemoryPair.second);
        auto Outbound = std::make_shared<Prism::MemStream>(std::move(OutboundB));
        auto Reports = std::make_shared<std::size_t>(0);
        auto PayloadSize = std::make_shared<std::size_t>(0);
        std::size_t CompletionCalls = 0;
        auto CompletionStatus = Prism::Fault::Code::Success;
        auto Relay = [PayloadSize](Prism::Hysteria2::StreamRelayRequest Request)
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
        {
            *PayloadSize = Request.InitialPayload.size();
            EXPECT_TRUE(Request.Lease);
            co_return std::expected<void, Prism::Fault::Failure>{};
        };
        Prism::Hysteria2::AdmissionServices Services;
        Services.Dial = [Outbound](Prism::Hysteria2::DialRequest)
            -> Net::awaitable<std::expected<Prism::SharedIoCarrier, Prism::Fault::Failure>>
        { co_return Prism::SharedIoCarrier{Outbound}; };
        Services.RelayStream = std::move(Relay);
        Services.ReportStream = [Reports](Prism::Hysteria2::StreamReport) { ++*Reports; };
        auto Child = Prism::Hysteria2::StreamSess::Create(
            {Io.get_executor(), 1, Provider, Fixture.Session->AccountId(),
                std::string(Fixture.Session->Identity()), std::move(*Lease), std::move(Services),
                [&CompletionCalls, &CompletionStatus](std::uint64_t, Prism::Fault::Code Status)
                {
                    ++CompletionCalls;
                    CompletionStatus = Status;
                }});
        ASSERT_TRUE(Child);
        Child->Start();
        RunIo(Io, []() -> Net::awaitable<void> { co_return; });
        Child->Close();
        EXPECT_EQ(*PayloadSize, Tail.size());
        EXPECT_EQ(*Reports, 1U);
        EXPECT_TRUE(Provider->Closed_);
        EXPECT_EQ(CompletionCalls, 1U);
        EXPECT_EQ(CompletionStatus, Prism::Fault::Code::Success);
        EXPECT_EQ(Fixture.Record->Runtime()->ActiveStreams(), 0U);
        RunIo(Io,
            [Outbound]() -> Net::awaitable<void>
            {
                const auto DrainResult = co_await Outbound->Activity()->Drain();
                EXPECT_TRUE(DrainResult.has_value());
                co_return;
            });
        Fixture.Session->Close();
        EXPECT_EQ(Fixture.Record->Runtime()->ActiveConnections(), 0U);
    }

    TEST(Hysteria2Admission, DatagramReportsValidMalformedDropAndBytesOnce)
    {
        Net::io_context Io;
        auto Fixture = MakeAuthFixture(Io.get_executor());
        ASSERT_TRUE(Fixture.Session->HandleRequest(MakeAuthRequest()).has_value());
        auto Lease = Fixture.Session->AcquireStream();
        ASSERT_TRUE(Lease.has_value());

        const std::string EndpointText = "example.com:443";
        std::vector<std::byte> Valid{std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0},
            std::byte{0}, std::byte{0}, std::byte{1}};
        Valid.push_back(static_cast<std::byte>(EndpointText.size()));
        for (const auto Character : EndpointText)
        {
            Valid.push_back(static_cast<std::byte>(static_cast<unsigned char>(Character)));
        }
        auto Provider = std::make_shared<ScriptedDatagramProvider>(Io.get_executor());
        Provider->Chunks_.push_back({std::byte{0xFF}});
        Provider->Chunks_.push_back(Valid);
        auto Reports = std::make_shared<std::vector<Prism::Hysteria2::DatagramSessionReport>>();
        std::uint64_t ByteUploaded = 0;
        std::uint64_t ByteDownloaded = 0;
        bool Completed = false;
        std::exception_ptr CompletionError;
        Prism::Hysteria2::AdmissionServices Services;
        auto AssociationProbe = std::make_shared<Prism::Testing::Hysteria2::AssociationProbe>();
        AssociationProbe->Reply = [](std::span<const std::uint8_t>)
        { return std::vector<std::uint8_t>{0xAA}; };
        Services.Associations =
            std::make_shared<Prism::Testing::Hysteria2::AssociationFactory>(AssociationProbe);
        using DatagramReport = Prism::Hysteria2::DatagramSessionReport;
        Services.ReportDatagram = [Reports, &ByteUploaded, &ByteDownloaded](DatagramReport Report)
        {
            if (Report.Kind == Prism::Foundation::TrafficEventKind::Bytes)
            {
                ByteUploaded += Report.UploadedBytes;
                ByteDownloaded += Report.DownloadedBytes;
                return;
            }
            Reports->push_back(Report);
        };
        auto Child = Prism::Hysteria2::DgramSess::Create(
            {Io.get_executor(), Provider, std::move(*Lease), Fixture.Session->AccountId(),
                std::move(Services), [&Completed, &CompletionError](std::exception_ptr Error)
                {
                    Completed = true;
                    CompletionError = std::move(Error);
                }});
        ASSERT_TRUE(Child);
        Child->Start();
        RunIo(Io, []() -> Net::awaitable<void> { co_return; });
        EXPECT_TRUE(Child->Close());
        RunIo(Io, []() -> Net::awaitable<void> { co_return; });
        EXPECT_TRUE(Completed);
        EXPECT_FALSE(CompletionError);
        ASSERT_EQ(Reports->size(), 1U);
        EXPECT_EQ((*Reports)[0].Kind, Prism::Foundation::TrafficEventKind::Completed);
        EXPECT_EQ((*Reports)[0].ValidDatagrams, 1U);
        EXPECT_EQ((*Reports)[0].MalformedDatagrams, 1U);
        EXPECT_EQ((*Reports)[0].UploadedBytes, 0U);
        EXPECT_EQ((*Reports)[0].DownloadedBytes, 1U);
        EXPECT_EQ(ByteUploaded, 0U);
        EXPECT_EQ(ByteDownloaded, 1U);
        ASSERT_EQ(Provider->Sends_.size(), 1U);
        ASSERT_GE(Provider->Sends_[0].size(), 8U);
        EXPECT_EQ(Provider->Sends_[0][6], std::byte{0});
        EXPECT_EQ(Provider->Sends_[0][7], std::byte{1});
        Fixture.Session->Close();
        EXPECT_EQ(Fixture.Record->Runtime()->ActiveConnections(), 0U);
    }

} // namespace
