/**
 * @file EndTest.cpp
 * @brief Hysteria2 数据报终态、并发交换与子会话退休测试。
 */

#include <Prism/Account/Account.hpp>
#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Infra/Error.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Infra/Memory/Pointer.hpp>
#include <Prism/Protocols/Http/V3/Auth.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Packet/Fragments.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Packet/Packet.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Packet/Session.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Session/Admission.hpp>
#include <Prism/Protocols/Transport/Quic/PacketLink.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <TestSupport/Prism/Ingress/ProvAcct.hpp>
#include <utility>
#include <vector>

#include "../Fragment/SendProbe.hpp"
#include "../Session/UdpWire.hpp"
#include "AssocKit.hpp"

namespace
{
    namespace Net = boost::asio;
    using DatagramReadPlan = Prism::Testing::Hysteria2::DatagramReadPlan;
    using ScriptedDatagramProvider = Prism::Testing::Hysteria2::PlannedDatagramProvider;

    /** @brief 保存测试使用的账户目录和认证会话。 */
    struct AuthFixture final
    {
        std::shared_ptr<Prism::Testing::ProvAcct> Directory;
        std::shared_ptr<Hysteria::Http3Auth> Session;
    };

    auto MakeAuthFixture(Net::any_io_executor Executor)
        -> AuthFixture
    {
        auto Directory = Prism::Testing::ProviderAccount(Prism::Account::Credential::Token("secret"),
            Prism::AccountId{42}, {.MaxConnections = 1, .MaxStreams = 1});
        auto Authenticator = Directory->Authenticator;
        return {Directory,
            std::make_shared<Hysteria::Http3Auth>(
                Hysteria::Http3AuthSessionOptions{std::move(Executor), Authenticator})};
    }

    auto MakeAuthRequest()
        -> Prism::Http3::RequestEvent
    {
        auto Owner = std::make_shared<Prism::Memory::SessionResource<>>();
        Prism::Http3::HeaderBlock Headers(Owner);
        Headers.Fields.push_back({":method", "POST"});
        Headers.Fields.push_back({":scheme", "https"});
        Headers.Fields.push_back({":authority", "hysteria"});
        Headers.Fields.push_back({":path", "/auth"});
        Headers.Fields.push_back({"hysteria-auth", "secret"});
        Headers.Fields.push_back({"hysteria-cc-rx", "0"});
        return {0, Prism::Http3::RequestHead{std::move(Headers), true}};
    }

    /** @brief 记录数据报会话准入、完成和资源状态。 */
    struct DatagramSessionOutcome final
    {
        bool Authenticated{false};
        bool LeaseAcquired{false};
        bool ChildCreated{false};
        bool CompletionCalled{false};
        std::exception_ptr CompletionError;
        std::size_t ResolveCalls{0U};
        std::size_t ExchangeCalls{0U};
        std::size_t CompletedReports{0U};
        std::uint64_t ValidDatagrams{0U};
        std::uint64_t MalformedDatagrams{0U};
        std::uint64_t UploadedBytes{0U};
        std::uint64_t DownloadedBytes{0U};
        std::uint64_t DroppedDatagrams{0U};
        std::size_t ReceiveCalls{0U};
        std::size_t DataReceiveCalls{0U};
        std::size_t ClosedReceiveCalls{0U};
        std::size_t SendCalls{0U};
        std::size_t CloseCalls{0U};
        std::size_t CancelCalls{0U};
        bool ProviderClosed{false};
        bool ProviderInitiallyClosed{false};
        bool RetryDrain{false};
        bool RetiredAndCredit{false};
        std::size_t AssociationOpened{0U}, AssociationClosed{0U}, AssociationDrained{0U};
        std::size_t AssociationActive{0U}, DrainAttempts{0U};
    };

    enum class DatagramShape : std::uint8_t
    {
        Complete,
        Partial,
        Malformed,
        RetryDrain,
    };

    /**
     * @brief 为数据报会话收集 association 和报告结果。
     * @details 回调借用本对象和结果存储。
     */
    class DatagramSessionServicesProbe final
    {
    public:
        explicit DatagramSessionServicesProbe(DatagramSessionOutcome& Outcome) : Outcome_(Outcome)
        {
        }

        auto Factory()
            -> std::shared_ptr<Prism::Contract::DatagramAssociationFactory>
        {
            auto Probe = std::make_shared<Prism::Testing::Hysteria2::AssociationProbe>();
            Probe_ = Probe;
            Probe->DrainFailures = 0U;
            if (Outcome_.RetryDrain)
            {
                Probe->DrainFailures = 1U;
            }
            Probe->OnResolve = [this] { ++Outcome_.ResolveCalls; };
            Probe->OnSend = [this] { ++Outcome_.ExchangeCalls; };
            Probe->Reply = [](std::span<const std::uint8_t>) { return std::vector<std::uint8_t>{0xA5U}; };
            return std::make_shared<Prism::Testing::Hysteria2::AssociationFactory>(std::move(Probe));
        }

        /**
         * @brief 取得最近创建的探针指针。
         * @return 借用的指针引用，本对象销毁时失效。
         */
        auto Snapshot() const
            -> const std::shared_ptr<Prism::Testing::Hysteria2::AssociationProbe>&
        {
            return Probe_;
        }

        auto Report(Hysteria::DatagramSessionReport ReportValue)
            -> void
        {
            if (ReportValue.Kind != Prism::Foundation::TrafficEventKind::Completed)
            {
                return;
            }
            ++Outcome_.CompletedReports;
            Outcome_.ValidDatagrams = ReportValue.ValidDatagrams;
            Outcome_.MalformedDatagrams = ReportValue.MalformedDatagrams;
            Outcome_.UploadedBytes = ReportValue.UploadedBytes;
            Outcome_.DownloadedBytes = ReportValue.DownloadedBytes;
            Outcome_.DroppedDatagrams = ReportValue.DroppedDatagrams;
        }

    private:
        DatagramSessionOutcome& Outcome_;
        std::shared_ptr<Prism::Testing::Hysteria2::AssociationProbe> Probe_;
    };

    auto RunDatagramSession(const Prism::Fault::Failure Terminal, const DatagramShape Shape,
        const bool InitiallyClosed = false)
        -> DatagramSessionOutcome
    {
        Net::io_context Io;
        auto Fixture = MakeAuthFixture(Io.get_executor());
        DatagramSessionOutcome Outcome;
        Outcome.RetryDrain = Shape == DatagramShape::RetryDrain;
        const auto Authenticated = Fixture.Session->HandleRequest(MakeAuthRequest());
        Outcome.Authenticated = Authenticated.has_value();
        if (!Authenticated)
        {
            return Outcome;
        }
        auto Lease = Fixture.Session->AcquireStream();
        Outcome.LeaseAcquired = Lease.has_value();
        if (!Lease)
        {
            return Outcome;
        }

        const std::array<std::uint8_t, 3> Payload{0x61U, 0x62U, 0x63U};
        auto Datagram = MakeStandardDatagram(Payload, Shape == DatagramShape::Malformed);
        if (Shape == DatagramShape::Partial && Datagram.size() > 7U)
        {
            Datagram.resize(7U);
        }
        auto Provider = std::make_shared<ScriptedDatagramProvider>(Io.get_executor(),
            DatagramReadPlan{std::move(Datagram), Prism::Fault::ToNative(Terminal), InitiallyClosed});
        Outcome.ProviderInitiallyClosed = Provider->IsClosed();
        auto ServiceProbe = std::make_shared<DatagramSessionServicesProbe>(Outcome);
        Hysteria::AdmissionServices Services;
        Services.Associations = ServiceProbe->Factory();
        Services.ReportDatagram = [ServiceProbe](Hysteria::DatagramSessionReport Report)
        { ServiceProbe->Report(std::move(Report)); };
        auto Child = Hysteria::DatagramSession::Create({Io.get_executor(), Provider, std::move(*Lease),
            Fixture.Session->AccountId(), std::move(Services), [&Outcome](std::exception_ptr Error)
            {
                Outcome.CompletionCalled = true;
                Outcome.CompletionError = std::move(Error);
            }});
        Outcome.ChildCreated = static_cast<bool>(Child);
        if (Child)
        {
            Child->Start();
            Io.run();
            Outcome.RetiredAndCredit = Child->IsRetired() && Fixture.Session->AcquireStream().has_value();
        }
        const auto& Association = ServiceProbe->Snapshot();
        Outcome.AssociationOpened = Association->Opened;
        Outcome.AssociationClosed = Association->Closed;
        Outcome.AssociationDrained = Association->Drained;
        Outcome.AssociationActive = Association->Active;
        Outcome.DrainAttempts = Association->DrainAttempts;
        Outcome.ReceiveCalls = Provider->ReceiveCalls_;
        Outcome.DataReceiveCalls = Provider->DataReceiveCalls_;
        Outcome.ClosedReceiveCalls = Provider->ClosedReceiveCalls_;
        Outcome.SendCalls = Provider->SendCalls_;
        Outcome.CloseCalls = Provider->CloseCalls_;
        Outcome.CancelCalls = Provider->CancelCalls_;
        Outcome.ProviderClosed = Provider->IsClosed();
        Fixture.Session->Close();
        return Outcome;
    }

    auto VerifyMalformedDatagramStickyNativeTerminal(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        const auto Native = std::make_error_code(std::errc::connection_reset);
        const std::array<std::uint8_t, 3> Payload{0x61U, 0x62U, 0x63U};
        auto Provider = std::make_shared<ScriptedDatagramProvider>(std::move(Executor),
            DatagramReadPlan{MakeStandardDatagram(Payload, true), Native});
        auto Adapter = std::make_shared<Prism::Quic::DgramLink>(Provider);
        auto Datagram = std::make_shared<Hysteria::Dgram<>>(Adapter);
        Hysteria::Address Source;
        Hysteria::DatagramPayload ReceivedPayload;
        std::uint32_t SessionId = 0;

        EXPECT_EQ(co_await Datagram->AsyncReceiveFrom(Source, ReceivedPayload, SessionId),
            Prism::Error::BadMessage);
        EXPECT_EQ(Provider->ReceiveCalls_, 1U);
        EXPECT_EQ(co_await Datagram->AsyncReceiveFrom(Source, ReceivedPayload, SessionId),
            Prism::Error::IoError);
        EXPECT_EQ(co_await Datagram->AsyncReceiveFrom(Source, ReceivedPayload, SessionId),
            Prism::Error::IoError);
        EXPECT_EQ(Provider->ReceiveCalls_, 1U);

        const auto DatagramActivity = Datagram->Activity();
        const auto CloseResult = Datagram->Close();
        EXPECT_TRUE(DatagramActivity);
        EXPECT_TRUE(CloseResult);
        if (DatagramActivity && CloseResult)
        {
            const auto Drained = co_await DatagramActivity->Drain();
            EXPECT_TRUE(Drained);
            EXPECT_TRUE(DatagramActivity->IsRetired());
        }

        const auto AdapterActivity = Adapter->Activity();
        const auto AdapterClose = Adapter->Close();
        EXPECT_TRUE(AdapterActivity);
        EXPECT_TRUE(AdapterClose);
        if (AdapterActivity && AdapterClose)
        {
            const auto Drained = co_await AdapterActivity->Drain();
            EXPECT_TRUE(Drained);
            EXPECT_TRUE(AdapterActivity->IsRetired());
        }
        EXPECT_TRUE(Provider->IsClosed());
        EXPECT_GE(Provider->CloseCalls_, 1U);
    }

    auto VerifyOversizedStandardDatagram(Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        const std::array<std::uint8_t, 1> Payload{0x61U};
        auto Wire = MakeStandardDatagram(Payload);
        Wire.resize(Hysteria::Detail::MaxDatagramFrameSize + 16U);
        auto Provider = std::make_shared<ScriptedDatagramProvider>(std::move(Executor),
            DatagramReadPlan{std::move(Wire), {}});
        auto Adapter = std::make_shared<Prism::Quic::DgramLink>(Provider);
        auto Datagram = std::make_shared<Hysteria::Dgram<>>(Adapter);
        Hysteria::Address Source;
        Hysteria::DatagramPayload Received;
        std::uint32_t SessionId = 0;

        EXPECT_EQ(co_await Datagram->AsyncReceiveFrom(Source, Received, SessionId), Prism::Error::BadLength);
        EXPECT_EQ(Provider->ReceiveCalls_, 1U);
        EXPECT_EQ(Provider->LastReceiveCapacity_, Hysteria::Detail::MaxDatagramFrameSize + 1U);
        EXPECT_TRUE(Datagram->Close());
        EXPECT_TRUE(co_await Datagram->Activity()->Drain());
        EXPECT_TRUE(Adapter->Close());
        EXPECT_TRUE(co_await Adapter->Activity()->Drain());
    }

} // namespace

TEST(Hysteria2DatagramTerminal, OversizedStandardDatagramIsRejectedAfterTruncation)
{
    Net::io_context Io;
    std::exception_ptr Exception;
    Net::co_spawn(Io, VerifyOversizedStandardDatagram(Io.get_executor()),
        [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
    Io.run();
    EXPECT_FALSE(Exception);
}

TEST(Hysteria2DatagramTerminal, MalformedWirePrecedesStickyNativeReset)
{
    Net::io_context Io;
    auto Coroutine = VerifyMalformedDatagramStickyNativeTerminal(Io.get_executor());
    std::exception_ptr Exception;
    Net::co_spawn(Io, std::move(Coroutine),
        [&Exception](std::exception_ptr Error) { Exception = std::move(Error); });
    Io.run();
    EXPECT_FALSE(Exception);
}

TEST(Hysteria2DatagramSessionTerminal, CompleteDatagramIsExchangedBeforeEof)
{
    const auto Outcome =
        RunDatagramSession(Prism::Fault::Failure{Prism::Fault::Code::Eof}, DatagramShape::Complete);
    ASSERT_TRUE(Outcome.Authenticated);
    ASSERT_TRUE(Outcome.LeaseAcquired);
    ASSERT_TRUE(Outcome.ChildCreated);
    EXPECT_TRUE(Outcome.CompletionCalled);
    EXPECT_FALSE(Outcome.CompletionError);
    EXPECT_EQ(Outcome.ResolveCalls, 1U);
    EXPECT_EQ(Outcome.ExchangeCalls, 1U);
    EXPECT_EQ(Outcome.ValidDatagrams, 1U);
    EXPECT_EQ(Outcome.MalformedDatagrams, 0U);
    EXPECT_EQ(Outcome.UploadedBytes, 3U);
    EXPECT_EQ(Outcome.DownloadedBytes, 1U);
    EXPECT_EQ(Outcome.CompletedReports, 1U);
    EXPECT_EQ(Outcome.ReceiveCalls, 1U);
    EXPECT_EQ(Outcome.SendCalls, 1U);
    EXPECT_TRUE(Outcome.ProviderClosed);
    EXPECT_GE(Outcome.CloseCalls, 1U);
    EXPECT_GE(Outcome.CancelCalls, 1U);
}

TEST(Hysteria2DatagramSessionTerminal, RetryableChildDrainContinuesWithoutRootFailure)
{
    const auto Outcome =
        RunDatagramSession(Prism::Fault::Failure{Prism::Fault::Code::Eof}, DatagramShape::RetryDrain);
    EXPECT_TRUE(Outcome.CompletionCalled);
    EXPECT_FALSE(Outcome.CompletionError);
    EXPECT_TRUE(Outcome.RetiredAndCredit);
    EXPECT_EQ(Outcome.AssociationOpened, 1U);
    EXPECT_EQ(Outcome.AssociationClosed, 1U);
    EXPECT_EQ(Outcome.AssociationDrained, 1U);
    EXPECT_EQ(Outcome.AssociationActive, 0U);
    EXPECT_GE(Outcome.DrainAttempts, 2U);
}

TEST(Hysteria2DatagramSessionTerminal, SlowAssociationDoesNotBlockAnotherReply)
{
    Net::io_context Io;
    auto Fixture = MakeAuthFixture(Io.get_executor());
    ASSERT_TRUE(Fixture.Session->HandleRequest(MakeAuthRequest()));
    auto Lease = Fixture.Session->AcquireStream();
    ASSERT_TRUE(Lease);

    const std::array<std::uint8_t, 1> FirstPayload{1U};
    const std::array<std::uint8_t, 1> SecondPayload{2U};
    auto Provider = std::make_shared<ScriptedDatagramProvider>(Io.get_executor(),
        DatagramReadPlan{.Datagram = MakeStandardDatagram(FirstPayload, false, 11U),
            .Terminal = Prism::Fault::ToNative(Prism::Fault::Failure{Prism::Fault::Code::Eof}),
            .SecondDatagram = MakeStandardDatagram(SecondPayload, false, 22U)});
    auto Probe = std::make_shared<Prism::Testing::Hysteria2Terminal::SendProbe>(Io.get_executor());
    Provider->OnSend_ = [Probe] { Probe->ReleaseFirst(); };
    Hysteria::AdmissionServices Services;
    auto AssociationProbe = std::make_shared<Prism::Testing::Hysteria2::AssociationProbe>();
    AssociationProbe->BeforeSend = [Probe](std::size_t Index, std::vector<std::uint8_t> Payload)
    { return Probe->Send(Index, std::move(Payload)); };
    Services.Associations = std::make_shared<Prism::Testing::Hysteria2::AssociationFactory>(AssociationProbe);

    Net::steady_timer Deadline(Io);
    bool Completed = false;
    bool TimedOut = false;
    std::exception_ptr CompletionError;
    auto Child = Hysteria::DatagramSession::Create({Io.get_executor(), Provider, std::move(*Lease),
        Fixture.Session->AccountId(), std::move(Services), [&](std::exception_ptr Error)
        {
            Completed = true;
            CompletionError = std::move(Error);
            Deadline.cancel();
        }});
    ASSERT_TRUE(Child);
    Deadline.expires_after(std::chrono::seconds(5));
    Deadline.async_wait(Net::bind_executor(Child->Executor(),
        [&](const boost::system::error_code& Error)
        {
            if (Error)
                return;
            TimedOut = true;
            (void)Child->Close();
            Probe->ReleaseFirst();
        }));
    Child->Start();
    Io.run();

    EXPECT_FALSE(TimedOut);
    EXPECT_TRUE(Completed);
    EXPECT_FALSE(CompletionError);
    EXPECT_TRUE(Probe->FirstStarted_);
    EXPECT_TRUE(Probe->SecondStarted_);
    EXPECT_EQ(AssociationProbe->Opened, 2U);
    EXPECT_EQ(AssociationProbe->Closed, 2U);
    EXPECT_EQ(AssociationProbe->Drained, 2U);
    EXPECT_EQ(AssociationProbe->Active, 0U);
    ASSERT_EQ(Provider->Sends_.size(), 2U);
    const auto ToBytes = [](const std::vector<std::byte>& Wire)
    {
        return std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(Wire.data()), Wire.size());
    };
    const auto First = Hysteria::Detail::ParseReferenceUdpFragment(ToBytes(Provider->Sends_[0]));
    const auto Second = Hysteria::Detail::ParseReferenceUdpFragment(ToBytes(Provider->Sends_[1]));
    ASSERT_TRUE(First);
    ASSERT_TRUE(Second);
    EXPECT_EQ(First->SessionId, 22U);
    EXPECT_EQ(Second->SessionId, 11U);
    Fixture.Session->Close();
}

TEST(Hysteria2DatagramSessionTerminal, FailedReplyCancelsAndDrainsOtherExchange)
{
    Net::io_context Io;
    auto Fixture = MakeAuthFixture(Io.get_executor());
    ASSERT_TRUE(Fixture.Session->HandleRequest(MakeAuthRequest()));
    auto Lease = Fixture.Session->AcquireStream();
    ASSERT_TRUE(Lease);

    const std::array<std::uint8_t, 1> FirstPayload{1U};
    const std::array<std::uint8_t, 1> SecondPayload{2U};
    auto Provider = std::make_shared<ScriptedDatagramProvider>(Io.get_executor(),
        DatagramReadPlan{.Datagram = MakeStandardDatagram(FirstPayload, false, 11U),
            .Terminal = Prism::Fault::ToNative(Prism::Fault::Failure{Prism::Fault::Code::Eof}),
            .SecondDatagram = MakeStandardDatagram(SecondPayload, false, 22U)});
    Provider->RejectSends_ = true;
    auto Probe = std::make_shared<Prism::Testing::Hysteria2Terminal::SendProbe>(Io.get_executor());
    Hysteria::AdmissionServices Services;
    auto AssociationProbe = std::make_shared<Prism::Testing::Hysteria2::AssociationProbe>();
    AssociationProbe->BeforeSend = [Probe](std::size_t Index, std::vector<std::uint8_t> Payload)
    { return Probe->Send(Index, std::move(Payload)); };
    Services.Associations = std::make_shared<Prism::Testing::Hysteria2::AssociationFactory>(AssociationProbe);
    Net::steady_timer Deadline(Io);
    bool Completed = false;
    bool TimedOut = false;
    std::exception_ptr CompletionError;
    auto Child = Hysteria::DatagramSession::Create({Io.get_executor(), Provider, std::move(*Lease),
        Fixture.Session->AccountId(), std::move(Services), [&](std::exception_ptr Error)
        {
            Completed = true;
            CompletionError = std::move(Error);
            Deadline.cancel();
        }});
    ASSERT_TRUE(Child);
    Deadline.expires_after(std::chrono::seconds(5));
    Deadline.async_wait(Net::bind_executor(Child->Executor(),
        [&](const boost::system::error_code& Error)
        {
            if (Error)
                return;
            TimedOut = true;
            (void)Child->Close();
            Probe->ReleaseFirst();
        }));
    Child->Start();
    Io.run();

    EXPECT_FALSE(TimedOut);
    EXPECT_TRUE(Completed);
    ASSERT_TRUE(CompletionError);
    try
    {
        std::rethrow_exception(CompletionError);
    }
    catch (const std::system_error& Error)
    {
        EXPECT_EQ(Error.code(),
            static_cast<std::error_code>(Prism::make_error_code(Prism::Error::BrokenPipe)));
    }
    EXPECT_TRUE(Probe->FirstStarted_);
    EXPECT_TRUE(Probe->SecondStarted_);
    EXPECT_EQ(AssociationProbe->Opened, 2U);
    EXPECT_EQ(AssociationProbe->Closed, 2U);
    EXPECT_EQ(AssociationProbe->Drained, 2U);
    EXPECT_EQ(AssociationProbe->Active, 0U);
    EXPECT_EQ(Provider->SendCalls_, 1U);
    EXPECT_TRUE(Provider->IsClosed());
    Fixture.Session->Close();
}

TEST(Hysteria2DatagramSessionTerminal, PeerCloseDoesNotMaskSubsequentReplyFailure)
{
    Net::io_context Io;
    auto Fixture = MakeAuthFixture(Io.get_executor());
    ASSERT_TRUE(Fixture.Session->HandleRequest(MakeAuthRequest()));
    auto Lease = Fixture.Session->AcquireStream();
    ASSERT_TRUE(Lease);
    const auto PeerClose = static_cast<std::error_code>(Prism::make_error_code(Prism::Error::BrokenPipe));
    const auto ReplyFailure = std::make_error_code(std::errc::permission_denied);
    const std::array<std::uint8_t, 1> Payload{1U};
    auto Provider = std::make_shared<ScriptedDatagramProvider>(Io.get_executor(),
        DatagramReadPlan{.Datagram = MakeStandardDatagram(Payload), .Terminal = PeerClose});
    Provider->SendFailure_ = ReplyFailure;
    auto Probe = std::make_shared<Prism::Testing::Hysteria2::AssociationProbe>();
    Hysteria::AdmissionServices Services;
    Services.Associations = std::make_shared<Prism::Testing::Hysteria2::AssociationFactory>(Probe);
    std::optional<Prism::Fault::Failure> ReportFailure;
    Services.ReportDatagram = [&ReportFailure](Hysteria::DatagramSessionReport Report)
    {
        if (Report.Kind == Prism::Foundation::TrafficEventKind::Completed)
            ReportFailure = Report.Failure;
    };
    std::optional<Prism::Fault::Failure> Published;
    std::exception_ptr Completion;
    bool Completed = false;
    auto Child = Hysteria::DatagramSession::Create(
        {Io.get_executor(), Provider, std::move(*Lease), Fixture.Session->AccountId(), std::move(Services),
            [&](std::exception_ptr Error)
            {
                Completed = true;
                Completion = std::move(Error);
            },
            {}, [&Published](Prism::Fault::Failure Failure) { Published = Failure; }});
    ASSERT_TRUE(Child);
    Child->Start();
    Io.run();
    ASSERT_TRUE(Completed);
    ASSERT_TRUE(Completion);
    try
    {
        std::rethrow_exception(Completion);
    }
    catch (const std::system_error& Error)
    {
        EXPECT_EQ(Error.code(), ReplyFailure);
    }
    ASSERT_TRUE(Published);
    EXPECT_EQ(Published->Native, ReplyFailure);
    ASSERT_TRUE(ReportFailure);
    EXPECT_EQ(ReportFailure->Native, PeerClose);
    EXPECT_TRUE(Child->IsRetired());
    EXPECT_TRUE(Provider->IsClosed());
    Fixture.Session->Close();
}

TEST(Hysteria2DatagramSessionTerminal, CompleteDatagramIsExchangedBeforeNativeReset)
{
    const auto Native = std::make_error_code(std::errc::connection_reset);
    const auto Outcome = RunDatagramSession(Prism::Fault::FromNative(Native), DatagramShape::Complete);
    ASSERT_TRUE(Outcome.Authenticated);
    ASSERT_TRUE(Outcome.LeaseAcquired);
    ASSERT_TRUE(Outcome.ChildCreated);
    EXPECT_TRUE(Outcome.CompletionCalled);
    ASSERT_TRUE(Outcome.CompletionError);
    try
    {
        std::rethrow_exception(Outcome.CompletionError);
    }
    catch (const std::system_error& Error)
    {
        EXPECT_EQ(Error.code(), Native);
    }
    EXPECT_EQ(Outcome.ResolveCalls, 1U);
    EXPECT_EQ(Outcome.ExchangeCalls, 1U);
    EXPECT_EQ(Outcome.ValidDatagrams, 1U);
    EXPECT_EQ(Outcome.MalformedDatagrams, 0U);
    EXPECT_EQ(Outcome.CompletedReports, 1U);
    EXPECT_EQ(Outcome.ReceiveCalls, 1U);
    EXPECT_EQ(Outcome.SendCalls, 1U);
    EXPECT_TRUE(Outcome.ProviderClosed);
    EXPECT_GE(Outcome.CloseCalls, 1U);
    EXPECT_GE(Outcome.CancelCalls, 1U);
}

TEST(Hysteria2DatagramSessionTerminal, MalformedDatagramPrecedesNativeReset)
{
    const auto Native = std::make_error_code(std::errc::connection_reset);
    const auto Outcome = RunDatagramSession(Prism::Fault::FromNative(Native), DatagramShape::Malformed);
    ASSERT_TRUE(Outcome.Authenticated);
    ASSERT_TRUE(Outcome.LeaseAcquired);
    ASSERT_TRUE(Outcome.ChildCreated);
    EXPECT_TRUE(Outcome.CompletionCalled);
    ASSERT_TRUE(Outcome.CompletionError);
    try
    {
        std::rethrow_exception(Outcome.CompletionError);
    }
    catch (const std::system_error& Error)
    {
        EXPECT_EQ(Error.code(), Native);
    }
    EXPECT_EQ(Outcome.ResolveCalls, 0U);
    EXPECT_EQ(Outcome.ExchangeCalls, 0U);
    EXPECT_EQ(Outcome.ValidDatagrams, 0U);
    EXPECT_EQ(Outcome.MalformedDatagrams, 1U);
    EXPECT_EQ(Outcome.CompletedReports, 1U);
    EXPECT_EQ(Outcome.ReceiveCalls, 1U);
    EXPECT_EQ(Outcome.SendCalls, 0U);
    EXPECT_TRUE(Outcome.ProviderClosed);
    EXPECT_EQ(Outcome.CloseCalls, 1U);
    EXPECT_EQ(Outcome.CancelCalls, 1U);
}

TEST(Hysteria2DatagramSessionTerminal, PartialDatagramIsNotExchangedBeforeEof)
{
    const auto Outcome =
        RunDatagramSession(Prism::Fault::Failure{Prism::Fault::Code::Eof}, DatagramShape::Partial);
    ASSERT_TRUE(Outcome.Authenticated);
    ASSERT_TRUE(Outcome.LeaseAcquired);
    ASSERT_TRUE(Outcome.ChildCreated);
    EXPECT_TRUE(Outcome.CompletionCalled);
    EXPECT_FALSE(Outcome.CompletionError);
    EXPECT_EQ(Outcome.ResolveCalls, 0U);
    EXPECT_EQ(Outcome.ExchangeCalls, 0U);
    EXPECT_EQ(Outcome.ValidDatagrams, 0U);
    EXPECT_EQ(Outcome.MalformedDatagrams, 1U);
    EXPECT_EQ(Outcome.CompletedReports, 1U);
    EXPECT_EQ(Outcome.ReceiveCalls, 1U);
    EXPECT_EQ(Outcome.SendCalls, 0U);
    EXPECT_TRUE(Outcome.ProviderClosed);
    EXPECT_GE(Outcome.CloseCalls, 1U);
    EXPECT_GE(Outcome.CancelCalls, 1U);
}

TEST(Hysteria2DatagramSessionTerminal, ClosedProviderStillDeliversQueuedDatagram)
{
    const auto BrokenPipe = Prism::make_error_code(Prism::Error::BrokenPipe);
    const auto Outcome =
        RunDatagramSession(Prism::Fault::FromNative(BrokenPipe), DatagramShape::Complete, true);
    ASSERT_TRUE(Outcome.Authenticated);
    ASSERT_TRUE(Outcome.LeaseAcquired);
    ASSERT_TRUE(Outcome.ChildCreated);
    EXPECT_TRUE(Outcome.ProviderInitiallyClosed);
    EXPECT_TRUE(Outcome.CompletionCalled);
    ASSERT_TRUE(Outcome.CompletionError);
    try
    {
        std::rethrow_exception(Outcome.CompletionError);
    }
    catch (const std::system_error& Error)
    {
        EXPECT_EQ(Error.code(), static_cast<std::error_code>(BrokenPipe));
    }
    EXPECT_EQ(Outcome.ReceiveCalls, 2U);
    EXPECT_EQ(Outcome.DataReceiveCalls, 1U);
    EXPECT_EQ(Outcome.ClosedReceiveCalls, 1U);
    EXPECT_EQ(Outcome.ResolveCalls, 1U);
    EXPECT_EQ(Outcome.ExchangeCalls, 1U);
    EXPECT_EQ(Outcome.ValidDatagrams, 1U);
    EXPECT_EQ(Outcome.MalformedDatagrams, 0U);
    EXPECT_EQ(Outcome.UploadedBytes, 3U);
    EXPECT_EQ(Outcome.DownloadedBytes, 0U);
    EXPECT_EQ(Outcome.DroppedDatagrams, 1U);
    EXPECT_EQ(Outcome.SendCalls, 1U);
    EXPECT_EQ(Outcome.CompletedReports, 1U);
    EXPECT_TRUE(Outcome.ProviderClosed);
}
