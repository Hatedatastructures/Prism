/**
 * @file EndTest.cpp
 * @brief Hysteria2 完整 UDPMessage 先交付、同读终态后停止 admission 子会话。
 */

#include <gtest/gtest.h>
#include "AssociationSupport.hpp"

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/bind_executor.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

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
#include <utility>
#include <vector>

#include <Prism/Account/Account.hpp>
#include <Prism/Account/Authenticator.hpp>
#include <Prism/Contract/Io/CarrierActivity.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Protocols/Hysteria2/Admission.hpp>
#include <Prism/Protocols/Hysteria2/Dgram.hpp>
#include <Prism/Protocols/Hysteria2/Datagram/Session.hpp>
#include <Prism/Protocols/Hysteria2/Datagram/Fragments.hpp>
#include <Prism/Protocols/Http3/Auth.hpp>
#include <Prism/Protocols/Quic/Datagram/Adapter.hpp>
#include <TestSupport/Prism/ProviderBindings.hpp>

namespace
{
    namespace Net = boost::asio;
    namespace Hysteria = Prism::Hysteria2;

    struct DatagramReadPlan final
    {
        std::vector<std::byte> Datagram;
        std::error_code Terminal;
        bool InitiallyClosed{false};
        std::vector<std::byte> SecondDatagram;
    };

    class ScriptedDatagramProvider final : public Prism::Quic::DatagramProvider
    {
    public:
        ScriptedDatagramProvider(
            Net::any_io_executor Executor,
            DatagramReadPlan Plan)
            : Executor_(std::move(Executor)), Datagram_(std::move(Plan.Datagram)),
              SecondDatagram_(std::move(Plan.SecondDatagram)), Terminal_(Plan.Terminal),
              Closed_(Plan.InitiallyClosed)
        {
        }

        [[nodiscard]] auto Executor() const -> Net::any_io_executor override
        {
            return Executor_;
        }

        [[nodiscard]] auto Receive(
            const std::span<std::byte> Buffer,
            std::error_code &ErrorCode) -> Net::awaitable<std::size_t> override
        {
            ++ReceiveCalls_;
            LastReceiveCapacity_ = Buffer.size();
            ErrorCode.clear();
            if (Delivered_)
            {
                if (!SecondDelivered_ && !SecondDatagram_.empty())
                {
                    ++DataReceiveCalls_;
                    const auto Count = (std::min)(Buffer.size(), SecondDatagram_.size());
                    std::copy_n(SecondDatagram_.begin(), Count, Buffer.begin());
                    SecondDelivered_ = true;
                    if (!Closed_) ErrorCode = Terminal_;
                    co_return Count;
                }
                if (Closed_)
                {
                    ++ClosedReceiveCalls_;
                    ErrorCode = Prism::make_error_code(Prism::Error::BrokenPipe);
                }
                co_return 0U;
            }
            const auto Count = (std::min)(Buffer.size(), Datagram_.size());
            ++DataReceiveCalls_;
            std::copy_n(Datagram_.begin(), Count, Buffer.begin());
            Delivered_ = true;
            if (!Closed_ && SecondDatagram_.empty()) ErrorCode = Terminal_;
            co_return Count;
        }

        [[nodiscard]] auto Send(
            const std::span<const std::byte> Buffer,
            std::error_code &ErrorCode) -> Net::awaitable<std::size_t> override
        {
            ++SendCalls_;
            ErrorCode.clear();
            if (SendFailure_)
            {
                ErrorCode = SendFailure_;
                co_return 0U;
            }
            if (RejectSends_)
            {
                ErrorCode = Prism::make_error_code(Prism::Error::BrokenPipe);
                co_return 0U;
            }
            if (Closed_)
            {
                ErrorCode = Prism::make_error_code(Prism::Error::BrokenPipe);
                co_return 0U;
            }
            Sends_.emplace_back(Buffer.begin(), Buffer.end());
            if (OnSend_) OnSend_();
            co_return Buffer.size();
        }

        auto Close() -> void override
        {
            ++CloseCalls_;
            Closed_ = true;
        }

        auto Cancel() -> void override
        {
            ++CancelCalls_;
        }

        [[nodiscard]] auto IsClosed() const noexcept -> bool override
        {
            return Closed_;
        }

        std::size_t ReceiveCalls_{0U};
        std::size_t DataReceiveCalls_{0U};
        std::size_t ClosedReceiveCalls_{0U};
        std::size_t LastReceiveCapacity_{0U};
        std::size_t SendCalls_{0U};
        std::size_t CloseCalls_{0U};
        std::size_t CancelCalls_{0U};
        std::vector<std::vector<std::byte>> Sends_;
        std::function<void()> OnSend_;
        std::error_code SendFailure_;
        bool RejectSends_{false};

    private:
        Net::any_io_executor Executor_;
        std::vector<std::byte> Datagram_;
        std::vector<std::byte> SecondDatagram_;
        std::error_code Terminal_;
        bool Delivered_{false};
        bool SecondDelivered_{false};
        bool Closed_{false};
    };

    struct AuthFixture final
    {
        std::shared_ptr<Prism::Testing::ProviderAccounts> Directory;
        std::shared_ptr<Hysteria::Http3AuthSession> Session;
    };

    auto MakeAuthFixture(Net::any_io_executor Executor) -> AuthFixture
    {
        auto Directory = Prism::Testing::ProviderAccount(
            Prism::Account::Credential::Token("secret"), Prism::AccountId{42},
            {.MaxConnections = 1, .MaxStreams = 1});
        auto Authenticator = Directory->Authenticator;
        return {Directory, std::make_shared<Hysteria::Http3AuthSession>(
            Hysteria::Http3AuthSessionOptions{std::move(Executor), Authenticator})};
    }

    auto MakeAuthRequest() -> Prism::Http3::RequestEvent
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

    [[nodiscard]] auto MakeStandardDatagram(
        const std::span<const std::uint8_t> Payload,
        const bool Malformed = false,
        const std::uint32_t SessionId = 7U) -> std::vector<std::byte>
    {
        constexpr std::string_view Target{"example.com:443"};
        std::vector<std::uint8_t> Wire;
        const Hysteria::Detail::ReferenceUdpBuildInput Input{
            .SessionId = SessionId,
            .PacketId = 9U,
            .FragmentId = 0U,
            .FragmentCount = 1U,
            .Address = Target,
            .Payload = Payload};
        if (!Hysteria::Detail::BuildReferenceUdpFragment(Input, Wire))
        {
            return {};
        }
        if (Malformed && Wire.size() > 7U)
        {
            Wire[7] = 0U;
        }
        std::vector<std::byte> Result;
        Result.reserve(Wire.size());
        for (const auto Byte : Wire)
        {
            Result.push_back(static_cast<std::byte>(Byte));
        }
        return Result;
    }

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
    };

    enum class DatagramShape : std::uint8_t
    {
        Complete,
        Partial,
        Malformed,
    };

    class DatagramSessionServicesProbe final
    {
    public:
        explicit DatagramSessionServicesProbe(DatagramSessionOutcome &Outcome)
            : Outcome_(Outcome)
        {
        }

        auto Factory() -> std::shared_ptr<Prism::Contract::DatagramAssociationFactory>
        {
            auto Probe = std::make_shared<Prism::Testing::Hysteria2::AssociationProbe>();
            Probe->OnResolve = [this] { ++Outcome_.ResolveCalls; };
            Probe->OnSend = [this] { ++Outcome_.ExchangeCalls; };
            Probe->Reply = [](std::span<const std::uint8_t>) { return std::vector<std::uint8_t>{0xA5U}; };
            return std::make_shared<Prism::Testing::Hysteria2::AssociationFactory>(std::move(Probe));
        }

        auto Report(Hysteria::DatagramSessionReport ReportValue) -> void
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
        DatagramSessionOutcome &Outcome_;
    };

    auto RunDatagramSession(
        const Prism::Fault::Failure Terminal,
        const DatagramShape Shape,
        const bool InitiallyClosed = false) -> DatagramSessionOutcome
    {
        Net::io_context Io;
        auto Fixture = MakeAuthFixture(Io.get_executor());
        DatagramSessionOutcome Outcome;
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
        auto Datagram = MakeStandardDatagram(
            Payload, Shape == DatagramShape::Malformed);
        if (Shape == DatagramShape::Partial && Datagram.size() > 7U)
        {
            Datagram.resize(7U);
        }
        auto Provider = std::make_shared<ScriptedDatagramProvider>(
            Io.get_executor(), DatagramReadPlan{
                std::move(Datagram), Prism::Fault::ToNative(Terminal), InitiallyClosed});
        Outcome.ProviderInitiallyClosed = Provider->IsClosed();
        auto ServiceProbe = std::make_shared<DatagramSessionServicesProbe>(Outcome);
        Hysteria::AdmissionServices Services;
        Services.Associations = ServiceProbe->Factory();
        Services.ReportDatagram = [ServiceProbe](Hysteria::DatagramSessionReport Report)
        {
            ServiceProbe->Report(std::move(Report));
        };
        auto Child = Hysteria::DatagramSession::Create({
            Io.get_executor(), Provider, std::move(*Lease), Fixture.Session->AccountId(),
            std::move(Services), [&Outcome](std::exception_ptr Error)
            {
                Outcome.CompletionCalled = true;
                Outcome.CompletionError = std::move(Error);
            }});
        Outcome.ChildCreated = static_cast<bool>(Child);
        if (Child)
        {
            Child->Start();
            Io.run();
        }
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

    auto VerifyMalformedDatagramStickyNativeTerminal(
        Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        const auto Native = std::make_error_code(std::errc::connection_reset);
        const std::array<std::uint8_t, 3> Payload{0x61U, 0x62U, 0x63U};
        auto Provider = std::make_shared<ScriptedDatagramProvider>(
            std::move(Executor), DatagramReadPlan{
                MakeStandardDatagram(Payload, true), Native});
        auto Adapter = std::make_shared<Prism::Quic::DatagramAdapter>(Provider);
        auto Datagram = std::make_shared<Hysteria::Dgram<>>(
            Adapter, true);
        Hysteria::Address Source;
        std::vector<std::uint8_t> ReceivedPayload;
        std::uint32_t SessionId = 0;

        EXPECT_EQ(
            co_await Datagram->AsyncReceiveFrom(Source, ReceivedPayload, SessionId),
            Prism::Error::BadMessage);
        EXPECT_EQ(Provider->ReceiveCalls_, 1U);
        EXPECT_EQ(
            co_await Datagram->AsyncReceiveFrom(Source, ReceivedPayload, SessionId),
            Prism::Error::IoError);
        EXPECT_EQ(
            co_await Datagram->AsyncReceiveFrom(Source, ReceivedPayload, SessionId),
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

    auto VerifyOversizedStandardDatagram(Net::any_io_executor Executor) -> Net::awaitable<void>
    {
        const std::array<std::uint8_t, 1> Payload{0x61U};
        auto Wire = MakeStandardDatagram(Payload);
        Wire.resize(Hysteria::Detail::MaxDatagramFrameSize + 16U);
        auto Provider = std::make_shared<ScriptedDatagramProvider>(
            std::move(Executor), DatagramReadPlan{std::move(Wire), {}});
        auto Adapter = std::make_shared<Prism::Quic::DatagramAdapter>(Provider);
        auto Datagram = std::make_shared<Hysteria::Dgram<>>(Adapter, true);
        Hysteria::Address Source;
        std::vector<std::uint8_t> Received;
        std::uint32_t SessionId = 0;

        EXPECT_EQ(co_await Datagram->AsyncReceiveFrom(Source, Received, SessionId), Prism::Error::BadLength);
        EXPECT_EQ(Provider->ReceiveCalls_, 1U);
        EXPECT_EQ(Provider->LastReceiveCapacity_, Hysteria::Detail::MaxDatagramFrameSize + 1U);
        EXPECT_TRUE(Datagram->Close());
        EXPECT_TRUE(co_await Datagram->Activity()->Drain());
        EXPECT_TRUE(Adapter->Close());
        EXPECT_TRUE(co_await Adapter->Activity()->Drain());
    }

    class ConcurrentDatagramProbe final
    {
    public:
        explicit ConcurrentDatagramProbe(Net::any_io_executor Executor)
            : Release_(Executor, 1), Started_(std::move(Executor), 1)
        {
        }

        auto Send(std::size_t Index, std::vector<std::uint8_t> Payload) -> Net::awaitable<bool>
        {
            (void)Payload;
            if (Index == 0U)
            {
                FirstStarted_ = true;
                (void)Started_.try_send(boost::system::error_code{}, true);
                boost::system::error_code ErrorValue;
                (void)co_await Release_.async_receive(Net::redirect_error(Net::use_awaitable, ErrorValue));
                if (ErrorValue) co_return false;
            }
            else
            {
                if (!FirstStarted_)
                {
                    boost::system::error_code ErrorValue;
                    (void)co_await Started_.async_receive(Net::redirect_error(Net::use_awaitable, ErrorValue));
                    if (ErrorValue) co_return false;
                }
                SecondStarted_ = true;
            }
            co_return true;
        }

        auto ReleaseFirst() -> void
        {
            (void)Release_.try_send(boost::system::error_code{}, true);
        }

        bool FirstStarted_{false};
        bool SecondStarted_{false};

    private:
        Net::experimental::channel<void(boost::system::error_code, bool)> Release_;
        Net::experimental::channel<void(boost::system::error_code, bool)> Started_;
    };
}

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
    Net::co_spawn(Io, std::move(Coroutine), [&Exception](std::exception_ptr Error)
    {
        Exception = std::move(Error);
    });
    Io.run();
    EXPECT_FALSE(Exception);
}

TEST(Hysteria2DatagramSessionTerminal, CompleteDatagramIsExchangedBeforeEof)
{
    const auto Outcome = RunDatagramSession(
        Prism::Fault::Failure{Prism::Fault::Code::Eof}, DatagramShape::Complete);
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

TEST(Hysteria2DatagramSessionTerminal, SlowAssociationDoesNotBlockAnotherReply)
{
    Net::io_context Io;
    auto Fixture = MakeAuthFixture(Io.get_executor());
    ASSERT_TRUE(Fixture.Session->HandleRequest(MakeAuthRequest()));
    auto Lease = Fixture.Session->AcquireStream();
    ASSERT_TRUE(Lease);

    const std::array<std::uint8_t, 1> FirstPayload{1U};
    const std::array<std::uint8_t, 1> SecondPayload{2U};
    auto Provider = std::make_shared<ScriptedDatagramProvider>(Io.get_executor(), DatagramReadPlan{
        .Datagram = MakeStandardDatagram(FirstPayload, false, 11U),
        .Terminal = Prism::Fault::ToNative(Prism::Fault::Failure{Prism::Fault::Code::Eof}),
        .SecondDatagram = MakeStandardDatagram(SecondPayload, false, 22U)});
    auto Probe = std::make_shared<ConcurrentDatagramProbe>(Io.get_executor());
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
    Deadline.async_wait(Net::bind_executor(Child->Executor(), [&](const boost::system::error_code &Error)
    {
        if (Error) return;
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
    const auto ToBytes = [](const std::vector<std::byte> &Wire)
    {
        return std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t *>(Wire.data()), Wire.size());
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
    auto Provider = std::make_shared<ScriptedDatagramProvider>(Io.get_executor(), DatagramReadPlan{
        .Datagram = MakeStandardDatagram(FirstPayload, false, 11U),
        .Terminal = Prism::Fault::ToNative(Prism::Fault::Failure{Prism::Fault::Code::Eof}),
        .SecondDatagram = MakeStandardDatagram(SecondPayload, false, 22U)});
    Provider->RejectSends_ = true;
    auto Probe = std::make_shared<ConcurrentDatagramProbe>(Io.get_executor());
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
    Deadline.async_wait(Net::bind_executor(Child->Executor(), [&](const boost::system::error_code &Error)
    {
        if (Error) return;
        TimedOut = true;
        (void)Child->Close();
        Probe->ReleaseFirst();
    }));
    Child->Start();
    Io.run();

    EXPECT_FALSE(TimedOut);
    EXPECT_TRUE(Completed);
    ASSERT_TRUE(CompletionError);
    try { std::rethrow_exception(CompletionError); }
    catch (const std::system_error &Error)
    {
        EXPECT_EQ(Error.code(), static_cast<std::error_code>(Prism::make_error_code(Prism::Error::BrokenPipe)));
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
    auto Provider = std::make_shared<ScriptedDatagramProvider>(Io.get_executor(), DatagramReadPlan{
        .Datagram = MakeStandardDatagram(Payload), .Terminal = PeerClose});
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
    auto Child = Hysteria::DatagramSession::Create({Io.get_executor(), Provider, std::move(*Lease),
        Fixture.Session->AccountId(), std::move(Services), [&](std::exception_ptr Error)
        {
            Completed = true;
            Completion = std::move(Error);
        }, {}, [&Published](Prism::Fault::Failure Failure) { Published = Failure; }});
    ASSERT_TRUE(Child);
    Child->Start();
    Io.run();
    ASSERT_TRUE(Completed);
    ASSERT_TRUE(Completion);
    try { std::rethrow_exception(Completion); }
    catch (const std::system_error& Error) { EXPECT_EQ(Error.code(), ReplyFailure); }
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
    const auto Outcome = RunDatagramSession(
        Prism::Fault::FromNative(Native), DatagramShape::Complete);
    ASSERT_TRUE(Outcome.Authenticated);
    ASSERT_TRUE(Outcome.LeaseAcquired);
    ASSERT_TRUE(Outcome.ChildCreated);
    EXPECT_TRUE(Outcome.CompletionCalled);
    ASSERT_TRUE(Outcome.CompletionError);
    try { std::rethrow_exception(Outcome.CompletionError); }
    catch (const std::system_error &Error) { EXPECT_EQ(Error.code(), Native); }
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
    const auto Outcome = RunDatagramSession(
        Prism::Fault::FromNative(Native), DatagramShape::Malformed);
    ASSERT_TRUE(Outcome.Authenticated);
    ASSERT_TRUE(Outcome.LeaseAcquired);
    ASSERT_TRUE(Outcome.ChildCreated);
    EXPECT_TRUE(Outcome.CompletionCalled);
    ASSERT_TRUE(Outcome.CompletionError);
    try { std::rethrow_exception(Outcome.CompletionError); }
    catch (const std::system_error &Error) { EXPECT_EQ(Error.code(), Native); }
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
    const auto Outcome = RunDatagramSession(
        Prism::Fault::Failure{Prism::Fault::Code::Eof}, DatagramShape::Partial);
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
    const auto Outcome = RunDatagramSession(
        Prism::Fault::FromNative(BrokenPipe), DatagramShape::Complete, true);
    ASSERT_TRUE(Outcome.Authenticated);
    ASSERT_TRUE(Outcome.LeaseAcquired);
    ASSERT_TRUE(Outcome.ChildCreated);
    EXPECT_TRUE(Outcome.ProviderInitiallyClosed);
    EXPECT_TRUE(Outcome.CompletionCalled);
    ASSERT_TRUE(Outcome.CompletionError);
    try { std::rethrow_exception(Outcome.CompletionError); }
    catch (const std::system_error &Error)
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
