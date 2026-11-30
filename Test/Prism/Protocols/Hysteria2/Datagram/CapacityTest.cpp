/** @file CapacityTest.cpp @brief Hysteria2 association 上限与真实子任务退出。 */
#include <Prism/Account/Account.hpp>
#include <Prism/Account/Authenticator.hpp>
#include <Prism/Foundation/Memory/Pointer.hpp>
#include <Prism/Protocols/Http3/Auth.hpp>
#include <Prism/Protocols/Hysteria2/Datagram/Fragments.hpp>
#include <Prism/Protocols/Hysteria2/Datagram/Session.hpp>
#include <Prism/Protocols/Hysteria2/Dgram.hpp>
#include <Prism/Protocols/Hysteria2/Http3Auth.hpp>
#include <Prism/Protocols/Quic/Datagram/Adapter.hpp>

#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <TestSupport/Prism/ProviderBindings.hpp>
#include <TestSupport/Prism/Quic/MemoryProvider.hpp>
#include <utility>
#include <vector>

#include "AssociationSupport.hpp"

namespace
{
    namespace Net = boost::asio;
    namespace Hysteria = Prism::Hysteria2;
    using Gate = Net::experimental::channel<void(boost::system::error_code, bool)>;

    struct SequenceOptions final
    {
        std::size_t Limit{65U};
        bool SameSession{false};
        std::shared_ptr<Gate> AfterFirst;
    };

    [[nodiscard]] auto Request() -> Prism::Http3::RequestEvent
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

    class SequenceProvider final : public Prism::Quic::DatagramProvider
    {
    public:
        explicit SequenceProvider(Net::any_io_executor Executor, SequenceOptions Options = {})
            : Executor_(std::move(Executor)), Options_(std::move(Options))
        {
        }
        [[nodiscard]] auto Executor() const -> Net::any_io_executor override
        {
            return Executor_;
        }
        [[nodiscard]] auto Receive(std::span<std::byte> Buffer, std::error_code& Error)
            -> Net::awaitable<std::size_t> override
        {
            if (Next_ == 1U && Options_.AfterFirst)
            {
                boost::system::error_code WaitError;
                (void)co_await Options_.AfterFirst->async_receive(
                    Net::redirect_error(Net::use_awaitable, WaitError));
                Options_.AfterFirst.reset();
                if (WaitError)
                {
                    Error = static_cast<std::error_code>(WaitError);
                    co_return 0;
                }
            }
            if (Next_ >= Options_.Limit)
            {
                Error = Prism::make_error_code(Prism::Error::UnexpectedEof);
                co_return 0;
            }
            const std::array<std::uint8_t, 1> Payload{0x01U};
            const auto SessionId = Options_.SameSession ? 1U : static_cast<std::uint32_t>(Next_);
            ++Next_;
            const Hysteria::Detail::ReferenceUdpBuildInput Input{SessionId, 1U, 0U, 1U, "127.0.0.1:53",
                Payload};
            std::vector<std::uint8_t> Wire;
            if (!Hysteria::Detail::BuildReferenceUdpFragment(Input, Wire) || Wire.size() > Buffer.size())
            {
                Error = Prism::make_error_code(Prism::Error::BadLength);
                co_return 0;
            }
            std::transform(Wire.begin(), Wire.end(), Buffer.begin(),
                [](std::uint8_t Byte) { return static_cast<std::byte>(Byte); });
            if (Next_ == Options_.Limit)
                Error = Prism::make_error_code(Prism::Error::UnexpectedEof);
            else
                Error.clear();
            co_return Wire.size();
        }
        [[nodiscard]] auto Send(std::span<const std::byte>, std::error_code& Error)
            -> Net::awaitable<std::size_t> override
        {
            Error = Prism::make_error_code(Prism::Error::IoError);
            co_return 0;
        }
        auto Close() -> void override
        {
            Closed_ = true;
        }
        auto Cancel() -> void override
        {
        }
        [[nodiscard]] auto IsClosed() const noexcept -> bool override
        {
            return Closed_;
        }

    private:
        Net::any_io_executor Executor_;
        SequenceOptions Options_;
        std::size_t Next_{0};
        bool Closed_{false};
    };

    auto HoldSend(std::shared_ptr<Gate> Value, std::size_t Index, std::vector<std::uint8_t> Payload)
        -> Net::awaitable<bool>
    {
        (void)Index;
        (void)Payload;
        boost::system::error_code Error;
        (void)co_await Value->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        co_return !Error;
    }

    struct SendGates final
    {
        std::shared_ptr<Gate> Started;
        std::shared_ptr<Gate> Waiting;
    };

    auto HoldAndNotify(std::shared_ptr<SendGates> Gates, std::size_t Index, std::vector<std::uint8_t> Payload)
        -> Net::awaitable<bool>
    {
        (void)Gates->Started->try_send(boost::system::error_code{}, true);
        co_return co_await HoldSend(Gates->Waiting, Index, std::move(Payload));
    }

    auto HoldUntilReleased(std::shared_ptr<SendGates> Gates, std::size_t Index,
        std::vector<std::uint8_t> Payload) -> Net::awaitable<bool>
    {
        (void)Index;
        (void)Payload;
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        (void)Gates->Started->try_send(boost::system::error_code{}, true);
        boost::system::error_code Error;
        (void)co_await Gates->Waiting->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        co_return !Error;
    }

    struct DrainRaceState final
    {
        Net::any_io_executor Executor;
        std::shared_ptr<Hysteria::DatagramSession> Child;
        std::shared_ptr<SendGates> Gates;
        std::shared_ptr<Gate> Finished;
        std::shared_ptr<Prism::Testing::Hysteria2::AssociationProbe> Probe;
        std::optional<std::expected<void, Prism::Fault::Failure>> Result;
        std::exception_ptr Error;
    };

    auto RaceDrain(std::shared_ptr<DrainRaceState> State) -> Net::awaitable<void>
    {
        EXPECT_TRUE(co_await State->Gates->Started->async_receive(Net::use_awaitable));
        EXPECT_TRUE(State->Child->Close());
        Net::co_spawn(State->Executor, State->Child->Drain(),
            [State](std::exception_ptr Error, std::expected<void, Prism::Fault::Failure> Result)
            {
                State->Error = std::move(Error);
                State->Result.emplace(std::move(Result));
                (void)State->Finished->try_send(boost::system::error_code{}, true);
            });
        co_await Net::post(State->Executor, Net::use_awaitable);
        const auto Second = co_await State->Child->Drain();
        EXPECT_FALSE(Second);
        if (!Second)
            EXPECT_EQ(Second.error().Code, Prism::Fault::Code::WouldBlock);
        EXPECT_FALSE(State->Child->IsRetired());
        EXPECT_EQ(State->Probe->Active, 1U);
        (void)State->Gates->Waiting->try_send(boost::system::error_code{}, true);
        EXPECT_TRUE(co_await State->Finished->async_receive(Net::use_awaitable));
        EXPECT_FALSE(State->Error);
        EXPECT_TRUE(State->Result.has_value());
        if (State->Result)
            EXPECT_TRUE(*State->Result);
        EXPECT_TRUE(State->Child->IsRetired());
    }

    struct IdleState final
    {
        std::shared_ptr<Hysteria::DatagramSession> Child;
        std::shared_ptr<Hysteria::Dgram<>> Client;
        std::shared_ptr<Prism::Quic::DatagramAdapter> Adapter;
        std::shared_ptr<Gate> Drained;
        std::shared_ptr<Gate> Completed;
        std::shared_ptr<Prism::Testing::Hysteria2::AssociationProbe> Probe;
    };

    auto ExerciseIdle(std::shared_ptr<IdleState> State) -> Net::awaitable<void>
    {
        const Hysteria::Address Target{Hysteria::AddressType::Ipv4, "127.0.0.1", 53};
        const std::array<std::uint8_t, 1> Payload{0x42U};
        const auto Sent = co_await State->Client->AsyncSendTo(Target, Payload, 7U);
        EXPECT_TRUE(Sent.Succeeded());
        Hysteria::Address Source;
        std::vector<std::uint8_t> Received;
        std::uint32_t SessionId = 0;
        EXPECT_EQ(co_await State->Client->AsyncReceiveFrom(Source, Received, SessionId), Prism::Error::None);
        EXPECT_EQ(Received, std::vector<std::uint8_t>(Payload.begin(), Payload.end()));
        EXPECT_EQ(SessionId, 7U);
        EXPECT_TRUE(co_await State->Drained->async_receive(Net::use_awaitable));
        EXPECT_EQ(State->Probe->Drained, 1U);
        EXPECT_FALSE(State->Child->IsRetired());
        EXPECT_TRUE(State->Child->Close());
        EXPECT_TRUE(co_await State->Child->Drain());
        EXPECT_TRUE(co_await State->Completed->async_receive(Net::use_awaitable));
        EXPECT_TRUE(State->Child->IsRetired());
        EXPECT_TRUE(State->Client->Close());
        EXPECT_TRUE(co_await State->Client->Activity()->Drain());
        EXPECT_TRUE(co_await State->Adapter->Activity()->Drain());
    }
} // namespace

namespace
{
    auto VerifySessionLimit() -> void
    {
        Net::io_context Io;
        const auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        auto Accounts = Prism::Testing::ProviderAccount(Prism::Account::Credential::Token("secret"),
            Prism::AccountId{42}, {.MaxConnections = 1, .MaxStreams = 1});
        auto Auth = std::make_shared<Hysteria::Http3AuthSession>(
            Hysteria::Http3AuthSessionOptions{Executor, Accounts->Authenticator});
        ASSERT_TRUE(Auth->HandleRequest(Request()));
        auto Lease = Auth->AcquireStream();
        ASSERT_TRUE(Lease);
        auto Provider = std::make_shared<SequenceProvider>(Executor);
        auto Probe = std::make_shared<Prism::Testing::Hysteria2::AssociationProbe>();
        auto Waiting = std::make_shared<Gate>(Executor, 1);
        Probe->BeforeSend = [Waiting](std::size_t Index, std::vector<std::uint8_t> Payload)
        { return HoldSend(Waiting, Index, std::move(Payload)); };
        Hysteria::DatagramSessionReport Report;
        Hysteria::AdmissionServices Services;
        Services.Associations = std::make_shared<Prism::Testing::Hysteria2::AssociationFactory>(Probe);
        Services.ReportDatagram = [&Report](Hysteria::DatagramSessionReport Value)
        {
            if (Value.Kind == Prism::Foundation::TrafficEventKind::Completed)
                Report = std::move(Value);
        };
        bool Completed = false;
        bool TimedOut = false;
        std::exception_ptr Failure;
        Net::steady_timer Deadline(Executor);
        auto Child =
            Hysteria::DatagramSession::Create({Executor, Provider, std::move(*Lease), Auth->AccountId(),
                std::move(Services), [&Completed, &Failure, &Deadline](std::exception_ptr Error)
                {
                    Completed = true;
                    Failure = std::move(Error);
                    Deadline.cancel();
                }});
        ASSERT_TRUE(Child);
        Deadline.expires_after(std::chrono::seconds(5));
        Deadline.async_wait(
            [&](const boost::system::error_code& Error)
            {
                if (Error)
                    return;
                TimedOut = true;
                (void)Child->Close();
                Waiting->close();
            });
        Child->Start();
        Io.run();

        EXPECT_TRUE(Completed);
        EXPECT_FALSE(TimedOut);
        EXPECT_FALSE(Failure);
        EXPECT_TRUE(Child->IsRetired());
        EXPECT_EQ(Probe->Opened, 64U);
        EXPECT_EQ(Probe->Closed, 64U);
        EXPECT_EQ(Probe->Drained, 64U);
        EXPECT_EQ(Probe->Active, 0U);
        EXPECT_EQ(Report.ValidDatagrams, 65U);
        EXPECT_EQ(Report.DroppedDatagrams, 65U);
        EXPECT_EQ(Report.Failure.Code, Prism::Fault::Code::ResourceUnavailable);
        EXPECT_EQ(Report.UploadedBytes, 0U);
        EXPECT_EQ(Report.DownloadedBytes, 0U);
        Auth->Close();
    }

    auto VerifyCloseFailure() -> void
    {
        Net::io_context Io;
        const auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        auto Accounts = Prism::Testing::ProviderAccount(Prism::Account::Credential::Token("secret"),
            Prism::AccountId{42}, {.MaxConnections = 1, .MaxStreams = 1});
        auto Auth = std::make_shared<Hysteria::Http3AuthSession>(
            Hysteria::Http3AuthSessionOptions{Executor, Accounts->Authenticator});
        ASSERT_TRUE(Auth->HandleRequest(Request()));
        auto Lease = Auth->AcquireStream();
        ASSERT_TRUE(Lease);
        auto Provider = std::make_shared<SequenceProvider>(Executor, SequenceOptions{.Limit = 1U});
        auto Probe = std::make_shared<Prism::Testing::Hysteria2::AssociationProbe>();
        const auto Native = std::make_error_code(std::errc::permission_denied);
        Probe->CloseFailures = 1;
        Probe->CloseFailure = Prism::Fault::FromNative(Native);
        auto Waiting = std::make_shared<Gate>(Executor, 1);
        Probe->BeforeSend = [Waiting](std::size_t Index, std::vector<std::uint8_t> Payload)
        { return HoldSend(Waiting, Index, std::move(Payload)); };
        Hysteria::AdmissionServices Services;
        Services.Associations = std::make_shared<Prism::Testing::Hysteria2::AssociationFactory>(Probe);
        std::exception_ptr CompletionError;
        Prism::Fault::Failure Notified;
        std::size_t DrainedAtFailure = 0;
        bool Completed = false;
        bool TimedOut = false;
        Net::steady_timer Deadline(Executor);
        auto Child = Hysteria::DatagramSession::Create(
            {Executor, Provider, std::move(*Lease), Auth->AccountId(), std::move(Services),
                [&CompletionError, &Completed, &Deadline](std::exception_ptr Error)
                {
                    CompletionError = std::move(Error);
                    Completed = true;
                    Deadline.cancel();
                },
                {},
                [&Notified, &DrainedAtFailure, Probe](Prism::Fault::Failure Error)
                {
                    Notified = Error;
                    DrainedAtFailure = Probe->Drained;
                }});
        ASSERT_TRUE(Child);
        Deadline.expires_after(std::chrono::seconds(5));
        Deadline.async_wait(
            [&](const boost::system::error_code& Error)
            {
                if (Error)
                    return;
                TimedOut = true;
                (void)Child->Close();
                Waiting->close();
            });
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
            EXPECT_EQ(Error.code(), Native);
        }
        EXPECT_EQ(Notified.Native, Native);
        EXPECT_EQ(DrainedAtFailure, 0U);
        EXPECT_TRUE(Child->IsRetired());
        EXPECT_EQ(Probe->Opened, 1U);
        EXPECT_EQ(Probe->Closed, 1U);
        EXPECT_EQ(Probe->Drained, 1U);
        EXPECT_EQ(Probe->Active, 0U);
        Auth->Close();
    }

    auto VerifyBoundedInputQueue() -> void
    {
        Net::io_context Io;
        const auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        auto Accounts = Prism::Testing::ProviderAccount(Prism::Account::Credential::Token("secret"),
            Prism::AccountId{42}, {.MaxConnections = 1, .MaxStreams = 1});
        auto Auth = std::make_shared<Hysteria::Http3AuthSession>(
            Hysteria::Http3AuthSessionOptions{Executor, Accounts->Authenticator});
        ASSERT_TRUE(Auth->HandleRequest(Request()));
        auto Lease = Auth->AcquireStream();
        ASSERT_TRUE(Lease);
        auto Gates = std::make_shared<SendGates>();
        Gates->Started = std::make_shared<Gate>(Executor, 1);
        Gates->Waiting = std::make_shared<Gate>(Executor, 1);
        auto Provider = std::make_shared<SequenceProvider>(Executor,
            SequenceOptions{.Limit = 18U, .SameSession = true, .AfterFirst = Gates->Started});
        auto Probe = std::make_shared<Prism::Testing::Hysteria2::AssociationProbe>();
        Probe->BeforeSend = [Gates](std::size_t Index, std::vector<std::uint8_t> Payload)
        { return HoldAndNotify(Gates, Index, std::move(Payload)); };
        Hysteria::DatagramSessionReport Report;
        Hysteria::AdmissionServices Services;
        Services.Associations = std::make_shared<Prism::Testing::Hysteria2::AssociationFactory>(Probe);
        Services.ReportDatagram = [&Report](Hysteria::DatagramSessionReport Value)
        {
            if (Value.Kind == Prism::Foundation::TrafficEventKind::Completed)
                Report = std::move(Value);
        };
        bool Completed = false;
        bool TimedOut = false;
        std::exception_ptr Failure;
        Net::steady_timer Deadline(Executor);
        auto Child =
            Hysteria::DatagramSession::Create({Executor, Provider, std::move(*Lease), Auth->AccountId(),
                std::move(Services), [&Completed, &Failure, &Deadline](std::exception_ptr Error)
                {
                    Completed = true;
                    Failure = std::move(Error);
                    Deadline.cancel();
                }});
        ASSERT_TRUE(Child);
        Deadline.expires_after(std::chrono::seconds(5));
        Deadline.async_wait(
            [&](const boost::system::error_code& Error)
            {
                if (Error)
                    return;
                TimedOut = true;
                (void)Child->Close();
                Gates->Started->close();
                Gates->Waiting->close();
            });
        Child->Start();
        Io.run();

        EXPECT_FALSE(TimedOut);
        EXPECT_TRUE(Completed);
        EXPECT_FALSE(Failure);
        EXPECT_TRUE(Child->IsRetired());
        EXPECT_EQ(Probe->Opened, 1U);
        EXPECT_EQ(Probe->Closed, 1U);
        EXPECT_EQ(Probe->Drained, 1U);
        EXPECT_EQ(Probe->Active, 0U);
        EXPECT_EQ(Report.ValidDatagrams, 18U);
        EXPECT_EQ(Report.DroppedDatagrams, 18U);
        EXPECT_EQ(Report.Failure.Code, Prism::Fault::Code::ResourceUnavailable);
        EXPECT_EQ(Report.UploadedBytes, 0U);
        EXPECT_EQ(Report.DownloadedBytes, 0U);
        Auth->Close();
    }

    auto VerifyUdpSendFailure() -> void
    {
        Net::io_context Io;
        const auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        auto Accounts = Prism::Testing::ProviderAccount(Prism::Account::Credential::Token("secret"),
            Prism::AccountId{42}, {.MaxConnections = 1, .MaxStreams = 1});
        auto Auth = std::make_shared<Hysteria::Http3AuthSession>(
            Hysteria::Http3AuthSessionOptions{Executor, Accounts->Authenticator});
        ASSERT_TRUE(Auth->HandleRequest(Request()));
        auto Lease = Auth->AcquireStream();
        ASSERT_TRUE(Lease);
        auto Provider = std::make_shared<SequenceProvider>(Executor, SequenceOptions{.Limit = 1U});
        auto Probe = std::make_shared<Prism::Testing::Hysteria2::AssociationProbe>();
        const auto Native = std::make_error_code(std::errc::connection_refused);
        Probe->SendFailure = Prism::Fault::FromNative(Native);
        Hysteria::DatagramSessionReport Report;
        Hysteria::AdmissionServices Services;
        Services.Associations = std::make_shared<Prism::Testing::Hysteria2::AssociationFactory>(Probe);
        Services.ReportDatagram = [&Report](Hysteria::DatagramSessionReport Value)
        {
            if (Value.Kind == Prism::Foundation::TrafficEventKind::Completed)
                Report = std::move(Value);
        };
        bool Completed = false;
        bool TimedOut = false;
        std::exception_ptr Failure;
        Net::steady_timer Deadline(Executor);
        auto Child =
            Hysteria::DatagramSession::Create({Executor, Provider, std::move(*Lease), Auth->AccountId(),
                std::move(Services), [&Completed, &Failure, &Deadline](std::exception_ptr Error)
                {
                    Completed = true;
                    Failure = std::move(Error);
                    Deadline.cancel();
                }});
        ASSERT_TRUE(Child);
        Deadline.expires_after(std::chrono::seconds(5));
        Deadline.async_wait(
            [&](const boost::system::error_code& Error)
            {
                if (Error)
                    return;
                TimedOut = true;
                (void)Child->Close();
            });
        Child->Start();
        Io.run();

        EXPECT_FALSE(TimedOut);
        EXPECT_TRUE(Completed);
        EXPECT_FALSE(Failure);
        EXPECT_TRUE(Child->IsRetired());
        EXPECT_EQ(Report.ValidDatagrams, 1U);
        EXPECT_EQ(Report.DroppedDatagrams, 1U);
        EXPECT_EQ(Report.UploadedBytes, 0U);
        EXPECT_EQ(Report.Failure.Code, Prism::Fault::Code::ConnectionRefused);
        EXPECT_EQ(Report.Failure.Native, Native);
        EXPECT_EQ(Probe->Drained, 1U);
        EXPECT_EQ(Probe->Active, 0U);
        Auth->Close();
    }

    auto VerifyIdleAssociation() -> void
    {
        Net::io_context Io;
        const auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        auto Accounts = Prism::Testing::ProviderAccount(Prism::Account::Credential::Token("secret"),
            Prism::AccountId{42}, {.MaxConnections = 1, .MaxStreams = 1});
        auto Auth = std::make_shared<Hysteria::Http3AuthSession>(
            Hysteria::Http3AuthSessionOptions{Executor, Accounts->Authenticator});
        ASSERT_TRUE(Auth->HandleRequest(Request()));
        auto Lease = Auth->AcquireStream();
        ASSERT_TRUE(Lease);
        auto [ClientProvider, ServerProvider] = Prism::Testing::MemoryDatagramProvider::MakePair(Executor);
        auto State = std::make_shared<IdleState>();
        State->Adapter = std::make_shared<Prism::Quic::DatagramAdapter>(ClientProvider);
        State->Client = std::make_shared<Hysteria::Dgram<>>(State->Adapter, true);
        State->Drained = std::make_shared<Gate>(Executor, 1);
        State->Completed = std::make_shared<Gate>(Executor, 1);
        State->Probe = std::make_shared<Prism::Testing::Hysteria2::AssociationProbe>();
        State->Probe->OnDrained = [Signal = State->Drained]
        { (void)Signal->try_send(boost::system::error_code{}, true); };
        Hysteria::AdmissionServices Services;
        Services.Associations = std::make_shared<Prism::Testing::Hysteria2::AssociationFactory>(State->Probe);
        std::exception_ptr CompletionError;
        Hysteria::DatagramSession::Options Options{Executor, ServerProvider, std::move(*Lease),
            Auth->AccountId(), std::move(Services),
            [Signal = State->Completed, &CompletionError](std::exception_ptr Error)
            {
                CompletionError = std::move(Error);
                (void)Signal->try_send(boost::system::error_code{}, true);
            }};
        Options.IdleTimeout = std::chrono::milliseconds(50);
        State->Child = Hysteria::DatagramSession::Create(std::move(Options));
        ASSERT_TRUE(State->Child);
        State->Child->Start();
        bool TimedOut = false;
        Net::steady_timer Deadline(Executor);
        Deadline.expires_after(std::chrono::seconds(5));
        Deadline.async_wait(
            [&](const boost::system::error_code& Error)
            {
                if (Error)
                    return;
                TimedOut = true;
                (void)State->Child->Close();
                (void)State->Client->Cancel();
                State->Drained->close();
                State->Completed->close();
            });
        std::exception_ptr Failure;
        Net::co_spawn(Executor, ExerciseIdle(State),
            [&Failure, &Deadline](std::exception_ptr Error)
            {
                Failure = std::move(Error);
                Deadline.cancel();
            });
        Io.run();

        EXPECT_FALSE(TimedOut);
        EXPECT_FALSE(Failure);
        EXPECT_FALSE(CompletionError);
        EXPECT_EQ(State->Probe->Opened, 1U);
        EXPECT_EQ(State->Probe->Closed, 1U);
        EXPECT_EQ(State->Probe->Drained, 1U);
        EXPECT_EQ(State->Probe->Active, 0U);
        Auth->Close();
    }

    auto VerifyDrainRace() -> void
    {
        Net::io_context Io;
        const auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        auto Accounts = Prism::Testing::ProviderAccount(Prism::Account::Credential::Token("secret"),
            Prism::AccountId{42}, {.MaxConnections = 1, .MaxStreams = 1});
        auto Auth = std::make_shared<Hysteria::Http3AuthSession>(
            Hysteria::Http3AuthSessionOptions{Executor, Accounts->Authenticator});
        ASSERT_TRUE(Auth->HandleRequest(Request()));
        auto Lease = Auth->AcquireStream();
        ASSERT_TRUE(Lease);
        auto Provider = std::make_shared<SequenceProvider>(Executor, SequenceOptions{.Limit = 1U});
        auto State = std::make_shared<DrainRaceState>();
        State->Executor = Executor;
        State->Gates = std::make_shared<SendGates>();
        State->Gates->Started = std::make_shared<Gate>(Executor, 1);
        State->Gates->Waiting = std::make_shared<Gate>(Executor, 1);
        State->Finished = std::make_shared<Gate>(Executor, 1);
        State->Probe = std::make_shared<Prism::Testing::Hysteria2::AssociationProbe>();
        State->Probe->BeforeSend =
            [Gates = State->Gates](std::size_t Index, std::vector<std::uint8_t> Payload)
        { return HoldUntilReleased(Gates, Index, std::move(Payload)); };
        Hysteria::AdmissionServices Services;
        Services.Associations = std::make_shared<Prism::Testing::Hysteria2::AssociationFactory>(State->Probe);
        std::exception_ptr CompletionError;
        State->Child = Hysteria::DatagramSession::Create(
            {Executor, Provider, std::move(*Lease), Auth->AccountId(), std::move(Services),
                [&CompletionError](std::exception_ptr Error) { CompletionError = std::move(Error); }});
        ASSERT_TRUE(State->Child);
        State->Child->Start();
        bool TimedOut = false;
        Net::steady_timer Deadline(Executor);
        Deadline.expires_after(std::chrono::seconds(5));
        Deadline.async_wait(
            [&](const boost::system::error_code& Error)
            {
                if (Error)
                    return;
                TimedOut = true;
                (void)State->Child->Close();
                State->Gates->Started->close();
                State->Gates->Waiting->close();
            });
        std::exception_ptr Failure;
        Net::co_spawn(Executor, RaceDrain(State),
            [&Failure, &Deadline](std::exception_ptr Error)
            {
                Failure = std::move(Error);
                Deadline.cancel();
            });
        Io.run();
        EXPECT_FALSE(TimedOut);
        EXPECT_FALSE(Failure);
        EXPECT_FALSE(CompletionError);
        EXPECT_EQ(State->Probe->Opened, 1U);
        EXPECT_EQ(State->Probe->Closed, 1U);
        EXPECT_EQ(State->Probe->Drained, 1U);
        EXPECT_EQ(State->Probe->Active, 0U);
        Auth->Close();
    }
} // namespace

TEST(Hysteria2PersistentDatagram, BoundsTimeoutFailureAndDrain)
{
    VerifySessionLimit();
    VerifyCloseFailure();
    VerifyBoundedInputQueue();
    VerifyUdpSendFailure();
    VerifyIdleAssociation();
    VerifyDrainRace();
}
