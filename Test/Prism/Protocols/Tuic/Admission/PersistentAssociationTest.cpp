/** @file PersistentAssociationTest.cpp @brief TUIC 复用 UDP 端口与多回复生命周期。 */
#include <Prism/Net/Datagram/Association.hpp>
#include <Prism/Protocols/Quic/Datagram/Adapter.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ip/udp.hpp>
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
#include <memory>
#include <optional>
#include <TestSupport/Prism/Quic/MemoryProvider.hpp>
#include <utility>
#include <vector>

#include "AdmissionSupport.hpp"

namespace
{
    using Udp = Net::ip::udp;

    class RecordingFactory final : public Prism::Contract::DatagramAssociationFactory
    {
    public:
        [[nodiscard]] auto Open(Net::any_io_executor Executor,
            Prism::Contract::DatagramAssociationLimits Limits)
            -> std::expected<std::unique_ptr<Prism::Contract::DatagramAssociation>,
                Prism::Fault::Failure> override
        {
            Executors.push_back(Executor);
            return Inner_.Open(std::move(Executor), Limits);
        }

        [[nodiscard]] auto Resolve(Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Udp::endpoint, Prism::Fault::Failure>> override
        {
            return Inner_.Resolve(std::move(Target));
        }

        std::vector<Net::any_io_executor> Executors;

    private:
        Prism::Network::DatagramAssociationFactory Inner_{nullptr};
    };

    struct State final
    {
        explicit State(Net::any_io_executor Executor)
            : First(Executor, Udp::endpoint(Net::ip::address_v4::loopback(), 0)),
              Second(Executor, Udp::endpoint(Net::ip::address_v4::loopback(), 0)),
              Other(Executor, Udp::endpoint(Net::ip::address_v4::loopback(), 0)), Deadline(Executor),
              TargetDone(Executor, 2), ReplyAccounted(Executor, 1)
        {
        }
        Udp::socket First;
        Udp::socket Second;
        Udp::socket Other;
        Net::steady_timer Deadline;
        Net::experimental::channel<void(boost::system::error_code, bool)> TargetDone;
        Gate ReplyAccounted;
        std::shared_ptr<Prism::Tuic::ConnectionAdmission> Admission;
        std::shared_ptr<Prism::Quic::DatagramAdapter> ClientAdapter;
        std::shared_ptr<Prism::Tuic::Dgram<>> Client;
        std::array<Udp::endpoint, 3> Senders{};
        std::vector<Prism::Tuic::ReceivedDatagram> Replies;
        Prism::Tuic::DatagramSessionReport Report;
        std::uint64_t Downloaded{0};
        std::exception_ptr TargetError;
        bool TimedOut{false};
    };

    auto ServeFirst(std::shared_ptr<State> Value) -> Net::awaitable<void>
    {
        std::array<std::array<std::uint8_t, 1>, 3> Bytes{};
        std::array<Udp::endpoint, 3> Peers{};
        for (std::size_t Index = 0; Index < Bytes.size(); ++Index)
        {
            const auto Count = co_await Value->First.async_receive_from(Net::buffer(Bytes[Index]),
                Peers[Index], Net::use_awaitable);
            EXPECT_EQ(Count, 1U);
            const auto Slot = Bytes[Index][0] == 0xB1U ? 1U : 0U;
            EXPECT_TRUE(Bytes[Index][0] == 0xA1U || Bytes[Index][0] == 0xA3U || Bytes[Index][0] == 0xB1U);
            Value->Senders[Slot] = Peers[Index];
        }
        for (std::size_t Index = Bytes.size(); Index != 0U; --Index)
            (void)co_await Value->First.async_send_to(Net::buffer(Bytes[Index - 1U]), Peers[Index - 1U],
                Net::use_awaitable);
        const std::array<std::uint8_t, 1> Extra{0xF1U};
        (void)co_await Value->Other.async_send_to(Net::buffer(Extra), Value->Senders[0], Net::use_awaitable);
    }

    auto ServeSecond(std::shared_ptr<State> Value) -> Net::awaitable<void>
    {
        std::array<std::uint8_t, 1> Bytes{};
        const auto Count = co_await Value->Second.async_receive_from(Net::buffer(Bytes), Value->Senders[2],
            Net::use_awaitable);
        EXPECT_EQ(Count, 1U);
        EXPECT_EQ(Bytes[0], 0xA2U);
        (void)co_await Value->Second.async_send_to(Net::buffer(Bytes), Value->Senders[2], Net::use_awaitable);
    }

    auto SendInputs(std::shared_ptr<State> Value) -> Net::awaitable<void>
    {
        const Prism::Tuic::Address First{Prism::Tuic::AddressType::Ipv4, "127.0.0.1",
            Value->First.local_endpoint().port()};
        const Prism::Tuic::Address Second{Prism::Tuic::AddressType::Ipv4, "127.0.0.1",
            Value->Second.local_endpoint().port()};
        Prism::Tuic::DatagramSendRequest A{11U, First, Prism::Tuic::DatagramPayload{0xA1U}};
        Prism::Tuic::DatagramSendRequest D{11U, First, Prism::Tuic::DatagramPayload{0xA3U}};
        Prism::Tuic::DatagramSendRequest B{22U, First, Prism::Tuic::DatagramPayload{0xB1U}};
        Prism::Tuic::DatagramSendRequest C{11U, Second, Prism::Tuic::DatagramPayload{0xA2U}};
        EXPECT_TRUE((co_await Value->Client->AsyncSendTo(std::move(A))).Succeeded());
        EXPECT_TRUE((co_await Value->Client->AsyncSendTo(std::move(D))).Succeeded());
        EXPECT_TRUE((co_await Value->Client->AsyncSendTo(std::move(B))).Succeeded());
        EXPECT_TRUE((co_await Value->Client->AsyncSendTo(std::move(C))).Succeeded());
    }

    auto Exercise(std::shared_ptr<State> Value) -> Net::awaitable<void>
    {
        co_await SendInputs(Value);
        for (std::size_t Index = 0; Index < 5U; ++Index)
        {
            Prism::Tuic::ReceivedDatagram Reply;
            const auto Received = co_await Value->Client->AsyncReceiveFrom(Reply);
            EXPECT_TRUE(Received.Succeeded());
            if (Received.Failed())
                break;
            Value->Replies.push_back(std::move(Reply));
        }
        co_await Value->ReplyAccounted.async_receive(Net::use_awaitable);
        Value->Admission->Close();
        Value->Admission->OnClosed();
        EXPECT_TRUE(co_await Value->Admission->Drain());
        EXPECT_TRUE(co_await Value->TargetDone.async_receive(Net::use_awaitable));
        EXPECT_TRUE(co_await Value->TargetDone.async_receive(Net::use_awaitable));
        EXPECT_TRUE(Value->Client->Close());
        EXPECT_TRUE(co_await Value->Client->Activity()->Drain());
        EXPECT_TRUE(co_await Value->ClientAdapter->Activity()->Drain());
        boost::system::error_code Error;
        (void)Value->Deadline.cancel();
        Value->First.close(Error);
        Value->Second.close(Error);
        Value->Other.close(Error);
    }

    auto Expire(std::shared_ptr<State> Value, const boost::system::error_code& Error) -> void
    {
        if (Error)
            return;
        Value->TimedOut = true;
        Value->Admission->Close();
        Value->Admission->OnClosed();
        (void)Value->Client->Cancel();
        (void)Value->Client->Close();
        Value->ReplyAccounted.close();
        boost::system::error_code Ignored;
        Value->First.cancel(Ignored);
        Value->Second.cancel(Ignored);
        Value->Other.cancel(Ignored);
    }

    auto ObserveReport(State& Value, Prism::Tuic::DatagramSessionReport Report) -> void
    {
        if (Report.Kind == Prism::Foundation::TrafficEventKind::Completed)
        {
            Value.Report = std::move(Report);
            return;
        }
        Value.Downloaded += Report.DownloadedBytes;
        if (Value.Downloaded >= 5U)
            (void)Value.ReplyAccounted.try_send(boost::system::error_code{});
    }
    struct CapacityState final
    {
        explicit CapacityState(Net::any_io_executor Executor)
            : Deadline(Executor), Dissociated(Executor, 1), ReplyAccounted(Executor, 1)
        {
        }
        Net::steady_timer Deadline;
        Gate Dissociated;
        Gate ReplyAccounted;
        std::shared_ptr<Prism::Tuic::ConnectionAdmission> Admission;
        std::shared_ptr<Prism::Quic::DatagramAdapter> Adapter;
        std::shared_ptr<Prism::Tuic::Dgram<>> Client;
        std::shared_ptr<ScriptedTransmission> Control;
        std::shared_ptr<Prism::Testing::TuicAssociation::Probe> Probe;
        Prism::Tuic::DatagramSessionReport Report;
        std::uint64_t Downloaded{0};
        std::uint64_t ExpectedDownloaded{65};
        bool TimedOut{false};
    };

    auto ObserveReport(CapacityState& Value, Prism::Tuic::DatagramSessionReport Report) -> void
    {
        if (Report.Kind == Prism::Foundation::TrafficEventKind::Completed)
        {
            Value.Report = std::move(Report);
            return;
        }
        Value.Downloaded += Report.DownloadedBytes;
        if (Value.Downloaded >= Value.ExpectedDownloaded)
            (void)Value.ReplyAccounted.try_send(boost::system::error_code{});
    }

    auto ExerciseCapacity(std::shared_ptr<CapacityState> Value) -> Net::awaitable<void>
    {
        const Prism::Tuic::Address Target{Prism::Tuic::AddressType::Ipv4, "203.0.113.7", 53U};
        for (std::uint16_t Id = 1; Id <= 64U; ++Id)
        {
            Prism::Tuic::DatagramSendRequest Request{Id, Target,
                Prism::Tuic::DatagramPayload{static_cast<std::uint8_t>(Id)}};
            const auto Sent = co_await Value->Client->AsyncSendTo(std::move(Request));
            EXPECT_TRUE(Sent.Succeeded());
            if (Sent.Failed())
                break;
            Prism::Tuic::ReceivedDatagram Reply;
            const auto Received = co_await Value->Client->AsyncReceiveFrom(Reply);
            EXPECT_TRUE(Received.Succeeded());
            if (Received.Failed())
                break;
            EXPECT_EQ(Reply.AssocId, Id);
            EXPECT_EQ(std::vector<std::uint8_t>(Reply.Payload.begin(), Reply.Payload.end()),
                (std::vector<std::uint8_t>{static_cast<std::uint8_t>(Id)}));
        }
        Prism::Tuic::DatagramSendRequest Overflow{65U, Target, Prism::Tuic::DatagramPayload{0xEEU}};
        Prism::Tuic::DatagramSendRequest Existing{1U, Target, Prism::Tuic::DatagramPayload{0xF1U}};
        EXPECT_TRUE((co_await Value->Client->AsyncSendTo(std::move(Overflow))).Succeeded());
        EXPECT_TRUE((co_await Value->Client->AsyncSendTo(std::move(Existing))).Succeeded());
        Prism::Tuic::ReceivedDatagram Reply;
        EXPECT_TRUE((co_await Value->Client->AsyncReceiveFrom(Reply)).Succeeded());
        EXPECT_EQ(Reply.AssocId, 1U);
        EXPECT_EQ(std::vector<std::uint8_t>(Reply.Payload.begin(), Reply.Payload.end()),
            (std::vector<std::uint8_t>{0xF1U}));
        co_await Value->ReplyAccounted.async_receive(Net::use_awaitable);
        Value->Admission->Close();
        Value->Admission->OnClosed();
        EXPECT_TRUE(co_await Value->Admission->Drain());
        EXPECT_TRUE(Value->Client->Close());
        EXPECT_TRUE(co_await Value->Client->Activity()->Drain());
        EXPECT_TRUE(co_await Value->Adapter->Activity()->Drain());
        (void)Value->Deadline.cancel();
    }

    auto ExpireCapacity(std::shared_ptr<CapacityState> Value, const boost::system::error_code& Error) -> void
    {
        if (Error)
            return;
        Value->TimedOut = true;
        Value->Admission->Close();
        Value->Admission->OnClosed();
        (void)Value->Client->Cancel();
        (void)Value->Client->Close();
        Value->ReplyAccounted.close();
        Value->Dissociated.close();
    }

    auto ExerciseDissociation(std::shared_ptr<CapacityState> Value) -> Net::awaitable<void>
    {
        const Prism::Tuic::Address Target{Prism::Tuic::AddressType::Ipv4, "203.0.113.7", 53U};
        const std::array<std::byte, 2> DatagramHeartbeat{std::byte{Prism::Tuic::ProtocolVersion},
            std::byte{Prism::Tuic::CmdHeartbeat}};
        const auto HeartbeatSent = co_await Value->Adapter->WriteSome(DatagramHeartbeat);
        EXPECT_EQ(HeartbeatSent.Bytes, DatagramHeartbeat.size());
        EXPECT_TRUE(HeartbeatSent.Failure.Succeeded());
        Prism::Tuic::DatagramSendRequest Request{17U, Target, Prism::Tuic::DatagramPayload{0xA1U}};
        Prism::Tuic::DatagramSendRequest Other{18U, Target, Prism::Tuic::DatagramPayload{0xB1U}};
        EXPECT_TRUE((co_await Value->Client->AsyncSendTo(std::move(Request))).Succeeded());
        EXPECT_TRUE((co_await Value->Client->AsyncSendTo(std::move(Other))).Succeeded());
        std::array<bool, 2> Seen{};
        for (std::size_t Index = 0; Index < Seen.size(); ++Index)
        {
            Prism::Tuic::ReceivedDatagram Reply;
            EXPECT_TRUE((co_await Value->Client->AsyncReceiveFrom(Reply)).Succeeded());
            const auto Slot = Reply.AssocId == 17U ? 0U : 1U;
            EXPECT_TRUE(Reply.AssocId == 17U || Reply.AssocId == 18U);
            EXPECT_FALSE(Seen[Slot]);
            Seen[Slot] = true;
            EXPECT_EQ(std::vector<std::uint8_t>(Reply.Payload.begin(), Reply.Payload.end()),
                (std::vector<std::uint8_t>{static_cast<std::uint8_t>(Slot == 0U ? 0xA1U : 0xB1U)}));
        }
        co_await Value->ReplyAccounted.async_receive(Net::use_awaitable);
        Value->ExpectedDownloaded = 3U;

        Prism::Tuic::Message Command;
        Command.Cmd = Prism::Tuic::CmdDissociate;
        Command.AssocId = 17U;
        auto Control = MakeScriptedStream(Value->Client->Executor(), ToBytes(Prism::Tuic::Build(Command)));
        Value->Control = Control.Transmission;
        EXPECT_TRUE(Value->Admission->OnUnidirectional(Control.Provider));
        co_await Value->Dissociated.async_receive(Net::use_awaitable);
        Prism::Tuic::DatagramSendRequest Remaining{18U, Target, Prism::Tuic::DatagramPayload{0xB2U}};
        EXPECT_TRUE((co_await Value->Client->AsyncSendTo(std::move(Remaining))).Succeeded());
        Prism::Tuic::ReceivedDatagram Reply;
        EXPECT_TRUE((co_await Value->Client->AsyncReceiveFrom(Reply)).Succeeded());
        EXPECT_EQ(Reply.AssocId, 18U);
        EXPECT_EQ(std::vector<std::uint8_t>(Reply.Payload.begin(), Reply.Payload.end()),
            (std::vector<std::uint8_t>{0xB2U}));
        co_await Value->ReplyAccounted.async_receive(Net::use_awaitable);
        Value->Admission->Close();
        Value->Admission->OnClosed();
        EXPECT_TRUE(co_await Value->Admission->Drain());
        EXPECT_TRUE(Value->Client->Close());
        EXPECT_TRUE(co_await Value->Client->Activity()->Drain());
        EXPECT_TRUE(co_await Value->Adapter->Activity()->Drain());
        (void)Value->Deadline.cancel();
    }
} // namespace

TEST(TuicPersistentAssociation, ReusesUdpPortsForMultipleTargetsAndJoinsOnClose)
{
    Net::io_context Io;
    AdmissionHarness Harness(Io);
    auto Value = std::make_shared<State>(Io.get_executor());
    const auto FirstPort = Value->First.local_endpoint().port();
    const auto SecondPort = Value->Second.local_endpoint().port();
    const auto OtherPort = Value->Other.local_endpoint().port();
    Prism::Tuic::AdmissionServices Services;
    const auto Factory = std::make_shared<RecordingFactory>();
    Services.Associations = Factory;
    const auto FirstAssociationExecutor = Net::any_io_executor(Net::make_strand(Io));
    const auto ThirdAssociationExecutor = Net::any_io_executor(Net::make_strand(Io));
    Services.AssociationExecutors = std::make_shared<const Prism::Contract::QuicExecutorPool>(
        Prism::Contract::QuicExecutorPool{{Prism::WorkerId{1}, FirstAssociationExecutor},
            {Prism::WorkerId{2}, {}}, {Prism::WorkerId{3}, ThirdAssociationExecutor}});
    Harness.SetMetadata(Prism::Contract::RequestMetadata{
        .TaskIdentity = Prism::Lifecycle::TaskIdentity{.SessionId = Prism::SessionId{1}}});
    const auto Weak = std::weak_ptr<State>(Value);
    Services.ReportDatagramSession = [Weak](Prism::Tuic::DatagramSessionReport Report)
    {
        if (auto Value = Weak.lock())
            ObserveReport(*Value, std::move(Report));
    };
    Harness.Install(std::move(Services));
    Value->Admission = Harness.Admission();
    auto [ClientProvider, ServerProvider] =
        Prism::Testing::MemoryDatagramProvider::MakePair(Io.get_executor());
    Value->ClientAdapter = std::make_shared<Prism::Quic::DatagramAdapter>(ClientProvider);
    Value->Client = std::make_shared<Prism::Tuic::Dgram<>>(Value->ClientAdapter);
    Harness.SubmitUnidirectional(MakeScriptedStream(Io.get_executor(), MakeAuthWire()).Provider);
    Harness.SubmitExporter(TestExporter);
    Harness.SubmitDatagram(ServerProvider);

    Net::co_spawn(Io, ServeFirst(Value),
        [Value](std::exception_ptr Error)
        {
            if (Error)
                Value->TargetError = Error;
            (void)Value->TargetDone.try_send(boost::system::error_code{}, !Error);
        });
    Net::co_spawn(Io, ServeSecond(Value),
        [Value](std::exception_ptr Error)
        {
            if (Error)
                Value->TargetError = Error;
            (void)Value->TargetDone.try_send(boost::system::error_code{}, !Error);
        });
    Value->Deadline.expires_after(std::chrono::seconds(5));
    Value->Deadline.async_wait([Value](const auto& Error) { Expire(Value, Error); });
    std::exception_ptr Failure;
    Net::co_spawn(Io, Exercise(Value), [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
    Io.run();

    EXPECT_FALSE(Value->TimedOut);
    EXPECT_FALSE(Failure);
    EXPECT_FALSE(Value->TargetError);
    ASSERT_EQ(Value->Replies.size(), 5U);
    ASSERT_EQ(Factory->Executors.size(), 2U);
    EXPECT_EQ(Factory->Executors[0], ThirdAssociationExecutor);
    EXPECT_EQ(Factory->Executors[1], FirstAssociationExecutor);
    EXPECT_EQ(Value->Senders[0], Value->Senders[2]);
    EXPECT_NE(Value->Senders[0], Value->Senders[1]);
    constexpr std::array<std::uint8_t, 5> Expected{0xA1U, 0xB1U, 0xA2U, 0xA3U, 0xF1U};
    std::array<bool, 5> Seen{};
    for (const auto& Reply : Value->Replies)
    {
        ASSERT_EQ(Reply.Payload.size(), 1U);
        const auto Byte = Reply.Payload.front();
        const auto Found = std::find(Expected.begin(), Expected.end(), Byte);
        ASSERT_NE(Found, Expected.end());
        const auto Index = static_cast<std::size_t>(Found - Expected.begin());
        EXPECT_FALSE(Seen[Index]);
        Seen[Index] = true;
        EXPECT_EQ(Reply.AssocId, Byte == 0xB1U ? 22U : 11U);
        EXPECT_EQ(Reply.Target.Type, Prism::Tuic::AddressType::Ipv4);
        EXPECT_EQ(Reply.Target.Host, "127.0.0.1");
        EXPECT_EQ(Reply.Target.Port, Byte == 0xF1U ? OtherPort : Byte == 0xA2U ? SecondPort : FirstPort);
    }
    EXPECT_EQ(Value->Report.AccountId, Prism::AccountId{42});
    EXPECT_EQ(Value->Report.DatagramCount, 4U);
    EXPECT_EQ(Value->Report.DroppedDatagrams, 0U);
    EXPECT_EQ(Value->Report.UploadedBytes, 4U);
    EXPECT_EQ(Value->Report.DownloadedBytes, 5U);
    ASSERT_NE(Value->Senders[0].port(), 0U);
    ASSERT_NE(Value->Senders[1].port(), 0U);
    Udp::socket FirstProbe(Io);
    Udp::socket SecondProbe(Io);
    boost::system::error_code Error;
    FirstProbe.open(Udp::v4(), Error);
    ASSERT_FALSE(Error);
    FirstProbe.bind(Value->Senders[0], Error);
    EXPECT_FALSE(Error);
    SecondProbe.open(Udp::v4(), Error);
    ASSERT_FALSE(Error);
    SecondProbe.bind(Value->Senders[1], Error);
    EXPECT_FALSE(Error);
    Harness.CloseAndDrain();
}

TEST(TuicPersistentAssociation, RejectsNewAssociationAtCapacityAndDrainsEveryOwner)
{
    Net::io_context Io;
    AdmissionHarness Harness(Io);
    auto Value = std::make_shared<CapacityState>(Io.get_executor());
    Value->Probe = std::make_shared<Prism::Testing::TuicAssociation::Probe>();
    Prism::Tuic::AdmissionServices Services;
    Services.Associations = std::make_shared<Prism::Testing::TuicAssociation::Factory>(Value->Probe);
    const auto Weak = std::weak_ptr<CapacityState>(Value);
    Services.ReportDatagramSession = [Weak](Prism::Tuic::DatagramSessionReport Report)
    {
        if (auto Value = Weak.lock())
            ObserveReport(*Value, std::move(Report));
    };
    Harness.Install(std::move(Services));
    Value->Admission = Harness.Admission();
    auto [ClientProvider, ServerProvider] =
        Prism::Testing::MemoryDatagramProvider::MakePair(Io.get_executor());
    Value->Adapter = std::make_shared<Prism::Quic::DatagramAdapter>(ClientProvider);
    Value->Client = std::make_shared<Prism::Tuic::Dgram<>>(Value->Adapter);
    Harness.SubmitUnidirectional(MakeScriptedStream(Io.get_executor(), MakeAuthWire()).Provider);
    Harness.SubmitExporter(TestExporter);
    Harness.SubmitDatagram(ServerProvider);
    Value->Deadline.expires_after(std::chrono::seconds(10));
    Value->Deadline.async_wait([Value](const auto& Error) { ExpireCapacity(Value, Error); });
    std::exception_ptr Failure;
    Net::co_spawn(Io, ExerciseCapacity(Value),
        [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
    Io.run();

    EXPECT_FALSE(Value->TimedOut);
    EXPECT_FALSE(Failure);
    EXPECT_EQ(Value->Probe->Opened, 64U);
    EXPECT_EQ(Value->Probe->Closed, 64U);
    EXPECT_EQ(Value->Probe->Drained, 64U);
    EXPECT_EQ(Value->Probe->Active, 0U);
    EXPECT_EQ(Value->Report.DatagramCount, 66U);
    EXPECT_EQ(Value->Report.DroppedDatagrams, 1U);
    EXPECT_EQ(Value->Report.UploadedBytes, 65U);
    EXPECT_EQ(Value->Report.DownloadedBytes, 65U);
    EXPECT_EQ(Value->Report.Failure.Code, Prism::Fault::Code::ResourceUnavailable);
    Harness.CloseAndDrain();
}

TEST(TuicPersistentAssociation, DissociateClosesAndJoinsTheNamedAssociation)
{
    Net::io_context Io;
    AdmissionHarness Harness(Io);
    auto Value = std::make_shared<CapacityState>(Io.get_executor());
    Value->ExpectedDownloaded = 2U;
    Value->Probe = std::make_shared<Prism::Testing::TuicAssociation::Probe>();
    const auto Weak = std::weak_ptr<CapacityState>(Value);
    Value->Probe->OnDrained = [Weak]
    {
        if (auto State = Weak.lock())
            (void)State->Dissociated.try_send(boost::system::error_code{});
    };
    Prism::Tuic::AdmissionServices Services;
    Services.Associations = std::make_shared<Prism::Testing::TuicAssociation::Factory>(Value->Probe);
    Services.ReportDatagramSession = [Weak](Prism::Tuic::DatagramSessionReport Report)
    {
        if (auto State = Weak.lock())
            ObserveReport(*State, std::move(Report));
    };
    Harness.Install(std::move(Services));
    Value->Admission = Harness.Admission();
    auto [ClientProvider, ServerProvider] =
        Prism::Testing::MemoryDatagramProvider::MakePair(Io.get_executor());
    Value->Adapter = std::make_shared<Prism::Quic::DatagramAdapter>(ClientProvider);
    Value->Client = std::make_shared<Prism::Tuic::Dgram<>>(Value->Adapter);
    Harness.SubmitUnidirectional(MakeScriptedStream(Io.get_executor(), MakeAuthWire()).Provider);
    Harness.SubmitExporter(TestExporter);
    Harness.SubmitDatagram(ServerProvider);
    Value->Deadline.expires_after(std::chrono::seconds(5));
    Value->Deadline.async_wait([Value](const auto& Error) { ExpireCapacity(Value, Error); });
    std::exception_ptr Failure;
    Net::co_spawn(Io, ExerciseDissociation(Value),
        [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
    Io.run();

    EXPECT_FALSE(Value->TimedOut);
    EXPECT_FALSE(Failure);
    ASSERT_TRUE(Value->Control);
    EXPECT_GE(Value->Control->ReadCalls(), 1U);
    EXPECT_FALSE(Value->Control->IsOpen());
    EXPECT_EQ(Value->Probe->Opened, 2U);
    EXPECT_EQ(Value->Probe->Closed, 2U);
    EXPECT_EQ(Value->Probe->Drained, 2U);
    EXPECT_EQ(Value->Probe->Active, 0U);
    EXPECT_EQ(Value->Report.DatagramCount, 3U);
    EXPECT_EQ(Value->Report.DroppedDatagrams, 0U);
    EXPECT_EQ(Value->Report.UploadedBytes, 3U);
    EXPECT_EQ(Value->Report.DownloadedBytes, 3U);
    EXPECT_TRUE(Value->Report.Failure.Succeeded());
    Harness.CloseAndDrain();
}
