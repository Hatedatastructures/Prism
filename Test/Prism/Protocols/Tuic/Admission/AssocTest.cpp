/** @file AssocTest.cpp @brief TUIC 复用 UDP 端口与多回复生命周期。 */
#include <Prism/Net/Datagram/AssocFact.hpp>
#include <Prism/Protocols/Quic/Datagram/DgramLink.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <TestSupport/Prism/Quic/MemDgram.hpp>
#include <thread>
#include <utility>
#include <vector>

#include "AdmitHelp.hpp"

namespace
{
    using Udp = Net::ip::udp;

    /** @brief 记录关联操作是否在预期线程上执行及其关闭次数。 */
    struct ThreadProbe final
    {
        std::thread::id Expected;
        std::atomic<std::size_t> Wrong{0};
        std::atomic<std::size_t> Closed{0};
        std::atomic<std::size_t> Drained{0};
        std::atomic<std::size_t> Destroyed{0};

        /** @brief 在当前线程不是预期线程时增加错误计数。 */
        auto Check() noexcept
            -> void
        {
            if (std::this_thread::get_id() != Expected)
                Wrong.fetch_add(1, std::memory_order_relaxed);
        }
    };

    /** @brief 保存根执行器、关联执行器和各自的异常。 */
    struct WorkerRun final
    {
        Net::io_context& Root;
        Net::io_context& Child;
        std::shared_ptr<ThreadProbe> Probe;
        std::promise<void> Started;
        std::exception_ptr RootFailure;
        std::exception_ptr WorkerFailure;
    };

    /**
     * @brief 在子线程中运行关联执行器并记录异常。
     * @param Value 保存执行器、启动信号和结果的状态。
     */
    auto RunAssociationWorker(WorkerRun& Value)
        -> void
    {
        Value.Probe->Expected = std::this_thread::get_id();
        Value.Started.set_value();
        try
        {
            Value.Child.run();
        }
        catch (...)
        {
            Value.WorkerFailure = std::current_exception();
        }
    }

    /**
     * @brief 同时驱动根执行器与关联线程并等待线程退出。
     * @param Value 保存执行器及异常的状态。
     */
    auto RunWorkers(WorkerRun& Value)
        -> void
    {
        auto Work = Net::make_work_guard(Value.Child);
        std::thread Worker(RunAssociationWorker, std::ref(Value));
        Value.Started.get_future().wait();
        try
        {
            Value.Root.run();
        }
        catch (...)
        {
            Value.RootFailure = std::current_exception();
        }
        Work.reset();
        Worker.join();
    }

    /** @brief 转发数据报关联操作并记录调用线程与资源退休。 */
    class CheckedAssociation final : public Prism::Contract::DgramAssoc
    {
    public:
        CheckedAssociation(std::unique_ptr<Prism::Contract::DgramAssoc> Inner,
            std::shared_ptr<ThreadProbe> Probe)
            : Inner_(std::move(Inner)), Probe_(std::move(Probe))
        {
        }

        ~CheckedAssociation() override
        {
            Probe_->Check();
            Probe_->Destroyed.fetch_add(1, std::memory_order_relaxed);
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

        [[nodiscard]] auto TrySend(const Udp::endpoint& Target, std::span<const std::uint8_t> Payload)
            -> Prism::Contract::DatagramSendResult override
        {
            Probe_->Check();
            return Inner_->TrySend(Target, Payload);
        }

        [[nodiscard]] auto Send(Udp::endpoint Target, std::span<const std::uint8_t> Payload)
            -> Net::awaitable<Prism::Contract::DatagramSendResult> override
        {
            Probe_->Check();
            return Inner_->Send(std::move(Target), Payload);
        }

        [[nodiscard]] auto Receive(Prism::Contract::DatagramAddressFamily Family,
            std::span<std::uint8_t> Data)
            -> Net::awaitable<Prism::Contract::DatagramReceiveResult> override
        {
            Probe_->Check();
            return Inner_->Receive(Family, Data);
        }

        [[nodiscard]] auto ReceivePacket(Prism::Contract::DatagramAddressFamily Family,
            std::span<std::uint8_t> Data)
            -> Net::awaitable<Prism::Contract::DatagramPacketResult> override
        {
            Probe_->Check();
            return Inner_->ReceivePacket(Family, Data);
        }

        [[nodiscard]] auto Close() noexcept
            -> std::expected<void, Prism::Fault::Failure> override
        {
            Probe_->Check();
            Probe_->Closed.fetch_add(1, std::memory_order_relaxed);
            return Inner_->Close();
        }

        [[nodiscard]] auto Drain()
            -> Net::awaitable<std::expected<void, Prism::Fault::Failure>> override
        {
            Probe_->Check();
            Probe_->Drained.fetch_add(1, std::memory_order_relaxed);
            return Inner_->Drain();
        }

    private:
        std::unique_ptr<Prism::Contract::DgramAssoc> Inner_;
        std::shared_ptr<ThreadProbe> Probe_;
    };

    /** @brief 记录关联创建时使用的执行器并包装创建结果。 */
    class RecordingFactory final : public Prism::Contract::DatagramAssociationFactory
    {
    public:
        [[nodiscard]] auto Open(Net::any_io_executor Executor,
            Prism::Contract::DatagramAssociationLimits Limits)
            -> std::expected<std::unique_ptr<Prism::Contract::DgramAssoc>,
                Prism::Fault::Failure> override
        {
            Probe->Check();
            Executors.push_back(Executor);
            auto Opened = Inner_.Open(std::move(Executor), Limits);
            if (!Opened)
                return std::unexpected(Opened.error());
            return std::unique_ptr<Prism::Contract::DgramAssoc>(
                std::make_unique<CheckedAssociation>(std::move(*Opened), Probe));
        }

        [[nodiscard]] auto Resolve(Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Udp::endpoint, Prism::Fault::Failure>> override
        {
            return Inner_.Resolve(std::move(Target));
        }

        std::vector<Net::any_io_executor> Executors;
        std::shared_ptr<ThreadProbe> Probe = std::make_shared<ThreadProbe>();

    private:
        Prism::Network::AssocFact Inner_{nullptr};
    };

    /** @brief 保存端口复用场景的套接字、会话和观察结果。 */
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
        std::shared_ptr<Prism::Tuic::ConnAdmit> Admission;
        std::shared_ptr<Prism::Quic::DgramLink> ClientAdapter;
        std::shared_ptr<Prism::Tuic::Dgram<>> Client;
        std::array<Udp::endpoint, 3> Senders{};
        std::vector<Prism::Tuic::ReceivedDatagram> Replies;
        Prism::Tuic::DatagramSessionReport Report;
        std::uint64_t Downloaded{0};
        std::exception_ptr TargetError;
        bool TimedOut{false};
    };

    auto ServeFirst(std::shared_ptr<State> Value)
        -> Net::awaitable<void>
    {
        std::array<std::array<std::uint8_t, 1>, 3> Bytes{};
        std::array<Udp::endpoint, 3> Peers{};
        for (std::size_t Index = 0; Index < Bytes.size(); ++Index)
        {
            const auto Count = co_await Value->First.async_receive_from(Net::buffer(Bytes[Index]),
                Peers[Index], Net::use_awaitable);
            EXPECT_EQ(Count, 1U);
            const auto Slot = Prism::Testing::TuicAssociation::SelectReceiveSlot(Bytes[Index][0]);
            EXPECT_TRUE(Bytes[Index][0] == 0xA1U || Bytes[Index][0] == 0xA3U || Bytes[Index][0] == 0xB1U);
            Value->Senders[Slot] = Peers[Index];
        }
        for (std::size_t Index = Bytes.size(); Index != 0U; --Index)
            (void)co_await Value->First.async_send_to(Net::buffer(Bytes[Index - 1U]), Peers[Index - 1U],
                Net::use_awaitable);
        const std::array<std::uint8_t, 1> Extra{0xF1U};
        (void)co_await Value->Other.async_send_to(Net::buffer(Extra), Value->Senders[0], Net::use_awaitable);
    }

    auto ServeSecond(std::shared_ptr<State> Value)
        -> Net::awaitable<void>
    {
        std::array<std::uint8_t, 1> Bytes{};
        const auto Count = co_await Value->Second.async_receive_from(Net::buffer(Bytes), Value->Senders[2],
            Net::use_awaitable);
        EXPECT_EQ(Count, 1U);
        EXPECT_EQ(Bytes[0], 0xA2U);
        (void)co_await Value->Second.async_send_to(Net::buffer(Bytes), Value->Senders[2], Net::use_awaitable);
    }

    auto SendInputs(std::shared_ptr<State> Value)
        -> Net::awaitable<void>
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

    auto Exercise(std::shared_ptr<State> Value)
        -> Net::awaitable<void>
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

    auto Expire(std::shared_ptr<State> Value, const boost::system::error_code& Error)
        -> void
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

    auto ObserveReport(State& Value, Prism::Tuic::DatagramSessionReport Report)
        -> void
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
    /** @brief 保存关联容量、解除关联及关闭场景的共享状态。 */
    struct CapacityState final
    {
        explicit CapacityState(Net::any_io_executor Executor)
            : Deadline(Executor), Dissociated(Executor, 1), ReplyAccounted(Executor, 1)
        {
        }
        Net::steady_timer Deadline;
        Gate Dissociated;
        Gate ReplyAccounted;
        std::shared_ptr<Prism::Tuic::ConnAdmit> Admission;
        std::shared_ptr<Prism::Quic::DgramLink> Adapter;
        std::shared_ptr<Prism::Tuic::Dgram<>> Client;
        std::shared_ptr<ScriptIo> Control;
        std::shared_ptr<Prism::Testing::TuicAssociation::Probe> Probe;
        Prism::Tuic::DatagramSessionReport Report;
        std::uint64_t Downloaded{0};
        std::uint64_t ExpectedDownloaded{65};
        bool TimedOut{false};
    };

    auto ObserveReport(CapacityState& Value, Prism::Tuic::DatagramSessionReport Report)
        -> void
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

    auto ExerciseCapacity(std::shared_ptr<CapacityState> Value)
        -> Net::awaitable<void>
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

    auto ExpireCapacity(std::shared_ptr<CapacityState> Value, const boost::system::error_code& Error)
        -> void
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

    auto ExerciseDissociation(std::shared_ptr<CapacityState> Value)
        -> Net::awaitable<void>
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
            const auto Slot = Prism::Testing::TuicAssociation::SelectAssociationIndex(Reply.AssocId, 17U);
            EXPECT_TRUE(Reply.AssocId == 17U || Reply.AssocId == 18U);
            EXPECT_FALSE(Seen[Slot]);
            Seen[Slot] = true;
            EXPECT_EQ(std::vector<std::uint8_t>(Reply.Payload.begin(), Reply.Payload.end()),
                (std::vector<std::uint8_t>{Prism::Testing::TuicAssociation::SelectSlotPayload(Slot)}));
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
    Net::io_context AssociationIo;
    AdmissionHarness Harness(Io);
    auto Value = std::make_shared<State>(Io.get_executor());
    const auto FirstPort = Value->First.local_endpoint().port();
    const auto SecondPort = Value->Second.local_endpoint().port();
    const auto OtherPort = Value->Other.local_endpoint().port();
    Prism::Tuic::AdmissionServices Services;
    const auto Factory = std::make_shared<RecordingFactory>();
    Services.Associations = Factory;
    const auto FirstAssociationExecutor = Net::any_io_executor(Net::make_strand(AssociationIo));
    const auto ThirdAssociationExecutor = Net::any_io_executor(Net::make_strand(AssociationIo));
    Services.AssociationExecutors = std::make_shared<const Prism::Contract::QuicExecutorPool>(
        Prism::Contract::QuicExecutorPool{{Prism::WorkerId{1}, FirstAssociationExecutor},
            {Prism::WorkerId{2}, {}}, {Prism::WorkerId{3}, ThirdAssociationExecutor}});
    Harness.SetMetadata(Prism::Contract::ReqMeta{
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
        Prism::Testing::MemDgram::MakePair(Io.get_executor());
    Value->ClientAdapter = std::make_shared<Prism::Quic::DgramLink>(ClientProvider);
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
    WorkerRun Run{Io, AssociationIo, Factory->Probe, {}, {}, {}};
    RunWorkers(Run);

    EXPECT_FALSE(Run.RootFailure);
    EXPECT_FALSE(Run.WorkerFailure);
    EXPECT_EQ(Factory->Probe->Wrong.load(), 0U);
    EXPECT_GE(Factory->Probe->Closed.load(), 2U);
    EXPECT_EQ(Factory->Probe->Drained.load(), 2U);
    EXPECT_EQ(Factory->Probe->Destroyed.load(), 2U);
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
    const std::array<std::uint16_t, 3> Ports{FirstPort, SecondPort, OtherPort};
    for (const auto& Reply : Value->Replies)
    {
        ASSERT_EQ(Reply.Payload.size(), 1U);
        const auto Byte = Reply.Payload.front();
        const auto Found = std::find(Expected.begin(), Expected.end(), Byte);
        ASSERT_NE(Found, Expected.end());
        const auto Index = static_cast<std::size_t>(Found - Expected.begin());
        EXPECT_FALSE(Seen[Index]);
        Seen[Index] = true;
        EXPECT_EQ(Reply.AssocId, Prism::Testing::TuicAssociation::SelectAssociationId(Byte));
        EXPECT_EQ(Reply.Target.Type, Prism::Tuic::AddressType::Ipv4);
        EXPECT_EQ(Reply.Target.Host, "127.0.0.1");
        EXPECT_EQ(Reply.Target.Port, Prism::Testing::TuicAssociation::SelectAssociationPort(Byte, Ports));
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
        Prism::Testing::MemDgram::MakePair(Io.get_executor());
    Value->Adapter = std::make_shared<Prism::Quic::DgramLink>(ClientProvider);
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
        Prism::Testing::MemDgram::MakePair(Io.get_executor());
    Value->Adapter = std::make_shared<Prism::Quic::DgramLink>(ClientProvider);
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

namespace
{
    /** @brief 在关联线程上模拟创建失败并通知根执行器。 */
    class FailingOpenFactory final : public Prism::Contract::DatagramAssociationFactory
    {
    public:
        FailingOpenFactory(Net::any_io_executor Root, std::weak_ptr<CapacityState> Value,
            std::shared_ptr<ThreadProbe> Thread)
            : Root_(std::move(Root)), Value_(std::move(Value)), Thread_(std::move(Thread))
        {
        }

        [[nodiscard]] auto Open(Net::any_io_executor, Prism::Contract::DatagramAssociationLimits)
            -> std::expected<std::unique_ptr<Prism::Contract::DgramAssoc>,
                Prism::Fault::Failure> override
        {
            Thread_->Check();
            ++Calls;
            Net::post(Root_,
                [Value = Value_]
                {
                    if (const auto State = Value.lock())
                        (void)State->Dissociated.try_send(boost::system::error_code{});
                });
            return std::unexpected(
                Prism::Fault::FromNative(std::make_error_code(std::errc::permission_denied)));
        }

        [[nodiscard]] auto Resolve(Prism::Network::Target)
            -> Net::awaitable<std::expected<Udp::endpoint, Prism::Fault::Failure>> override
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }

        std::atomic<std::size_t> Calls{0};

    private:
        Net::any_io_executor Root_;
        std::weak_ptr<CapacityState> Value_;
        std::shared_ptr<ThreadProbe> Thread_;
    };

    auto ExerciseFailedOpen(std::shared_ptr<CapacityState> Value)
        -> Net::awaitable<void>
    {
        const Prism::Tuic::Address Target{Prism::Tuic::AddressType::Ipv4, "127.0.0.1", 9U};
        Prism::Tuic::DatagramSendRequest Request{17U, Target, Prism::Tuic::DatagramPayload{0x41U}};
        EXPECT_TRUE((co_await Value->Client->AsyncSendTo(std::move(Request))).Succeeded());
        co_await Value->Dissociated.async_receive(Net::use_awaitable);
        Value->Admission->Close();
        Value->Admission->OnClosed();
        EXPECT_TRUE(co_await Value->Admission->Drain());
        EXPECT_TRUE(Value->Client->Close());
        EXPECT_TRUE(co_await Value->Client->Activity()->Drain());
        EXPECT_TRUE(co_await Value->Adapter->Activity()->Drain());
        (void)Value->Deadline.cancel();
    }
} // namespace

TEST(TuicPersistentAssociation, OpenFailureOnChildExecutorRetiresPendingAssociation)
{
    Net::io_context Io;
    Net::io_context AssociationIo;
    AdmissionHarness Harness(Io);
    const auto Value = std::make_shared<CapacityState>(Io.get_executor());
    const auto Thread = std::make_shared<ThreadProbe>();
    const auto Factory = std::make_shared<FailingOpenFactory>(Io.get_executor(), Value, Thread);
    Prism::Tuic::AdmissionServices Services;
    Services.Associations = Factory;
    Services.AssociationExecutors =
        std::make_shared<const Prism::Contract::QuicExecutorPool>(Prism::Contract::QuicExecutorPool{
            {Prism::WorkerId{1}, Net::any_io_executor(Net::make_strand(AssociationIo))}});
    const auto Weak = std::weak_ptr<CapacityState>(Value);
    Services.ReportDatagramSession = [Weak](Prism::Tuic::DatagramSessionReport Report)
    {
        if (const auto State = Weak.lock())
            ObserveReport(*State, std::move(Report));
    };
    Harness.Install(std::move(Services));
    Value->Admission = Harness.Admission();
    auto [ClientProvider, ServerProvider] =
        Prism::Testing::MemDgram::MakePair(Io.get_executor());
    Value->Adapter = std::make_shared<Prism::Quic::DgramLink>(ClientProvider);
    Value->Client = std::make_shared<Prism::Tuic::Dgram<>>(Value->Adapter);
    Harness.SubmitUnidirectional(MakeScriptedStream(Io.get_executor(), MakeAuthWire()).Provider);
    Harness.SubmitExporter(TestExporter);
    Harness.SubmitDatagram(ServerProvider);
    Value->Deadline.expires_after(std::chrono::seconds(5));
    Value->Deadline.async_wait([Value](const auto& Error) { ExpireCapacity(Value, Error); });
    std::exception_ptr Failure;
    Net::co_spawn(Io, ExerciseFailedOpen(Value),
        [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
    WorkerRun Run{Io, AssociationIo, Thread, {}, {}, {}};
    RunWorkers(Run);
    EXPECT_FALSE(Run.RootFailure);
    EXPECT_FALSE(Run.WorkerFailure);
    EXPECT_FALSE(Value->TimedOut);
    EXPECT_FALSE(Failure);
    EXPECT_EQ(Thread->Wrong.load(), 0U);
    EXPECT_EQ(Factory->Calls.load(), 1U);
    EXPECT_EQ(Value->Report.Failure.Native, std::make_error_code(std::errc::permission_denied));
    EXPECT_EQ(Value->Report.DroppedDatagrams, 1U);
    Harness.CloseAndDrain();
}
