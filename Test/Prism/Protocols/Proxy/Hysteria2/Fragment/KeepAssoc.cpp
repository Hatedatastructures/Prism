/** @file KeepAssoc.cpp @brief Hysteria2 持久关联与真实 UDP socket 的生命周期。 */
#include <Prism/Account/Account.hpp>
#include <Prism/Account/Auth/Port.hpp>
#include <Prism/Infra/Memory/Pointer.hpp>
#include <Prism/Network/Packet/AssociationFactory.hpp>
#include <Prism/Protocols/Http/V3/Auth.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Http3Auth.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Packet/Fragments.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Packet/Packet.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Packet/Session.hpp>
#include <Prism/Protocols/Transport/Quic/PacketLink.hpp>

#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <TestSupport/Prism/Ingress/ProvAcct.hpp>
#include <TestSupport/Prism/Provider/QuicMemDgram.hpp>
#include <thread>
#include <utility>
#include <vector>

#include "../Assoc/AssocWatch.hpp"
#include "../Session/UdpIo.hpp"

namespace
{
    /** @brief 保存关联测试的事件循环、线程探针和异常。 */
    struct WorkerRun final
    {
        Net::io_context& Root;
        Net::io_context& Child;
        std::shared_ptr<ThreadProbe> Probe;
        std::promise<void> Started;
        std::exception_ptr RootFailure;
        std::exception_ptr WorkerFailure;
    };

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
    namespace Hysteria = Prism::Hysteria2;

    [[nodiscard]] auto AuthRequest()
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

    /** @brief 保存测试收到的回复来源、负载和会话编号。 */
    struct ReceivedReply final
    {
        Hysteria::Address Source;
        Hysteria::DatagramPayload Payload;
        std::uint32_t SessionId{0};
    };

    /** @brief 持有持久关联测试的套接字和同步状态。 */
    struct TestState final
    {
        explicit TestState(Net::any_io_executor Executor)
            : Target(Executor, Udp::endpoint(Net::ip::address_v4::loopback(), 0)),
              OtherSource(Executor, Udp::endpoint(Net::ip::address_v4::loopback(), 0)),
              SecondTarget(Executor, Udp::endpoint(Net::ip::address_v4::loopback(), 0)), Deadline(Executor),
              ChildDone(Executor, 1), TargetDone(Executor, 1)
        {
        }

        Udp::socket Target;
        Udp::socket OtherSource;
        Udp::socket SecondTarget;
        Net::steady_timer Deadline;
        Net::experimental::channel<void(boost::system::error_code, bool)> ChildDone;
        Net::experimental::channel<void(boost::system::error_code, bool)> TargetDone;
        std::shared_ptr<Hysteria::DatagramSession> Child;
        std::shared_ptr<Hysteria::Dgram<>> Client;
        std::shared_ptr<Prism::Quic::DgramLink> ClientAdapter;
        std::array<Udp::endpoint, 4> Senders{};
        std::vector<ReceivedReply> Replies;
        Hysteria::DatagramSessionReport Report;
        std::exception_ptr ChildError;
        std::exception_ptr TargetError;
        bool TimedOut{false};
    };

    auto ServeUdp(std::shared_ptr<TestState> State)
        -> Net::awaitable<void>
    {
        State->Senders[0] = co_await ReceiveUdp(State->Target, 0xA1U);
        State->Senders[1] = co_await ReceiveUdp(State->OtherSource, 0xB1U);
        State->Senders[2] = co_await ReceiveUdp(State->Target, 0xA2U);
        // OtherSource 是 session 22 的目标，但尚不是 session 11 的目标。
        co_await SendUdp(State->OtherSource, State->Senders[0], 0xE0U);
        co_await SendUdp(State->Target, State->Senders[0], 0xF1U);
        co_await SendUdp(State->Target, State->Senders[0], 0xA1U);
        co_await SendUdp(State->Target, State->Senders[0], 0xA2U);
        co_await SendUdp(State->OtherSource, State->Senders[1], 0xB1U);
        State->Senders[3] = co_await ReceiveUdp(State->SecondTarget, 0xC1U);
        co_await SendUdp(State->SecondTarget, State->Senders[3], 0xC1U);
        co_await SendUdp(State->Target, State->Senders[3], 0xF2U);
    }

    auto SendInputs(std::shared_ptr<TestState> State, Hysteria::Address Target, Hysteria::Address OtherTarget)
        -> Net::awaitable<bool>
    {
        const std::array<std::uint8_t, 1> First{0xA1U};
        const std::array<std::uint8_t, 1> Second{0xB1U};
        const std::array<std::uint8_t, 1> Third{0xA2U};
        const auto A = co_await State->Client->AsyncSendTo(Target, First, 11U);
        const auto B = co_await State->Client->AsyncSendTo(OtherTarget, Second, 22U);
        const auto C = co_await State->Client->AsyncSendTo(Target, Third, 11U);
        EXPECT_TRUE(A.Succeeded());
        EXPECT_TRUE(B.Succeeded());
        EXPECT_TRUE(C.Succeeded());
        co_return A.Succeeded() && B.Succeeded() && C.Succeeded();
    }

    [[nodiscard]] auto ReceiveReplies(std::shared_ptr<TestState> State, std::size_t Count)
        -> Net::awaitable<bool>
    {
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            ReceivedReply Reply;
            const auto Error =
                co_await State->Client->AsyncReceiveFrom(Reply.Source, Reply.Payload, Reply.SessionId);
            EXPECT_EQ(Error, Prism::Error::None);
            if (Error != Prism::Error::None)
                co_return false;
            State->Replies.push_back(std::move(Reply));
        }
        co_return true;
    }

    auto Exercise(std::shared_ptr<TestState> State)
        -> Net::awaitable<void>
    {
        const Hysteria::Address Target{Hysteria::AddressType::Ipv4, "127.0.0.1",
            State->Target.local_endpoint().port()};
        const Hysteria::Address OtherTarget{Hysteria::AddressType::Ipv4, "127.0.0.1",
            State->OtherSource.local_endpoint().port()};
        const Hysteria::Address SecondTarget{Hysteria::AddressType::Ipv4, "127.0.0.1",
            State->SecondTarget.local_endpoint().port()};
        if (co_await SendInputs(State, Target, OtherTarget))
        {
            if (co_await ReceiveReplies(State, 4))
            {
                const std::array<std::uint8_t, 1> Payload{0xC1U};
                const auto Sent = co_await State->Client->AsyncSendTo(SecondTarget, Payload, 11U);
                EXPECT_TRUE(Sent.Succeeded());
                if (Sent.Succeeded())
                    (void)co_await ReceiveReplies(State, 2);
            }
        }
        const auto Closed = State->Child->Close();
        EXPECT_TRUE(Closed);
        EXPECT_TRUE(co_await State->Child->Drain());
        const auto ChildFinished = co_await State->ChildDone.async_receive(Net::use_awaitable);
        const auto TargetFinished = co_await State->TargetDone.async_receive(Net::use_awaitable);
        EXPECT_TRUE(ChildFinished);
        EXPECT_TRUE(TargetFinished);
        EXPECT_TRUE(State->Child->IsRetired());
        EXPECT_TRUE(State->Client->Close());
        EXPECT_TRUE(co_await State->Client->Activity()->Drain());
        EXPECT_TRUE(co_await State->ClientAdapter->Activity()->Drain());
        boost::system::error_code Error;
        (void)State->Deadline.cancel();
        State->Target.close(Error);
        State->OtherSource.close(Error);
        State->SecondTarget.close(Error);
    }

    auto Expire(std::shared_ptr<TestState> State, const boost::system::error_code& Error)
        -> void
    {
        if (Error)
            return;
        State->TimedOut = true;
        (void)State->Child->Close();
        (void)State->Client->Cancel();
        (void)State->Client->Close();
        boost::system::error_code Ignored;
        State->Target.cancel(Ignored);
        State->OtherSource.cancel(Ignored);
        State->SecondTarget.cancel(Ignored);
    }

    /**
     * @brief 检查事件循环和数据报关联的退休结果。
     * @param Run 两个事件循环的执行结果。
     * @param Probe 关联关闭、排空和析构的记录。
     */
    auto ExpectWorkerRetirement(const WorkerRun& Run, const ThreadProbe& Probe)
        -> void
    {
        EXPECT_FALSE(Run.RootFailure);
        EXPECT_FALSE(Run.WorkerFailure);
        EXPECT_EQ(Probe.Wrong.load(), 0U);
        EXPECT_GE(Probe.Closed.load(), 2U);
        EXPECT_EQ(Probe.Drained.load(), 2U);
        EXPECT_EQ(Probe.Destroyed.load(), 2U);
    }

    /**
     * @brief 检查测试协程和目标任务的完成结果。
     * @param State 记录超时和任务错误的场景状态。
     * @param Failure 测试协程的异常。
     */
    auto ExpectTaskRetirement(const TestState& State, const std::exception_ptr& Failure)
        -> void
    {
        EXPECT_FALSE(State.TimedOut);
        EXPECT_FALSE(Failure);
        EXPECT_FALSE(State.ChildError);
        EXPECT_FALSE(State.TargetError);
    }
} // namespace

[[nodiscard]] auto ExpectedSessionId(const std::uint8_t Byte)
    -> std::uint16_t
{
    if (Byte == 0xB1U)
    {
        return 22U;
    }
    return 11U;
}

[[nodiscard]] auto ExpectedSourcePort(const std::uint8_t Byte, const std::array<std::uint16_t, 3>& Ports)
    -> std::uint16_t
{
    if (Byte == 0xB1U)
    {
        return Ports[2];
    }
    if (Byte == 0xC1U)
    {
        return Ports[1];
    }
    return Ports[0];
}

TEST(Hysteria2PersistentDatagram, ReusesSocketsSeparatesSessionsAndRetiresReceivers)
{
    Net::io_context Io;
    Net::io_context AssociationIo;
    const auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
    auto State = std::make_shared<TestState>(Executor);
    const auto ServerPort = State->Target.local_endpoint().port();
    const auto OtherPort = State->OtherSource.local_endpoint().port();
    const auto SecondPort = State->SecondTarget.local_endpoint().port();
    auto Accounts = Prism::Testing::ProviderAccount(Prism::Account::Credential::Token("secret"),
        Prism::AccountId{42}, {.MaxConnections = 1, .MaxStreams = 1});
    auto Auth = std::make_shared<Hysteria::Http3Auth>(
        Hysteria::Http3AuthSessionOptions{Executor, Accounts->Authenticator});
    ASSERT_TRUE(Auth->HandleRequest(AuthRequest()));
    auto Lease = Auth->AcquireStream();
    ASSERT_TRUE(Lease);
    auto [ClientProvider, ServerProvider] = Prism::Testing::MemDgram::MakePair(Executor);
    State->ClientAdapter = std::make_shared<Prism::Quic::DgramLink>(ClientProvider);
    State->Client = std::make_shared<Hysteria::Dgram<>>(State->ClientAdapter);
    const auto Weak = std::weak_ptr<TestState>(State);
    Hysteria::AdmissionServices Services;
    const auto Factory = std::make_shared<RecordingFactory>();
    Services.Associations = Factory;
    const auto FirstAssociationExecutor = Net::any_io_executor(Net::make_strand(AssociationIo));
    const auto ThirdAssociationExecutor = Net::any_io_executor(Net::make_strand(AssociationIo));
    auto AssociationPool = std::make_shared<const Prism::Contract::QuicExecutorPool>(
        Prism::Contract::QuicExecutorPool{{Prism::WorkerId{1}, FirstAssociationExecutor},
            {Prism::WorkerId{2}, {}}, {Prism::WorkerId{3}, ThirdAssociationExecutor}});
    Services.AssociationExecutors = AssociationPool;
    Services.ReportDatagram = [Weak](Hysteria::DatagramSessionReport Report)
    {
        if (auto State = Weak.lock(); State && Report.Kind == Prism::Foundation::TrafficEventKind::Completed)
            State->Report = std::move(Report);
    };
    auto Options = Hysteria::DatagramSession::Options{.Executor = Executor,
        .Provider = ServerProvider,
        .Lease = std::move(*Lease),
        .AccountId = Auth->AccountId(),
        .Services = std::move(Services),
        .Completed = [Weak](std::exception_ptr Error)
        {
            if (auto State = Weak.lock())
            {
                State->ChildError = std::move(Error);
                (void)State->ChildDone.try_send(boost::system::error_code{}, true);
            }
        }};
    Options.Metadata.TaskIdentity.SessionId = Prism::SessionId{1};
    Options.AssociationExecutors = AssociationPool;
    Options.AssociationExecutorOffset = 1U;
    State->Child = Hysteria::DatagramSession::Create(std::move(Options));
    ASSERT_TRUE(State->Child);
    State->Child->Start();
    Net::co_spawn(Executor, ServeUdp(State),
        [State](std::exception_ptr Error)
        {
            State->TargetError = std::move(Error);
            (void)State->TargetDone.try_send(boost::system::error_code{}, true);
        });
    State->Deadline.expires_after(std::chrono::seconds(5));
    State->Deadline.async_wait([State](const boost::system::error_code& Error) { Expire(State, Error); });
    std::exception_ptr Failure;
    Net::co_spawn(Executor, Exercise(State),
        [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
    WorkerRun Run{Io, AssociationIo, Factory->Probe, {}, {}, {}};
    RunWorkers(Run);

    ExpectWorkerRetirement(Run, *Factory->Probe);
    ExpectTaskRetirement(*State, Failure);
    ASSERT_EQ(Factory->Opened.size(), 2U);
    ASSERT_EQ(Factory->Executors.size(), 2U);
    EXPECT_EQ(Factory->Executors[0], ThirdAssociationExecutor);
    EXPECT_EQ(Factory->Executors[1], FirstAssociationExecutor);
    for (const auto& Limits : Factory->Opened)
    {
        EXPECT_EQ(Limits.Sources, Prism::Contract::DatagramSourcePolicy::Contacted);
        EXPECT_EQ(Limits.MaxPeers, 256U);
    }
    ASSERT_EQ(State->Replies.size(), 6U);
    EXPECT_EQ(State->Senders[0], State->Senders[2]);
    EXPECT_EQ(State->Senders[0], State->Senders[3]);
    EXPECT_NE(State->Senders[0], State->Senders[1]);
    const std::array<std::uint8_t, 6> Expected{0xA1U, 0xB1U, 0xA2U, 0xF1U, 0xC1U, 0xF2U};
    const std::array<std::uint16_t, 3> Ports{ServerPort, SecondPort, OtherPort};
    std::array<bool, 6> Seen{};
    for (const auto& Reply : State->Replies)
    {
        ASSERT_EQ(Reply.Payload.size(), 1U);
        const auto Byte = Reply.Payload.front();
        EXPECT_NE(Byte, 0xE0U);
        const auto Match = std::find(Expected.begin(), Expected.end(), Byte);
        ASSERT_NE(Match, Expected.end());
        const auto Index = static_cast<std::size_t>(Match - Expected.begin());
        EXPECT_FALSE(Seen[Index]);
        Seen[Index] = true;
        EXPECT_EQ(Reply.SessionId, ExpectedSessionId(Byte));
        EXPECT_EQ(Reply.Source.Type, Hysteria::AddressType::Ipv4);
        EXPECT_EQ(Reply.Source.Host, "127.0.0.1");
        EXPECT_EQ(Reply.Source.Port, ExpectedSourcePort(Byte, Ports));
    }
    EXPECT_TRUE(std::all_of(Seen.begin(), Seen.end(), [](bool Value) { return Value; }));
    EXPECT_EQ(State->Report.ValidDatagrams, 4U);
    EXPECT_EQ(State->Report.DroppedDatagrams, 0U);
    EXPECT_EQ(State->Report.UploadedBytes, 4U);
    EXPECT_EQ(State->Report.DownloadedBytes, 6U);
    ASSERT_NE(State->Senders[0].port(), 0U);
    ASSERT_NE(State->Senders[1].port(), 0U);
    Udp::socket FirstProbe(Io);
    Udp::socket SecondProbe(Io);
    boost::system::error_code Error;
    FirstProbe.open(Udp::v4(), Error);
    ASSERT_FALSE(Error);
    FirstProbe.bind(State->Senders[0], Error);
    EXPECT_FALSE(Error);
    SecondProbe.open(Udp::v4(), Error);
    ASSERT_FALSE(Error);
    SecondProbe.bind(State->Senders[1], Error);
    EXPECT_FALSE(Error);
    Auth->Close();
}

namespace
{
    /** @brief 转发 IPv6 首片后等待释放信号，并记录成功转发的分片。 */
    class GatedReplyProvider final : public Prism::Quic::DatagramProvider
    {
    public:
        /** @brief 记录测试数据报分片的编号、顺序和地址。 */
        struct FragmentRecord final
        {
            std::uint16_t PacketId;
            std::uint8_t Index;
            std::uint8_t Count;
            std::string Address;
        };

        GatedReplyProvider(std::shared_ptr<Prism::Quic::DatagramProvider> Inner,
            Net::any_io_executor Executor)
            : Inner_(std::move(Inner)), FirstFragment_(Executor, 1), Ipv4Sent_(Executor, 1),
              Release_(std::move(Executor), 1)
        {
        }

        [[nodiscard]] auto Executor() const
            -> Net::any_io_executor override
        {
            return Inner_->Executor();
        }

        [[nodiscard]] auto Receive(std::span<std::byte> Buffer, std::error_code& Error)
            -> Net::awaitable<std::size_t> override
        {
            co_return co_await Inner_->Receive(Buffer, Error);
        }

        [[nodiscard]] auto Send(std::span<const std::byte> Buffer, std::error_code& Error)
            -> Net::awaitable<std::size_t> override
        {
            bool IsIpv6First = false;
            bool IsIpv4 = false;
            std::optional<FragmentRecord> Record;
            {
                const auto Data = std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(Buffer.data()), Buffer.size());
                const auto Fragment = Hysteria::Detail::ParseReferenceUdpFragment(Data);
                IsIpv6First = Fragment && Fragment->FragmentCount > 1U && Fragment->FragmentId == 0U &&
                    Fragment->Address.starts_with('[');
                IsIpv4 = Fragment && !Fragment->Address.starts_with('[');
                if (Fragment)
                    Record.emplace(Fragment->PacketId, Fragment->FragmentId, Fragment->FragmentCount,
                        std::string(Fragment->Address));
            }
            const auto Sent = co_await Inner_->Send(Buffer, Error);
            if (Error || Sent != Buffer.size())
                co_return Sent;
            if (Record)
                Fragments.push_back(std::move(*Record));
            if (IsIpv6First)
            {
                (void)FirstFragment_.try_send(boost::system::error_code{});
                boost::system::error_code GateError;
                co_await Release_.async_receive(Net::redirect_error(Net::use_awaitable, GateError));
                if (GateError)
                    Error = static_cast<std::error_code>(GateError);
            }
            else if (IsIpv4)
                (void)Ipv4Sent_.try_send(boost::system::error_code{});
            co_return Sent;
        }

        auto Close()
            -> void override
        {
            FirstFragment_.close();
            Ipv4Sent_.close();
            Release_.close();
            Inner_->Close();
        }

        auto Cancel()
            -> void override
        {
            FirstFragment_.cancel();
            Ipv4Sent_.cancel();
            Release_.cancel();
            Inner_->Cancel();
        }

        [[nodiscard]] auto IsClosed() const noexcept
            -> bool override
        {
            return Inner_->IsClosed();
        }

        auto WaitFirstFragment()
            -> Net::awaitable<void>
        {
            co_await FirstFragment_.async_receive(Net::use_awaitable);
        }

        auto WaitIpv4()
            -> Net::awaitable<void>
        {
            co_await Ipv4Sent_.async_receive(Net::use_awaitable);
        }

        auto Release()
            -> void
        {
            (void)Release_.try_send(boost::system::error_code{});
        }

        std::vector<FragmentRecord> Fragments;

    private:
        std::shared_ptr<Prism::Quic::DatagramProvider> Inner_;
        Net::experimental::channel<void(boost::system::error_code)> FirstFragment_;
        Net::experimental::channel<void(boost::system::error_code)> Ipv4Sent_;
        Net::experimental::channel<void(boost::system::error_code)> Release_;
    };

    /** @brief 持有跨地址族回复测试的套接字和状态。 */
    struct CrossReplyState final
    {
        explicit CrossReplyState(Net::any_io_executor Executor)
            : Ipv4(Executor, Udp::endpoint(Net::ip::address_v4::loopback(), 0)),
              Ipv6(Executor, Udp::endpoint(Net::ip::address_v6::loopback(), 0)), Deadline(Executor),
              TargetDone(Executor, 1), ChildDone(std::move(Executor), 1)
        {
            Large.fill(0xA7U);
        }

        Udp::socket Ipv4;
        Udp::socket Ipv6;
        Net::steady_timer Deadline;
        Net::experimental::channel<void(boost::system::error_code)> TargetDone;
        Net::experimental::channel<void(boost::system::error_code)> ChildDone;
        std::shared_ptr<GatedReplyProvider> Gate;
        std::shared_ptr<Hysteria::DatagramSession> Child;
        std::shared_ptr<Hysteria::Dgram<>> Client;
        std::shared_ptr<Prism::Quic::DgramLink> ClientAdapter;
        std::array<std::uint8_t, 1500> Large{};
        std::vector<ReceivedReply> Replies;
        std::exception_ptr TargetError;
        std::exception_ptr ChildError;
        bool TimedOut{false};
    };

    /** @brief 使用两个真实 UDP 目标按事件顺序交错回复。 */
    auto ServeCrossReplies(std::shared_ptr<CrossReplyState> State)
        -> Net::awaitable<void>
    {
        const auto V6Peer = co_await ReceiveUdp(State->Ipv6, 0x61U);
        const auto V4Peer = co_await ReceiveUdp(State->Ipv4, 0x41U);
        const auto Sent =
            co_await State->Ipv6.async_send_to(Net::buffer(State->Large), V6Peer, Net::use_awaitable);
        EXPECT_EQ(Sent, State->Large.size());
        co_await State->Gate->WaitFirstFragment();
        co_await SendUdp(State->Ipv4, V4Peer, 0x44U);
        co_await State->Gate->WaitIpv4();
        State->Gate->Release();
    }

    auto ExpireCrossReplies(std::shared_ptr<CrossReplyState> State, const boost::system::error_code& Error)
        -> void
    {
        if (Error)
            return;
        State->TimedOut = true;
        (void)State->Child->Close();
        (void)State->Client->Cancel();
        (void)State->Client->Close();
        State->Gate->Close();
        boost::system::error_code Ignored;
        State->Ipv4.cancel(Ignored);
        State->Ipv6.cancel(Ignored);
    }

    /**
     * @brief 发送请求、接收响应并检查各层关闭与排空。
     * @param State 按值持有的测试场景。
     * @return 测试和清理步骤执行完毕后完成。
     */
    auto ExerciseCrossReplies(std::shared_ptr<CrossReplyState> State)
        -> Net::awaitable<void>
    {
        const Hysteria::Address V6{Hysteria::AddressType::Ipv6, "::1", State->Ipv6.local_endpoint().port()};
        const Hysteria::Address V4{Hysteria::AddressType::Ipv4, "127.0.0.1",
            State->Ipv4.local_endpoint().port()};
        const std::array<std::uint8_t, 1> First{0x61U};
        const std::array<std::uint8_t, 1> Second{0x41U};
        const auto Sent6 = co_await State->Client->AsyncSendTo(V6, First, 11U);
        const auto Sent4 = co_await State->Client->AsyncSendTo(V4, Second, 11U);
        EXPECT_TRUE(Sent6.Succeeded());
        EXPECT_TRUE(Sent4.Succeeded());
        if (Sent6.Succeeded() && Sent4.Succeeded())
        {
            for (std::size_t Index = 0; Index < 2U; ++Index)
            {
                ReceivedReply Reply;
                const auto Error =
                    co_await State->Client->AsyncReceiveFrom(Reply.Source, Reply.Payload, Reply.SessionId);
                EXPECT_EQ(Error, Prism::Error::None);
                if (Error != Prism::Error::None)
                    break;
                State->Replies.push_back(std::move(Reply));
            }
        }
        co_await State->TargetDone.async_receive(Net::use_awaitable);
        EXPECT_TRUE(State->Child->Close());
        EXPECT_TRUE(co_await State->Child->Drain());
        co_await State->ChildDone.async_receive(Net::use_awaitable);
        EXPECT_TRUE(State->Child->IsRetired());
        EXPECT_TRUE(State->Client->Close());
        EXPECT_TRUE(co_await State->Client->Activity()->Drain());
        EXPECT_TRUE(co_await State->ClientAdapter->Activity()->Drain());
        (void)State->Deadline.cancel();
        boost::system::error_code Error;
        State->Ipv4.close(Error);
        State->Ipv6.close(Error);
    }
} // namespace

TEST(Hysteria2PersistentDatagram, ConcurrentAddressFamiliesKeepFragmentDestination)
{
    Net::io_context Io;
    const auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
    auto State = std::make_shared<CrossReplyState>(Executor);
    const auto Ipv4Port = State->Ipv4.local_endpoint().port();
    const auto Ipv6Port = State->Ipv6.local_endpoint().port();
    auto Accounts = Prism::Testing::ProviderAccount(Prism::Account::Credential::Token("secret"),
        Prism::AccountId{42}, {.MaxConnections = 1, .MaxStreams = 1});
    auto Auth = std::make_shared<Hysteria::Http3Auth>(
        Hysteria::Http3AuthSessionOptions{Executor, Accounts->Authenticator});
    ASSERT_TRUE(Auth->HandleRequest(AuthRequest()));
    auto Lease = Auth->AcquireStream();
    ASSERT_TRUE(Lease);
    auto [ClientProvider, ServerProvider] = Prism::Testing::MemDgram::MakePair(Executor);
    State->Gate = std::make_shared<GatedReplyProvider>(ServerProvider, Executor);
    State->ClientAdapter = std::make_shared<Prism::Quic::DgramLink>(ClientProvider);
    State->Client = std::make_shared<Hysteria::Dgram<>>(State->ClientAdapter);
    Hysteria::AdmissionServices Services;
    Services.Associations = std::make_shared<RecordingFactory>();
    const auto Weak = std::weak_ptr<CrossReplyState>(State);
    State->Child = Hysteria::DatagramSession::Create({Executor, State->Gate, std::move(*Lease),
        Auth->AccountId(), std::move(Services), [Weak](std::exception_ptr Error)
        {
            if (const auto Value = Weak.lock())
            {
                Value->ChildError = std::move(Error);
                (void)Value->ChildDone.try_send(boost::system::error_code{});
            }
        }});
    ASSERT_TRUE(State->Child);
    State->Child->Start();
    Net::co_spawn(Executor, ServeCrossReplies(State),
        [State](std::exception_ptr Error)
        {
            State->TargetError = std::move(Error);
            (void)State->TargetDone.try_send(boost::system::error_code{});
        });
    State->Deadline.expires_after(std::chrono::seconds(5));
    State->Deadline.async_wait(
        [State](const boost::system::error_code& Error) { ExpireCrossReplies(State, Error); });
    std::exception_ptr Failure;
    Net::co_spawn(Executor, ExerciseCrossReplies(State),
        [&Failure](std::exception_ptr Error) { Failure = std::move(Error); });
    Io.run();
    EXPECT_FALSE(State->TimedOut);
    EXPECT_FALSE(Failure);
    EXPECT_FALSE(State->TargetError);
    EXPECT_FALSE(State->ChildError);
    EXPECT_EQ(State->Replies.size(), 2U);
    if (State->Replies.size() == 2U)
    {
        EXPECT_EQ(State->Replies[0].Source.Type, Hysteria::AddressType::Ipv4);
        EXPECT_EQ(State->Replies[0].Source.Host, "127.0.0.1");
        EXPECT_EQ(State->Replies[0].Source.Port, Ipv4Port);
        EXPECT_EQ(State->Replies[0].Payload, (Hysteria::DatagramPayload{0x44U}));
        EXPECT_EQ(State->Replies[1].Source.Type, Hysteria::AddressType::Ipv6);
        EXPECT_EQ(State->Replies[1].Source.Host, "::1");
        EXPECT_EQ(State->Replies[1].Source.Port, Ipv6Port);
        EXPECT_TRUE(std::equal(State->Replies[1].Payload.begin(), State->Replies[1].Payload.end(),
            State->Large.begin(), State->Large.end()));
        EXPECT_EQ(State->Replies[0].SessionId, 11U);
        EXPECT_EQ(State->Replies[1].SessionId, 11U);
    }
    const auto First = std::find_if(State->Gate->Fragments.begin(), State->Gate->Fragments.end(),
        [](const GatedReplyProvider::FragmentRecord& Record)
        { return Record.Count > 1U && Record.Index == 0U && Record.Address.starts_with('['); });
    EXPECT_NE(First, State->Gate->Fragments.end());
    if (First != State->Gate->Fragments.end())
    {
        const auto ExpectedAddress = "[::1]:" + std::to_string(Ipv6Port);
        std::size_t FragmentCount = 0;
        for (const auto& Record : State->Gate->Fragments)
        {
            if (Record.PacketId != First->PacketId)
                continue;
            EXPECT_EQ(Record.Address, ExpectedAddress);
            EXPECT_EQ(Record.Count, First->Count);
            EXPECT_EQ(Record.Index, FragmentCount);
            ++FragmentCount;
        }
        EXPECT_EQ(FragmentCount, First->Count);
    }
    Auth->Close();
}
