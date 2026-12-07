/** @file IngrTest.cpp @brief 测试 QUIC 外部入站队列的所有权、预算和排空。 */

#include <Prism/Protocols/Transport/Quic/Quic.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/error_code.hpp>
#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <exception>
#include <expected>
#include <future>
#include <memory>
#include <system_error>
#include <TestSupport/Prism/Provider/QuicFact.hpp>
#include <thread>
#include <utility>
#include <vector>

namespace Prism::Quic::Detail
{
    /** @brief 访问测试服务端的外部入站队列和生产者计数。 */
    struct NativeReceiveTestAccess final
    {
        [[nodiscard]] static auto IngressSize(::Prism::Quic::Server& Owner) noexcept
            -> std::size_t
        {
            if (Owner.Connection_)
            {
                return Owner.Connection_->ReceiveIngress_.Size();
            }
            return 0U;
        }

        [[nodiscard]] static auto IngressBytes(::Prism::Quic::Server& Owner) noexcept
            -> std::size_t
        {
            if (Owner.Connection_)
            {
                return Owner.Connection_->ReceiveIngress_.Bytes();
            }
            return 0U;
        }

        [[nodiscard]] static auto PopIngress(::Prism::Quic::Server& Owner,
            ::Prism::Quic::Detail::OwnedIngressPacket& Packet) noexcept
            -> bool
        {
            return Owner.Connection_ && Owner.Connection_->ReceiveIngress_.Pop(Packet);
        }

        [[nodiscard]] static auto ProducerCount(::Prism::Quic::Server& Owner) noexcept
            -> std::size_t
        {
            if (Owner.Connection_)
            {
                return Owner.Connection_->ReceiveProducers_.load(std::memory_order_acquire);
            }
            return 0U;
        }
    };
} // namespace Prism::Quic::Detail

namespace
{
    namespace Net = boost::asio;
    using Udp = Net::ip::udp;

    /** @brief 每条测试线程拥有独立 io_context，析构时停止并 join。 */
    class IoThread final
    {
    public:
        IoThread() : Work(Net::make_work_guard(Io))
        {
            std::promise<std::thread::id> Ready;
            auto Started = Ready.get_future();
            Thread = std::jthread(
                [this, Ready = std::move(Ready)]() mutable
                {
                    Ready.set_value(std::this_thread::get_id());
                    Io.run();
                });
            ThreadId = Started.get();
        }

        ~IoThread()
        {
            Work.reset();
            Io.stop();
            if (Thread.joinable())
            {
                Thread.join();
            }
        }

        IoThread(const IoThread&) = delete;

        auto operator=(const IoThread&) -> IoThread& = delete;

        [[nodiscard]] auto Executor()
            -> Net::any_io_executor
        {
            return Io.get_executor();
        }

        [[nodiscard]] auto ThreadIdValue() const noexcept
            -> std::thread::id
        {
            return ThreadId;
        }

        Net::io_context Io;

    private:
        Net::executor_work_guard<Net::io_context::executor_type> Work;
        std::jthread Thread;
        std::thread::id ThreadId;
    };

    template <typename Result>
    auto StartAwaitOn(Net::any_io_executor Executor, Net::awaitable<Result> Work)
        -> std::future<Result>
    {
        auto Completion = std::make_shared<std::promise<Result>>();
        auto Future = Completion->get_future();
        Net::co_spawn(Executor, std::move(Work),
            [Completion](const std::exception_ptr Error, Result Value)
            {
                if (Error)
                    Completion->set_exception(Error);
                else
                    Completion->set_value(std::move(Value));
            });
        return Future;
    }

    template <typename Result>
    auto AwaitOn(Net::any_io_executor Executor, Net::awaitable<Result> Work)
        -> Result
    {
        return StartAwaitOn(std::move(Executor), std::move(Work)).get();
    }

    [[nodiscard]] auto PacketByte(const std::size_t Sequence, const std::size_t Offset) noexcept
        -> std::byte
    {
        return static_cast<std::byte>((Sequence * 31U + Offset * 17U) & 0xFFU);
    }

    auto RetireServer(const std::shared_ptr<Prism::Quic::Server>& Server)
        -> Net::awaitable<bool>
    {
        Server->Close();
        const auto Drained = co_await Server->Drain();
        co_return Drained && Server->IsRetired();
    }
} // namespace

TEST(QuicOwnership, ExternalReceiveIngressCopiesAndEnforcesBothBudgets)
{
    const boost::asio::ip::udp::endpoint Peer(boost::asio::ip::address_v4::loopback(), 4433U);
    Prism::Quic::Detail::PacketIngressQueue Queue;
    std::array<std::byte, 4> Source{std::byte{0x11}, std::byte{0x22}, std::byte{0x33}, std::byte{0x44}};
    ASSERT_TRUE(Queue.Push(Peer, Source));
    Source.fill(std::byte{0xEE});

    Prism::Quic::Detail::OwnedIngressPacket Owned;
    ASSERT_TRUE(Queue.Pop(Owned));
    EXPECT_EQ(Owned.Peer, Peer);
    EXPECT_EQ(Owned.Payload,
        (std::vector<std::byte>{std::byte{0x11}, std::byte{0x22}, std::byte{0x33}, std::byte{0x44}}));
    EXPECT_EQ(Queue.Size(), 0U);
    EXPECT_EQ(Queue.Bytes(), 0U);

    const std::array<std::byte, 1> One{std::byte{0x51}};
    for (std::size_t Index = 0; Index < Prism::Quic::Detail::PacketIngressQueue::Capacity; ++Index)
        ASSERT_TRUE(Queue.Push(Peer, One));
    EXPECT_FALSE(Queue.Push(Peer, One));
    ASSERT_TRUE(Queue.Pop(Owned));
    EXPECT_TRUE(Queue.Push(Peer, One));

    Prism::Quic::Detail::PacketIngressQueue ByteLimited;
    const std::vector<std::byte> HalfByteLimit(Prism::Quic::Detail::PacketIngressQueue::ByteLimit / 2U,
        std::byte{0x71});
    ASSERT_TRUE(ByteLimited.Push(Peer, HalfByteLimit));
    ASSERT_TRUE(ByteLimited.Push(Peer, HalfByteLimit));
    EXPECT_EQ(ByteLimited.Bytes(), Prism::Quic::Detail::PacketIngressQueue::ByteLimit);
    EXPECT_FALSE(ByteLimited.Push(Peer, One));
    ASSERT_TRUE(ByteLimited.Pop(Owned));
    EXPECT_TRUE(ByteLimited.Push(Peer, One));
    ByteLimited.Seal();
    EXPECT_FALSE(ByteLimited.Push(Peer, One));
}

namespace
{
    static constexpr std::size_t PacketPayloadBytes{2048U};

    /** @brief 保存入队结果及生产线程。 */
    struct QueueProduction final
    {
        std::size_t Accepted{0};
        bool OverflowRejected{false};
        std::thread::id Thread;
    };

    /** @brief 保存出队校验结果、数量和消费线程。 */
    struct QueueConsumption final
    {
        bool Valid{true};
        std::size_t Consumed{0};
        bool ExecutorMatched{false};
        std::thread::id Thread;
    };

    [[nodiscard]] auto ProduceFullQueue(const std::shared_ptr<Prism::Quic::Server>& Server,
        const Udp::endpoint& Peer)
        -> QueueProduction
    {
        QueueProduction Result;
        Result.Thread = std::this_thread::get_id();
        std::vector<std::byte> Payload(PacketPayloadBytes);
        for (std::size_t Sequence = 0; Sequence < Prism::Quic::Detail::PacketIngressQueue::Capacity;
            ++Sequence)
        {
            for (std::size_t Offset = 0; Offset < Payload.size(); ++Offset)
                Payload[Offset] = PacketByte(Sequence, Offset);
            const auto PacketPeer =
                Udp::endpoint(Peer.address(), static_cast<unsigned short>(Peer.port() + Sequence));
            if (Server->ReceivePacket(Payload, PacketPeer))
                ++Result.Accepted;
        }
        Result.OverflowRejected = !Server->ReceivePacket(Payload, Peer);
        return Result;
    }

    [[nodiscard]] auto ConsumeQueuedPackets(const std::shared_ptr<Prism::Quic::Server>& Server,
        const Net::any_io_executor ProtocolExecutor)
        -> Net::awaitable<QueueConsumption>
    {
        QueueConsumption Result;
        Result.Thread = std::this_thread::get_id();
        Result.ExecutorMatched = co_await Net::this_coro::executor == ProtocolExecutor;
        for (std::size_t Sequence = 0; Sequence < Prism::Quic::Detail::PacketIngressQueue::Capacity;
            ++Sequence)
        {
            Prism::Quic::Detail::OwnedIngressPacket Packet;
            if (!Prism::Quic::Detail::NativeReceiveTestAccess::PopIngress(*Server, Packet))
            {
                Result.Valid = false;
                break;
            }
            ++Result.Consumed;
            const auto Expected =
                Udp::endpoint(Net::ip::address_v4::loopback(), static_cast<unsigned short>(4433U + Sequence));
            Result.Valid =
                Result.Valid && Packet.Peer == Expected && Packet.Payload.size() == PacketPayloadBytes;
            for (std::size_t Offset = 0; Offset < Packet.Payload.size(); ++Offset)
                Result.Valid = Result.Valid && Packet.Payload[Offset] == PacketByte(Sequence, Offset);
        }
        Result.Valid = Result.Valid &&
            Prism::Quic::Detail::NativeReceiveTestAccess::IngressSize(*Server) == 0U &&
            Prism::Quic::Detail::NativeReceiveTestAccess::IngressBytes(*Server) == 0U;
        co_return Result;
    }

    /** @brief 在首次收包事件处阻塞执行器并记录观察信息。 */
    struct LifecycleGate final
    {
        explicit LifecycleGate(std::shared_future<void> HoldValue) : Hold(std::move(HoldValue))
        {
        }

        auto Observe(const Prism::Quic::ServerLifecycleEvent Event)
            -> void
        {
            if (Event.Stage != Prism::Quic::ServerLifecycleStage::PacketReceived)
                return;
            Received.fetch_add(1U, std::memory_order_release);
            if (!FirstObserved.exchange(true, std::memory_order_acq_rel))
            {
                FirstThread.set_value(std::this_thread::get_id());
                Hold.wait();
            }
        }

        std::promise<std::thread::id> FirstThread;
        std::shared_future<void> Hold;
        std::atomic<bool> FirstObserved{false};
        std::atomic<std::size_t> Received{0};
    };

    /** @brief 保存并发入站生产者的输入、停止信号和结果。 */
    struct ProducerLoopRequest final
    {
        std::shared_ptr<Prism::Quic::Server> Server;
        Udp::endpoint Peer;
        std::shared_future<void> Start;
        std::shared_ptr<std::atomic<bool>> Stop;
        std::promise<std::size_t> Calls;
        std::promise<bool> RejectedOnClose;
        std::promise<std::thread::id> Thread;
    };

    auto ProduceUntilClosed(ProducerLoopRequest Request)
        -> void
    {
        Request.Start.wait();
        std::array<std::byte, 32> Payload{};
        std::size_t Calls = 0;
        while (true)
        {
            const auto Accepted = Request.Server->ReceivePacket(Payload, Request.Peer);
            ++Calls;
            if (Request.Stop->load(std::memory_order_acquire) ||
                (!Accepted && Request.Server->Health().Closed))
            {
                Request.Calls.set_value(Calls);
                Request.RejectedOnClose.set_value(!Accepted && Request.Server->Health().Closed);
                Request.Thread.set_value(std::this_thread::get_id());
                return;
            }
            std::this_thread::yield();
        }
    }

    /** @brief 保存关闭后入站尝试的结果和调用线程。 */
    struct ReceiveOutcome final
    {
        bool Rejected{false};
        std::thread::id Thread;
    };

    auto ReceiveAfterClose(const std::shared_ptr<Prism::Quic::Server>& Server, const Udp::endpoint& Peer,
        const Net::any_io_executor Control)
        -> Net::awaitable<ReceiveOutcome>
    {
        co_await Net::post(Control, Net::use_awaitable);
        const std::array<std::byte, 4> Packet{};
        co_return ReceiveOutcome{!Server->ReceivePacket(Packet, Peer), std::this_thread::get_id()};
    }

    auto StartAndRetire(const std::shared_ptr<Prism::Quic::Server>& Server)
        -> Net::awaitable<bool>
    {
        Server->Start();
        const auto Drained = co_await Server->Drain();
        co_return Drained && Server->IsRetired();
    }
} // namespace

TEST(QuicOwnership, ExternalReceiveCrossThreadQueuePreservesOrderAndBudgets)
{
    IoThread Control;
    IoThread Connection;
    const auto ControlExecutor = Control.Executor();
    const auto ConnectionExecutor = Net::any_io_executor(Net::make_strand(Connection.Io));
    auto Socket = std::make_shared<Udp::socket>(Connection.Io);
    auto Tls = std::make_shared<Net::ssl::context>(Net::ssl::context::tls_server);

    Prism::Quic::ServerOptions Options;
    Options.Executor = ConnectionExecutor;
    Options.ProtocolExecutor = ConnectionExecutor;
    Options.Socket = Socket;
    Options.LocalEndpoint = Udp::endpoint(Net::ip::address_v4::loopback(), 4433U);
    Options.TlsContext = Tls;
    Options.Sender = Prism::Testing::Quic::MakeSender(Socket);
    Options.ExternalReceive = true;
    auto Server = std::make_shared<Prism::Quic::Server>(Options);

    auto ProductionPromise = std::make_shared<std::promise<QueueProduction>>();
    auto ProductionFuture = ProductionPromise->get_future();
    Net::post(ControlExecutor,
        [Server, ProductionPromise]
        {
            const auto Peer =
                Udp::endpoint(Net::ip::address_v4::loopback(), static_cast<unsigned short>(4433U));
            ProductionPromise->set_value(ProduceFullQueue(Server, Peer));
        });
    const auto Production = ProductionFuture.get();
    ASSERT_EQ(Production.Accepted, Prism::Quic::Detail::PacketIngressQueue::Capacity);
    EXPECT_TRUE(Production.OverflowRejected);
    EXPECT_EQ(Prism::Quic::Detail::NativeReceiveTestAccess::IngressSize(*Server),
        Prism::Quic::Detail::PacketIngressQueue::Capacity);
    EXPECT_EQ(Prism::Quic::Detail::NativeReceiveTestAccess::IngressBytes(*Server),
        Prism::Quic::Detail::PacketIngressQueue::ByteLimit);

    const auto Consumption = AwaitOn(ConnectionExecutor, ConsumeQueuedPackets(Server, ConnectionExecutor));
    EXPECT_TRUE(Consumption.Valid);
    EXPECT_EQ(Consumption.Consumed, Prism::Quic::Detail::PacketIngressQueue::Capacity);
    EXPECT_TRUE(Consumption.ExecutorMatched);
    EXPECT_NE(Control.ThreadIdValue(), Connection.ThreadIdValue());
    EXPECT_EQ(Production.Thread, Control.ThreadIdValue());
    EXPECT_EQ(Consumption.Thread, Connection.ThreadIdValue());
    EXPECT_TRUE(AwaitOn(ConnectionExecutor, RetireServer(Server)));
}

TEST(QuicOwnership, ExternalReceiveCloseConcurrentProducerSealsWakesAndDrains)
{
    IoThread Control;
    IoThread Connection;
    const auto ControlExecutor = Control.Executor();
    const auto ConnectionExecutor = Net::any_io_executor(Net::make_strand(Connection.Io));
    const Udp::endpoint Peer(Net::ip::address_v4::loopback(), 4433U);
    auto Socket = std::make_shared<Udp::socket>(Connection.Io);
    auto Tls = std::make_shared<Net::ssl::context>(Net::ssl::context::tls_server);
    auto Hold = std::make_shared<std::promise<void>>();
    auto Gate = std::make_shared<LifecycleGate>(Hold->get_future().share());
    auto FirstThreadFuture = Gate->FirstThread.get_future();

    Prism::Quic::ServerOptions Options;
    Options.Executor = ConnectionExecutor;
    Options.ProtocolExecutor = ConnectionExecutor;
    Options.Socket = Socket;
    Options.LocalEndpoint = Peer;
    Options.TlsContext = Tls;
    Options.Sender = Prism::Testing::Quic::MakeSender(Socket);
    Options.ExternalReceive = true;
    Options.OnLifecycle = [Gate](const Prism::Quic::ServerLifecycleEvent Event) { Gate->Observe(Event); };
    auto Server = std::make_shared<Prism::Quic::Server>(Options);
    Server->Start();

    auto StartProducer = std::make_shared<std::promise<void>>();
    auto CallsPromise = std::make_shared<std::promise<std::size_t>>();
    auto RejectedPromise = std::make_shared<std::promise<bool>>();
    auto ThreadPromise = std::make_shared<std::promise<std::thread::id>>();
    auto StopProducer = std::make_shared<std::atomic<bool>>(false);
    auto CallsFuture = CallsPromise->get_future();
    auto RejectedFuture = RejectedPromise->get_future();
    auto ThreadFuture = ThreadPromise->get_future();
    Net::post(ControlExecutor,
        [Request = ProducerLoopRequest{Server, Peer, StartProducer->get_future().share(), StopProducer,
             std::move(*CallsPromise), std::move(*RejectedPromise), std::move(*ThreadPromise)}]() mutable
        { ProduceUntilClosed(std::move(Request)); });
    StartProducer->set_value();

    EXPECT_EQ(FirstThreadFuture.get(), Connection.ThreadIdValue());
    Server->Close();
    auto DrainFuture = StartAwaitOn(ConnectionExecutor, RetireServer(Server));

    auto ProducerWasInFlight = false;
    while (!ProducerWasInFlight)
    {
        ProducerWasInFlight = Prism::Quic::Detail::NativeReceiveTestAccess::ProducerCount(*Server) != 0U;
        std::this_thread::yield();
    }
    StopProducer->store(true, std::memory_order_release);
    Hold->set_value();

    EXPECT_TRUE(DrainFuture.get());
    const auto Calls = CallsFuture.get();
    const auto ProducerThread = ThreadFuture.get();
    EXPECT_GT(Calls, 0U);
    (void)RejectedFuture.get();
    EXPECT_EQ(ProducerThread, Control.ThreadIdValue());
    EXPECT_TRUE(ProducerWasInFlight);
    EXPECT_GT(Gate->Received.load(std::memory_order_acquire), 0U);
    EXPECT_TRUE(Server->IsRetired());
    EXPECT_EQ(Prism::Quic::Detail::NativeReceiveTestAccess::IngressSize(*Server), 0U);
    EXPECT_EQ(Prism::Quic::Detail::NativeReceiveTestAccess::IngressBytes(*Server), 0U);
}

TEST(QuicOwnership, ExternalReceiveRejectsAfterRetireWithoutDelivery)
{
    IoThread Control;
    IoThread Connection;
    const auto ControlExecutor = Control.Executor();
    const auto ConnectionExecutor = Net::any_io_executor(Net::make_strand(Connection.Io));
    const Udp::endpoint Peer(Net::ip::address_v4::loopback(), 4433U);
    auto Socket = std::make_shared<Udp::socket>(Connection.Io);
    auto Tls = std::make_shared<Net::ssl::context>(Net::ssl::context::tls_server);
    std::atomic<std::size_t> PacketEvents{0};

    Prism::Quic::ServerOptions Options;
    Options.Executor = ConnectionExecutor;
    Options.ProtocolExecutor = ConnectionExecutor;
    Options.Socket = Socket;
    Options.LocalEndpoint = Peer;
    Options.TlsContext = Tls;
    Options.Sender = Prism::Testing::Quic::MakeSender(Socket);
    Options.ExternalReceive = true;
    Options.OnLifecycle = [&PacketEvents](const Prism::Quic::ServerLifecycleEvent Event)
    {
        if (Event.Stage == Prism::Quic::ServerLifecycleStage::PacketReceived)
            PacketEvents.fetch_add(1U, std::memory_order_release);
    };
    auto Server = std::make_shared<Prism::Quic::Server>(Options);
    ASSERT_TRUE(AwaitOn(ConnectionExecutor, StartAndRetire(Server)));

    const auto Receive = AwaitOn(ControlExecutor, ReceiveAfterClose(Server, Peer, ControlExecutor));
    EXPECT_TRUE(Receive.Rejected);
    EXPECT_EQ(Receive.Thread, Control.ThreadIdValue());
    EXPECT_NE(Control.ThreadIdValue(), Connection.ThreadIdValue());
    EXPECT_EQ(PacketEvents.load(std::memory_order_acquire), 0U);
    EXPECT_EQ(Prism::Quic::Detail::NativeReceiveTestAccess::IngressSize(*Server), 0U);
    EXPECT_EQ(Prism::Quic::Detail::NativeReceiveTestAccess::IngressBytes(*Server), 0U);
}
