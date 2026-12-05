/**
 * @file NetStress.cpp
 * @brief 检查 TCP 连接风暴、UDP 往返与资源回收。
 * @details UDP 往返后等待关联关闭与排空。
 * @note 压力倍率控制 TCP 轮数和 UDP 数据报数量。
 */

#include <Prism/Foundation/ByteSpan.hpp>
#include <Prism/Net/Datagram/AssocFact.hpp>
#include <Prism/Net/Services/DialEgress.hpp>
#include <Prism/Transport/Reliable.hpp>
#include <TestSupport/Stress/StressHelp.hpp>
#include <gtest/gtest.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace
{

    namespace Net = boost::asio;
    using Tcp = Net::ip::tcp;
    using Udp = Net::ip::udp;
    using CompletionChannel = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 保存任务完成通知和首次捕获的异常。 */
    struct TaskCompletionState final
    {
        /**
         * @brief 创建指定容量的任务完成通道。
         * @param Executor 按值接收的通道执行器。
         * @param Capacity 完成通知通道容量。
         */
        TaskCompletionState(Net::any_io_executor Executor, const std::size_t Capacity)
            : Done(std::move(Executor), Capacity)
        {
        }

        /** @brief 接收任务完成通知的通道。 */
        CompletionChannel Done;
        /** @brief 记录的首个非空任务异常。 */
        std::exception_ptr Failure;
    };

    /**
     * @brief 记录首次任务异常并尝试发送完成通知。
     * @param State 共享的任务完成状态。
     * @param Failure 任务异常；空值不覆盖已有异常。
     */
    auto RecordTaskCompletion(const std::shared_ptr<TaskCompletionState>& State, std::exception_ptr Failure)
        -> void
    {
        if (Failure && !State->Failure)
        {
            State->Failure = Failure;
        }
        (void)State->Done.try_send(boost::system::error_code{});
    }

    /**
     * @brief 等待指定数量的任务完成通知。
     * @param State 共享的任务完成状态；引用须保持有效直至协程完成。
     * @param Count 需要接收的通知数。
     * @return 收到指定数量的通知后完成；接收异常向调用方传播。
     */
    auto AwaitTaskCompletion(const std::shared_ptr<TaskCompletionState>& State, const std::size_t Count)
        -> Net::awaitable<void>
    {
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            co_await State->Done.async_receive(Net::use_awaitable);
        }
    }

    /**
     * @brief 重新抛出已记录的任务异常。
     * @param State 共享的任务完成状态。
     */
    auto RethrowTaskFailure(const std::shared_ptr<TaskCompletionState>& State)
        -> void
    {
        if (State->Failure)
        {
            std::rethrow_exception(State->Failure);
        }
    }

    /**
     * @brief 运行事件循环并在其退出后传播协程异常。
     * @param IoContext 驱动协程的事件循环。
     * @param Operation 待执行的协程。
     */
    auto RunCoro(Net::io_context& IoContext, Net::awaitable<void> Operation)
        -> void
    {
        std::exception_ptr Failure;
        Net::co_spawn(IoContext, std::move(Operation), [&](std::exception_ptr Error) { Failure = Error; });
        IoContext.run();
        if (Failure)
        {
            std::rethrow_exception(Failure);
        }
    }

    /**
     * @brief 根据 NGX_STRESS_DURATION 计算压力倍率。
     * @return 变量不存在或非正时返回 1，否则返回秒数除以 5 且不小于 1 的整数。
     */
    auto StressScale()
        -> int
    {
        const auto* DurationValue = std::getenv("NGX_STRESS_DURATION");
        if (!DurationValue)
        {
            return 1;
        }
        const auto Seconds = std::atoi(DurationValue);
        if (Seconds <= 0)
        {
            return 1;
        }
        return (std::max)(1, Seconds / 5); // 每 5 秒扩 1 倍
    }

    /**
     * @brief 从 TCP socket 读取数据并向同一 socket 写回。
     * @param Socket 服务端连接，由协程持有。
     * @return 遇到读写错误或读取零字节后关闭 socket 并结束。
     */
    auto TcpEchoServer(Tcp::socket Socket)
        -> Net::awaitable<void>
    {
        std::array<std::byte, 4096> Buffer{};
        boost::system::error_code ErrorCode;
        while (true)
        {
            const auto ReadCount = co_await Socket.async_read_some(
                Net::buffer(Buffer), Net::redirect_error(Net::use_awaitable, ErrorCode));
            if (ErrorCode || ReadCount == 0)
            {
                break;
            }
            co_await Socket.async_write_some(Net::buffer(Buffer, ReadCount),
                                             Net::redirect_error(Net::use_awaitable, ErrorCode));
            if (ErrorCode)
            {
                break;
            }
        }
        Socket.close();
    }

    /** @brief 持有 TCP 并发连接压力场景的监听器和任务完成状态。 */
    struct TcpStormState final
    {
        /**
         * @brief 初始化并发连接场景的执行器、汇合门和完成通道。
         * @param ExecutorValue 按值接收的场景执行器。
         * @param Count 客户端任务总数及对应通道容量。
         */
        TcpStormState(Net::any_io_executor ExecutorValue, const std::size_t Count)
            : Executor(std::move(ExecutorValue)), ClientGate(Executor, Count),
              ClientDone(std::make_shared<TaskCompletionState>(Executor, Count)),
              SessionDone(std::make_shared<TaskCompletionState>(Executor, Count)),
              AcceptDone(std::make_shared<TaskCompletionState>(Executor, 1)), Total(Count)
        {
        }

        /** @brief 启动接收和回显任务的执行器。 */
        Net::any_io_executor Executor;
        /** @brief 场景持有的 TCP 监听器。 */
        std::unique_ptr<Tcp::acceptor> Acceptor;
        /** @brief 等待全部客户端进入退休步骤后的汇合门。 */
        Prism::Stress::Gate ClientGate;
        /** @brief 客户端完成通知及首个异常。 */
        std::shared_ptr<TaskCompletionState> ClientDone;
        /** @brief 服务端回显任务完成通知及首个异常。 */
        std::shared_ptr<TaskCompletionState> SessionDone;
        /** @brief 接受循环完成通知及异常。 */
        std::shared_ptr<TaskCompletionState> AcceptDone;
        /** @brief 已接受的连接数。 */
        std::atomic<std::size_t> Accepted{0};
        /** @brief 通过收发及回显校验的客户端数。 */
        std::atomic<int> Successful{0};
        /** @brief 场景计划启动的客户端总数。 */
        std::size_t Total;
    };

    /**
     * @brief 接受连接并为每条连接启动回显任务。
     * @param State 借用的共享场景句柄，须保持至协程结束。
     * @return 接受操作返回错误时完成；每条已接受会话通过完成回调报告退出。
     */
    auto RunTcpAcceptLoop(const std::shared_ptr<TcpStormState>& State)
        -> Net::awaitable<void>
    {
        while (true)
        {
            boost::system::error_code ErrorCode;
            auto Socket =
                co_await State->Acceptor->async_accept(Net::redirect_error(Net::use_awaitable, ErrorCode));
            if (ErrorCode)
            {
                co_return;
            }
            State->Accepted.fetch_add(1, std::memory_order_relaxed);
            Net::co_spawn(State->Executor, TcpEchoServer(std::move(Socket)),
                          [State](std::exception_ptr Failure)
                          { RecordTaskCompletion(State->SessionDone, Failure); });
        }
    }

    /**
     * @brief 等待压测连接真实关闭和活动退栈，避免客户端完成通知早于资源退休。
     * @param Connection 按值接收的连接；为空时直接完成。
     * @return 禁用取消后请求取消、关闭并等待活动排空，然后完成。
     */
    auto RetireStormConnection(Prism::SharedIoCarrier Connection)
        -> Net::awaitable<void>
    {
        if (!Connection)
            co_return;
        co_await Net::this_coro::throw_if_cancelled(false);
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        EXPECT_TRUE(Connection->Cancel());
        EXPECT_TRUE(Connection->Close());
        const auto Activity = Connection->Activity();
        EXPECT_TRUE(Activity);
        if (Activity)
            EXPECT_TRUE(co_await Activity->Drain());
    }

    /**
     * @brief 拨号并校验回显，退休连接后通知汇合门。
     * @param State 借用的共享场景句柄，须保持至协程结束。
     * @param Index 用于构造本客户端消息的编号。
     * @return 连接退休及汇合通知后完成；先前捕获的异常随后重新抛出。
     */
    auto RunTcpStormClient(const std::shared_ptr<TcpStormState>& State, const int Index)
        -> Net::awaitable<void>
    {
        Prism::SharedIoCarrier Connection;
        std::exception_ptr Failure;
        try
        {
            Prism::Network::DialEgress Dialer({State->Executor, {}, std::chrono::seconds(10)});
            auto Connected = co_await Dialer.Connect(
                {*Prism::Network::ParseHost("127.0.0.1"), State->Acceptor->local_endpoint().port()});
            if (Connected)
            {
                Connection = std::move(*Connected);
                const std::string Message = "storm-" + std::to_string(Index);
                const auto Written = co_await Connection->WriteExact(Prism::AsBytes(Message));
                std::array<std::byte, 64> Buffer{};
                const auto Read = co_await Connection->ReadExact(std::span(Buffer).first(Message.size()));
                if (Written.Failure.Succeeded() && Written.Bytes == Message.size() &&
                    Read.Failure.Succeeded() && Read.Bytes == Message.size() &&
                    std::string_view(reinterpret_cast<const char*>(Buffer.data()), Read.Bytes) == Message)
                {
                    State->Successful.fetch_add(1, std::memory_order_relaxed);
                }
            }
        }
        catch (...)
        {
            Failure = std::current_exception();
        }
        co_await RetireStormConnection(std::move(Connection));
        State->ClientGate.Arrive();
        if (Failure)
            std::rethrow_exception(Failure);
    }

    /**
     * @brief 启动连接风暴，等待客户端、接受循环和回显任务退出。
     * @param IoContext 借用的事件循环，须保持至协程结束。
     * @return 关闭监听器、收到任务通知并检查结果后完成；记录的任务异常重新抛出。
     */
    auto RunTcpStormScenario(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        constexpr int ConnectionsPerRound = 50;
        const auto Rounds = 10 * StressScale();
        const auto Total = static_cast<std::size_t>(ConnectionsPerRound * Rounds);
        auto State = std::make_shared<TcpStormState>(IoContext.get_executor(), Total);
        State->Acceptor = std::make_unique<Tcp::acceptor>(IoContext, Tcp::endpoint(Tcp::v4(), 0));

        Net::co_spawn(State->Executor, RunTcpAcceptLoop(State), [State](std::exception_ptr Failure)
                      { RecordTaskCompletion(State->AcceptDone, Failure); });
        for (int Round = 0; Round < Rounds; ++Round)
        {
            for (int Index = 0; Index < ConnectionsPerRound; ++Index)
            {
                const auto ClientIndex = Index;
                Net::co_spawn(State->Executor, RunTcpStormClient(State, ClientIndex),
                              [State](std::exception_ptr Failure)
                              { RecordTaskCompletion(State->ClientDone, Failure); });
            }
        }
        co_await State->ClientGate.Wait();
        boost::system::error_code CloseError;
        State->Acceptor->close(CloseError);
        co_await AwaitTaskCompletion(State->AcceptDone, 1);
        co_await AwaitTaskCompletion(State->ClientDone, Total);
        co_await AwaitTaskCompletion(State->SessionDone, State->Accepted.load(std::memory_order_acquire));
        RethrowTaskFailure(State->AcceptDone);
        RethrowTaskFailure(State->ClientDone);
        RethrowTaskFailure(State->SessionDone);
        EXPECT_EQ(State->Successful.load(std::memory_order_acquire), static_cast<int>(Total));
    }

    /**
     * @brief 从对端 socket 接收一个数据报并原样发回来源地址。
     * @param Peer 借用的对端 socket，须保持至协程结束。
     * @return 发回的数据报字节数；异步操作异常向调用方传播。
     */
    auto EchoUdpDatagram(Udp::socket& Peer)
        -> Net::awaitable<std::size_t>
    {
        std::array<std::uint8_t, 64> Buffer{};
        Udp::endpoint Source;
        const auto Bytes = co_await Peer.async_receive_from(Net::buffer(Buffer), Source, Net::use_awaitable);
        co_return co_await Peer.async_send_to(Net::buffer(Buffer, Bytes), Source, Net::use_awaitable);
    }

    /**
     * @brief 通过数据报关联逐个发送、回显并检查负载。
     * @param Association 借用的关联，须保持至协程结束。
     * @param Peer 借用的回显 socket，须保持至协程结束。
     * @param PacketCount 要处理的数据报数量。
     * @return 全部处理后返回数量；关联发送或接收失败时返回失败包的索引。
     */
    auto ExchangeUdpDatagrams(Prism::Contract::DgramAssoc& Association, Udp::socket& Peer,
                              std::size_t PacketCount)
        -> Net::awaitable<std::size_t>
    {
        const auto Target = Peer.local_endpoint();
        std::vector<std::uint8_t> Scratch(Prism::Contract::DgramAssoc::ReceiveBufferBytes);
        for (std::size_t Index = 0; Index < PacketCount; ++Index)
        {
            std::string Message;
            if (Index != 0U)
            {
                Message = "udp-" + std::to_string(Index);
            }
            const auto Payload = Prism::AsU8(Message);
            const auto Sent = co_await Association.Send(Target, Payload);
            EXPECT_EQ(Sent.Bytes, Payload.size()) << "packet " << Index;
            if (Sent.Failure.Failed())
            {
                ADD_FAILURE() << "send packet " << Index << ": " << Sent.Failure.Native.message();
                co_return Index;
            }
            EXPECT_EQ(co_await EchoUdpDatagram(Peer), Payload.size()) << "packet " << Index;
            const auto Reply =
                co_await Association.ReceivePacket(Prism::Contract::DatagramAddressFamily::Ipv4, Scratch);
            if (Reply.Failure.Failed())
            {
                ADD_FAILURE() << "receive packet " << Index << ": " << Reply.Failure.Native.message();
                co_return Index;
            }
            EXPECT_EQ(Reply.Source, Target) << "packet " << Index;
            EXPECT_TRUE(std::ranges::equal(Reply.Payload, Payload)) << "packet " << Index;
        }
        co_return PacketCount;
    }

    /**
     * @brief 运行 UDP 往返与看门狗竞速，随后关闭并排空关联。
     * @param PacketCount 要交换的数据报数量。
     * @return 打开失败时提前完成；否则关闭、排空后完成，并重新抛出捕获的异常。
     */
    auto RunUdpAssociationScenario(std::size_t PacketCount)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        Udp::socket Peer(Executor, {Net::ip::address_v4::loopback(), 0});
        Net::steady_timer Watchdog(Executor);
        Prism::Network::AssocFact Factory(nullptr);
        auto Opened = Factory.Open(Executor, {});
        EXPECT_TRUE(Opened.has_value());
        if (!Opened)
            co_return;
        auto& Association = **Opened;
        std::exception_ptr Failure;
        try
        {
            using Net::experimental::awaitable_operators::operator||;
            Watchdog.expires_after(std::chrono::seconds(30));
            const auto Completed = co_await (ExchangeUdpDatagrams(Association, Peer, PacketCount) ||
                                             Watchdog.async_wait(Net::use_awaitable));
            if (const auto* Count = std::get_if<0>(&Completed))
                EXPECT_EQ(*Count, PacketCount);
            else
                ADD_FAILURE() << "UDP association exchange timed out";
        }
        catch (...)
        {
            Failure = std::current_exception();
        }
        EXPECT_TRUE(Association.Close());
        EXPECT_TRUE(co_await Association.Drain());
        if (Failure)
            std::rethrow_exception(Failure);
    }

    /**
     * @brief 验证发送三个到达信号后可以完成 Gate 等待。
     * @param IoContext 场景使用的 IO 上下文。
     * @return 汇合断言完成后返回。
     */
    auto RunGateScenario(Net::io_context& IoContext)
        -> Net::awaitable<void>
    {
        Prism::Stress::Gate GateValue(IoContext.get_executor(), 3);
        std::atomic<int> Arrived{0};
        for (int Index = 0; Index < 3; ++Index)
        {
            ++Arrived;
            GateValue.Arrive();
        }
        co_await GateValue.Wait();
        EXPECT_EQ(Arrived, 3);
    }

    TEST(NetworkStress, TcpConnectionStorm)
    {
        Net::io_context IoContext;
        RunCoro(IoContext, RunTcpStormScenario(IoContext));
    }

    TEST(NetworkStress, UdpAssociationRoundTripsAndDrains)
    {
        const auto PacketCount = 1000U * static_cast<std::size_t>(StressScale());
        Net::io_context IoContext;
        RunCoro(IoContext, RunUdpAssociationScenario(PacketCount));
    }

    TEST(NetworkStress, LeakTrackerDetectsRelease)
    {
        auto Object = std::make_shared<int>(42);
        Prism::Stress::LeakTracker Tracker;
        Tracker.Track(Object);
        EXPECT_EQ(Tracker.Total(), 1);
        EXPECT_FALSE(Tracker.AllReleased());
        Object.reset();
        EXPECT_TRUE(Tracker.AllReleased());
    }

    TEST(NetworkStress, GateSynchronizes)
    {
        Net::io_context IoContext;
        RunCoro(IoContext, RunGateScenario(IoContext));
    }

} // namespace
