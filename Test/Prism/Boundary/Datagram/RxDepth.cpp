/** @file RxDepth.cpp @brief 多关联 UDP 顺序和在途关闭。 */
#include <Prism/Boundary/Datagram/Listener.hpp>
#include <Prism/Boundary/Datagram/RecvWin.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <thread>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Udp = Net::ip::udp;

    TEST(PrismDatagramReceiveDepth, ReordersCompletionsAndBoundsOwnedBuffers)
    {
        using Window = Prism::Boundary::Detail::RecvWin;
        auto Pending = std::make_unique<Window>();
        EXPECT_EQ(Window::Depth, 8U);
        EXPECT_EQ(Window::Depth * Window::BufferSize, 512U * 1024U);
        EXPECT_LE(sizeof(Window), 520U * 1024U);
        for (std::size_t Index = 0; Index < Window::Depth; ++Index)
        {
            Pending->At(Index).Buffer[0] = std::byte{static_cast<unsigned char>(Index)};
            if (Index != 0U)
                EXPECT_NE(Pending->At(Index).Buffer.data(), Pending->At(Index - 1U).Buffer.data());
        }
        Pending->Complete(3U, {}, 1U);
        Pending->Complete(1U, {}, 1U);
        EXPECT_FALSE(Pending->HasReady());
        Pending->Complete(0U, {}, 1U);
        for (const auto Expected : {0U, 1U})
        {
            ASSERT_TRUE(Pending->HasReady());
            EXPECT_EQ(Pending->NextIndex(), Expected);
            EXPECT_EQ(Pending->At(Expected).Buffer[0], std::byte{static_cast<unsigned char>(Expected)});
            Pending->Retire();
        }
        EXPECT_FALSE(Pending->HasReady());
        Pending->Complete(2U, Net::error::connection_refused, 0U);
        ASSERT_TRUE(Pending->HasReady());
        EXPECT_EQ(Pending->At(Pending->NextIndex()).Error, Net::error::connection_refused);
        Pending->Retire();
        ASSERT_TRUE(Pending->HasReady());
        EXPECT_EQ(Pending->NextIndex(), 3U);
        Pending->Retire();
        EXPECT_FALSE(Pending->HasReady());
        for (std::size_t Index = 4U; Index < Window::Depth; ++Index)
            Pending->Complete(Index, {}, 1U);
        for (std::size_t Index = 4U; Index < Window::Depth; ++Index)
        {
            ASSERT_TRUE(Pending->HasReady());
            EXPECT_EQ(Pending->NextIndex(), Index);
            Pending->Retire();
        }
        EXPECT_EQ(Pending->NextIndex(), 0U);
        EXPECT_FALSE(Pending->HasReady());
        Pending->Complete(0U, {}, 1U);
        EXPECT_TRUE(Pending->HasReady());
    }

    /** @brief 保存多接收槽测试的顺序、计数和排空结果。 */
    struct Result final
    {
        /**
         * @brief 创建结果记录及完成通知通道。
         * @param Executor 按值接收的通道执行器。
         */
        explicit Result(Net::any_io_executor Executor) : Done(Executor, 1)
        {
        }

        /** @brief 收到 64 个有效长度数据报时尝试发送完成通知的通道。 */
        Net::experimental::channel<void(boost::system::error_code)> Done;
        /** @brief 各对端下一次期望的数据报序号。 */
        std::array<std::size_t, 8> Next{};
        /** @brief 最近一次记录的数据报全局序号。 */
        std::uint64_t Sequence{0};
        /** @brief 已处理的两字节数据报数量。 */
        std::size_t Count{0};
        /** @brief 收到的数据报是否保持预期的序号和长度。 */
        bool Ordered{true};
        /** @brief 监听器排空结果的完成标志。 */
        bool Drained{false};
    };

    /**
     * @brief 检查数据报顺序并在达到数量时通知等待者。
     * @param Value 同步借用的非空结果共享句柄。
     * @param Packet 同步借用的数据报视图。
     */
    auto RecordPacket(const std::shared_ptr<Result>& Value, const Prism::Boundary::BoundaryPacketView& Packet)
        -> void
    {
        if (Packet.Payload.size() != 2U)
        {
            Value->Ordered = false;
            return;
        }
        const auto Peer = std::to_integer<std::size_t>(Packet.Payload[0]);
        const auto Index = std::to_integer<std::size_t>(Packet.Payload[1]);
        if (Peer >= Value->Next.size() || Packet.Sequence != Value->Sequence + 1U)
            Value->Ordered = false;
        else if (Index != Value->Next[Peer]++)
            Value->Ordered = false;
        Value->Sequence = Packet.Sequence;
        if (++Value->Count == 64U)
            (void)Value->Done.try_send(boost::system::error_code{});
    }

    /**
     * @brief 启动监听器并发送多对端数据报，随后尝试停止和排空。
     * @param Listener 按值保活的非空监听器。
     * @param Value 按值保活的非空结果记录。
     * @return 等待本轮发送、通知等待及适用的排空尝试结束；异步异常向完成回调传播。
     */
    auto ExerciseMultiplePeers(std::shared_ptr<Prism::Boundary::DatagramListener> Listener,
                               std::shared_ptr<Result> Value)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        const auto Start =
            co_await Listener->Start({{Net::ip::address_v4::loopback(), 0},
                                      std::make_shared<Prism::Boundary::DatagramClassifier>(),
                                      [Value](const auto& Packet) { RecordPacket(Value, Packet); },
                                      {}});
        if (!Start.Succeeded())
        {
            ADD_FAILURE() << "listener start failed";
            co_return;
        }
        std::vector<std::unique_ptr<Udp::socket>> Clients;
        for (std::size_t Index = 0; Index < 8U; ++Index)
            Clients.push_back(std::make_unique<Udp::socket>(Executor, Udp::endpoint(Udp::v4(), 0)));
        for (std::size_t Index = 0; Index < 8U; ++Index)
        {
            for (std::size_t Peer = 0; Peer < Clients.size(); ++Peer)
            {
                const std::array<std::byte, 2> Payload{std::byte{static_cast<unsigned char>(Peer)},
                                                       std::byte{static_cast<unsigned char>(Index)}};
                co_await Clients[Peer]->async_send_to(Net::buffer(Payload), Listener->LocalEndpoint(),
                                                      Net::use_awaitable);
            }
        }
        Net::steady_timer Watchdog(Executor);
        Watchdog.expires_after(std::chrono::seconds(2));
        using Net::experimental::awaitable_operators::operator||;
        const auto Waited = co_await (Value->Done.async_receive(Net::use_awaitable) ||
                                      Watchdog.async_wait(Net::use_awaitable));
        EXPECT_EQ(Waited.index(), 0U);
        Listener->Stop({});
        Value->Drained = (co_await Listener->Drain()).Completed;
    }

    TEST(PrismDatagramReceiveDepth, EightPeersPreserveSequenceAndDrain)
    {
        Net::io_context Io;
        auto Listener = std::make_shared<Prism::Boundary::DatagramListener>(Io.get_executor());
        auto Value = std::make_shared<Result>(Io.get_executor());
        std::exception_ptr Failure;
        Net::co_spawn(Io, ExerciseMultiplePeers(Listener, Value),
                      [&Failure, Listener](std::exception_ptr Error)
                      {
                          Failure = Error;
                          if (Error)
                              Listener->Stop({});
                      });
        Io.run();
        EXPECT_FALSE(Failure);
        EXPECT_TRUE(Value->Drained);
        EXPECT_TRUE(Value->Ordered);
        EXPECT_EQ(Value->Count, 64U);
        for (const auto Count : Value->Next)
            EXPECT_EQ(Count, 8U);
        EXPECT_FALSE(Listener->SharedSocket()->is_open());
    }

    TEST(PrismDatagramReceiveDepth, EightPeersDrainWithTwoIoThreads)
    {
        Net::io_context Io;
        const auto Executor = Net::make_strand(Net::any_io_executor(Io.get_executor()));
        auto Listener = std::make_shared<Prism::Boundary::DatagramListener>(Executor);
        auto Value = std::make_shared<Result>(Executor);
        std::exception_ptr Failure;
        Net::co_spawn(Executor, ExerciseMultiplePeers(Listener, Value),
                      [&Failure, Listener](std::exception_ptr Error)
                      {
                          Failure = Error;
                          if (Error)
                              Listener->Stop({});
                      });
        std::thread Runner([&Io] { Io.run(); });
        Io.run();
        Runner.join();
        EXPECT_FALSE(Failure);
        EXPECT_TRUE(Value->Drained);
        EXPECT_TRUE(Value->Ordered);
        EXPECT_EQ(Value->Count, 64U);
        for (const auto Count : Value->Next)
            EXPECT_EQ(Count, 8U);
        EXPECT_FALSE(Listener->SharedSocket()->is_open());
    }

    /**
     * @brief 启动空闲监听器后请求停止并等待排空。
     * @param Listener 按值保活的非空监听器。
     * @param[out] Drained 接收排空完成标志；须保持有效直至协程结束。
     * @return 等待启动和适用的排空尝试结束；异步异常向完成回调传播。
     */
    auto StopIdleListener(std::shared_ptr<Prism::Boundary::DatagramListener> Listener, bool& Drained)
        -> Net::awaitable<void>
    {
        const auto Start = co_await Listener->Start({{Net::ip::address_v4::loopback(), 0},
                                                     std::make_shared<Prism::Boundary::DatagramClassifier>(),
                                                     [](const auto&) {},
                                                     {}});
        EXPECT_TRUE(Start.Succeeded());
        if (!Start.Succeeded())
            co_return;
        co_await Net::post(Listener->SharedSocket()->get_executor(), Net::use_awaitable);
        Listener->Stop({});
        Drained = (co_await Listener->Drain()).Completed;
    }

    TEST(PrismDatagramReceiveDepth, StopDrainsAllIdleReceiveOperations)
    {
        Net::io_context Io;
        auto Listener = std::make_shared<Prism::Boundary::DatagramListener>(Io.get_executor());
        std::weak_ptr<Udp::socket> WeakSocket = Listener->SharedSocket();
        std::exception_ptr Failure;
        bool Drained = false;
        Net::co_spawn(Io, StopIdleListener(Listener, Drained),
                      [&Failure, Listener](std::exception_ptr Error)
                      {
                          Failure = Error;
                          if (Error)
                              Listener->Stop({});
                      });
        Io.run();
        EXPECT_FALSE(Failure);
        EXPECT_TRUE(Drained);
        EXPECT_FALSE(Listener->SharedSocket()->is_open());
        Listener.reset();
        EXPECT_TRUE(WeakSocket.expired());
    }
} // namespace
