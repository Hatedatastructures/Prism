/** @file ReceiveDepthTest.cpp @brief 多关联 UDP 顺序和在途关闭。 */
#include <Prism/Boundary/Datagram/Listener.hpp>
#include <Prism/Boundary/Datagram/ReceiveWindow.hpp>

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
        using Window = Prism::Boundary::Detail::ReceiveWindow;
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

    struct Result final
    {
        explicit Result(Net::any_io_executor Executor) : Done(Executor, 1)
        {
        }
        Net::experimental::channel<void(boost::system::error_code)> Done;
        std::array<std::size_t, 8> Next{};
        std::uint64_t Sequence{0};
        std::size_t Count{0};
        bool Ordered{true};
        bool Drained{false};
    };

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

    auto ExerciseMultiplePeers(std::shared_ptr<Prism::Boundary::DatagramListener> Listener,
        std::shared_ptr<Result> Value) -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        const auto Start = co_await Listener->Start(
            {{Net::ip::address_v4::loopback(), 0}, std::make_shared<Prism::Boundary::DatagramClassifier>(),
                [Value](const auto& Packet) { RecordPacket(Value, Packet); }, {}});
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
        const auto Waited = co_await (
            Value->Done.async_receive(Net::use_awaitable) || Watchdog.async_wait(Net::use_awaitable));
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

    auto StopIdleListener(std::shared_ptr<Prism::Boundary::DatagramListener> Listener, bool& Drained)
        -> Net::awaitable<void>
    {
        const auto Start = co_await Listener->Start({{Net::ip::address_v4::loopback(), 0},
            std::make_shared<Prism::Boundary::DatagramClassifier>(), [](const auto&) {}, {}});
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
