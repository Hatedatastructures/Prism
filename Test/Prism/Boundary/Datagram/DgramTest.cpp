/**
 * @file DgramTest.cpp
 * @brief Prism 独立 UDP socket、demux 和 shutdown contract 测试。
 */
#include <gtest/gtest.h>

#include <Prism/Boundary/Datagram/Listener.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/post.hpp>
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
#include <cstring>
#include <exception>
#include <memory>
#include <span>
#include <thread>
#include <vector>

#include <TestSupport/Fixtures/RunHelp.hpp>

namespace
{

    namespace Net = boost::asio;

    /** @brief 保存数据报监听的启动、排空和接收观察结果。 */
    struct DatagramReceiveResult final
    {
        Prism::Boundary::DatagramStartResult Start;
        Prism::Boundary::DatagramDrainResult Drain;
        std::atomic<std::size_t> Received{0};
        bool SocketNonBlocking{false};
    };

    using CompletionChannel = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 保存回调中请求停止及 socket 状态的观察结果。 */
    struct CloseOwnerResult final
    {
        explicit CloseOwnerResult(Net::any_io_executor Executor) : Signal(Executor, 1U)
        {
        }

        auto Receive()
            -> void
        {
            const auto Owner = Listener.lock();
            if (!Owner)
                return;
            std::jthread Stopper([Owner] { Owner->Stop({}); });
            Stopper.join();
            OpenDuringHandler = Owner->SharedSocket()->is_open();
            (void)Signal.try_send(boost::system::error_code{});
        }

        CompletionChannel Signal;
        std::weak_ptr<Prism::Boundary::DatagramListener> Listener;
        Prism::Boundary::DatagramStartResult Start;
        Prism::Boundary::DatagramDrainResult Drain;
        bool OpenDuringHandler{false};
    };

    auto ObserveCrossThreadStop(std::shared_ptr<Prism::Boundary::DatagramListener> Listener,
                                std::shared_ptr<CloseOwnerResult> Result)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        Result->Listener = Listener;
        Result->Start = co_await Listener->Start({Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0),
                                                  std::make_shared<Prism::Boundary::DatagramClassifier>(),
                                                  [Result](const Prism::Boundary::BoundaryPacketView&)
                                                  { Result->Receive(); },
                                                  {}});
        if (!Result->Start.Succeeded())
            co_return;
        Net::ip::udp::socket Client(Executor, Net::ip::udp::v4());
        const std::array<std::byte, 1> Payload{std::byte{0x42}};
        co_await Client.async_send_to(Net::buffer(Payload), Listener->LocalEndpoint(), Net::use_awaitable);
        co_await Result->Signal.async_receive(Net::use_awaitable);
        Result->Drain = co_await Listener->Drain();
    }

    TEST(PrismDatagramListener, CrossThreadStopDefersCloseUntilHandlerReturns)
    {
        Net::io_context Io;
        auto Listener = std::make_shared<Prism::Boundary::DatagramListener>(Io.get_executor());
        auto Result = std::make_shared<CloseOwnerResult>(Io.get_executor());
        Prism::Testing::RunCoro(Io, ObserveCrossThreadStop(Listener, Result));
        EXPECT_TRUE(Result->Start.Succeeded());
        EXPECT_TRUE(Result->OpenDuringHandler);
        EXPECT_TRUE(Result->Drain.Completed);
        EXPECT_FALSE(Listener->SharedSocket()->is_open());
    }

    TEST(PrismDatagramListener, ForeignThreadSenderDefersSocketOperationsToOwner)
    {
        Net::io_context Io;
        auto Socket = std::make_shared<Net::ip::udp::socket>(Io, Net::ip::udp::v4());
        Socket->non_blocking(true);
        Prism::Boundary::DatagramSender Sender(Socket);
        Prism::Contract::DatagramPacket Packet;
        Packet.Peer = {Net::ip::address_v4::loopback(), 9};
        Packet.Payload = {std::byte{0x42}};
        EXPECT_FALSE(Sender.TryDirect(Packet).has_value());
    }

    auto ObserveStopEscalation(std::shared_ptr<Prism::Boundary::DatagramListener> Listener,
                               bool& OpenAfterReceiveStop, bool& ClosedAfterDrain)
        -> Net::awaitable<void>
    {
        const auto Started =
            co_await Listener->Start({{Net::ip::address_v4::loopback(), 0},
                                      std::make_shared<Prism::Boundary::DatagramClassifier>(),
                                      [](const Prism::Boundary::BoundaryPacketView&) {},
                                      {}});
        EXPECT_TRUE(Started.Succeeded());
        if (!Started.Succeeded())
            co_return;
        Listener->Stop({false});
        const auto First = co_await Listener->Drain();
        OpenAfterReceiveStop = First.Completed && Listener->SharedSocket()->is_open();
        Listener->Stop({true});
        const auto Second = co_await Listener->Drain();
        ClosedAfterDrain = Second.Completed && !Listener->SharedSocket()->is_open();
    }

    TEST(PrismDatagramListener, ClosingAfterReceiveStopClosesSocketBeforeDrain)
    {
        Net::io_context Io;
        auto Listener = std::make_shared<Prism::Boundary::DatagramListener>(Io.get_executor());
        bool OpenAfterReceiveStop = false;
        bool ClosedAfterDrain = false;
        Prism::Testing::RunCoro(Io, ObserveStopEscalation(Listener, OpenAfterReceiveStop, ClosedAfterDrain));
        EXPECT_TRUE(OpenAfterReceiveStop);
        EXPECT_TRUE(ClosedAfterDrain);
    }

    /** @brief 保存并发排空的完成次数和异常。 */
    struct ConcurrentDrainResult final
    {
        std::size_t Completed{0U};
        std::exception_ptr Failure;
    };

    auto StartConcurrentDrains(std::shared_ptr<Prism::Boundary::DatagramListener> Listener,
                               std::shared_ptr<ConcurrentDrainResult> Result)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        const auto Started =
            co_await Listener->Start({{Net::ip::address_v4::loopback(), 0},
                                      std::make_shared<Prism::Boundary::DatagramClassifier>(),
                                      [](const Prism::Boundary::BoundaryPacketView&) {},
                                      {}});
        EXPECT_TRUE(Started.Succeeded());
        if (!Started.Succeeded())
            co_return;
        for (std::size_t Index = 0; Index < 2U; ++Index)
        {
            Net::co_spawn(Executor, Listener->Drain(),
                          [Result](std::exception_ptr Error, Prism::Boundary::DatagramDrainResult Drain)
                          {
                              if (Error)
                                  Result->Failure = Error;
                              if (Drain.Completed)
                                  ++Result->Completed;
                          });
        }
        co_await Net::post(Executor, Net::use_awaitable);
        co_await Net::post(Executor, Net::use_awaitable);
        co_await Net::post(Executor, Net::use_awaitable);
        Listener->Stop({});
    }

    TEST(PrismDatagramListener, ConcurrentDrainWaitersBothCompleteAfterStop)
    {
        Net::io_context Io;
        auto Listener = std::make_shared<Prism::Boundary::DatagramListener>(Io.get_executor());
        auto Result = std::make_shared<ConcurrentDrainResult>();
        Net::co_spawn(Io, StartConcurrentDrains(Listener, Result),
                      [Result](std::exception_ptr Error)
                      {
                          if (Error)
                              Result->Failure = Error;
                      });
        Io.run();
        EXPECT_FALSE(Result->Failure);
        EXPECT_EQ(Result->Completed, 2U);
    }

    /** @brief 保存地址族测试接收到的来源、载荷和排空状态。 */
    struct FamilyObservation final
    {
        explicit FamilyObservation(Net::any_io_executor Executor) : Signal(Executor, 1U)
        {
        }

        CompletionChannel Signal;
        Net::ip::udp::endpoint Peer;
        std::vector<std::byte> Payload;
        bool Drained{false};
    };

    auto ObserveAddressFamily(std::shared_ptr<Prism::Boundary::DatagramListener> Listener,
                              std::shared_ptr<FamilyObservation> Result, Net::ip::address Address)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        const auto Started = co_await Listener->Start(
            {{Address, 0},
             std::make_shared<Prism::Boundary::DatagramClassifier>(),
             [Result](const Prism::Boundary::BoundaryPacketView& Packet)
             {
                 Result->Peer = Packet.Peer;
                 Result->Payload.assign(Packet.Payload.begin(), Packet.Payload.end());
                 (void)Result->Signal.try_send(boost::system::error_code{});
             },
             {}});
        EXPECT_TRUE(Started.Succeeded());
        if (!Started.Succeeded())
            co_return;
        Net::ip::udp::socket Client(Executor, {Address, 0});
        const auto ExpectedPeer = Client.local_endpoint();
        const std::array<std::byte, 2> Payload{std::byte{0x31}, std::byte{0x42}};
        co_await Client.async_send_to(Net::buffer(Payload), Listener->LocalEndpoint(), Net::use_awaitable);
        co_await Result->Signal.async_receive(Net::use_awaitable);
        EXPECT_EQ(Result->Peer, ExpectedPeer);
        EXPECT_EQ(Result->Payload, (std::vector<std::byte>{std::byte{0x31}, std::byte{0x42}}));
        Listener->Stop({});
        Result->Drained = (co_await Listener->Drain()).Completed;
    }

    TEST(PrismDatagramListener, ReceivesAndDrainsIpv4AndIpv6Peers)
    {
        for (const auto Address : {Net::ip::address(Net::ip::address_v4::loopback()),
                                   Net::ip::address(Net::ip::address_v6::loopback())})
        {
            Net::io_context Io;
            auto Listener = std::make_shared<Prism::Boundary::DatagramListener>(Io.get_executor());
            auto Result = std::make_shared<FamilyObservation>(Io.get_executor());
            Prism::Testing::RunCoro(Io, ObserveAddressFamily(Listener, Result, Address));
            EXPECT_TRUE(Result->Drained);
        }
    }

    constexpr std::array<std::byte, 4> BatchCid{std::byte{0x12}, std::byte{0x34}, std::byte{0x56},
                                                std::byte{0x78}};

    /** @brief 记录批量接收的接纳数量、序列和分类结果。 */
    struct PartialBatchResult final
    {
        explicit PartialBatchResult(Net::any_io_executor Executor) : Signal(Executor, 1U)
        {
        }

        auto Record(const Prism::Boundary::BoundaryPacketView& Packet)
            -> void
        {
            Sequences.push_back(Packet.Sequence);
            Routes.push_back(Packet.Classification.Route);
            if (Sequences.size() == 4U)
                (void)Signal.try_send(boost::system::error_code{});
        }

        auto Accept(std::span<const Prism::Boundary::BoundaryPacketView> Packets)
            -> std::size_t
        {
            ++Calls;
            Offered = Packets.size();
            Classifier->RemoveQuicCid(BatchCid);
            if (Accepted != 0U)
                Record(Packets.front());
            return Accepted;
        }

        CompletionChannel Signal;
        std::shared_ptr<Prism::Boundary::DatagramClassifier> Classifier;
        Prism::Boundary::DatagramStartResult Start;
        Prism::Boundary::DatagramDrainResult Drain;
        std::vector<std::uint64_t> Sequences;
        std::vector<Prism::Boundary::DatagramRoute> Routes;
        std::size_t Calls{0U};
        std::size_t Offered{0U};
        std::size_t Accepted{1U};
        bool TimedOut{false};
    };

    auto ReceivePartialBatch(std::shared_ptr<Prism::Boundary::DatagramListener> Listener,
                             std::shared_ptr<PartialBatchResult> Result)
        -> Net::awaitable<void>
    {
        Result->Classifier = std::make_shared<Prism::Boundary::DatagramClassifier>();
        if (Result->Classifier->TryRegisterQuicCid(BatchCid) !=
            Prism::Boundary::QuicCidRegistration::Inserted)
            co_return;
        const auto Executor = co_await Net::this_coro::executor;
        Result->Start = co_await Listener->Start(
            {Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0),
             Result->Classifier,
             [Result](const Prism::Boundary::BoundaryPacketView& Packet) { Result->Record(Packet); },
             {},
             [Result](std::span<const Prism::Boundary::BoundaryPacketView> Packets)
             { return Result->Accept(Packets); }});
        if (!Result->Start.Succeeded())
            co_return;
        Net::ip::udp::socket Client(Executor, Net::ip::udp::v4());
        const std::array<std::byte, 6> Payload{std::byte{0x41}, BatchCid[0], BatchCid[1],
                                               BatchCid[2],     BatchCid[3], std::byte{0xa1}};
        for (std::size_t Index = 0; Index < 4U; ++Index)
            Client.send_to(Net::buffer(Payload), Listener->LocalEndpoint());
        Net::steady_timer Watchdog(Executor, std::chrono::seconds(2));
        const auto Done = co_await Net::experimental::awaitable_operators::operator||(
            Result->Signal.async_receive(Net::use_awaitable), Watchdog.async_wait(Net::use_awaitable));
        Result->TimedOut = Done.index() != 0U;
        Listener->Stop({});
        Result->Drain = co_await Listener->Drain();
    }

    TEST(PrismDatagramListener, ReclassifiesUnacceptedSuffixAfterPartialBatch)
    {
        Net::io_context Io;
        auto Listener = std::make_shared<Prism::Boundary::DatagramListener>(Io.get_executor());
        auto Result = std::make_shared<PartialBatchResult>(Io.get_executor());
        Prism::Testing::RunCoro(Io, ReceivePartialBatch(Listener, Result));
        ASSERT_TRUE(Result->Start.Succeeded());
        ASSERT_FALSE(Result->TimedOut);
        ASSERT_EQ(Result->Calls, 1U);
        ASSERT_GE(Result->Offered, 2U);
        EXPECT_EQ(Result->Sequences, (std::vector<std::uint64_t>{1U, 2U, 3U, 4U}));
        ASSERT_EQ(Result->Routes.size(), 4U);
        EXPECT_EQ(Result->Routes[0], Prism::Boundary::DatagramRoute::RegisteredCid);
        EXPECT_EQ(Result->Routes[1], Prism::Boundary::DatagramRoute::RegisteredCid);
        EXPECT_NE(Result->Routes[2], Prism::Boundary::DatagramRoute::RegisteredCid);
        EXPECT_NE(Result->Routes[3], Prism::Boundary::DatagramRoute::RegisteredCid);
        EXPECT_TRUE(Result->Drain.Completed);
    }

    TEST(PrismDatagramListener, ReclassifiesFirstPacketWhenBatchAcceptsNothing)
    {
        Net::io_context Io;
        auto Listener = std::make_shared<Prism::Boundary::DatagramListener>(Io.get_executor());
        auto Result = std::make_shared<PartialBatchResult>(Io.get_executor());
        Result->Accepted = 0U;
        Prism::Testing::RunCoro(Io, ReceivePartialBatch(Listener, Result));
        ASSERT_TRUE(Result->Start.Succeeded());
        ASSERT_FALSE(Result->TimedOut);
        ASSERT_EQ(Result->Calls, 1U);
        ASSERT_EQ(Result->Routes.size(), 4U);
        EXPECT_EQ(Result->Routes[0], Prism::Boundary::DatagramRoute::RegisteredCid);
        EXPECT_NE(Result->Routes[1], Prism::Boundary::DatagramRoute::RegisteredCid);
        EXPECT_NE(Result->Routes[2], Prism::Boundary::DatagramRoute::RegisteredCid);
        EXPECT_NE(Result->Routes[3], Prism::Boundary::DatagramRoute::RegisteredCid);
        EXPECT_TRUE(Result->Drain.Completed);
    }

    auto SendFromBlockingSocket(std::shared_ptr<Net::ip::udp::socket> Socket, std::shared_ptr<bool> Received)
        -> Net::awaitable<void>
    {
        Prism::Boundary::DatagramSender Sender(Socket);
        Prism::Contract::DatagramPacket Packet;
        Packet.Peer = Socket->local_endpoint();
        Packet.Payload = {std::byte{0x42}};
        const auto Error = co_await Sender.Send(std::move(Packet));
        if (Error)
            co_return;
        std::array<std::byte, 1> Buffer{};
        Net::ip::udp::endpoint Peer;
        boost::system::error_code ReceiveError;
        const auto Size = co_await Socket->async_receive_from(
            Net::buffer(Buffer), Peer, Net::redirect_error(Net::use_awaitable, ReceiveError));
        *Received = !ReceiveError && Size == 1U && Buffer[0] == std::byte{0x42};
    }

    /** @brief 保存突发数据报的发送、接收和排空结果。 */
    struct DatagramBurstResult final
    {
        explicit DatagramBurstResult(const Net::any_io_executor Executor) : ReceivedSignal(Executor, 1U)
        {
        }

        Prism::Boundary::DatagramStartResult Start;
        Prism::Boundary::DatagramDrainResult Drain;
        CompletionChannel ReceivedSignal;
        std::vector<bool> Seen;
        boost::system::error_code SendError;
        std::atomic<std::size_t> Received{0};
        bool SignalReceived{false};
        bool WatchdogWon{false};
    };

    auto RecordBurstPacket(const std::shared_ptr<DatagramBurstResult>& Result,
                           const Prism::Boundary::BoundaryPacketView& Packet, const std::size_t PacketCount)
        -> void
    {
        if (Packet.Payload.size() != sizeof(std::uint32_t))
        {
            return;
        }
        std::uint32_t Index = 0;
        std::memcpy(&Index, Packet.Payload.data(), sizeof(Index));
        if (Index >= PacketCount || Result->Seen[Index])
        {
            return;
        }
        Result->Seen[Index] = true;
        if (Result->Received.fetch_add(1U, std::memory_order_relaxed) + 1U == PacketCount)
        {
            (void)Result->ReceivedSignal.try_send(boost::system::error_code{});
        }
    }

    /**
     * @brief 发送数据报并在停止监听后等待接收循环排空。
     * @param Listener 按值持有的监听器。
     * @param Result 按值持有的启动、接收和排空结果。
     * @return 启动失败时结束，否则等待停止和排空。
     * @details 发送失败时仍停止并排空。
     */
    auto ReceiveAndDrain(std::shared_ptr<Prism::Boundary::DatagramListener> Listener,
                         std::shared_ptr<DatagramReceiveResult> Result)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto Demux = std::make_shared<Prism::Boundary::DatagramClassifier>();
        Result->Start = co_await Listener->Start(Prism::Boundary::DatagramListener::StartRequest{
            Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0),
            Demux,
            [Result](const Prism::Boundary::BoundaryPacketView&) noexcept
            { Result->Received.fetch_add(1, std::memory_order_relaxed); },
            {}});
        if (!Result->Start.Succeeded())
        {
            co_return;
        }

        Result->SocketNonBlocking = Listener->SharedSocket()->non_blocking();

        Net::ip::udp::socket Client(Executor);
        Client.open(Net::ip::udp::v4());
        const std::array<std::byte, 3> Payload{std::byte{0x10}, std::byte{0x20}, std::byte{0x30}};
        boost::system::error_code Error;
        co_await Client.async_send_to(Net::buffer(Payload), Listener->LocalEndpoint(),
                                      Net::redirect_error(Net::use_awaitable, Error));
        if (!Error)
        {
            Net::steady_timer Timer(Executor);
            Timer.expires_after(std::chrono::milliseconds(10));
            co_await Timer.async_wait(Net::use_awaitable);
        }
        Listener->Stop(Prism::Boundary::DatagramListener::StopRequest{});
        Result->Drain = co_await Listener->Drain();
    }

    /**
     * @brief 发送编号数据报并在接收完成或超时后停止排空。
     * @param Listener 按值持有的监听器。
     * @param Result 按值持有的接收、发送和排空结果。
     * @param PacketCount 要发送及等待的报文数。
     * @return 启动失败时结束，否则等待停止和排空。
     * @details 不依赖报文接收顺序。
     */
    auto ReceiveBurstAndDrain(std::shared_ptr<Prism::Boundary::DatagramListener> Listener,
                              std::shared_ptr<DatagramBurstResult> Result, const std::size_t PacketCount)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        auto Demux = std::make_shared<Prism::Boundary::DatagramClassifier>();
        Result->Seen.assign(PacketCount, false);
        Result->Start = co_await Listener->Start(Prism::Boundary::DatagramListener::StartRequest{
            Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0),
            Demux,
            [Result, PacketCount](const Prism::Boundary::BoundaryPacketView& Packet) noexcept
            { RecordBurstPacket(Result, Packet, PacketCount); },
            {}});
        if (!Result->Start.Succeeded())
        {
            co_return;
        }

        Net::ip::udp::socket Client(Executor);
        Client.open(Net::ip::udp::v4());
        for (std::size_t Index = 0; Index < PacketCount; ++Index)
        {
            const auto Raw = static_cast<std::uint32_t>(Index);
            co_await Client.async_send_to(Net::buffer(&Raw, sizeof(Raw)), Listener->LocalEndpoint(),
                                          Net::redirect_error(Net::use_awaitable, Result->SendError));
            if (Result->SendError)
            {
                break;
            }
        }

        Net::steady_timer Watchdog(Executor);
        Watchdog.expires_after(std::chrono::seconds(2));
        boost::system::error_code SignalError;
        boost::system::error_code WatchdogError;
        auto Race = co_await Net::experimental::awaitable_operators::operator||(
            Result->ReceivedSignal.async_receive(Net::redirect_error(Net::use_awaitable, SignalError)),
            Watchdog.async_wait(Net::redirect_error(Net::use_awaitable, WatchdogError)));
        if (Race.index() == 0U)
        {
            Result->SignalReceived = !SignalError;
        }
        else
        {
            Result->WatchdogWon = true;
        }
        Listener->Stop(Prism::Boundary::DatagramListener::StopRequest{});
        Result->Drain = co_await Listener->Drain();
    }

    TEST(PrismDatagramClassifier, SeparatesQuicLongHeaderAndOrdinaryDatagram)
    {
        Prism::Boundary::DatagramClassifier Demux;
        const std::array<std::byte, 18> Quic{
            std::byte{0xc0}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x01},
            std::byte{0x04}, std::byte{0x01}, std::byte{0x02}, std::byte{0x03}, std::byte{0x04},
            std::byte{0x04}, std::byte{0x05}, std::byte{0x06}, std::byte{0x07}, std::byte{0x00},
            std::byte{0x01}, std::byte{0x00}};
        const std::array<std::byte, 4> Ordinary{std::byte{0x01}, std::byte{0x02}, std::byte{0x03},
                                                std::byte{0x04}};

        const auto QuicResult = Demux.Classify(Quic);
        const auto OrdinaryResult = Demux.Classify(Ordinary);
        EXPECT_EQ(QuicResult.Kind, Prism::Boundary::DatagramKind::Quic);
        EXPECT_NE(QuicResult.ConnectionId, 0U);
        EXPECT_EQ(OrdinaryResult.Kind, Prism::Boundary::DatagramKind::Ordinary);
        EXPECT_EQ(OrdinaryResult.ConnectionId, 0U);
    }

    TEST(PrismDatagramClassifier, RejectsMalformedLongHeaderAsOrdinaryDatagram)
    {
        Prism::Boundary::DatagramClassifier Demux;
        const std::array<std::byte, 6> MissingFixedBit{std::byte{0x80}, std::byte{0x00}, std::byte{0x00},
                                                       std::byte{0x00}, std::byte{0x01}, std::byte{0x00}};
        const std::array<std::byte, 12> ZeroVersion{std::byte{0xc0}, std::byte{0x00}, std::byte{0x00},
                                                    std::byte{0x00}, std::byte{0x00}, std::byte{0x04},
                                                    std::byte{0x01}, std::byte{0x02}, std::byte{0x03},
                                                    std::byte{0x04}, std::byte{0x00}, std::byte{0x00}};
        const std::array<std::byte, 6> MissingConnectionId{std::byte{0xc0}, std::byte{0x00}, std::byte{0x00},
                                                           std::byte{0x00}, std::byte{0x01}, std::byte{0x04}};

        for (const auto Payload :
             {std::span<const std::byte>(MissingFixedBit), std::span<const std::byte>(ZeroVersion),
              std::span<const std::byte>(MissingConnectionId)})
        {
            const auto Result = Demux.Classify(Payload);
            EXPECT_EQ(Result.Kind, Prism::Boundary::DatagramKind::Ordinary);
            EXPECT_EQ(Result.ConnectionId, 0U);
        }
    }

    TEST(PrismDatagramClassifier, AcceptsHeaderProtectedLongHeaderReservedBits)
    {
        Prism::Boundary::DatagramClassifier Demux;
        const std::array<std::byte, 32> Initial{
            std::byte{0xc4}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x01},
            std::byte{0x08}, std::byte{0x01}, std::byte{0x02}, std::byte{0x03}, std::byte{0x04},
            std::byte{0x05}, std::byte{0x06}, std::byte{0x07}, std::byte{0x08}, std::byte{0x00},
            std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00},
            std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00},
            std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00},
            std::byte{0x00}, std::byte{0x00}};

        const auto Result = Demux.Classify(Initial);
        EXPECT_EQ(Result.Kind, Prism::Boundary::DatagramKind::Quic);
        EXPECT_EQ(Result.Route, Prism::Boundary::DatagramRoute::UnknownCid);
        EXPECT_EQ(Result.Version, 1U);
        EXPECT_EQ(Result.ConnectionIdBytes.size(), 8U);
    }

    TEST(PrismDatagramClassifier, AcceptsHeaderProtectedShortHeaderReservedBits)
    {
        Prism::Boundary::DatagramClassifier Demux;
        const std::array<std::byte, 12> ShortHeader{std::byte{0x51}, std::byte{0x01}, std::byte{0x02},
                                                    std::byte{0x03}, std::byte{0x04}, std::byte{0x05},
                                                    std::byte{0x06}, std::byte{0x07}, std::byte{0x08},
                                                    std::byte{0x09}, std::byte{0x0A}, std::byte{0x0B}};

        const auto Result = Demux.Classify(ShortHeader);
        EXPECT_EQ(Result.Kind, Prism::Boundary::DatagramKind::Quic);
        EXPECT_EQ(Result.Route, Prism::Boundary::DatagramRoute::UnknownCid);
        EXPECT_NE(Result.ConnectionId, 0U);
    }

    TEST(PrismDatagramListener, BindsReceivesAndDrainsOneSocket)
    {
        Net::io_context Io;
        auto Listener = std::make_shared<Prism::Boundary::DatagramListener>(Io.get_executor());
        auto Result = std::make_shared<DatagramReceiveResult>();

        Prism::Testing::RunCoro(Io, ReceiveAndDrain(Listener, Result));

        EXPECT_TRUE(Result->Start.Succeeded());
        EXPECT_TRUE(Result->SocketNonBlocking);
        EXPECT_TRUE(Result->Drain.Completed);
        EXPECT_GE(Result->Received.load(std::memory_order_relaxed), 1U);
        EXPECT_FALSE(Listener->Health().Ready);
    }

    TEST(PrismDatagramListener, DirectSenderDeclinesBlockingSocket)
    {
        Net::io_context Io;
        auto Socket = std::make_shared<Net::ip::udp::socket>(Io);
        Socket->open(Net::ip::udp::v4());
        Socket->bind(Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0U));
        Prism::Boundary::DatagramSender Sender(Socket);
        Prism::Contract::DatagramPacket Packet;
        Packet.Peer = Socket->local_endpoint();
        Packet.Payload = {std::byte{0x42}};
        EXPECT_FALSE(Socket->non_blocking());
        EXPECT_FALSE(Sender.TryDirect(Packet).has_value());
        const auto Received = std::make_shared<bool>(false);
        Prism::Testing::RunCoro(Io, SendFromBlockingSocket(Socket, Received));
        EXPECT_TRUE(*Received);
    }

    TEST(PrismDatagramListener, DrainsBurstWithoutLossOrDuplicate)
    {
        constexpr std::size_t PacketCount{64U};
        Net::io_context Io;
        auto Listener = std::make_shared<Prism::Boundary::DatagramListener>(Io.get_executor());
        auto Result = std::make_shared<DatagramBurstResult>(Io.get_executor());

        Prism::Testing::RunCoro(Io, ReceiveBurstAndDrain(Listener, Result, PacketCount));

        EXPECT_TRUE(Result->Start.Succeeded());
        EXPECT_FALSE(Result->SendError);
        EXPECT_TRUE(Result->SignalReceived);
        EXPECT_FALSE(Result->WatchdogWon);
        EXPECT_TRUE(Result->Drain.Completed);
        EXPECT_EQ(Result->Received.load(std::memory_order_relaxed), PacketCount);
        EXPECT_TRUE(
            std::all_of(Result->Seen.begin(), Result->Seen.end(), [](const bool Seen) { return Seen; }));
        EXPECT_FALSE(Listener->Health().Ready);
    }

    TEST(PrismDatagramListener, RecoversUdpPeerPortUnreachableWithoutStoppingSharedIngress)
    {
        EXPECT_TRUE(Prism::Boundary::IsRecoverableReceiveError(boost::asio::error::connection_reset));
        EXPECT_FALSE(Prism::Boundary::IsRecoverableReceiveError(boost::asio::error::operation_aborted));
        EXPECT_FALSE(Prism::Boundary::IsRecoverableReceiveError(boost::asio::error::bad_descriptor));
    }

    TEST(PrismDatagramListener, ClassifiesTransientConnectionRefusedAsRecoverable)
    {
        EXPECT_TRUE(Prism::Boundary::IsRecoverableReceiveError(boost::asio::error::connection_refused));
        EXPECT_FALSE(Prism::Boundary::IsRecoverableReceiveError(boost::asio::error::operation_aborted));
    }

#if defined(_WIN32)
    /**
     * @brief 尝试在已占用的端口启动监听器。
     * @param Listener 待启动的监听器，调用期间保持有效。
     * @param Occupied 已绑定的套接字，调用期间保持有效。
     * @param StartResult 接收启动结果，调用期间保持有效。
     * @return 等待启动；若启动成功则先停止并排空。
     */
    [[nodiscard]] auto StartOnOccupiedPort(std::shared_ptr<Prism::Boundary::DatagramListener>& Listener,
                                           Net::ip::udp::socket& Occupied,
                                           Prism::Boundary::DatagramStartResult& StartResult)
        -> Net::awaitable<void>
    {
        StartResult = co_await Listener->Start(Prism::Boundary::DatagramListener::StartRequest{
            Occupied.local_endpoint(),
            std::make_shared<Prism::Boundary::DatagramClassifier>(),
            [](const Prism::Boundary::BoundaryPacketView&) noexcept {},
            {}});
        if (StartResult.Succeeded())
        {
            Listener->Stop(Prism::Boundary::DatagramListener::StopRequest{});
            (void)co_await Listener->Drain();
        }
    }

    /**
     * @brief 在每次排空后立即重新绑定相同端口。
     * @param Io 驱动监听器的事件循环，调用期间保持有效。
     * @param Port 接收第一次绑定的端口，调用期间保持有效。
     * @param Completed 全部重绑和排空完成后置真，调用期间保持有效。
     * @return 启动或排空失败时结束，否则在全部轮次结束后返回。
     */
    [[nodiscard]] auto RebindAfterDrain(Net::io_context& Io, std::uint16_t& Port, bool& Completed)
        -> Net::awaitable<void>
    {
        for (int Iteration = 0; Iteration < 8; ++Iteration)
        {
            auto Listener = std::make_shared<Prism::Boundary::DatagramListener>(Io.get_executor());
            const auto BindEndpoint = Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), Port);
            const auto StartResult = co_await Listener->Start(Prism::Boundary::DatagramListener::StartRequest{
                BindEndpoint,
                std::make_shared<Prism::Boundary::DatagramClassifier>(),
                [](const Prism::Boundary::BoundaryPacketView&) noexcept {},
                {}});
            if (!StartResult.Succeeded())
            {
                co_return;
            }
            Port = Listener->LocalEndpoint().port();
            Listener->Stop(Prism::Boundary::DatagramListener::StopRequest{});
            const auto Drain = co_await Listener->Drain();
            if (!Drain.Completed)
            {
                co_return;
            }
        }
        Completed = true;
    }

    TEST(PrismDatagramListener, RejectsSecondWindowsListenerOnOccupiedPort)
    {
        Net::io_context Io;
        Net::ip::udp::socket Occupied(Io);
        boost::system::error_code Error;
        Occupied.open(Net::ip::udp::v4(), Error);
        ASSERT_FALSE(Error);
        Occupied.set_option(Net::socket_base::reuse_address(true), Error);
        ASSERT_FALSE(Error);
        Occupied.bind(Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0), Error);
        ASSERT_FALSE(Error);

        auto Listener = std::make_shared<Prism::Boundary::DatagramListener>(Io.get_executor());
        Prism::Boundary::DatagramStartResult StartResult;
        Prism::Testing::RunCoro(Io, [&] { return StartOnOccupiedPort(Listener, Occupied, StartResult); });

        EXPECT_EQ(StartResult.Code, Prism::Boundary::DatagramStartCode::BindFailed);
        EXPECT_FALSE(Listener->Health().Ready);
    }

    TEST(PrismDatagramListener, ReleasesWindowsPortBeforeImmediateRebind)
    {
        Net::io_context Io;
        bool Completed = false;
        std::uint16_t Port = 0;
        Prism::Testing::RunCoro(Io, [&] { return RebindAfterDrain(Io, Port, Completed); });

        EXPECT_TRUE(Completed);
        EXPECT_NE(Port, 0U);
    }
#endif

} // namespace
