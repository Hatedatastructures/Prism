/** @file NativeDatagramCrossExecutorTest.cpp @brief 跨执行域 QUIC 数据报取消回归。 */
#include <Prism/Contract/Io/CarrierActivity.hpp>
#include <Prism/Protocols/Quic/Native/Connection/Providers.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/experimental/channel_error.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <exception>
#include <memory>
#include <system_error>
#include <thread>
#include <tuple>
#include <utility>

#include "LoopbackSupport.hpp"
#include "NativeDatagramSendTestAccess.hpp"

namespace
{
    namespace Quic = Prism::Quic;
    using boost::asio::experimental::awaitable_operators::operator||;

    struct CrossPeers final
    {
        CrossPeers(Net::io_context& Native, Net::io_context& Protocol)
            : ServerTls(std::make_shared<Ssl::context>(Ssl::context::tlsv13_server)),
              ClientTls(std::make_shared<Ssl::context>(Ssl::context::tlsv13_client)),
              Closed(std::make_shared<DatagramSignal>(Native.get_executor(), 1))
        {
            ConfigureH3Tls(*ServerTls, *ClientTls);
            ServerSocket = std::make_shared<Net::ip::udp::socket>(Native,
                Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0));
            ClientSocket = std::make_shared<Net::ip::udp::socket>(Native,
                Net::ip::udp::endpoint(Net::ip::address_v4::loopback(), 0));
            Quic::ServerOptions ServerOptions;
            ServerOptions.Executor = Native.get_executor();
            ServerOptions.ProtocolExecutor = Protocol.get_executor();
            ServerOptions.Socket = ServerSocket;
            ServerOptions.Sender = Prism::Testing::Quic::MakeSender(ServerSocket);
            ServerOptions.TlsContext = ServerTls;
            ServerOptions.ExpectedAlpn = "h3";
            ServerOptions.OnClosed = [Signal = Closed]
            { (void)Signal->try_send(boost::system::error_code{}); };
            Server = std::make_shared<Quic::Server>(ServerOptions);
            Quic::ClientOptions ClientOptions;
            ClientOptions.Executor = Native.get_executor();
            ClientOptions.Socket = ClientSocket;
            ClientOptions.Peer = ServerSocket->local_endpoint();
            ClientOptions.TlsContext = ClientTls;
            ClientOptions.ServerName = "localhost";
            Client = std::make_shared<Quic::Client>(ClientOptions);
        }

        std::shared_ptr<Ssl::context> ServerTls;
        std::shared_ptr<Ssl::context> ClientTls;
        std::shared_ptr<DatagramSignal> Closed;
        std::shared_ptr<Net::ip::udp::socket> ServerSocket;
        std::shared_ptr<Net::ip::udp::socket> ClientSocket;
        std::shared_ptr<Quic::Server> Server;
        std::shared_ptr<Quic::Client> Client;
    };

    struct CancelObservation final
    {
        explicit CancelObservation(Net::any_io_executor Executor) : Completed(Executor, 1)
        {
        }
        DatagramSignal Completed;
        boost::system::error_code Error;
        std::exception_ptr Failure;
        bool Started{false};
    };

    struct DatagramObservation final
    {
        std::array<std::byte, 4> Bytes{};
        std::size_t Count{0};
        std::error_code Error;
    };

    enum class AcceptedGate
    {
        InternalWrite,
        PublicWrite,
        PublicReceipt
    };

    /** @brief 归还测试占用的写许可或全部回执许可。 */
    auto ReturnAcceptedGate(Quic::Detail::NativeConnection& Owner, const AcceptedGate Gate,
        const std::size_t ReceiptPermits) -> void
    {
        if (Gate == AcceptedGate::PublicReceipt)
            EXPECT_TRUE(
                Quic::Detail::NativeDatagramSendTestAccess::ReturnReceiptPermits(Owner, ReceiptPermits));
        else
            EXPECT_TRUE(Quic::Detail::NativeDatagramSendTestAccess::ReturnWritePermit(Owner));
    }

    /** @brief 在 native 域注册取消回执的测试观察者。 */
    auto ObserveCancellation(std::shared_ptr<Quic::Detail::DatagramState> State,
        std::shared_ptr<CancelObservation> Observation) -> Net::awaitable<void>
    {
        Observation->Started = true;
        co_await State->Notify.async_receive(Net::redirect_error(Net::use_awaitable, Observation->Error));
    }

    auto CancelOnProtocol(Quic::SharedDatagramProvider Provider) -> Net::awaitable<std::thread::id>
    {
        Provider->Cancel();
        co_return std::this_thread::get_id();
    }

    auto CloseOnProtocol(Quic::SharedDatagramProvider Provider) -> Net::awaitable<std::thread::id>
    {
        Provider->Close();
        co_return std::this_thread::get_id();
    }

    auto SendOnProtocol(Quic::SharedDatagramProvider Provider,
        std::shared_ptr<DatagramObservation> Observation) -> Net::awaitable<void>
    {
        Observation->Count = co_await Provider->Send(Observation->Bytes, Observation->Error);
    }

    auto ReceiveDatagram(Quic::SharedDatagramProvider Provider,
        std::shared_ptr<DatagramObservation> Observation) -> Net::awaitable<void>
    {
        Observation->Count = co_await Provider->Receive(Observation->Bytes, Observation->Error);
    }

    auto WaitClosed(std::shared_ptr<DatagramSignal> Signal) -> Net::awaitable<void>
    {
        co_await Signal->async_receive(Net::use_awaitable);
    }

    /** @brief 验证同一连接上的双向 stream。 */
    auto VerifyCrossStream(const std::shared_ptr<CrossPeers>& Peers) -> Net::awaitable<void>
    {
        auto Streams = co_await OpenAndAcceptBidirectionalStreams(Peers->Client, Peers->Server);
        EXPECT_TRUE(Streams);
        if (!Streams)
            co_return;
        auto ClientStream = std::move(Streams->first);
        auto ServerStream = std::move(Streams->second);
        std::array<std::byte, 1> Received{};
        EXPECT_EQ(co_await ReadExactStream(ServerStream, Received), 1U);
        EXPECT_EQ(Received.front(), std::byte{0x5A});
        const std::array Reply{std::byte{0xA7}};
        std::error_code Error;
        EXPECT_EQ(co_await ServerStream->Write(Reply, Error), Reply.size());
        EXPECT_FALSE(Error);
        EXPECT_EQ(co_await ReadExactStream(ClientStream, Received), 1U);
        EXPECT_EQ(Received, Reply);
        CloseStreamForTest(ClientStream);
        CloseStreamForTest(ServerStream);
        EXPECT_TRUE(co_await ClientStream->Activity()->Drain());
        EXPECT_TRUE(co_await ServerStream->Activity()->Drain());
    }

    auto CloseCrossPeers(const std::shared_ptr<CrossPeers>& Peers) -> Net::awaitable<void>
    {
        Peers->Client->Close();
        Peers->Server->Close();
        const auto [ClientDrain, ServerDrain] = co_await (Peers->Client->Drain() && Peers->Server->Drain());
        EXPECT_TRUE(ClientDrain);
        EXPECT_TRUE(ServerDrain);
        EXPECT_TRUE(Peers->Client->IsRetired());
        EXPECT_TRUE(Peers->Server->IsRetired());
        boost::system::error_code Error;
        Peers->ServerSocket->close(Error);
        EXPECT_FALSE(Error);
    }

    /** @brief provider 取消后验证真实数据报、同连接 stream 与最终排空。 */
    auto RunCrossCancel(std::shared_ptr<CrossPeers> Peers, Net::any_io_executor Protocol)
        -> Net::awaitable<void>
    {
        Peers->Server->Start();
        Peers->Client->Start();
        const auto Handshake = co_await (Peers->Client->WaitHandshake() && Peers->Server->WaitHandshake());
        EXPECT_TRUE(std::get<0>(Handshake));
        EXPECT_TRUE(std::get<1>(Handshake));
        const auto HandshakeComplete = std::get<0>(Handshake) && std::get<1>(Handshake);
        if (!HandshakeComplete)
        {
            co_await CloseCrossPeers(Peers);
            co_return;
        }
        auto ServerDatagram =
            std::dynamic_pointer_cast<Quic::Detail::NativeDatagram>(Peers->Server->Datagram());
        auto ClientDatagram = Peers->Client->Datagram();
        const auto HaveProviders = ServerDatagram && ClientDatagram;
        EXPECT_TRUE(HaveProviders);
        if (!HaveProviders)
        {
            co_await CloseCrossPeers(Peers);
            co_return;
        }
        const auto Owner = Quic::Detail::NativeDatagramSendTestAccess::Owner(*ServerDatagram);
        const auto State = Quic::Detail::NativeDatagramSendTestAccess::State(*ServerDatagram);
        const auto HaveOwner = Owner && State;
        EXPECT_TRUE(HaveOwner);
        if (!HaveOwner)
        {
            co_await CloseCrossPeers(Peers);
            co_return;
        }
        EXPECT_EQ(ServerDatagram->Executor(), Protocol);
        EXPECT_NE(State->Executor, Protocol);
        const auto NativeThread = std::this_thread::get_id();
        const auto Waiting = Quic::Detail::NativeDatagramSendTestAccess::ProbeWaitingWriter(*Owner);
        EXPECT_TRUE(Waiting);
        if (!Waiting)
        {
            co_await CloseCrossPeers(Peers);
            co_return;
        }
        auto Observation = std::make_shared<CancelObservation>(State->Executor);
        Net::co_spawn(State->Executor, ObserveCancellation(State, Observation),
            [Observation](std::exception_ptr Error)
            {
                Observation->Failure = std::move(Error);
                (void)Observation->Completed.try_send(boost::system::error_code{});
            });
        EXPECT_TRUE(Observation->Started);
        const auto Generation = State->CancelGeneration.load(std::memory_order_acquire);
        const auto ProtocolThread =
            co_await Net::co_spawn(Protocol, CancelOnProtocol(ServerDatagram), Net::use_awaitable);
        EXPECT_NE(NativeThread, ProtocolThread);
        co_await Observation->Completed.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Observation->Failure);
        EXPECT_EQ(Observation->Error, Net::experimental::error::channel_cancelled);
        EXPECT_EQ(State->CancelGeneration.load(std::memory_order_acquire), Generation + 1U);
        EXPECT_FALSE(Peers->Server->Health().Closed);
        auto Sent = std::make_shared<DatagramObservation>();
        Sent->Bytes = {std::byte{0x12}, std::byte{0x34}, std::byte{0x56}, std::byte{0x78}};
        co_await Net::co_spawn(Protocol, SendOnProtocol(ServerDatagram, Sent), Net::use_awaitable);
        EXPECT_FALSE(Sent->Error);
        EXPECT_EQ(Sent->Count, Sent->Bytes.size());
        const auto WasQueued = !Sent->Error && Sent->Count == Sent->Bytes.size();
        if (WasQueued)
        {
            auto Received = std::make_shared<DatagramObservation>();
            const auto Race =
                co_await (ReceiveDatagram(ClientDatagram, Received) || WaitClosed(Peers->Closed));
            EXPECT_EQ(Race.index(), 0U);
            if (Race.index() == 0U)
            {
                EXPECT_FALSE(Received->Error);
                EXPECT_EQ(Received->Count, Sent->Bytes.size());
                EXPECT_EQ(Received->Bytes, Sent->Bytes);
                co_await VerifyCrossStream(Peers);
            }
        }
        co_await CloseCrossPeers(Peers);
    }

    /** @brief 关闭空闲数据报 provider 后仍可使用同一 QUIC 连接的双向 stream。 */
    auto RunCrossClose(std::shared_ptr<CrossPeers> Peers, Net::any_io_executor Protocol)
        -> Net::awaitable<void>
    {
        Peers->Server->Start();
        Peers->Client->Start();
        const auto Handshake = co_await (Peers->Client->WaitHandshake() && Peers->Server->WaitHandshake());
        const bool Ready = std::get<0>(Handshake) && std::get<1>(Handshake);
        EXPECT_TRUE(Ready);
        if (!Ready)
        {
            co_await CloseCrossPeers(Peers);
            co_return;
        }
        auto Provider = std::dynamic_pointer_cast<Quic::Detail::NativeDatagram>(Peers->Server->Datagram());
        EXPECT_TRUE(Provider);
        if (!Provider)
        {
            co_await CloseCrossPeers(Peers);
            co_return;
        }
        const auto Owner = Quic::Detail::NativeDatagramSendTestAccess::Owner(*Provider);
        const auto State = Quic::Detail::NativeDatagramSendTestAccess::State(*Provider);
        const bool Waiting =
            Owner && State && Quic::Detail::NativeDatagramSendTestAccess::ProbeWaitingWriter(*Owner);
        EXPECT_TRUE(Waiting);
        if (!Waiting)
        {
            co_await CloseCrossPeers(Peers);
            co_return;
        }
        auto Observation = std::make_shared<CancelObservation>(State->Executor);
        Net::co_spawn(State->Executor, ObserveCancellation(State, Observation),
            [Observation](std::exception_ptr Error)
            {
                Observation->Failure = std::move(Error);
                (void)Observation->Completed.try_send(boost::system::error_code{});
            });
        EXPECT_TRUE(Observation->Started);
        const auto ProtocolThread =
            co_await Net::co_spawn(Protocol, CloseOnProtocol(Provider), Net::use_awaitable);
        EXPECT_NE(std::this_thread::get_id(), ProtocolThread);
        co_await Observation->Completed.async_receive(Net::use_awaitable);
        co_await Net::post(State->Executor, Net::use_awaitable);
        EXPECT_FALSE(Observation->Failure);
        EXPECT_EQ(Observation->Error, Net::experimental::error::channel_cancelled);
        EXPECT_TRUE(Provider->IsClosed());
        EXPECT_FALSE(Peers->Server->Health().Closed);
        if (!Peers->Server->Health().Closed)
            co_await VerifyCrossStream(Peers);
        co_await CloseCrossPeers(Peers);
    }

    /** @brief 已由跨域队列接纳的包等待写许可时，provider 取消不能丢弃它或关闭连接。 */
    auto RunCrossCancelWithAcceptedPacket(std::shared_ptr<CrossPeers> Peers, Net::any_io_executor Protocol,
        const AcceptedGate Gate) -> Net::awaitable<void>
    {
        Peers->Server->Start();
        Peers->Client->Start();
        const auto Handshake = co_await (Peers->Client->WaitHandshake() && Peers->Server->WaitHandshake());
        const bool Ready = std::get<0>(Handshake) && std::get<1>(Handshake);
        EXPECT_TRUE(Ready);
        if (!Ready)
        {
            co_await CloseCrossPeers(Peers);
            co_return;
        }
        auto Provider = std::dynamic_pointer_cast<Quic::Detail::NativeDatagram>(Peers->Server->Datagram());
        auto ClientDatagram = Peers->Client->Datagram();
        EXPECT_TRUE(Provider && ClientDatagram);
        if (!Provider || !ClientDatagram)
        {
            co_await CloseCrossPeers(Peers);
            co_return;
        }
        const auto Owner = Quic::Detail::NativeDatagramSendTestAccess::Owner(*Provider);
        const auto State = Quic::Detail::NativeDatagramSendTestAccess::State(*Provider);
        EXPECT_TRUE(Owner && State);
        if (!Owner || !State)
        {
            co_await CloseCrossPeers(Peers);
            co_return;
        }
        const bool WriterWaiting = Quic::Detail::NativeDatagramSendTestAccess::ProbeWaitingWriter(*Owner);
        EXPECT_TRUE(WriterWaiting);
        if (!WriterWaiting)
        {
            co_await CloseCrossPeers(Peers);
            co_return;
        }
        std::size_t ReceiptPermits = 0;
        bool PermitTaken = false;
        if (Gate == AcceptedGate::PublicReceipt)
        {
            ReceiptPermits = Quic::Detail::NativeDatagramSendTestAccess::TakeReceiptPermits(*Owner);
            PermitTaken = ReceiptPermits == Quic::Detail::NativeDatagramSendTestAccess::ReceiptCapacity();
        }
        else
            PermitTaken = Quic::Detail::NativeDatagramSendTestAccess::TakeWritePermit(*Owner);
        EXPECT_TRUE(PermitTaken);
        if (!PermitTaken)
        {
            if (Gate == AcceptedGate::PublicReceipt)
                ReturnAcceptedGate(*Owner, Gate, ReceiptPermits);
            co_await CloseCrossPeers(Peers);
            co_return;
        }
        const std::array Payload{std::byte{0x31}, std::byte{0x42}, std::byte{0x53}, std::byte{0x64}};
        bool Queued = false;
        if (Gate != AcceptedGate::InternalWrite)
        {
            auto Sent = std::make_shared<DatagramObservation>();
            Sent->Bytes = Payload;
            co_await Net::co_spawn(Protocol, SendOnProtocol(Provider, Sent), Net::use_awaitable);
            EXPECT_FALSE(Sent->Error);
            EXPECT_EQ(Sent->Count, Payload.size());
            Queued = !Sent->Error && Sent->Count == Payload.size();
        }
        else
        {
            Queued = State->Outbound.try_send_via_dispatch(boost::system::error_code{},
                Quic::Detail::DatagramWireBuffer(Payload.begin(), Payload.end()));
        }
        const auto Waiting = Gate == AcceptedGate::PublicReceipt
            ? Quic::Detail::NativeDatagramSendTestAccess::HasReceiptWaiter(*Owner)
            : Quic::Detail::NativeDatagramSendTestAccess::HasWriteWaiter(*Owner);
        EXPECT_TRUE(Queued);
        EXPECT_TRUE(Waiting);
        if (!Queued || !Waiting)
        {
            ReturnAcceptedGate(*Owner, Gate, ReceiptPermits);
            co_await CloseCrossPeers(Peers);
            co_return;
        }
        auto Observation = std::make_shared<CancelObservation>(State->Executor);
        Net::co_spawn(State->Executor, ObserveCancellation(State, Observation),
            [Observation](std::exception_ptr Error)
            {
                Observation->Failure = std::move(Error);
                (void)Observation->Completed.try_send(boost::system::error_code{});
            });
        EXPECT_TRUE(Observation->Started);
        const auto ProtocolThread =
            co_await Net::co_spawn(Protocol, CancelOnProtocol(Provider), Net::use_awaitable);
        EXPECT_NE(std::this_thread::get_id(), ProtocolThread);
        co_await Observation->Completed.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Observation->Failure);
        EXPECT_EQ(Observation->Error, Net::experimental::error::channel_cancelled);
        EXPECT_FALSE(Peers->Server->Health().Closed);
        if (Gate == AcceptedGate::PublicReceipt)
            EXPECT_TRUE(Quic::Detail::NativeDatagramSendTestAccess::HasReceiptWaiter(*Owner));
        ReturnAcceptedGate(*Owner, Gate, ReceiptPermits);

        auto Received = std::make_shared<DatagramObservation>();
        const auto Race = co_await (ReceiveDatagram(ClientDatagram, Received) || WaitClosed(Peers->Closed));
        EXPECT_EQ(Race.index(), 0U);
        if (Race.index() == 0U)
        {
            EXPECT_FALSE(Received->Error);
            EXPECT_EQ(Received->Count, Payload.size());
            EXPECT_EQ(Received->Bytes, Payload);
            if (Gate == AcceptedGate::PublicReceipt)
            {
                const auto Count = Quic::Detail::NativeDatagramSendTestAccess::TakeReceiptPermits(*Owner);
                EXPECT_EQ(Count, Quic::Detail::NativeDatagramSendTestAccess::ReceiptCapacity());
                EXPECT_TRUE(Quic::Detail::NativeDatagramSendTestAccess::ReturnReceiptPermits(*Owner, Count));
            }
            co_await VerifyCrossStream(Peers);
        }
        co_await CloseCrossPeers(Peers);
    }

    /** @brief provider 关闭与许可交接交错时，等待者退出并归还全部许可。 */
    auto RunCrossCloseWithPermitHandoff(std::shared_ptr<CrossPeers> Peers, Net::any_io_executor Protocol,
        const AcceptedGate Gate) -> Net::awaitable<void>
    {
        Peers->Server->Start();
        Peers->Client->Start();
        const auto Handshake = co_await (Peers->Client->WaitHandshake() && Peers->Server->WaitHandshake());
        const bool Ready = std::get<0>(Handshake) && std::get<1>(Handshake);
        EXPECT_TRUE(Ready);
        if (!Ready)
        {
            co_await CloseCrossPeers(Peers);
            co_return;
        }
        auto Provider = std::dynamic_pointer_cast<Quic::Detail::NativeDatagram>(Peers->Server->Datagram());
        EXPECT_TRUE(Provider);
        if (!Provider)
        {
            co_await CloseCrossPeers(Peers);
            co_return;
        }
        const auto Owner = Quic::Detail::NativeDatagramSendTestAccess::Owner(*Provider);
        const auto State = Quic::Detail::NativeDatagramSendTestAccess::State(*Provider);
        const bool WriterWaiting =
            Owner && State && Quic::Detail::NativeDatagramSendTestAccess::ProbeWaitingWriter(*Owner);
        EXPECT_TRUE(WriterWaiting);
        if (!WriterWaiting)
        {
            co_await CloseCrossPeers(Peers);
            co_return;
        }
        const bool ReceiptGate = Gate == AcceptedGate::PublicReceipt;
        const auto Held = ReceiptGate
            ? Quic::Detail::NativeDatagramSendTestAccess::TakeReceiptPermits(*Owner)
            : static_cast<std::size_t>(Quic::Detail::NativeDatagramSendTestAccess::TakeWritePermit(*Owner));
        const auto ExpectedHeld =
            ReceiptGate ? Quic::Detail::NativeDatagramSendTestAccess::ReceiptCapacity() : 1U;
        EXPECT_EQ(Held, ExpectedHeld);
        if (Held != ExpectedHeld)
        {
            if (ReceiptGate)
                EXPECT_TRUE(Quic::Detail::NativeDatagramSendTestAccess::ReturnReceiptPermits(*Owner, Held));
            co_await CloseCrossPeers(Peers);
            co_return;
        }
        auto Sent = std::make_shared<DatagramObservation>();
        Sent->Bytes = {std::byte{0x31}, std::byte{0x42}, std::byte{0x53}, std::byte{0x64}};
        co_await Net::co_spawn(Protocol, SendOnProtocol(Provider, Sent), Net::use_awaitable);
        const bool Waiting = ReceiptGate
            ? Quic::Detail::NativeDatagramSendTestAccess::HasReceiptWaiter(*Owner)
            : Quic::Detail::NativeDatagramSendTestAccess::HasWriteWaiter(*Owner);
        EXPECT_FALSE(Sent->Error);
        EXPECT_EQ(Sent->Count, Sent->Bytes.size());
        EXPECT_TRUE(Waiting);
        if (Sent->Error || Sent->Count != Sent->Bytes.size() || !Waiting)
        {
            ReturnAcceptedGate(*Owner, Gate, Held);
            co_await CloseCrossPeers(Peers);
            co_return;
        }
        if (ReceiptGate)
            EXPECT_TRUE(Quic::Detail::NativeDatagramSendTestAccess::ReturnReceiptPermits(*Owner, 1U));
        else
            EXPECT_TRUE(Quic::Detail::NativeDatagramSendTestAccess::ReturnWritePermit(*Owner));
        const bool StillWaiting = ReceiptGate
            ? Quic::Detail::NativeDatagramSendTestAccess::HasReceiptWaiter(*Owner)
            : Quic::Detail::NativeDatagramSendTestAccess::HasWriteWaiter(*Owner);
        EXPECT_TRUE(StillWaiting);
        Provider->Close();
        EXPECT_TRUE(State->Closed);
        EXPECT_FALSE(Peers->Server->Health().Closed);
        if (!Peers->Server->Health().Closed)
            co_await VerifyCrossStream(Peers);
        co_await CloseCrossPeers(Peers);
        if (ReceiptGate)
        {
            EXPECT_FALSE(Quic::Detail::NativeDatagramSendTestAccess::HasReceiptWaiter(*Owner));
            const auto Returned = Quic::Detail::NativeDatagramSendTestAccess::TakeReceiptPermits(*Owner);
            EXPECT_EQ(Returned, 1U);
            EXPECT_TRUE(Quic::Detail::NativeDatagramSendTestAccess::ReturnReceiptPermits(*Owner,
                Returned + Held - 1U));
            const auto Total = Quic::Detail::NativeDatagramSendTestAccess::TakeReceiptPermits(*Owner);
            EXPECT_EQ(Total, ExpectedHeld);
            EXPECT_TRUE(Quic::Detail::NativeDatagramSendTestAccess::ReturnReceiptPermits(*Owner, Total));
        }
        else
        {
            EXPECT_FALSE(Quic::Detail::NativeDatagramSendTestAccess::HasWriteWaiter(*Owner));
            EXPECT_TRUE(Quic::Detail::NativeDatagramSendTestAccess::TakeWritePermit(*Owner));
            EXPECT_FALSE(Quic::Detail::NativeDatagramSendTestAccess::TakeWritePermit(*Owner));
            EXPECT_TRUE(Quic::Detail::NativeDatagramSendTestAccess::ReturnWritePermit(*Owner));
        }
    }

    auto VerifyCrossCloseWithPermitHandoff(const AcceptedGate Gate) -> void
    {
        Net::io_context Native;
        Net::io_context Protocol;
        auto Work = Net::make_work_guard(Protocol);
        std::jthread ProtocolThread([&Protocol] { Protocol.run(); });
        const auto Peers = std::make_shared<CrossPeers>(Native, Protocol);
        const auto Close = [Peers]
        {
            Peers->Client->Close();
            Peers->Server->Close();
        };
        try
        {
            RunLoopback(Native, RunCrossCloseWithPermitHandoff(Peers, Protocol.get_executor(), Gate),
                LoopbackLifecycle{Close, Close, std::chrono::seconds(10)});
        }
        catch (...)
        {
            Work.reset();
            Protocol.stop();
            ProtocolThread.join();
            throw;
        }
        Work.reset();
        ProtocolThread.join();
    }

    TEST(NativeQuicLoopback, CrossExecutorDatagramCloseDuringWritePermitHandoff)
    {
        VerifyCrossCloseWithPermitHandoff(AcceptedGate::PublicWrite);
    }

    TEST(NativeQuicLoopback, CrossExecutorDatagramCloseDuringReceiptPermitHandoff)
    {
        VerifyCrossCloseWithPermitHandoff(AcceptedGate::PublicReceipt);
    }

    TEST(NativeQuicLoopback, CrossExecutorDatagramCancelKeepsConnectionAndWriterAlive)
    {
        Net::io_context Native;
        Net::io_context Protocol;
        auto Work = Net::make_work_guard(Protocol);
        std::jthread ProtocolThread([&Protocol] { Protocol.run(); });
        const auto Peers = std::make_shared<CrossPeers>(Native, Protocol);
        const auto Close = [Peers]
        {
            Peers->Client->Close();
            Peers->Server->Close();
        };
        try
        {
            RunLoopback(Native, RunCrossCancel(Peers, Protocol.get_executor()),
                LoopbackLifecycle{Close, Close, std::chrono::seconds(10)});
        }
        catch (...)
        {
            Work.reset();
            Protocol.stop();
            ProtocolThread.join();
            throw;
        }
        Work.reset();
        ProtocolThread.join();
    }

    TEST(NativeQuicLoopback, CrossExecutorDatagramCloseKeepsConnectionAndStreamAlive)
    {
        Net::io_context Native;
        Net::io_context Protocol;
        auto Work = Net::make_work_guard(Protocol);
        std::jthread ProtocolThread([&Protocol] { Protocol.run(); });
        const auto Peers = std::make_shared<CrossPeers>(Native, Protocol);
        const auto Close = [Peers]
        {
            Peers->Client->Close();
            Peers->Server->Close();
        };
        try
        {
            RunLoopback(Native, RunCrossClose(Peers, Protocol.get_executor()),
                LoopbackLifecycle{Close, Close, std::chrono::seconds(10)});
        }
        catch (...)
        {
            Work.reset();
            Protocol.stop();
            ProtocolThread.join();
            throw;
        }
        Work.reset();
        ProtocolThread.join();
    }

    TEST(NativeQuicLoopback, CrossExecutorDatagramCancelKeepsAcceptedPacketWaitingForPermit)
    {
        Net::io_context Native;
        Net::io_context Protocol;
        auto Work = Net::make_work_guard(Protocol);
        std::jthread ProtocolThread([&Protocol] { Protocol.run(); });
        const auto Peers = std::make_shared<CrossPeers>(Native, Protocol);
        const auto Close = [Peers]
        {
            Peers->Client->Close();
            Peers->Server->Close();
        };
        try
        {
            RunLoopback(Native,
                RunCrossCancelWithAcceptedPacket(Peers, Protocol.get_executor(), AcceptedGate::InternalWrite),
                LoopbackLifecycle{Close, Close, std::chrono::seconds(10)});
        }
        catch (...)
        {
            Work.reset();
            Protocol.stop();
            ProtocolThread.join();
            throw;
        }
        Work.reset();
        ProtocolThread.join();
    }

    TEST(NativeQuicLoopback, CrossExecutorDatagramCancelKeepsPubliclyAcceptedPacket)
    {
        Net::io_context Native;
        Net::io_context Protocol;
        auto Work = Net::make_work_guard(Protocol);
        std::jthread ProtocolThread([&Protocol] { Protocol.run(); });
        const auto Peers = std::make_shared<CrossPeers>(Native, Protocol);
        const auto Close = [Peers]
        {
            Peers->Client->Close();
            Peers->Server->Close();
        };
        try
        {
            RunLoopback(Native,
                RunCrossCancelWithAcceptedPacket(Peers, Protocol.get_executor(), AcceptedGate::PublicWrite),
                LoopbackLifecycle{Close, Close, std::chrono::seconds(10)});
        }
        catch (...)
        {
            Work.reset();
            Protocol.stop();
            ProtocolThread.join();
            throw;
        }
        Work.reset();
        ProtocolThread.join();
    }

    TEST(NativeQuicLoopback, CrossExecutorDatagramCancelKeepsPacketWaitingForReceiptPermit)
    {
        Net::io_context Native;
        Net::io_context Protocol;
        auto Work = Net::make_work_guard(Protocol);
        std::jthread ProtocolThread([&Protocol] { Protocol.run(); });
        const auto Peers = std::make_shared<CrossPeers>(Native, Protocol);
        const auto Close = [Peers]
        {
            Peers->Client->Close();
            Peers->Server->Close();
        };
        try
        {
            RunLoopback(Native,
                RunCrossCancelWithAcceptedPacket(Peers, Protocol.get_executor(), AcceptedGate::PublicReceipt),
                LoopbackLifecycle{Close, Close, std::chrono::seconds(10)});
        }
        catch (...)
        {
            Work.reset();
            Protocol.stop();
            ProtocolThread.join();
            throw;
        }
        Work.reset();
        ProtocolThread.join();
    }
} // namespace
