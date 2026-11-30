/**
 * @file NativeDatagramSpaceIsolationTest.cpp
 * @brief 验证 datagram 等待 outbound 空间时不得占用连接级写许可。
 */

#include <Prism/Protocols/Quic/Native/Connection/Providers.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <system_error>
#include <tuple>
#include <utility>

#include "LoopbackSupport.hpp"
#include "NativeDatagramSendTestAccess.hpp"

namespace
{
    namespace Quic = Prism::Quic;

    using Signal = Net::experimental::channel<void(boost::system::error_code)>;

    constexpr std::size_t PayloadBytes = 32U;
    constexpr auto OpenIsolationTimeout = std::chrono::milliseconds(500);
    constexpr auto PreconditionTimeout = std::chrono::seconds(2);

    struct DatagramAttempt final
    {
        explicit DatagramAttempt(Net::any_io_executor Executor, Quic::SharedDatagramProvider ClientValue,
            Quic::SharedDatagramProvider ServerValue)
            : Started(Executor, 1), Completed(Executor, 1), Client(std::move(ClientValue)),
              Server(std::move(ServerValue))
        {
        }

        Signal Started;
        Signal Completed;
        Net::cancellation_signal Cancellation;
        Quic::SharedDatagramProvider Client;
        Quic::SharedDatagramProvider Server;
        std::array<std::byte, PayloadBytes> Payload{};
        std::array<std::byte, PayloadBytes> Received{};
        std::size_t Sent{0U};
        std::size_t Read{0U};
        std::error_code SendError;
        std::error_code ReadError;
        std::exception_ptr Failure;
    };

    struct OpenAttempt final
    {
        explicit OpenAttempt(Net::any_io_executor Executor) : Started(Executor, 1), Completed(Executor, 1)
        {
        }

        Signal Started;
        Signal Completed;
        Net::cancellation_signal Cancellation;
        Quic::SharedStreamProvider Provider;
        std::optional<Prism::Fault::Failure> OpenFailure;
        std::exception_ptr Failure;
    };

    struct Scenario final
    {
        Scenario(Net::any_io_executor ExecutorValue, std::shared_ptr<Quic::Client> ClientValue,
            std::shared_ptr<Quic::Server> ServerValue)
            : Executor(std::move(ExecutorValue)), Client(std::move(ClientValue)),
              Server(std::move(ServerValue))
        {
        }

        Net::any_io_executor Executor;
        std::shared_ptr<Quic::Client> Client;
        std::shared_ptr<Quic::Server> Server;
        std::shared_ptr<Quic::Detail::NativeConnection> Connection;
        std::shared_ptr<DatagramAttempt> Datagram;
    };

    auto ReadDatagram(const std::shared_ptr<DatagramAttempt> Attempt) -> Net::awaitable<std::size_t>
    {
        const auto Count = co_await Attempt->Server->Receive(Attempt->Received, Attempt->ReadError);
        Attempt->Read = Count;
        co_return Count;
    }

    auto RunDatagramExchange(const std::shared_ptr<DatagramAttempt> Attempt) -> Net::awaitable<void>
    {
        (void)Attempt->Started.try_send(boost::system::error_code{});
        try
        {
            const auto [Sent, Read] = co_await (
                Attempt->Client->Send(Attempt->Payload, Attempt->SendError) && ReadDatagram(Attempt));
            Attempt->Sent = Sent;
            Attempt->Read = Read;
        }
        catch (...)
        {
            Attempt->Failure = std::current_exception();
        }
        (void)Attempt->Completed.try_send(boost::system::error_code{});
    }

    auto RunDatagramSend(const std::shared_ptr<DatagramAttempt> Attempt) -> Net::awaitable<void>
    {
        (void)Attempt->Started.try_send(boost::system::error_code{});
        try
        {
            Attempt->Sent = co_await Attempt->Client->Send(Attempt->Payload, Attempt->SendError);
        }
        catch (...)
        {
            Attempt->Failure = std::current_exception();
        }
        (void)Attempt->Completed.try_send(boost::system::error_code{});
    }

    auto RunOpen(const std::shared_ptr<Quic::Detail::NativeConnection> Connection,
        const std::shared_ptr<OpenAttempt> Attempt) -> Net::awaitable<void>
    {
        (void)Attempt->Started.try_send(boost::system::error_code{});
        try
        {
            auto Result =
                co_await Quic::Detail::NativeDatagramSendTestAccess::OpenBidirectionalStream(*Connection);
            if (Result)
                Attempt->Provider = std::move(*Result);
            else
                Attempt->OpenFailure = Result.error();
        }
        catch (...)
        {
            Attempt->Failure = std::current_exception();
        }
        (void)Attempt->Completed.try_send(boost::system::error_code{});
    }

    auto SpawnDatagram(const Scenario& Owner) -> void
    {
        Net::co_spawn(Owner.Executor, RunDatagramExchange(Owner.Datagram),
            Net::bind_cancellation_slot(Owner.Datagram->Cancellation.slot(), Net::detached));
    }

    auto SpawnDatagramSend(const Scenario& Owner) -> void
    {
        Net::co_spawn(Owner.Executor, RunDatagramSend(Owner.Datagram),
            Net::bind_cancellation_slot(Owner.Datagram->Cancellation.slot(), Net::detached));
    }

    auto SpawnOpen(const Scenario& Owner, const std::shared_ptr<OpenAttempt> Attempt) -> void
    {
        Net::co_spawn(Owner.Executor, RunOpen(Owner.Connection, Attempt),
            Net::bind_cancellation_slot(Attempt->Cancellation.slot(), Net::detached));
    }

    auto WaitForDatagramSpaceBlock(const Scenario& Owner) -> Net::awaitable<bool>
    {
        Net::steady_timer Poll(Owner.Executor);
        const auto Deadline = std::chrono::steady_clock::now() + PreconditionTimeout;
        while (std::chrono::steady_clock::now() < Deadline)
        {
            const bool Active =
                Quic::Detail::NativeDatagramSendTestAccess::HasActiveDatagramSend(*Owner.Connection);
            const bool HasSpace =
                Quic::Detail::NativeDatagramSendTestAccess::HasOutboundDataSpace(*Owner.Connection);
            const bool IsWaiting =
                Quic::Detail::NativeDatagramSendTestAccess::HasOutboundSpaceWaiter(*Owner.Connection);
            if (Active && !HasSpace && IsWaiting && !Owner.Datagram->Completed.ready())
            {
                co_await Net::post(Owner.Executor, Net::use_awaitable);
                co_await Net::post(Owner.Executor, Net::use_awaitable);
                co_return Quic::Detail::NativeDatagramSendTestAccess::HasActiveDatagramSend(
                    *Owner.Connection) &&
                    !Quic::Detail::NativeDatagramSendTestAccess::HasOutboundDataSpace(*Owner.Connection) &&
                    Quic::Detail::NativeDatagramSendTestAccess::HasOutboundSpaceWaiter(*Owner.Connection) &&
                    !Owner.Datagram->Completed.ready();
            }
            Poll.expires_after(std::chrono::milliseconds(1));
            boost::system::error_code PollError;
            co_await Poll.async_wait(Net::redirect_error(Net::use_awaitable, PollError));
        }
        co_return false;
    }

    auto WaitForSignal(Signal& Completion, const Net::any_io_executor Executor,
        const std::chrono::milliseconds Timeout) -> Net::awaitable<bool>
    {
        const auto Deadline = std::chrono::steady_clock::now() + Timeout;
        Net::steady_timer Poll(Executor);
        while (!Completion.ready() && std::chrono::steady_clock::now() < Deadline)
        {
            Poll.expires_after(std::chrono::milliseconds(1));
            boost::system::error_code PollError;
            co_await Poll.async_wait(Net::redirect_error(Net::use_awaitable, PollError));
        }
        co_return Completion.ready();
    }

    auto CloseAndDrain(const std::shared_ptr<Scenario> Owner) -> Net::awaitable<void>
    {
        Owner->Client->Close();
        Owner->Server->Close();
        const auto [ClientDrained, ServerDrained] =
            co_await (Owner->Client->Drain() && Owner->Server->Drain());
        EXPECT_TRUE(ClientDrained);
        EXPECT_TRUE(ServerDrained);
        EXPECT_TRUE(Owner->Client->IsRetired());
        EXPECT_TRUE(Owner->Server->IsRetired());
    }

    auto RunDatagramSpaceIsolation(const std::shared_ptr<Scenario> Owner) -> Net::awaitable<void>
    {
        Owner->Server->Start();
        Owner->Client->Start();
        const auto Handshake = co_await (Owner->Server->WaitHandshake() && Owner->Client->WaitHandshake());
        EXPECT_TRUE(std::get<0>(Handshake));
        EXPECT_TRUE(std::get<1>(Handshake));
        if (!std::get<0>(Handshake) || !std::get<1>(Handshake))
        {
            co_await CloseAndDrain(Owner);
            co_return;
        }

        auto ClientDatagram = Owner->Client->Datagram();
        auto ServerDatagram = Owner->Server->Datagram();
        auto NativeDatagram = std::dynamic_pointer_cast<Quic::Detail::NativeDatagram>(ClientDatagram);
        EXPECT_TRUE(ClientDatagram);
        EXPECT_TRUE(ServerDatagram);
        EXPECT_TRUE(NativeDatagram);
        if (!ClientDatagram || !ServerDatagram || !NativeDatagram)
        {
            co_await CloseAndDrain(Owner);
            co_return;
        }

        Owner->Connection = Quic::Detail::NativeDatagramSendTestAccess::Owner(*NativeDatagram);
        Owner->Datagram = std::make_shared<DatagramAttempt>(Owner->Executor, ClientDatagram, ServerDatagram);
        EXPECT_TRUE(Owner->Connection);
        if (!Owner->Connection)
        {
            co_await CloseAndDrain(Owner);
            co_return;
        }

        EXPECT_EQ(Quic::Detail::NativeDatagramSendTestAccess::OutboundDataPackets(*Owner->Connection), 0U);
        Quic::Detail::NativeDatagramSendTestAccess::FillOutboundDataSlots(*Owner->Connection);
        EXPECT_EQ(Quic::Detail::NativeDatagramSendTestAccess::OutboundDataPackets(*Owner->Connection),
            Quic::Detail::NativeDatagramSendTestAccess::MaxOutboundDataPackets());
        EXPECT_FALSE(Quic::Detail::NativeDatagramSendTestAccess::HasOutboundDataSpace(*Owner->Connection));

        SpawnDatagram(*Owner);
        (void)co_await Owner->Datagram->Started.async_receive(Net::use_awaitable);
        const bool DatagramBlocked = co_await WaitForDatagramSpaceBlock(*Owner);
        const bool PermitAvailableWhileBlocked =
            Quic::Detail::NativeDatagramSendTestAccess::IsWritePermitReady(*Owner->Connection);

        auto Open = std::make_shared<OpenAttempt>(Owner->Executor);
        SpawnOpen(*Owner, Open);
        (void)co_await Open->Started.async_receive(Net::use_awaitable);
        const bool OpenedBeforeSpaceRelease =
            co_await WaitForSignal(Open->Completed, Owner->Executor, OpenIsolationTimeout);

        EXPECT_TRUE(DatagramBlocked);
        EXPECT_TRUE(PermitAvailableWhileBlocked);
        EXPECT_TRUE(OpenedBeforeSpaceRelease);

        Quic::Detail::NativeDatagramSendTestAccess::ReleaseOneOutboundDataSlot(*Owner->Connection);
        if (!Open->Completed.ready())
            (void)co_await Open->Completed.async_receive(Net::use_awaitable);
        if (!Owner->Datagram->Completed.ready())
            (void)co_await Owner->Datagram->Completed.async_receive(Net::use_awaitable);

        EXPECT_FALSE(Owner->Datagram->Failure);
        EXPECT_FALSE(Open->Failure);
        EXPECT_FALSE(Open->OpenFailure);
        EXPECT_TRUE(Open->Provider);
        EXPECT_FALSE(Owner->Datagram->SendError);
        EXPECT_FALSE(Owner->Datagram->ReadError);
        EXPECT_EQ(Owner->Datagram->Sent, Owner->Datagram->Payload.size());
        EXPECT_EQ(Owner->Datagram->Read, Owner->Datagram->Received.size());
        EXPECT_EQ(Owner->Datagram->Received, Owner->Datagram->Payload);

        const bool Drained =
            co_await Quic::Detail::NativeDatagramSendTestAccess::WaitForSendDrain(*Owner->Connection);
        EXPECT_TRUE(Drained);
        Quic::Detail::NativeDatagramSendTestAccess::ClearSimulatedOutboundDataSlots(*Owner->Connection);
        co_await Net::post(Owner->Executor, Net::use_awaitable);
        EXPECT_EQ(Quic::Detail::NativeDatagramSendTestAccess::OpenOutboundReservations(*Owner->Connection),
            0U);
        EXPECT_TRUE(Quic::Detail::NativeDatagramSendTestAccess::IsWritePermitReady(*Owner->Connection));
        Open->Provider.reset();
        co_await CloseAndDrain(Owner);
    }

    auto RunCancelDuringSpaceWait(const std::shared_ptr<Scenario> Owner) -> Net::awaitable<void>
    {
        Owner->Server->Start();
        Owner->Client->Start();
        const auto Handshake = co_await (Owner->Server->WaitHandshake() && Owner->Client->WaitHandshake());
        EXPECT_TRUE(std::get<0>(Handshake));
        EXPECT_TRUE(std::get<1>(Handshake));
        if (!std::get<0>(Handshake) || !std::get<1>(Handshake))
        {
            co_await CloseAndDrain(Owner);
            co_return;
        }

        auto ClientDatagram = Owner->Client->Datagram();
        auto ServerDatagram = Owner->Server->Datagram();
        auto NativeDatagram = std::dynamic_pointer_cast<Quic::Detail::NativeDatagram>(ClientDatagram);
        EXPECT_TRUE(ClientDatagram);
        EXPECT_TRUE(ServerDatagram);
        EXPECT_TRUE(NativeDatagram);
        if (!ClientDatagram || !ServerDatagram || !NativeDatagram)
        {
            co_await CloseAndDrain(Owner);
            co_return;
        }

        Owner->Connection = Quic::Detail::NativeDatagramSendTestAccess::Owner(*NativeDatagram);
        Owner->Datagram = std::make_shared<DatagramAttempt>(Owner->Executor, ClientDatagram, ServerDatagram);
        EXPECT_TRUE(Owner->Connection);
        if (!Owner->Connection)
        {
            co_await CloseAndDrain(Owner);
            co_return;
        }

        EXPECT_EQ(Quic::Detail::NativeDatagramSendTestAccess::OutboundDataPackets(*Owner->Connection), 0U);
        Quic::Detail::NativeDatagramSendTestAccess::FillOutboundDataSlots(*Owner->Connection);
        SpawnDatagramSend(*Owner);
        (void)co_await Owner->Datagram->Started.async_receive(Net::use_awaitable);
        const bool DatagramBlocked = co_await WaitForDatagramSpaceBlock(*Owner);
        EXPECT_TRUE(DatagramBlocked);
        EXPECT_TRUE(Quic::Detail::NativeDatagramSendTestAccess::IsWritePermitReady(*Owner->Connection));

        ClientDatagram->Cancel();
        (void)co_await Owner->Datagram->Completed.async_receive(Net::use_awaitable);
        const auto State = Quic::Detail::NativeDatagramSendTestAccess::State(*NativeDatagram);
        EXPECT_FALSE(State->Closed);
        EXPECT_FALSE(Quic::Detail::NativeDatagramSendTestAccess::IsConnectionClosed(*Owner->Connection));
        EXPECT_FALSE(Owner->Datagram->Failure);
        EXPECT_EQ(Owner->Datagram->Sent, 0U);
        EXPECT_EQ(Owner->Datagram->SendError, Quic::Detail::ToStdError(Prism::Error::Canceled));
        EXPECT_TRUE(Quic::Detail::NativeDatagramSendTestAccess::IsWritePermitReady(*Owner->Connection));
        EXPECT_EQ(Quic::Detail::NativeDatagramSendTestAccess::OpenOutboundReservations(*Owner->Connection),
            0U);

        auto Open = std::make_shared<OpenAttempt>(Owner->Executor);
        SpawnOpen(*Owner, Open);
        (void)co_await Open->Started.async_receive(Net::use_awaitable);
        EXPECT_TRUE(co_await WaitForSignal(Open->Completed, Owner->Executor, OpenIsolationTimeout));
        EXPECT_FALSE(Open->Failure);
        EXPECT_FALSE(Open->OpenFailure);
        EXPECT_TRUE(Open->Provider);

        Quic::Detail::NativeDatagramSendTestAccess::ClearSimulatedOutboundDataSlots(*Owner->Connection);
        co_await Net::post(Owner->Executor, Net::use_awaitable);
        Open->Provider.reset();
        co_await CloseAndDrain(Owner);
    }

    TEST(NativeQuicLoopback, DatagramOutboundSpaceWaitMustNotHoldWritePermit)
    {
        Net::io_context Ioc;
        NativeLoopbackPeers Peers(Ioc);
        auto Owner = std::make_shared<Scenario>(Ioc.get_executor(), Peers.Client, Peers.Server);
        const auto StopPeers = [Owner]()
        {
            if (Owner->Datagram)
            {
                Owner->Datagram->Client->Cancel();
                Owner->Datagram->Server->Cancel();
            }
            Owner->Client->Close();
            Owner->Server->Close();
        };
        RunLoopback(Ioc, RunDatagramSpaceIsolation(Owner),
            LoopbackLifecycle{StopPeers, StopPeers, std::chrono::seconds(5)});
    }

    TEST(NativeQuicLoopback, CancelDatagramDuringOutboundSpaceWaitReleasesPermit)
    {
        Net::io_context Ioc;
        NativeLoopbackPeers Peers(Ioc);
        auto Owner = std::make_shared<Scenario>(Ioc.get_executor(), Peers.Client, Peers.Server);
        const auto StopPeers = [Owner]()
        {
            if (Owner->Datagram)
            {
                Owner->Datagram->Client->Cancel();
                Owner->Datagram->Server->Cancel();
            }
            Owner->Client->Close();
            Owner->Server->Close();
        };
        RunLoopback(Ioc, RunCancelDuringSpaceWait(Owner),
            LoopbackLifecycle{StopPeers, StopPeers, std::chrono::seconds(5)});
    }
} // namespace
