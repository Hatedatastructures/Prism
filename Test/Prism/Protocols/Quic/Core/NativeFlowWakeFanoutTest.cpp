/**
 * @file NativeFlowWakeFanoutTest.cpp
 * @brief 验证一条共享 flow 通知必须恢复同连接内全部已挂起的 credit writer。
 */

#include <boost/asio/steady_timer.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <system_error>
#include <vector>

#include "NativeSendLifecycleTestSupport.hpp"

namespace
{
    constexpr std::size_t FlowPayloadBytes = (1U << 20U) + 1U;
    constexpr auto FlowSetupTimeout = std::chrono::seconds(5);

    struct CreditWriteObservation final
    {
        explicit CreditWriteObservation(const Net::any_io_executor Executor,
            Quic::SharedStreamProvider WriterValue)
            : Started(Executor, 1), Completed(Executor, 1), Writer(std::move(WriterValue)),
              Payload(FlowPayloadBytes, std::byte{0x4D})
        {
        }

        DatagramSignal Started;
        DatagramSignal Completed;
        Quic::SharedStreamProvider Writer;
        std::vector<std::byte> Payload;
        std::size_t Written{0U};
        std::error_code Error;
        std::exception_ptr Failure;
    };

    struct CreditWriters final
    {
        std::shared_ptr<CreditWriteObservation> First;
        std::shared_ptr<CreditWriteObservation> Second;
    };

    auto RunCreditWrite(const std::shared_ptr<CreditWriteObservation> Observation) -> Net::awaitable<void>
    {
        (void)Observation->Started.try_send(boost::system::error_code{});
        try
        {
            Observation->Written =
                co_await Observation->Writer->Write(Observation->Payload, Observation->Error);
        }
        catch (...)
        {
            Observation->Failure = std::current_exception();
        }
        (void)Observation->Completed.try_send(boost::system::error_code{});
    }

    auto SpawnCreditWrite(const Net::any_io_executor Executor,
        const std::shared_ptr<CreditWriteObservation> Observation) -> void
    {
        Net::co_spawn(Executor, RunCreditWrite(Observation),
            [Observation](const std::exception_ptr Failure)
            {
                Observation->Failure = Failure;
                (void)Observation->Completed.try_send(boost::system::error_code{});
            });
    }

    auto WaitForBothStreamsCreditBlocked(const std::shared_ptr<GatedLoopbackPeers>& Peers,
        const std::shared_ptr<Quic::Detail::NativeConnection> Client, const CreditWriters& Writers)
        -> Net::awaitable<bool>
    {
        using Access = Quic::Detail::NativeDatagramSendTestAccess;
        const auto Deadline = std::chrono::steady_clock::now() + FlowSetupTimeout;
        Net::steady_timer Poll(Peers->ClientSocket->get_executor());
        while (std::chrono::steady_clock::now() < Deadline)
        {
            const auto FirstCredit =
                Access::StreamCreditRemaining(*Client, Writers.First->Writer->StreamId());
            const auto SecondCredit =
                Access::StreamCreditRemaining(*Client, Writers.Second->Writer->StreamId());
            if (!Writers.First->Completed.ready() && !Writers.Second->Completed.ready() &&
                FirstCredit == 0U && SecondCredit == 0U)
            {
                co_return true;
            }
            Poll.expires_after(std::chrono::milliseconds(1));
            boost::system::error_code PollError;
            co_await Poll.async_wait(Net::redirect_error(Net::use_awaitable, PollError));
        }
        co_return false;
    }

    auto WaitForFlowWaiters(const std::shared_ptr<GatedLoopbackPeers>& Peers,
        const std::shared_ptr<Quic::Detail::NativeConnection> Client) -> Net::awaitable<std::size_t>
    {
        using Access = Quic::Detail::NativeDatagramSendTestAccess;
        const auto Deadline = std::chrono::steady_clock::now() + FlowSetupTimeout;
        Net::steady_timer Poll(Peers->ClientSocket->get_executor());
        while (std::chrono::steady_clock::now() < Deadline)
        {
            const auto Waiters = Access::PendingFlowWaiters(*Client);
            if (Waiters >= 2U)
                co_return Waiters;
            Poll.expires_after(std::chrono::milliseconds(1));
            boost::system::error_code PollError;
            co_await Poll.async_wait(Net::redirect_error(Net::use_awaitable, PollError));
        }
        co_return Access::PendingFlowWaiters(*Client);
    }

    auto RunFlowWakeFanout(const std::shared_ptr<GatedLoopbackPeers>& Peers) -> Net::awaitable<void>
    {
        using Access = Quic::Detail::NativeDatagramSendTestAccess;
        const auto Server = co_await StartServerConnection(Peers);
        EXPECT_NE(Server, nullptr);
        if (!Server)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }
        auto [ClientFirst, ServerFirst] = co_await OpenServerStream(Peers);
        auto [ClientSecond, ServerSecond] = co_await OpenServerStream(Peers);
        const auto ClientDatagram = Peers->Client->Datagram();
        const auto NativeClientDatagram =
            std::dynamic_pointer_cast<Quic::Detail::NativeDatagram>(ClientDatagram);
        const auto Client = NativeClientDatagram ? Access::Owner(*NativeClientDatagram) : nullptr;
        EXPECT_NE(Client, nullptr);
        if (!Client || !ClientFirst || !ClientSecond || !ServerFirst || !ServerSecond)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }
        (void)ServerFirst;
        (void)ServerSecond;

        const CreditWriters Writers{
            std::make_shared<CreditWriteObservation>(Peers->ClientSocket->get_executor(), ClientFirst),
            std::make_shared<CreditWriteObservation>(Peers->ClientSocket->get_executor(), ClientSecond),
        };
        SpawnCreditWrite(Peers->ClientSocket->get_executor(), Writers.First);
        SpawnCreditWrite(Peers->ClientSocket->get_executor(), Writers.Second);
        (void)co_await Writers.First->Started.async_receive(Net::use_awaitable);
        (void)co_await Writers.Second->Started.async_receive(Net::use_awaitable);

        const bool BothBlocked = co_await WaitForBothStreamsCreditBlocked(Peers, Client, Writers);
        EXPECT_TRUE(BothBlocked);
        if (!BothBlocked)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }

        const auto FlowWaiters = co_await WaitForFlowWaiters(Peers, Client);
        EXPECT_EQ(FlowWaiters, 2U);
        if (FlowWaiters != 2U)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }

        Access::DrainFlowNotifications(*Client);
        EXPECT_EQ(Access::PendingFlowWaiters(*Client), 2U);
        const auto WakeCount = Access::WakeFlowWaiters(*Client);
        EXPECT_EQ(WakeCount, 2U) << "one flow notification must resume both blocked writers";
        co_await CloseAndDrain(Peers);
    }

    TEST(NativeQuicLoopback, OneFlowNotificationMustWakeAllCreditBlockedStreams)
    {
        Net::io_context Ioc;
        const auto Peers = std::make_shared<GatedLoopbackPeers>(Ioc);
        const auto Cleanup = [Peers]()
        {
            Peers->Sender->Abort();
            Peers->Client->Close();
            Peers->Server->Close();
        };
        RunLoopback(Ioc, RunFlowWakeFanout(Peers),
            LoopbackLifecycle{Cleanup, Cleanup, std::chrono::seconds(15)});
    }
} // namespace
