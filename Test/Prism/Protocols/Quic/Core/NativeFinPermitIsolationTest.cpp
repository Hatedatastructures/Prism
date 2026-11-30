/**
 * @file NativeFinPermitIsolationTest.cpp
 * @brief native QUIC FIN 等待不得持有连接写许可的隔离与多等待者回归测试。
 */

#include "NativeSendLifecycleTestSupport.hpp"

namespace
{
    class OutboundDataSlotFill final
    {
    public:
        explicit OutboundDataSlotFill(Quic::Detail::NativeConnection& Connection) : Connection_(&Connection)
        {
            Quic::Detail::NativeDatagramSendTestAccess::FillOutboundDataSlots(Connection);
        }

        ~OutboundDataSlotFill() noexcept
        {
            Restore();
        }

        OutboundDataSlotFill(const OutboundDataSlotFill&) = delete;
        auto operator=(const OutboundDataSlotFill&) -> OutboundDataSlotFill& = delete;

        auto Restore() noexcept -> void
        {
            if (Connection_)
            {
                Quic::Detail::NativeDatagramSendTestAccess::ClearSimulatedOutboundDataSlots(*Connection_);
                Connection_ = nullptr;
            }
        }

    private:
        Quic::Detail::NativeConnection* Connection_;
    };

    struct FinWaitObserver final
    {
        FinWaitObserver(const Net::any_io_executor Executor,
            std::shared_ptr<Quic::Detail::NativeConnection> ConnectionValue,
            std::shared_ptr<StreamOperationObservation> FinValue)
            : Executor(Executor), Completed(Executor, 1), Connection(std::move(ConnectionValue)),
              Fin(std::move(FinValue))
        {
        }

        Net::any_io_executor Executor;
        DatagramSignal Completed;
        std::shared_ptr<Quic::Detail::NativeConnection> Connection;
        std::shared_ptr<StreamOperationObservation> Fin;
        bool SlotWaitObserved{false};
        std::exception_ptr Failure;
    };

    auto ObserveFinSlotWait(const std::shared_ptr<FinWaitObserver> Observer) -> Net::awaitable<void>
    {
        const auto Deadline = std::chrono::steady_clock::now() + ObservationTimeout;
        Net::steady_timer Poll(Observer->Executor);
        while (std::chrono::steady_clock::now() < Deadline)
        {
            if (Quic::Detail::NativeDatagramSendTestAccess::HasOutboundSpaceWaiter(*Observer->Connection))
            {
                Observer->SlotWaitObserved = true;
                co_return;
            }
            if (Observer->Fin->Completed.ready())
                co_return;
            Poll.expires_after(std::chrono::milliseconds(1));
            boost::system::error_code PollError;
            co_await Poll.async_wait(Net::redirect_error(Net::use_awaitable, PollError));
        }
    }

    auto SpawnFinWaitObserver(const std::shared_ptr<FinWaitObserver> Observer) -> void
    {
        Net::co_spawn(Observer->Executor, ObserveFinSlotWait(Observer),
            [Observer](const std::exception_ptr Error)
            {
                Observer->Failure = Error;
                (void)Observer->Completed.try_send(boost::system::error_code{});
            });
    }

    auto WaitForStreamOperation(const Net::any_io_executor Executor,
        const std::shared_ptr<StreamOperationObservation> Observation) -> Net::awaitable<bool>
    {
        const auto Deadline = std::chrono::steady_clock::now() + ObservationTimeout;
        Net::steady_timer Poll(Executor);
        while (std::chrono::steady_clock::now() < Deadline)
        {
            if (Observation->Completed.ready())
                co_return true;
            Poll.expires_after(std::chrono::milliseconds(1));
            boost::system::error_code PollError;
            co_await Poll.async_wait(Net::redirect_error(Net::use_awaitable, PollError));
        }
        co_return Observation->Completed.ready();
    }

    auto WaitForSendDrainWaiterCount(const Net::any_io_executor Executor,
        const std::shared_ptr<Quic::Detail::NativeConnection> Connection, const std::size_t Expected)
        -> Net::awaitable<bool>
    {
        const auto Deadline = std::chrono::steady_clock::now() + ObservationTimeout;
        Net::steady_timer Poll(Executor);
        while (std::chrono::steady_clock::now() < Deadline)
        {
            if (Quic::Detail::NativeDatagramSendTestAccess::PendingSendDrainWaiters(*Connection) >= Expected)
                co_return true;
            Poll.expires_after(std::chrono::milliseconds(1));
            boost::system::error_code PollError;
            co_await Poll.async_wait(Net::redirect_error(Net::use_awaitable, PollError));
        }
        co_return Quic::Detail::NativeDatagramSendTestAccess::PendingSendDrainWaiters(*Connection) >=
            Expected;
    }

    auto RunFinSendDrainPermitHold(const std::shared_ptr<GatedLoopbackPeers>& Peers) -> Net::awaitable<void>
    {
        const auto Connection = co_await StartServerConnection(Peers);
        auto [ClientFin, ServerFin] = co_await OpenServerStream(Peers);
        auto [ClientCompeting, ServerCompeting] = co_await OpenServerStream(Peers);
        if (!Connection || !ClientFin || !ServerFin || !ClientCompeting || !ServerCompeting)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }
        (void)ClientFin;
        (void)ClientCompeting;
        const auto Drained =
            co_await Quic::Detail::NativeDatagramSendTestAccess::WaitForSendDrain(*Connection);
        EXPECT_TRUE(Drained);
        if (!Drained)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }

        const std::weak_ptr<Quic::Detail::NativeConnection> WeakConnection = Connection;
        Peers->Sender->Arm(
            [WeakConnection]()
            {
                const auto Current = WeakConnection.lock();
                return Current &&
                    Quic::Detail::NativeDatagramSendTestAccess::OutboundDataPackets(*Current) > 0U;
            });

        auto Fin = std::make_shared<StreamOperationObservation>(Peers->ServerSocket->get_executor());
        Fin->Writer = std::move(ServerFin);
        SpawnStreamOperation(Peers->ServerSocket->get_executor(), Fin, RunFinShutdown);
        (void)co_await Fin->Started.async_receive(Net::use_awaitable);
        const auto GateError = co_await Peers->Sender->WaitStarted();
        EXPECT_FALSE(GateError);
        if (GateError)
        {
            Peers->Sender->Abort();
            co_await CloseAndDrain(Peers);
            co_return;
        }

        // The gated data packet proves FIN was submitted. Queue returns before
        // ShutdownStreamWrite has another suspension point on the way to send drain.
        co_await Net::post(Peers->ServerSocket->get_executor(), Net::use_awaitable);
        using Access = Quic::Detail::NativeDatagramSendTestAccess;
        const bool FinCompleted = Fin->Completed.ready();
        const bool SendDrainPending = Access::IsSendDrainPending(*Connection);
        const bool SendActive = Access::IsOutboundSendActive(*Connection);
        const bool WritePermitReady = Access::IsWritePermitReady(*Connection);
        const std::size_t OutboundEntries = Access::OutboundQueueEntries(*Connection);
        const std::size_t OutboundDataPackets = Access::OutboundDataPackets(*Connection);
        const std::size_t OpenReservations = Access::OpenOutboundReservations(*Connection);
        const bool OutboundSpaceAvailable = Access::HasOutboundDataSpace(*Connection);
        const bool OutboundSpaceWaiting = Access::HasOutboundSpaceWaiter(*Connection);
        EXPECT_TRUE(Peers->Sender->IsHeld());
        EXPECT_FALSE(FinCompleted);
        EXPECT_TRUE(SendDrainPending);
        EXPECT_TRUE(SendActive);
        EXPECT_GE(OutboundEntries, 1U);
        EXPECT_GE(OutboundDataPackets, 1U);
        EXPECT_EQ(OpenReservations, 0U);
        EXPECT_TRUE(OutboundSpaceAvailable);
        EXPECT_FALSE(OutboundSpaceWaiting);
        EXPECT_TRUE(WritePermitReady) << "post-submission FIN retained the write permit across send drain";

        auto Competing = std::make_shared<StreamOperationObservation>(Peers->ServerSocket->get_executor());
        Competing->Payload.fill(std::byte{0xA5});
        Competing->Writer = std::move(ServerCompeting);
        SpawnStreamOperation(Peers->ServerSocket->get_executor(), Competing, RunStreamWrite);
        (void)co_await Competing->Started.async_receive(Net::use_awaitable);
        co_await Net::post(Peers->ServerSocket->get_executor(), Net::use_awaitable);
        const bool CompetingCompleted = Competing->Completed.ready();
        const std::size_t PendingWriteWaiters = Access::PendingWriteWaiters(*Connection);
        EXPECT_TRUE(CompetingCompleted)
            << "competing stream blocked behind FIN send-drain permit; write_waiters=" << PendingWriteWaiters;
        EXPECT_EQ(PendingWriteWaiters, 0U);

        const auto Released = Peers->Sender->Release();
        EXPECT_TRUE(Released);
        if (!Released)
            Peers->Sender->Abort();
        const auto SenderCompletionError = co_await Peers->Sender->WaitCompleted();
        EXPECT_FALSE(SenderCompletionError);
        const bool FinStopped = co_await WaitForStreamOperation(Peers->ServerSocket->get_executor(), Fin);
        const bool CompetingStopped =
            co_await WaitForStreamOperation(Peers->ServerSocket->get_executor(), Competing);
        EXPECT_TRUE(FinStopped);
        EXPECT_TRUE(CompetingStopped);
        if (!FinStopped || !CompetingStopped)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }
        (void)co_await Fin->Completed.async_receive(Net::use_awaitable);
        (void)co_await Competing->Completed.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Fin->Failure);
        EXPECT_TRUE(Fin->ShutdownSucceeded);
        EXPECT_FALSE(Competing->Failure);
        EXPECT_FALSE(Competing->Error);
        EXPECT_EQ(Competing->Bytes, Competing->Payload.size());
        co_await CloseAndDrain(Peers);
    }

    auto VerifyFinSendDrainPermitHold() -> void
    {
        Net::io_context Ioc;
        const auto Peers = std::make_shared<GatedLoopbackPeers>(Ioc);
        const auto Cleanup = [Peers]()
        {
            Peers->Sender->Abort();
            Peers->Client->Close();
            Peers->Server->Close();
        };
        RunLoopback(Ioc, RunFinSendDrainPermitHold(Peers),
            LoopbackLifecycle{Cleanup, Cleanup, std::chrono::seconds(10)});
    }

    auto RunFinSendDrainMultiWaiter(const std::shared_ptr<GatedLoopbackPeers>& Peers) -> Net::awaitable<void>
    {
        const auto Connection = co_await StartServerConnection(Peers);
        auto [ClientFirst, ServerFirst] = co_await OpenServerStream(Peers);
        auto [ClientSecond, ServerSecond] = co_await OpenServerStream(Peers);
        if (!Connection || !ClientFirst || !ServerFirst || !ClientSecond || !ServerSecond)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }
        (void)ClientFirst;
        (void)ClientSecond;

        const auto Drained =
            co_await Quic::Detail::NativeDatagramSendTestAccess::WaitForSendDrain(*Connection);
        EXPECT_TRUE(Drained);
        if (!Drained)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }

        const std::weak_ptr<Quic::Detail::NativeConnection> WeakConnection = Connection;
        Peers->Sender->Arm(
            [WeakConnection]()
            {
                const auto Current = WeakConnection.lock();
                return Current &&
                    Quic::Detail::NativeDatagramSendTestAccess::OutboundDataPackets(*Current) > 0U;
            });

        std::array<std::shared_ptr<StreamOperationObservation>, 2> Fins{
            std::make_shared<StreamOperationObservation>(Peers->ServerSocket->get_executor()),
            std::make_shared<StreamOperationObservation>(Peers->ServerSocket->get_executor())};
        Fins[0]->Writer = std::move(ServerFirst);
        Fins[1]->Writer = std::move(ServerSecond);
        for (const auto& Fin : Fins)
        {
            SpawnStreamOperation(Peers->ServerSocket->get_executor(), Fin, RunFinShutdown);
        }
        for (const auto& Fin : Fins)
        {
            (void)co_await Fin->Started.async_receive(Net::use_awaitable);
        }

        const auto GateError = co_await Peers->Sender->WaitStarted();
        EXPECT_FALSE(GateError);
        if (GateError)
        {
            Peers->Sender->Abort();
            co_await CloseAndDrain(Peers);
            co_return;
        }

        const bool WaiterCountReached = co_await WaitForSendDrainWaiterCount(
            Peers->ServerSocket->get_executor(), Connection, Fins.size());
        const auto Waiters = Quic::Detail::NativeDatagramSendTestAccess::PendingSendDrainWaiters(*Connection);
        EXPECT_TRUE(WaiterCountReached) << "send-drain waiters=" << Waiters;
        EXPECT_EQ(Waiters, Fins.size());
        EXPECT_TRUE(Quic::Detail::NativeDatagramSendTestAccess::IsWritePermitReady(*Connection));
        if (!WaiterCountReached)
        {
            Peers->Sender->Abort();
            co_await CloseAndDrain(Peers);
            co_return;
        }

        EXPECT_TRUE(Peers->Sender->Release());
        const auto SenderCompletionError = co_await Peers->Sender->WaitCompleted();
        EXPECT_FALSE(SenderCompletionError);
        for (const auto& Fin : Fins)
        {
            EXPECT_TRUE(co_await WaitForStreamOperation(Peers->ServerSocket->get_executor(), Fin));
        }
        for (const auto& Fin : Fins)
        {
            (void)co_await Fin->Completed.async_receive(Net::use_awaitable);
            EXPECT_FALSE(Fin->Failure);
            EXPECT_TRUE(Fin->ShutdownSucceeded);
        }

        using Access = Quic::Detail::NativeDatagramSendTestAccess;
        const bool FinallyDrained = co_await Access::WaitForSendDrain(*Connection);
        EXPECT_TRUE(FinallyDrained);
        EXPECT_EQ(Access::PendingSendDrainWaiters(*Connection), 0U);
        EXPECT_TRUE(Access::IsWritePermitReady(*Connection));
        co_await CloseAndDrain(Peers);
    }

    auto VerifyFinSendDrainMultiWaiter() -> void
    {
        Net::io_context Ioc;
        const auto Peers = std::make_shared<GatedLoopbackPeers>(Ioc);
        const auto Cleanup = [Peers]()
        {
            Peers->Sender->Abort();
            Peers->Client->Close();
            Peers->Server->Close();
        };
        RunLoopback(Ioc, RunFinSendDrainMultiWaiter(Peers),
            LoopbackLifecycle{Cleanup, Cleanup, std::chrono::seconds(10)});
    }

    auto RunFinSlotWaitPermitHold(const std::shared_ptr<GatedLoopbackPeers>& Peers) -> Net::awaitable<void>
    {
        const auto Connection = co_await StartServerConnection(Peers);
        auto [ClientFin, ServerFin] = co_await OpenServerStream(Peers);
        if (!Connection || !ClientFin || !ServerFin)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }
        (void)ClientFin;
        const auto InitiallyDrained =
            co_await Quic::Detail::NativeDatagramSendTestAccess::WaitForSendDrain(*Connection);
        EXPECT_TRUE(InitiallyDrained);
        if (!InitiallyDrained)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }

        using Access = Quic::Detail::NativeDatagramSendTestAccess;
        const bool IdlePermitReady = Access::IsWritePermitReady(*Connection);
        const bool IdleWriteWaiters = Access::HasWriteWaiter(*Connection);
        const bool IdleSpaceWaiters = Access::HasOutboundSpaceWaiter(*Connection);
        const bool IdleReservations = Access::HasOpenOutboundReservation(*Connection);
        const std::size_t IdleDataPackets = Access::OutboundDataPackets(*Connection);
        const std::size_t IdleOutboundEntries = Access::OutboundQueueEntries(*Connection);
        const bool IdleSendDrain = Access::IsSendDrainPending(*Connection);
        EXPECT_TRUE(IdlePermitReady);
        EXPECT_FALSE(IdleWriteWaiters);
        EXPECT_FALSE(IdleSpaceWaiters);
        EXPECT_FALSE(IdleReservations);
        EXPECT_EQ(IdleDataPackets, 0U);
        EXPECT_EQ(IdleOutboundEntries, 0U);
        EXPECT_FALSE(IdleSendDrain);
        if (!IdlePermitReady || IdleWriteWaiters || IdleSpaceWaiters || IdleReservations ||
            IdleDataPackets != 0U || IdleOutboundEntries != 0U || IdleSendDrain)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }

        auto Fin = std::make_shared<StreamOperationObservation>(Peers->ServerSocket->get_executor());
        Fin->Writer = std::move(ServerFin);
        OutboundDataSlotFill Slots(*Connection);
        SpawnStreamOperation(Peers->ServerSocket->get_executor(), Fin, RunFinShutdown);
        (void)co_await Fin->Started.async_receive(Net::use_awaitable);

        auto Observer =
            std::make_shared<FinWaitObserver>(Peers->ServerSocket->get_executor(), Connection, Fin);
        SpawnFinWaitObserver(Observer);
        (void)co_await Observer->Completed.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Observer->Failure);
        EXPECT_TRUE(Observer->SlotWaitObserved);
        if (Observer->Failure || !Observer->SlotWaitObserved)
        {
            Slots.Restore();
            co_await CloseAndDrain(Peers);
            co_return;
        }

        const bool FinCompleted = Fin->Completed.ready();
        const bool WritePermitReady = Access::IsWritePermitReady(*Connection);
        const bool WriteWaiters = Access::HasWriteWaiter(*Connection);
        const bool SpaceWaiters = Access::HasOutboundSpaceWaiter(*Connection);
        const std::size_t OpenReservations = Access::OpenOutboundReservations(*Connection);
        const std::size_t OutboundDataPackets = Access::OutboundDataPackets(*Connection);
        EXPECT_FALSE(FinCompleted);
        EXPECT_TRUE(SpaceWaiters);
        EXPECT_FALSE(WriteWaiters);
        EXPECT_EQ(OpenReservations, 0U);
        EXPECT_EQ(OutboundDataPackets, Access::MaxOutboundDataPackets());
        EXPECT_TRUE(WritePermitReady) << "pre-submission FIN retained the write permit across its slot wait";

        Slots.Restore();
        const bool FinStopped = co_await WaitForStreamOperation(Peers->ServerSocket->get_executor(), Fin);
        EXPECT_TRUE(FinStopped);
        if (!FinStopped)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }
        (void)co_await Fin->Completed.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Fin->Failure);
        EXPECT_TRUE(Fin->ShutdownSucceeded);
        const bool FinallyDrained =
            co_await Quic::Detail::NativeDatagramSendTestAccess::WaitForSendDrain(*Connection);
        EXPECT_TRUE(FinallyDrained);
        EXPECT_EQ(Access::OutboundDataPackets(*Connection), 0U);
        EXPECT_EQ(Access::OpenOutboundReservations(*Connection), 0U);
        EXPECT_FALSE(Access::HasWriteWaiter(*Connection));
        EXPECT_FALSE(Access::HasOutboundSpaceWaiter(*Connection));
        EXPECT_TRUE(Access::IsWritePermitReady(*Connection));
        co_await CloseAndDrain(Peers);
    }

    auto VerifyFinSlotWaitPermitHold() -> void
    {
        Net::io_context Ioc;
        const auto Peers = std::make_shared<GatedLoopbackPeers>(Ioc);
        const auto Cleanup = [Peers]()
        {
            Peers->Sender->Abort();
            Peers->Client->Close();
            Peers->Server->Close();
        };
        RunLoopback(Ioc, RunFinSlotWaitPermitHold(Peers),
            LoopbackLifecycle{Cleanup, Cleanup, std::chrono::seconds(10)});
    }

    TEST(NativeQuicLoopback, FinSendDrainWaitMustNotHoldWritePermit)
    {
        VerifyFinSendDrainPermitHold();
    }

    TEST(NativeQuicLoopback, FinSendDrainWakesAllPermitWaiters)
    {
        VerifyFinSendDrainMultiWaiter();
    }

    TEST(NativeQuicLoopback, FinSlotWaitMustNotHoldWritePermit)
    {
        VerifyFinSlotWaitPermitHold();
    }
} // namespace
