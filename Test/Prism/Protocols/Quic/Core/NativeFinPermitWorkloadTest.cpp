/**
 * @file NativeFinPermitWorkloadTest.cpp
 * @brief 对比 FIN send-drain 下写许可可用与人为占用时的竞争 stream 进度。
 */

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "NativeSendLifecycleTestSupport.hpp"

namespace
{
    enum class WorkloadPermitMode : std::uint8_t
    {
        Isolated,
        Held,
    };

    struct WorkloadRoundResult final
    {
        std::size_t AcceptedBeforeRelease{0U};
        std::size_t WrittenBytes{0U};
        std::size_t VerifiedBytes{0U};
        std::int64_t EndToEndNanoseconds{0};
        bool Completed{false};
        bool PermitReadyAtStart{false};
        bool PermitHeld{false};
        bool PermitBlockedDuringWorkload{false};
    };

    struct WriteBurstObservation final
    {
        explicit WriteBurstObservation(const Net::any_io_executor Executor)
            : Started(Executor, 1), Completed(Executor, 1)
        {
        }

        DatagramSignal Started;
        DatagramSignal Completed;
        Quic::SharedStreamProvider Writer;
        std::array<std::byte, 256> Payload{};
        std::size_t Accepted{0U};
        std::size_t WrittenBytes{0U};
        std::error_code Error;
        std::exception_ptr Failure;
    };

    auto RunWriteBurst(const std::shared_ptr<WriteBurstObservation> Observation,
        const std::size_t OperationCount) -> Net::awaitable<void>
    {
        Observation->Payload.fill(std::byte{0x6C});
        (void)Observation->Started.try_send(boost::system::error_code{});
        for (std::size_t Index = 0U; Index < OperationCount; ++Index)
        {
            const auto Written =
                co_await Observation->Writer->Write(Observation->Payload, Observation->Error);
            if (Observation->Error || Written != Observation->Payload.size())
                co_return;
            ++Observation->Accepted;
            Observation->WrittenBytes += Written;
        }
    }

    auto SpawnWriteBurst(const Net::any_io_executor Executor,
        const std::shared_ptr<WriteBurstObservation> Observation, const std::size_t OperationCount) -> void
    {
        Net::co_spawn(Executor, RunWriteBurst(Observation, OperationCount),
            [Observation](const std::exception_ptr Failure)
            {
                Observation->Failure = Failure;
                (void)Observation->Completed.try_send(boost::system::error_code{});
            });
    }

    auto WaitForSendDrainWaiter(const Net::any_io_executor Executor,
        const std::shared_ptr<Quic::Detail::NativeConnection> Connection) -> Net::awaitable<bool>
    {
        const auto Deadline = std::chrono::steady_clock::now() + ObservationTimeout;
        Net::steady_timer Poll(Executor);
        while (std::chrono::steady_clock::now() < Deadline)
        {
            if (Quic::Detail::NativeDatagramSendTestAccess::PendingSendDrainWaiters(*Connection) != 0U)
                co_return true;
            Poll.expires_after(std::chrono::milliseconds(1));
            boost::system::error_code PollError;
            co_await Poll.async_wait(Net::redirect_error(Net::use_awaitable, PollError));
        }
        co_return false;
    }

    class WritePermitHold final
    {
    public:
        WritePermitHold(Quic::Detail::NativeConnection& Connection, const bool Hold)
            : Connection_(&Connection)
        {
            Held_ = Hold && Quic::Detail::NativeDatagramSendTestAccess::TakeWritePermit(Connection);
        }

        ~WritePermitHold() noexcept
        {
            Return();
        }

        WritePermitHold(const WritePermitHold&) = delete;
        auto operator=(const WritePermitHold&) -> WritePermitHold& = delete;

        [[nodiscard]] auto Held() const noexcept -> bool
        {
            return Held_;
        }

        auto Return() noexcept -> void
        {
            if (Held_)
            {
                (void)Quic::Detail::NativeDatagramSendTestAccess::ReturnWritePermit(*Connection_);
                Held_ = false;
            }
        }

    private:
        Quic::Detail::NativeConnection* Connection_;
        bool Held_{false};
    };

    [[nodiscard]] auto ModeName(const WorkloadPermitMode Mode) -> std::string_view
    {
        return Mode == WorkloadPermitMode::Isolated ? "isolated" : "permit_held";
    }

    auto RunWorkloadRound(const std::shared_ptr<GatedLoopbackPeers>& Peers, const WorkloadPermitMode Mode,
        const std::shared_ptr<WorkloadRoundResult> Result) -> Net::awaitable<void>
    {
        using Access = Quic::Detail::NativeDatagramSendTestAccess;
        const auto Connection = co_await StartServerConnection(Peers);
        auto [ClientFin, ServerFin] = co_await OpenServerStream(Peers);
        auto [ClientWork, ServerWork] = co_await OpenServerStream(Peers);
        if (!Connection || !ClientFin || !ServerFin || !ClientWork || !ServerWork)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }
        (void)ClientFin;

        const auto InitiallyDrained = co_await Access::WaitForSendDrain(*Connection);
        EXPECT_TRUE(InitiallyDrained);
        if (!InitiallyDrained)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }

        const std::weak_ptr<Quic::Detail::NativeConnection> WeakConnection = Connection;
        Peers->Sender->Arm(
            [WeakConnection]()
            {
                const auto Current = WeakConnection.lock();
                return Current && Access::OutboundDataPackets(*Current) > 0U;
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

        const bool DrainWaitObserved =
            co_await WaitForSendDrainWaiter(Peers->ServerSocket->get_executor(), Connection);
        EXPECT_TRUE(DrainWaitObserved);
        if (!DrainWaitObserved)
        {
            Peers->Sender->Abort();
            co_await CloseAndDrain(Peers);
            co_return;
        }

        Result->PermitReadyAtStart = Access::IsWritePermitReady(*Connection);
        WritePermitHold Permit(*Connection, Mode == WorkloadPermitMode::Held);
        Result->PermitHeld = Permit.Held();
        Result->PermitBlockedDuringWorkload = !Access::IsWritePermitReady(*Connection);
        EXPECT_EQ(Result->PermitHeld, Mode == WorkloadPermitMode::Held);

        constexpr std::size_t OperationCount = 32U;
        const auto WorkBegin = std::chrono::steady_clock::now();
        auto Burst = std::make_shared<WriteBurstObservation>(Peers->ServerSocket->get_executor());
        Burst->Writer = std::move(ServerWork);
        SpawnWriteBurst(Peers->ServerSocket->get_executor(), Burst, OperationCount);
        (void)co_await Burst->Started.async_receive(Net::use_awaitable);

        Net::steady_timer Measurement(Peers->ServerSocket->get_executor());
        Measurement.expires_after(std::chrono::milliseconds(100));
        boost::system::error_code MeasurementError;
        co_await Measurement.async_wait(Net::redirect_error(Net::use_awaitable, MeasurementError));
        EXPECT_FALSE(MeasurementError);
        Result->AcceptedBeforeRelease = Burst->Accepted;
        Permit.Return();
        EXPECT_TRUE(Peers->Sender->Release());

        const auto SenderCompletionError = co_await Peers->Sender->WaitCompleted();
        EXPECT_FALSE(SenderCompletionError);
        (void)co_await Burst->Completed.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Burst->Failure);
        EXPECT_FALSE(Burst->Error);
        EXPECT_EQ(Burst->Accepted, OperationCount);
        Result->WrittenBytes = Burst->WrittenBytes;

        std::vector<std::byte> Received(Burst->WrittenBytes);
        EXPECT_EQ(co_await ReadExactStream(ClientWork, Received), Received.size());
        const bool Verified = std::all_of(Received.begin(), Received.end(),
            [](const std::byte Value) { return Value == std::byte{0x6C}; });
        EXPECT_TRUE(Verified);
        Result->VerifiedBytes = Verified ? Received.size() : 0U;
        Result->EndToEndNanoseconds =
            std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - WorkBegin)
                .count();

        (void)co_await Fin->Completed.async_receive(Net::use_awaitable);
        EXPECT_FALSE(Fin->Failure);
        EXPECT_TRUE(Fin->ShutdownSucceeded);
        EXPECT_EQ(Access::PendingSendDrainWaiters(*Connection), 0U);
        EXPECT_TRUE(Access::IsWritePermitReady(*Connection));
        Result->Completed = true;
        co_await CloseAndDrain(Peers);
    }

    auto VerifyFinPermitWorkload(const WorkloadPermitMode Mode, const std::size_t Iteration)
        -> WorkloadRoundResult
    {
        Net::io_context Ioc;
        const auto Peers = std::make_shared<GatedLoopbackPeers>(Ioc);
        const auto Result = std::make_shared<WorkloadRoundResult>();
        const auto Cleanup = [Peers]()
        {
            Peers->Sender->Abort();
            Peers->Client->Close();
            Peers->Server->Close();
        };
        RunLoopback(Ioc, RunWorkloadRound(Peers, Mode, Result),
            LoopbackLifecycle{Cleanup, Cleanup, std::chrono::seconds(10)});
        EXPECT_TRUE(Result->Completed);
        std::cout << "NATIVE_FIN_PERMIT_WORKLOAD mode=" << ModeName(Mode) << " iteration=" << Iteration
                  << " accepted_before_release=" << Result->AcceptedBeforeRelease
                  << " written_bytes=" << Result->WrittenBytes << " verified_bytes=" << Result->VerifiedBytes
                  << " end_to_end_ns=" << Result->EndToEndNanoseconds
                  << " permit_ready_at_start=" << Result->PermitReadyAtStart
                  << " permit_held=" << Result->PermitHeld
                  << " permit_blocked_during_workload=" << Result->PermitBlockedDuringWorkload << '\n';
        return *Result;
    }

    TEST(NativeQuicLoopback, FinPermitWorkloadKeepsPeerStreamProgressing)
    {
        constexpr std::size_t Iterations = 4U;
        for (std::size_t Iteration = 0U; Iteration < Iterations; ++Iteration)
        {
            const auto Isolated = VerifyFinPermitWorkload(WorkloadPermitMode::Isolated, Iteration);
            const auto Held = VerifyFinPermitWorkload(WorkloadPermitMode::Held, Iteration);
            EXPECT_TRUE(Isolated.PermitReadyAtStart);
            EXPECT_FALSE(Isolated.PermitHeld);
            EXPECT_FALSE(Isolated.PermitBlockedDuringWorkload);
            EXPECT_TRUE(Held.PermitReadyAtStart);
            EXPECT_TRUE(Held.PermitHeld);
            EXPECT_TRUE(Held.PermitBlockedDuringWorkload);
            EXPECT_EQ(Held.AcceptedBeforeRelease, 0U);
            EXPECT_GT(Isolated.AcceptedBeforeRelease, Held.AcceptedBeforeRelease);
        }
    }
} // namespace
