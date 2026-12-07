/**
 * @file WakeCost.cpp
 * @brief 测量 native QUIC 多流 flow waiter fan-out 的同步投递成本。
 */

#include <boost/asio/steady_timer.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <memory>
#include <system_error>
#include <vector>

#include "../EngFin/GateHelp.hpp"
#include "SendHelp.hpp"

namespace
{
    constexpr std::size_t FlowPayloadBytes = (1U << 20U) + 1U;
    constexpr auto FlowCostSetupTimeout = std::chrono::seconds(10);

    /** @brief 记录流控唤醒测试中一次写入的进度和结果。 */
    struct FlowWriteObservation final
    {
        explicit FlowWriteObservation(const Net::any_io_executor Executor,
            Quic::SharedStreamProvider WriterValue)
            : Started(Executor, 1), Completed(Executor, 1), Writer(std::move(WriterValue)),
              Payload(FlowPayloadBytes, std::byte{0x6A})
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

    /** @brief 记录流控等待者、唤醒数量和耗时。 */
    struct FlowCostResult final
    {
        std::size_t Waiters{0U};
        std::size_t Woken{0U};
        std::int64_t WakeNanoseconds{0};
        bool Completed{false};
    };

    /** @brief 持有流控唤醒测试使用的回环连接。 */
    struct FlowCostConnection final
    {
        std::shared_ptr<GatedLoopbackPeers> Peers;
        std::shared_ptr<Quic::Detail::QuicSession> Client;
    };

    auto RunFlowWrite(const std::shared_ptr<FlowWriteObservation> Observation)
        -> Net::awaitable<void>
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

    auto SpawnFlowWrite(const Net::any_io_executor Executor,
        const std::shared_ptr<FlowWriteObservation> Observation)
        -> void
    {
        Net::co_spawn(Executor, RunFlowWrite(Observation),
            [Observation](const std::exception_ptr Failure)
            {
                Observation->Failure = Failure;
                (void)Observation->Completed.try_send(boost::system::error_code{});
            });
    }

    auto WaitForAllFlowWaiters(const FlowCostConnection Connection,
        const std::vector<std::shared_ptr<FlowWriteObservation>>& Writers, const std::size_t Expected)
        -> Net::awaitable<bool>
    {
        using Access = Quic::Detail::DgSendAcc;
        const auto Deadline = std::chrono::steady_clock::now() + FlowCostSetupTimeout;
        Net::steady_timer Poll(Connection.Peers->ClientSocket->get_executor());
        while (std::chrono::steady_clock::now() < Deadline)
        {
            bool AllCreditBlocked = true;
            for (const auto& Writer : Writers)
            {
                if (Writer->Completed.ready() ||
                    Access::StreamCreditRemaining(*Connection.Client, Writer->Writer->StreamId()) != 0U)
                {
                    AllCreditBlocked = false;
                    break;
                }
            }
            if (AllCreditBlocked && Access::PendingFlowWaiters(*Connection.Client) >= Expected)
                co_return true;
            Poll.expires_after(std::chrono::milliseconds(1));
            boost::system::error_code PollError;
            co_await Poll.async_wait(Net::redirect_error(Net::use_awaitable, PollError));
        }
        co_return false;
    }

    auto RunFlowCostScenario(const std::shared_ptr<GatedLoopbackPeers> Peers, const std::size_t WaiterCount,
        const std::shared_ptr<FlowCostResult> Result)
        -> Net::awaitable<void>
    {
        using Access = Quic::Detail::DgSendAcc;
        const auto Server = co_await StartServerConnection(Peers);
        const auto ClientDatagram = Peers->Client->Datagram();
        const auto NativeClientDatagram =
            std::dynamic_pointer_cast<Quic::Detail::NativeDatagram>(ClientDatagram);
        const auto Client = QuicOwnerOrNull(NativeClientDatagram);
        EXPECT_NE(Server, nullptr);
        EXPECT_NE(Client, nullptr);
        if (!Server || !Client)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }

        Access::ExtendConnectionCredit(*Server, 8U << 20U);

        std::vector<Quic::SharedStreamProvider> ServerReaders;
        std::vector<std::shared_ptr<FlowWriteObservation>> Writers;
        ServerReaders.reserve(WaiterCount);
        Writers.reserve(WaiterCount);
        for (std::size_t Index = 0U; Index < WaiterCount; ++Index)
        {
            auto [ClientWriter, ServerReader] = co_await OpenServerStream(Peers);
            EXPECT_TRUE(ClientWriter);
            EXPECT_TRUE(ServerReader);
            if (!ClientWriter || !ServerReader)
            {
                co_await CloseAndDrain(Peers);
                co_return;
            }
            ServerReaders.push_back(std::move(ServerReader));
            Writers.push_back(std::make_shared<FlowWriteObservation>(Peers->ClientSocket->get_executor(),
                std::move(ClientWriter)));
        }
        for (const auto& Writer : Writers)
            SpawnFlowWrite(Peers->ClientSocket->get_executor(), Writer);
        for (const auto& Writer : Writers)
            (void)co_await Writer->Started.async_receive(Net::use_awaitable);

        const FlowCostConnection Connection{Peers, Client};
        const bool Ready = co_await WaitForAllFlowWaiters(Connection, Writers, WaiterCount);
        EXPECT_TRUE(Ready);
        if (!Ready)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }

        Access::DrainFlowNotifications(*Client);
        Result->Waiters = Access::PendingFlowWaiters(*Client);
        const auto WakeStart = std::chrono::steady_clock::now();
        Result->Woken = Access::WakeFlowWaiters(*Client);
        Result->WakeNanoseconds =
            std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - WakeStart)
                .count();
        Result->Completed = true;
        std::printf("NATIVE_FLOW_WAKE_COST waiters=%zu observed=%zu woken=%zu wake_ns=%lld\n", WaiterCount,
            Result->Waiters, Result->Woken, static_cast<long long>(Result->WakeNanoseconds));
        co_await CloseAndDrain(Peers);
    }

    auto RunFlowCostScenario(const std::size_t WaiterCount, const std::shared_ptr<FlowCostResult> Result)
        -> void
    {
        Net::io_context Ioc;
        const auto Peers = std::make_shared<GatedLoopbackPeers>(Ioc);
        const auto Cleanup = [Peers]()
        {
            Peers->Sender->Abort();
            Peers->Client->Close();
            Peers->Server->Close();
        };
        RunLoopback(Ioc, RunFlowCostScenario(Peers, WaiterCount, Result),
            LoopbackLifecycle{Cleanup, Cleanup, std::chrono::seconds(30)});
    }

    TEST(NativeQuicLoopback, FlowWakeFanoutCost)
    {
        for (const auto WaiterCount : std::array<std::size_t, 3>{1U, 4U, 12U})
        {
            const auto Result = std::make_shared<FlowCostResult>();
            RunFlowCostScenario(WaiterCount, Result);
            EXPECT_TRUE(Result->Completed);
            EXPECT_EQ(Result->Waiters, WaiterCount);
            EXPECT_EQ(Result->Woken, WaiterCount);
        }
    }
} // namespace
