/**
 * @file NativeTargetedFlowWakeTest.cpp
 * @brief 验证 stream-level credit extension 只唤醒对应 native QUIC writer。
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
#include <utility>
#include <vector>

#include "NativeSendLifecycleTestSupport.hpp"

namespace
{
    constexpr std::size_t TargetedStreamCount = 4U;
    constexpr std::size_t TargetedPayloadBytes = (1U << 20U) + 1U;
    constexpr std::size_t TargetStreamIndex = 2U;
    constexpr auto TargetedFlowTimeout = std::chrono::seconds(10);
    constexpr std::size_t ConnectionStreamCount = 16U;
    constexpr std::size_t ConnectionInitialCreditBytes = 8U << 20U;
    constexpr std::size_t ConnectionStreamChunkBytes = 512U * 1024U - 1U;
    constexpr std::size_t ConnectionFlowExtensionBytes = 256U * 1024U;

    struct TargetedFlowWrite final
    {
        explicit TargetedFlowWrite(const Net::any_io_executor Executor,
            Quic::SharedStreamProvider WriterValue)
            : Started(Executor, 1), Completed(Executor, 1), Writer(std::move(WriterValue)),
              Payload(TargetedPayloadBytes, std::byte{0x5B})
        {
        }

        DatagramSignal Started;
        DatagramSignal Completed;
        Quic::SharedStreamProvider Writer;
        std::vector<std::byte> Payload;
        std::size_t Written{0U};
        std::size_t FlowWakeBaseline{0U};
        std::error_code Error;
        std::exception_ptr Failure;
    };

    auto RunTargetedFlowWrite(const std::shared_ptr<TargetedFlowWrite> Observation) -> Net::awaitable<void>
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

    auto SpawnTargetedFlowWrite(const Net::any_io_executor Executor,
        const std::shared_ptr<TargetedFlowWrite> Observation) -> void
    {
        Net::co_spawn(Executor, RunTargetedFlowWrite(Observation),
            [Observation](const std::exception_ptr Failure)
            {
                Observation->Failure = Failure;
                (void)Observation->Completed.try_send(boost::system::error_code{});
            });
    }

    auto WaitForTargetedFlowWaiters(const std::shared_ptr<GatedLoopbackPeers> Peers,
        const std::shared_ptr<Quic::Detail::NativeConnection> Client,
        const std::vector<std::shared_ptr<TargetedFlowWrite>>& Writers) -> Net::awaitable<bool>
    {
        using Access = Quic::Detail::NativeDatagramSendTestAccess;
        const auto Deadline = std::chrono::steady_clock::now() + TargetedFlowTimeout;
        Net::steady_timer Poll(Peers->ClientSocket->get_executor());
        while (std::chrono::steady_clock::now() < Deadline)
        {
            bool Ready = true;
            for (const auto& Writer : Writers)
            {
                const auto StreamId = Writer->Writer->StreamId();
                if (Writer->Completed.ready() || Access::StreamCreditRemaining(*Client, StreamId) != 0U ||
                    Access::PendingFlowWaiters(*Client, StreamId) != 1U)
                {
                    Ready = false;
                    break;
                }
            }
            if (Ready)
                co_return true;
            Poll.expires_after(std::chrono::milliseconds(1));
            boost::system::error_code PollError;
            co_await Poll.async_wait(Net::redirect_error(Net::use_awaitable, PollError));
        }
        co_return false;
    }

    auto WaitForTargetCompletion(const std::shared_ptr<Quic::Detail::NativeConnection> Client,
        const std::shared_ptr<TargetedFlowWrite> Target,
        const std::vector<std::shared_ptr<TargetedFlowWrite>>& Writers) -> Net::awaitable<bool>
    {
        using Access = Quic::Detail::NativeDatagramSendTestAccess;
        const auto Deadline = std::chrono::steady_clock::now() + TargetedFlowTimeout;
        Net::steady_timer Poll(Access::Executor(*Client));
        const auto TargetId = Target->Writer->StreamId();
        while (std::chrono::steady_clock::now() < Deadline)
        {
            if (Target->Completed.ready())
            {
                for (const auto& Writer : Writers)
                {
                    if (Writer == Target)
                        continue;
                    if (Writer->Completed.ready() ||
                        Access::PendingFlowWaiters(*Client, Writer->Writer->StreamId()) != 1U ||
                        Access::FlowWakeCount(*Client, Writer->Writer->StreamId()) !=
                            Writer->FlowWakeBaseline)
                        co_return false;
                }
                co_return Access::PendingFlowWaiters(*Client, TargetId) == 0U &&
                    Access::FlowWakeCount(*Client, TargetId) > Target->FlowWakeBaseline;
            }
            Poll.expires_after(std::chrono::milliseconds(1));
            boost::system::error_code PollError;
            co_await Poll.async_wait(Net::redirect_error(Net::use_awaitable, PollError));
        }
        co_return false;
    }

    auto RunTargetedFlowWake(const std::shared_ptr<GatedLoopbackPeers> Peers) -> Net::awaitable<void>
    {
        using Access = Quic::Detail::NativeDatagramSendTestAccess;
        const auto Server = co_await StartServerConnection(Peers);
        EXPECT_NE(Server, nullptr);
        if (!Server)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }

        std::vector<Quic::SharedStreamProvider> ServerReaders;
        std::vector<std::shared_ptr<TargetedFlowWrite>> Writers;
        ServerReaders.reserve(TargetedStreamCount);
        Writers.reserve(TargetedStreamCount);
        for (std::size_t Index = 0U; Index < TargetedStreamCount; ++Index)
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
            Writers.push_back(std::make_shared<TargetedFlowWrite>(Peers->ClientSocket->get_executor(),
                std::move(ClientWriter)));
        }

        const auto ClientDatagram = Peers->Client->Datagram();
        const auto NativeClientDatagram =
            std::dynamic_pointer_cast<Quic::Detail::NativeDatagram>(ClientDatagram);
        const auto Client = NativeClientDatagram ? Access::Owner(*NativeClientDatagram) : nullptr;
        EXPECT_NE(Client, nullptr);
        if (!Client)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }

        for (const auto& Writer : Writers)
            SpawnTargetedFlowWrite(Peers->ClientSocket->get_executor(), Writer);
        for (const auto& Writer : Writers)
            (void)co_await Writer->Started.async_receive(Net::use_awaitable);

        const bool Ready = co_await WaitForTargetedFlowWaiters(Peers, Client, Writers);
        EXPECT_TRUE(Ready);
        if (!Ready)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }
        Access::DrainFlowNotifications(*Client);
        for (const auto& Writer : Writers)
            Writer->FlowWakeBaseline = Access::FlowWakeCount(*Client, Writer->Writer->StreamId());

        std::array<std::byte, 512U * 1024U> ReadBuffer{};
        EXPECT_EQ(co_await ReadExactStream(ServerReaders[TargetStreamIndex], ReadBuffer), ReadBuffer.size());
        const auto Target = Writers[TargetStreamIndex];
        const bool OnlyTargetAdvanced = co_await WaitForTargetCompletion(Client, Target, Writers);
        EXPECT_TRUE(OnlyTargetAdvanced);
        EXPECT_EQ(Target->Written, TargetedPayloadBytes);
        EXPECT_FALSE(Target->Error);
        std::size_t UnrelatedWakeDelta = 0U;
        for (const auto& Writer : Writers)
        {
            if (Writer != Target)
                UnrelatedWakeDelta +=
                    Access::FlowWakeCount(*Client, Writer->Writer->StreamId()) - Writer->FlowWakeBaseline;
        }
        const auto TargetWakeDelta =
            Access::FlowWakeCount(*Client, Target->Writer->StreamId()) - Target->FlowWakeBaseline;
        std::printf("NATIVE_TARGETED_FLOW_WAKE streams=%zu target_wake_delta=%zu "
                    "unrelated_wake_delta=%zu target_completed=1 unrelated_completed=0\n",
            Writers.size(), TargetWakeDelta, UnrelatedWakeDelta);
        co_await CloseAndDrain(Peers);
    }

    auto RunConnectionFlowCapacity(const std::shared_ptr<GatedLoopbackPeers> Peers) -> Net::awaitable<void>
    {
        using Access = Quic::Detail::NativeDatagramSendTestAccess;
        const auto Server = co_await StartServerConnection(Peers);
        EXPECT_NE(Server, nullptr);
        if (!Server)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }

        const auto NativeClientDatagram =
            std::dynamic_pointer_cast<Quic::Detail::NativeDatagram>(Peers->Client->Datagram());
        const auto Client = NativeClientDatagram ? Access::Owner(*NativeClientDatagram) : nullptr;
        EXPECT_NE(Client, nullptr);
        if (!Client)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }

        constexpr std::size_t WaiterCount = 20U;
        Access::SetConnectionFlowWaiters(*Client, WaiterCount);
        Access::DrainFlowNotifications(*Client);
        EXPECT_EQ(Access::WakeConnectionFlowWaiters(*Client), WaiterCount);
        Access::DrainFlowNotifications(*Client);
        Access::SetConnectionFlowWaiters(*Client, 0U);
        co_await CloseAndDrain(Peers);
    }

    struct ConnectionCreditWrite final
    {
        explicit ConnectionCreditWrite(const Net::any_io_executor Executor,
            Quic::SharedStreamProvider WriterValue, const std::size_t PayloadBytes)
            : Started(Executor, 1), Completed(Executor, 1), Writer(std::move(WriterValue)),
              Payload(PayloadBytes, std::byte{0x73})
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

    auto RunConnectionCreditWrite(const std::shared_ptr<ConnectionCreditWrite> Observation)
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

    auto OpenConnectionCreditStreams(const std::shared_ptr<GatedLoopbackPeers> Peers) -> Net::awaitable<
        std::pair<std::vector<Quic::SharedStreamProvider>, std::vector<Quic::SharedStreamProvider>>>
    {
        std::vector<Quic::SharedStreamProvider> ClientWriters;
        std::vector<Quic::SharedStreamProvider> ServerReaders;
        ClientWriters.reserve(ConnectionStreamCount);
        ServerReaders.reserve(ConnectionStreamCount);
        for (std::size_t Index = 0U; Index < ConnectionStreamCount; ++Index)
        {
            auto [ClientWriter, ServerReader] = co_await OpenServerStream(Peers);
            EXPECT_TRUE(ClientWriter);
            EXPECT_TRUE(ServerReader);
            if (!ClientWriter || !ServerReader)
            {
                co_return std::pair<std::vector<Quic::SharedStreamProvider>,
                    std::vector<Quic::SharedStreamProvider>>{};
            }
            ClientWriters.push_back(std::move(ClientWriter));
            ServerReaders.push_back(std::move(ServerReader));
        }
        co_return std::pair{std::move(ClientWriters), std::move(ServerReaders)};
    }

    auto WriteConnectionCreditSequentially(const std::shared_ptr<GatedLoopbackPeers> Peers,
        const std::vector<Quic::SharedStreamProvider>& ClientWriters, const std::size_t PayloadBytes)
        -> Net::awaitable<bool>
    {
        for (const auto& Writer : ClientWriters)
        {
            const auto Observation = std::make_shared<ConnectionCreditWrite>(
                Peers->ClientSocket->get_executor(), Writer, PayloadBytes);
            co_await RunConnectionCreditWrite(Observation);
            if (Observation->Written != PayloadBytes || Observation->Error || Observation->Failure)
            {
                co_return false;
            }
        }
        co_return true;
    }

    auto WriteBlockedConnectionCreditConcurrently(const std::shared_ptr<GatedLoopbackPeers> Peers,
        const std::vector<Quic::SharedStreamProvider>& ClientWriters, const std::size_t PayloadBytes)
        -> Net::awaitable<std::vector<std::shared_ptr<ConnectionCreditWrite>>>
    {
        std::vector<std::shared_ptr<ConnectionCreditWrite>> Writers;
        Writers.reserve(ClientWriters.size());
        for (const auto& Writer : ClientWriters)
        {
            Writers.push_back(std::make_shared<ConnectionCreditWrite>(Peers->ClientSocket->get_executor(),
                Writer, PayloadBytes));
        }
        for (const auto& Writer : Writers)
        {
            Net::co_spawn(Peers->ClientSocket->get_executor(), RunConnectionCreditWrite(Writer),
                [Writer](const std::exception_ptr Failure)
                {
                    Writer->Failure = Failure;
                    (void)Writer->Completed.try_send(boost::system::error_code{});
                });
        }
        for (const auto& Writer : Writers)
            (void)co_await Writer->Started.async_receive(Net::use_awaitable);
        co_return Writers;
    }

    auto WaitForConnectionCreditWaiters(const std::shared_ptr<GatedLoopbackPeers> Peers,
        const std::shared_ptr<Quic::Detail::NativeConnection> Client,
        const std::vector<std::shared_ptr<ConnectionCreditWrite>>& Writers) -> Net::awaitable<bool>
    {
        using Access = Quic::Detail::NativeDatagramSendTestAccess;
        const auto Deadline = std::chrono::steady_clock::now() + TargetedFlowTimeout;
        Net::steady_timer Poll(Peers->ClientSocket->get_executor());
        while (std::chrono::steady_clock::now() < Deadline)
        {
            if (Access::ConnectionCreditRemaining(*Client) == 0U &&
                Access::PendingConnectionFlowWaiters(*Client) == Writers.size() &&
                Access::PendingFlowWaiters(*Client) == Writers.size())
            {
                bool AllStreamBlocked = true;
                for (const auto& Writer : Writers)
                {
                    const auto StreamId = Writer->Writer->StreamId();
                    if (Writer->Completed.ready() || Access::StreamCreditRemaining(*Client, StreamId) == 0U)
                    {
                        AllStreamBlocked = false;
                        break;
                    }
                }
                if (AllStreamBlocked)
                    co_return true;
            }
            Poll.expires_after(std::chrono::milliseconds(1));
            boost::system::error_code PollError;
            co_await Poll.async_wait(Net::redirect_error(Net::use_awaitable, PollError));
        }
        co_return false;
    }

    auto WaitForConnectionWritersCompletion(const std::shared_ptr<Quic::Detail::NativeConnection> Client,
        const std::vector<std::shared_ptr<ConnectionCreditWrite>>& Writers) -> Net::awaitable<bool>
    {
        using Access = Quic::Detail::NativeDatagramSendTestAccess;
        const auto Deadline = std::chrono::steady_clock::now() + TargetedFlowTimeout;
        Net::steady_timer Poll(Access::Executor(*Client));
        while (std::chrono::steady_clock::now() < Deadline)
        {
            bool AllCompleted = true;
            for (const auto& Writer : Writers)
            {
                if (!Writer->Completed.ready())
                {
                    AllCompleted = false;
                    break;
                }
                if (Writer->Written != 1U || Writer->Error || Writer->Failure)
                    co_return false;
            }
            if (AllCompleted)
            {
                co_return Access::PendingConnectionFlowWaiters(*Client) == 0U &&
                    Access::PendingFlowWaiters(*Client) == 0U;
            }
            Poll.expires_after(std::chrono::milliseconds(1));
            boost::system::error_code PollError;
            co_await Poll.async_wait(Net::redirect_error(Net::use_awaitable, PollError));
        }

        std::size_t Completed = 0U;
        for (const auto& Writer : Writers)
            Completed += Writer->Completed.ready() ? 1U : 0U;
        std::printf("NATIVE_CONNECTION_FLOW_WAKE_TIMEOUT connection_credit=%llu connection_waiters=%zu "
                    "completed=%zu\n",
            static_cast<unsigned long long>(Access::ConnectionCreditRemaining(*Client)),
            Access::PendingConnectionFlowWaiters(*Client), Completed);
        co_return false;
    }

    auto RunConnectionFlowWake(const std::shared_ptr<GatedLoopbackPeers> Peers) -> Net::awaitable<void>
    {
        using Access = Quic::Detail::NativeDatagramSendTestAccess;
        const auto Server = co_await StartServerConnection(Peers);
        const auto NativeClientDatagram =
            std::dynamic_pointer_cast<Quic::Detail::NativeDatagram>(Peers->Client->Datagram());
        const auto Client = NativeClientDatagram ? Access::Owner(*NativeClientDatagram) : nullptr;
        EXPECT_NE(Server, nullptr);
        EXPECT_NE(Client, nullptr);
        if (!Server || !Client)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }
        EXPECT_EQ(Access::ConnectionCreditRemaining(*Client), ConnectionInitialCreditBytes);
        auto [ClientWriters, ServerReaders] = co_await OpenConnectionCreditStreams(Peers);
        EXPECT_EQ(ClientWriters.size(), ConnectionStreamCount);
        EXPECT_EQ(ServerReaders.size(), ConnectionStreamCount);
        if (ClientWriters.size() != ConnectionStreamCount || ServerReaders.size() != ConnectionStreamCount)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }

        const bool InitialWrites =
            co_await WriteConnectionCreditSequentially(Peers, ClientWriters, ConnectionStreamChunkBytes);
        EXPECT_TRUE(InitialWrites);
        EXPECT_EQ(Access::ConnectionCreditRemaining(*Client), 0U);
        if (!InitialWrites)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }

        const auto BlockedWrites =
            co_await WriteBlockedConnectionCreditConcurrently(Peers, ClientWriters, 1U);
        EXPECT_EQ(BlockedWrites.size(), ConnectionStreamCount);
        if (BlockedWrites.size() != ConnectionStreamCount)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }
        const bool Ready = co_await WaitForConnectionCreditWaiters(Peers, Client, BlockedWrites);
        EXPECT_TRUE(Ready);
        if (!Ready)
        {
            co_await CloseAndDrain(Peers);
            co_return;
        }

        Access::DrainFlowNotifications(*Client);
        std::array<std::byte, ConnectionFlowExtensionBytes> ReadBuffer{};
        for (const auto& Reader : ServerReaders)
            EXPECT_EQ(co_await ReadExactStream(Reader, ReadBuffer), ReadBuffer.size());
        const bool WritersCompleted = co_await WaitForConnectionWritersCompletion(Client, BlockedWrites);
        EXPECT_TRUE(WritersCompleted);
        std::printf("NATIVE_CONNECTION_FLOW_WAKE streams=%zu read_bytes=%zu completed=%zu\n",
            BlockedWrites.size(), ConnectionFlowExtensionBytes * ConnectionStreamCount, BlockedWrites.size());
        co_await CloseAndDrain(Peers);
    }

    TEST(NativeQuicLoopback, StreamCreditExtensionMustWakeOnlyTargetWriter)
    {
        Net::io_context Ioc;
        const auto Peers = std::make_shared<GatedLoopbackPeers>(Ioc);
        const auto Cleanup = [Peers]()
        {
            Peers->Sender->Abort();
            Peers->Client->Close();
            Peers->Server->Close();
        };
        RunLoopback(Ioc, RunTargetedFlowWake(Peers),
            LoopbackLifecycle{Cleanup, Cleanup, std::chrono::seconds(20)});
    }

    TEST(NativeQuicLoopback, ConnectionFlowWakeChannelMustCoverWaiterBound)
    {
        Net::io_context Ioc;
        const auto Peers = std::make_shared<GatedLoopbackPeers>(Ioc);
        const auto Cleanup = [Peers]()
        {
            Peers->Sender->Abort();
            Peers->Client->Close();
            Peers->Server->Close();
        };
        RunLoopback(Ioc, RunConnectionFlowCapacity(Peers),
            LoopbackLifecycle{Cleanup, Cleanup, std::chrono::seconds(20)});
    }

    TEST(NativeQuicLoopback, ConnectionMaxDataExtensionMustWakeBlockedWriters)
    {
        Net::io_context Ioc;
        const auto Peers = std::make_shared<GatedLoopbackPeers>(Ioc);
        const auto Cleanup = [Peers]()
        {
            Peers->Sender->Abort();
            Peers->Client->Close();
            Peers->Server->Close();
        };
        RunLoopback(Ioc, RunConnectionFlowWake(Peers),
            LoopbackLifecycle{Cleanup, Cleanup, std::chrono::seconds(30)});
    }
} // namespace
