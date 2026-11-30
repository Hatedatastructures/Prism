/**
 * @file InboxTest.cpp
 * @brief 原生 QUIC 数据报队列的容量合同测试
 */

#include <Prism/Foundation/Error.hpp>
#include <Prism/Protocols/Quic/Native.hpp>
#include <Prism/Protocols/Quic/Native/Connection.hpp>
#include <Prism/Protocols/Quic/Native/Connection/Providers.hpp>
#include <Prism/Protocols/Quic/Native/Connection/State.hpp>
#include <Prism/Protocols/Quic/Native/Datagram/Inbox.hpp>

#include <boost/asio.hpp>
#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <vector>

namespace Prism::Quic::Detail
{
    struct NativeConnectionDatagramTestAccess final
    {
        [[nodiscard]] static auto EnqueueWithoutNotification(NativeConnection& Connection,
            const std::span<const std::byte> Data) -> bool
        {
            return Connection.Datagram_ && Connection.Datagram_->Inbox.Enqueue(Data);
        }

        static auto MarkSendDrainPending(NativeConnection& Connection) noexcept -> void
        {
            Connection.Sending_ = true;
        }

        static auto ClearSendDrainPending(NativeConnection& Connection) noexcept -> void
        {
            Connection.Sending_ = false;
        }

        [[nodiscard]] static auto WaitForSendDrain(NativeConnection& Connection)
            -> boost::asio::awaitable<bool>
        {
            co_return co_await Connection.WaitForSendDrain();
        }

        static auto SetPumpTimerDeadline(NativeConnection& Connection, const ngtcp2_tstamp Deadline) -> void
        {
            const auto Expiry = boost::asio::steady_timer::time_point{
                std::chrono::duration_cast<boost::asio::steady_timer::duration>(
                    std::chrono::nanoseconds(static_cast<std::chrono::nanoseconds::rep>(Deadline)))};
            (void)Connection.PumpTimer_.expires_at(Expiry);
        }

        [[nodiscard]] static auto PumpTimerDeadline(const NativeConnection& Connection) -> ngtcp2_tstamp
        {
            const auto Armed = std::chrono::duration_cast<std::chrono::nanoseconds>(
                Connection.PumpTimer_.expiry().time_since_epoch())
                                   .count();
            return static_cast<ngtcp2_tstamp>(Armed);
        }

        static auto AdvancePumpTimer(NativeConnection& Connection, const ngtcp2_tstamp Deadline) -> void
        {
            Connection.AdvancePumpTimer(Deadline);
        }

        [[nodiscard]] static auto WaitForPumpTimer(NativeConnection& Connection)
            -> boost::asio::awaitable<boost::system::error_code>
        {
            boost::system::error_code Error;
            co_await Connection.PumpTimer_.async_wait(
                boost::asio::redirect_error(boost::asio::use_awaitable, Error));
            co_return Error;
        }
    };
} // namespace Prism::Quic::Detail

namespace
{

    namespace Net = boost::asio;
    using DatagramSignal = Net::experimental::channel<void(boost::system::error_code)>;
    using Prism::Quic::Detail::DatagramInbox;

    using Prism::Quic::NativeConnectionHealth;
    using Prism::Quic::Detail::NativeConnection;
    using Prism::Quic::Detail::NativeConnectionDatagramTestAccess;

    struct ClosedProviderObservation final
    {
        bool Enqueued{false};
        bool ClosedAfterCommand{false};
        std::array<std::size_t, 4> ReceiveCounts{};
        std::array<std::error_code, 2> TerminalErrors{};
        std::vector<std::byte> Received;
        std::size_t PendingDatagrams{0U};
        std::size_t PendingBytes{0U};
    };

    struct DatagramReceiveObservation final
    {
        std::size_t Bytes{0U};
        std::error_code Error;
        std::array<std::byte, 8> Buffer{};
    };

    struct PendingDatagramReader final
    {
        explicit PendingDatagramReader(Net::any_io_executor Executor)
            : Started(Executor, 1), Completed(Executor, 1)
        {
        }

        DatagramSignal Started;
        DatagramSignal Completed;
        Net::cancellation_slot Cancellation;
        std::optional<DatagramReceiveObservation> Result;
        std::exception_ptr Exception;
    };

    struct ConnectionCloseObservation final
    {
        bool Queued{false};
        bool ProviderClosed{false};
        bool OwnerDrained{false};
        bool OwnerRetired{false};
        DatagramReceiveObservation First;
        std::array<std::error_code, 2> TerminalErrors{};
    };

    struct CancelBeforeReceiveObservation final
    {
        bool Enqueued{false};
        DatagramReceiveObservation Receive;
        bool OwnerDrained{false};
        bool OwnerRetired{false};
    };

    struct TerminalCancellationObservation final
    {
        bool Suspended{false};
        bool OwnerDrained{false};
        bool OwnerRetired{false};
        DatagramReceiveObservation Receive;
        std::exception_ptr ReaderException;
    };

    struct SendDrainCancellationObservation final
    {
        bool WaitCompleted{false};
        std::optional<bool> WaitResult;
        std::exception_ptr WaitException;
        bool DrainReturned{false};
        bool OwnerRetired{false};
    };

    struct PumpTimerAdvanceObservation final
    {
        ngtcp2_tstamp OriginalDeadline{0};
        ngtcp2_tstamp LaterDeadline{0};
        ngtcp2_tstamp EarlierDeadline{0};
        ngtcp2_tstamp ExpiryAfterLater{0};
        ngtcp2_tstamp ExpiryAfterEarlier{0};
        ngtcp2_tstamp ExpiryAfterFinalLater{0};
        boost::system::error_code WaitError;
        std::exception_ptr WaitException;
        bool WaitCompleted{false};
        bool OwnerDrained{false};
        bool OwnerRetired{false};
    };

    auto WaitForSendDrainAfterReady(NativeConnection& Connection, DatagramSignal& Ready)
        -> Net::awaitable<bool>
    {
        (void)co_await Ready.async_send(boost::system::error_code{}, Net::use_awaitable);
        co_return co_await NativeConnectionDatagramTestAccess::WaitForSendDrain(Connection);
    }

    auto RunCanceledSendDrain(Net::any_io_executor Executor)
        -> Net::awaitable<SendDrainCancellationObservation>
    {
        Prism::Quic::ClientOptions Options{};
        Options.Executor = Executor;
        auto Connection = std::make_shared<NativeConnection>(Options);
        NativeConnectionDatagramTestAccess::MarkSendDrainPending(*Connection);

        auto Ready = std::make_shared<DatagramSignal>(Executor, 1);
        auto Completed = std::make_shared<DatagramSignal>(Executor, 1);
        auto Observation = std::make_shared<SendDrainCancellationObservation>();
        Net::cancellation_signal Cancellation;
        Net::co_spawn(Executor, WaitForSendDrainAfterReady(*Connection, *Ready),
            Net::bind_cancellation_slot(Cancellation.slot(),
                [Observation, Completed](std::exception_ptr Exception, bool Drained)
                {
                    Observation->WaitException = std::move(Exception);
                    Observation->WaitResult.emplace(Drained);
                    Observation->WaitCompleted = true;
                    (void)Completed->try_send(boost::system::error_code{});
                }));

        (void)co_await Ready->async_receive(Net::use_awaitable);
        // 单 executor 再轮转一次，让等待任务越过握手并挂起在 SendNotify_。
        co_await Net::post(Executor, Net::use_awaitable);
        Cancellation.emit(Net::cancellation_type::terminal);
        (void)co_await Completed->async_receive(Net::use_awaitable);

        NativeConnectionDatagramTestAccess::ClearSendDrainPending(*Connection);
        Connection->Close();
        const auto Drain = co_await Connection->Drain();
        Observation->DrainReturned = Drain.has_value();
        Observation->OwnerRetired = Connection->IsRetired();
        co_return *Observation;
    }

    auto WaitForPumpTimerAfterReady(NativeConnection& Connection, DatagramSignal& Ready,
        std::shared_ptr<PumpTimerAdvanceObservation> Observation) -> Net::awaitable<void>
    {
        (void)co_await Ready.async_send(boost::system::error_code{}, Net::use_awaitable);
        Observation->WaitError = co_await NativeConnectionDatagramTestAccess::WaitForPumpTimer(Connection);
    }

    auto RunAdvancePumpTimer(Net::any_io_executor Executor) -> Net::awaitable<PumpTimerAdvanceObservation>
    {
        Prism::Quic::ClientOptions Options{};
        Options.Executor = Executor;
        auto Connection = std::make_shared<NativeConnection>(Options);
        auto Observation = std::make_shared<PumpTimerAdvanceObservation>();

        const auto Delta = static_cast<ngtcp2_tstamp>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::minutes(1)).count());
        const auto InitialDeadline = Prism::Quic::Detail::Now() +
            static_cast<ngtcp2_tstamp>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::hours(1)).count());
        NativeConnectionDatagramTestAccess::SetPumpTimerDeadline(*Connection, InitialDeadline);
        Observation->OriginalDeadline = NativeConnectionDatagramTestAccess::PumpTimerDeadline(*Connection);

        auto Ready = std::make_shared<DatagramSignal>(Executor, 1);
        auto Completed = std::make_shared<DatagramSignal>(Executor, 1);
        Net::co_spawn(Executor, WaitForPumpTimerAfterReady(*Connection, *Ready, Observation),
            [Observation, Completed](std::exception_ptr Exception)
            {
                Observation->WaitException = std::move(Exception);
                Observation->WaitCompleted = true;
                (void)Completed->try_send(boost::system::error_code{});
            });

        (void)co_await Ready->async_receive(Net::use_awaitable);
        // 单 executor 屏障确保等待任务已登记在 PumpTimer_ 上。
        co_await Net::post(Executor, Net::use_awaitable);

        Observation->LaterDeadline = Observation->OriginalDeadline + Delta;
        NativeConnectionDatagramTestAccess::AdvancePumpTimer(*Connection, Observation->LaterDeadline);
        Observation->ExpiryAfterLater = NativeConnectionDatagramTestAccess::PumpTimerDeadline(*Connection);

        Observation->EarlierDeadline = Observation->OriginalDeadline - Delta;
        NativeConnectionDatagramTestAccess::AdvancePumpTimer(*Connection, Observation->EarlierDeadline);
        Observation->ExpiryAfterEarlier = NativeConnectionDatagramTestAccess::PumpTimerDeadline(*Connection);

        (void)co_await Completed->async_receive(Net::use_awaitable);
        NativeConnectionDatagramTestAccess::AdvancePumpTimer(*Connection, Observation->LaterDeadline);
        Observation->ExpiryAfterFinalLater =
            NativeConnectionDatagramTestAccess::PumpTimerDeadline(*Connection);

        Connection->Close();
        const auto Drain = co_await Connection->Drain();
        Observation->OwnerDrained = Drain.has_value();
        Observation->OwnerRetired = Connection->IsRetired();
        co_return *Observation;
    }

    auto ReceiveDatagramOnce(Prism::Quic::SharedDatagramProvider Provider)
        -> Net::awaitable<DatagramReceiveObservation>
    {
        DatagramReceiveObservation Result;
        Result.Bytes = co_await Provider->Receive(Result.Buffer, Result.Error);
        co_return Result;
    }

    auto StartPendingDatagramRead(Prism::Quic::SharedDatagramProvider Provider,
        std::shared_ptr<PendingDatagramReader> Reader) -> Net::awaitable<DatagramReceiveObservation>
    {
        const auto Cancellation = co_await Net::this_coro::cancellation_state;
        Reader->Cancellation = Cancellation.slot();
        (void)Reader->Started.try_send(boost::system::error_code{});
        co_return co_await ReceiveDatagramOnce(std::move(Provider));
    }

    auto RunTerminalCanceledReceive(Net::any_io_executor Executor, bool CancelProvider)
        -> Net::awaitable<TerminalCancellationObservation>
    {
        Prism::Quic::ClientOptions Options{};
        Options.Executor = Executor;
        auto Connection = std::make_shared<NativeConnection>(Options);
        const auto Provider = Connection->DatagramProvider();
        auto Reader = std::make_shared<PendingDatagramReader>(Executor);
        Net::cancellation_signal Cancellation;
        Net::co_spawn(Executor, StartPendingDatagramRead(Provider, Reader),
            Net::bind_cancellation_slot(Cancellation.slot(),
                [Reader](std::exception_ptr Exception, DatagramReceiveObservation Result)
                {
                    Reader->Exception = std::move(Exception);
                    Reader->Result.emplace(std::move(Result));
                    (void)Reader->Completed.try_send(boost::system::error_code{});
                }));

        (void)co_await Reader->Started.async_receive(Net::use_awaitable);
        // 单 executor 屏障确保 Receive 已越过 dispatch，并登记 Notify 的 receive waiter。
        co_await Net::post(Executor, Net::use_awaitable);

        TerminalCancellationObservation Observation;
        Observation.Suspended = Reader->Cancellation.has_handler();
        if (Observation.Suspended)
        {
            if (CancelProvider)
                Provider->Cancel();
            else
                Cancellation.emit(Net::cancellation_type::terminal);
        }
        else
        {
            Connection->Close();
        }
        (void)co_await Reader->Completed.async_receive(Net::use_awaitable);
        Observation.ReaderException = Reader->Exception;
        if (Reader->Result)
        {
            Observation.Receive = std::move(*Reader->Result);
        }

        Connection->Close();
        const auto Drain = co_await Connection->Drain();
        Observation.OwnerDrained = Drain.has_value();
        Observation.OwnerRetired = Connection->IsRetired();
        co_return Observation;
    }

    auto RunConnectionCloseWithPendingReceive(Net::any_io_executor Executor)
        -> Net::awaitable<ConnectionCloseObservation>
    {
        Prism::Quic::ClientOptions Options{};
        Options.Executor = Executor;
        auto Connection = std::make_shared<NativeConnection>(Options);
        const auto Provider = Connection->DatagramProvider();
        auto Reader = std::make_shared<PendingDatagramReader>(Executor);
        Net::co_spawn(Executor, StartPendingDatagramRead(Provider, Reader),
            [Reader](std::exception_ptr Exception, DatagramReceiveObservation Result)
            {
                Reader->Exception = std::move(Exception);
                Reader->Result.emplace(std::move(Result));
                (void)Reader->Completed.try_send(boost::system::error_code{});
            });
        co_await Reader->Started.async_receive(Net::use_awaitable);
        co_await Net::post(Executor, Net::use_awaitable);

        const std::array Packet{std::byte{0x31}, std::byte{0x32}, std::byte{0x33}};
        ConnectionCloseObservation Observation;
        Observation.Queued =
            NativeConnectionDatagramTestAccess::EnqueueWithoutNotification(*Connection, Packet);
        Connection->Close();
        co_await Reader->Completed.async_receive(Net::use_awaitable);
        if (!Reader->Exception && Reader->Result)
        {
            Observation.First = std::move(*Reader->Result);
        }
        Observation.ProviderClosed = Provider->IsClosed();
        for (auto& Error : Observation.TerminalErrors)
        {
            const auto Terminal = co_await ReceiveDatagramOnce(Provider);
            Error = Terminal.Error;
        }
        const auto Drain = co_await Connection->Drain();
        Observation.OwnerDrained = Drain.has_value();
        Observation.OwnerRetired = Connection->IsRetired();
        co_return Observation;
    }

    auto RunReceiveAfterUnconsumedCancel(Net::any_io_executor Executor)
        -> Net::awaitable<CancelBeforeReceiveObservation>
    {
        Prism::Quic::ClientOptions Options{};
        Options.Executor = Executor;
        auto Connection = std::make_shared<NativeConnection>(Options);
        auto State = std::make_shared<Prism::Quic::Detail::DatagramState>(
            Executor, Executor,
            DatagramInbox::Limits{.MaxDatagrams = 2U, .MaxBytes = 8U});
        auto Provider = std::make_shared<Prism::Quic::Detail::NativeDatagram>(Connection, State, Executor);

        Provider->Cancel();
        co_await Net::post(Executor, Net::use_awaitable);

        const std::array Datagram{std::byte{0xA1}, std::byte{0xA2}, std::byte{0xA3}};
        CancelBeforeReceiveObservation Observation;
        Observation.Enqueued = State->Inbox.Enqueue(std::span<const std::byte>(Datagram));
        Observation.Receive = co_await ReceiveDatagramOnce(Provider);

        Connection->Close();
        const auto Drain = co_await Connection->Drain();
        Observation.OwnerDrained = Drain.has_value();
        Observation.OwnerRetired = Connection->IsRetired();
        co_return Observation;
    }

    auto RunClosedProviderQueue(Net::any_io_executor Executor) -> Net::awaitable<ClosedProviderObservation>
    {
        Prism::Quic::ClientOptions Options{};
        Options.Executor = Executor;
        auto Connection = std::make_shared<Prism::Quic::Detail::NativeConnection>(Options);
        auto State = std::make_shared<Prism::Quic::Detail::DatagramState>(
            Executor, Executor,
            DatagramInbox::Limits{.MaxDatagrams = 2U, .MaxBytes = 8U});
        auto Provider = std::make_shared<Prism::Quic::Detail::NativeDatagram>(Connection, State, Executor);
        const std::array First{std::byte{0x11}, std::byte{0x12}};
        const std::array Second{std::byte{0x21}, std::byte{0x22}, std::byte{0x23}};
        ClosedProviderObservation Observation;
        Observation.Enqueued = State->Inbox.Enqueue(std::span<const std::byte>(First)) &&
            State->Inbox.Enqueue(std::span<const std::byte>(Second));

        Provider->Close();
        Observation.ClosedAfterCommand = Provider->IsClosed();
        std::array<std::byte, 8> Buffer{};
        for (std::size_t Index = 0; Index < Observation.ReceiveCounts.size(); ++Index)
        {
            std::error_code ErrorCode;
            Observation.ReceiveCounts[Index] =
                co_await Provider->Receive(std::span<std::byte>(Buffer), ErrorCode);
            if (Index < 2U)
            {
                Observation.Received.insert(Observation.Received.end(), Buffer.begin(),
                    Buffer.begin() + static_cast<std::ptrdiff_t>(Observation.ReceiveCounts[Index]));
            }
            else
            {
                Observation.TerminalErrors[Index - 2U] = ErrorCode;
            }
        }
        Observation.PendingDatagrams = State->Inbox.PendingCount();
        Observation.PendingBytes = State->Inbox.PendingBytes();
        co_return Observation;
    }

    TEST(NativeDatagramInbox, DequeuePreservesFifoAndReturnsByteBudget)
    {
        DatagramInbox Inbox(DatagramInbox::Limits{.MaxDatagrams = 3, .MaxBytes = 6});
        const std::array<std::byte, 3> First{std::byte{0x11}, std::byte{0x12}, std::byte{0x13}};
        const std::array<std::byte, 3> Second{std::byte{0x21}, std::byte{0x22}, std::byte{0x23}};
        const std::array<std::byte, 3> Third{std::byte{0x31}, std::byte{0x32}, std::byte{0x33}};
        ASSERT_TRUE(Inbox.Enqueue(std::span<const std::byte>(First)));
        ASSERT_TRUE(Inbox.Enqueue(std::span<const std::byte>(Second)));
        EXPECT_EQ(Inbox.PendingCount(), 2U);
        EXPECT_EQ(Inbox.PendingBytes(), 6U);
        const auto DequeuedFirst = Inbox.Dequeue();
        ASSERT_TRUE(DequeuedFirst.has_value());
        EXPECT_EQ(*DequeuedFirst,
            (std::vector<std::byte>{std::byte{0x11}, std::byte{0x12}, std::byte{0x13}}));
        EXPECT_EQ(Inbox.PendingCount(), 1U);
        EXPECT_EQ(Inbox.PendingBytes(), 3U);
        ASSERT_TRUE(Inbox.Enqueue(std::span<const std::byte>(Third)));
        const auto DequeuedSecond = Inbox.Dequeue();
        ASSERT_TRUE(DequeuedSecond.has_value());
        EXPECT_EQ(*DequeuedSecond,
            (std::vector<std::byte>{std::byte{0x21}, std::byte{0x22}, std::byte{0x23}}));
        const auto DequeuedThird = Inbox.Dequeue();
        ASSERT_TRUE(DequeuedThird.has_value());
        EXPECT_EQ(*DequeuedThird,
            (std::vector<std::byte>{std::byte{0x31}, std::byte{0x32}, std::byte{0x33}}));
        EXPECT_EQ(Inbox.PendingCount(), 0U);
        EXPECT_EQ(Inbox.PendingBytes(), 0U);
        EXPECT_EQ(Inbox.DroppedCount(), 0U);
    }

    TEST(NativeDatagramInbox, DatagramLimitDropsNewestAndRecovers)
    {
        DatagramInbox Inbox(DatagramInbox::Limits{.MaxDatagrams = 2, .MaxBytes = 16});
        const std::array<std::byte, 1> First{std::byte{0x41}};
        const std::array<std::byte, 1> Second{std::byte{0x42}};
        const std::array<std::byte, 1> Newest{std::byte{0x43}};
        ASSERT_TRUE(Inbox.Enqueue(std::span<const std::byte>(First)));
        ASSERT_TRUE(Inbox.Enqueue(std::span<const std::byte>(Second)));
        EXPECT_FALSE(Inbox.Enqueue(std::span<const std::byte>(Newest)));
        EXPECT_EQ(Inbox.PendingCount(), 2U);
        EXPECT_EQ(Inbox.PendingBytes(), 2U);
        EXPECT_EQ(Inbox.DroppedCount(), 1U);
        const auto DequeuedFirst = Inbox.Dequeue();
        ASSERT_TRUE(DequeuedFirst.has_value());
        EXPECT_EQ(*DequeuedFirst, (std::vector<std::byte>{std::byte{0x41}}));
        ASSERT_TRUE(Inbox.Enqueue(std::span<const std::byte>(Newest)));
        const auto DequeuedSecond = Inbox.Dequeue();
        ASSERT_TRUE(DequeuedSecond.has_value());
        EXPECT_EQ(*DequeuedSecond, (std::vector<std::byte>{std::byte{0x42}}));
        const auto DequeuedNewest = Inbox.Dequeue();
        ASSERT_TRUE(DequeuedNewest.has_value());
        EXPECT_EQ(*DequeuedNewest, (std::vector<std::byte>{std::byte{0x43}}));
        EXPECT_EQ(Inbox.PendingCount(), 0U);
        EXPECT_EQ(Inbox.PendingBytes(), 0U);
        EXPECT_EQ(Inbox.DroppedCount(), 1U);
    }

    TEST(NativeDatagramInbox, ByteLimitAllowsExactBoundAndReturnsBudget)
    {
        DatagramInbox Inbox(DatagramInbox::Limits{.MaxDatagrams = 4, .MaxBytes = 5});
        const std::array<std::byte, 2> First{std::byte{0x51}, std::byte{0x52}};
        const std::array<std::byte, 3> Second{std::byte{0x61}, std::byte{0x62}, std::byte{0x63}};
        const std::array<std::byte, 2> Newest{std::byte{0x71}, std::byte{0x72}};
        ASSERT_TRUE(Inbox.Enqueue(std::span<const std::byte>(First)));
        ASSERT_TRUE(Inbox.Enqueue(std::span<const std::byte>(Second)));
        EXPECT_EQ(Inbox.PendingCount(), 2U);
        EXPECT_EQ(Inbox.PendingBytes(), 5U);
        EXPECT_FALSE(Inbox.Enqueue(std::span<const std::byte>(Newest)));
        EXPECT_EQ(Inbox.PendingCount(), 2U);
        EXPECT_EQ(Inbox.PendingBytes(), 5U);
        EXPECT_EQ(Inbox.DroppedCount(), 1U);
        const auto DequeuedFirst = Inbox.Dequeue();
        ASSERT_TRUE(DequeuedFirst.has_value());
        EXPECT_EQ(*DequeuedFirst, (std::vector<std::byte>{std::byte{0x51}, std::byte{0x52}}));
        ASSERT_TRUE(Inbox.Enqueue(std::span<const std::byte>(Newest)));
        const auto DequeuedSecond = Inbox.Dequeue();
        ASSERT_TRUE(DequeuedSecond.has_value());
        EXPECT_EQ(*DequeuedSecond,
            (std::vector<std::byte>{std::byte{0x61}, std::byte{0x62}, std::byte{0x63}}));
        const auto DequeuedNewest = Inbox.Dequeue();
        ASSERT_TRUE(DequeuedNewest.has_value());
        EXPECT_EQ(*DequeuedNewest, (std::vector<std::byte>{std::byte{0x71}, std::byte{0x72}}));
        EXPECT_EQ(Inbox.PendingCount(), 0U);
        EXPECT_EQ(Inbox.PendingBytes(), 0U);
        EXPECT_EQ(Inbox.DroppedCount(), 1U);
    }

    TEST(NativeDatagramInbox, EmptyDatagramConsumesCountButNoBytes)
    {
        DatagramInbox Inbox(DatagramInbox::Limits{.MaxDatagrams = 1, .MaxBytes = 2});
        const std::array<std::byte, 2> Payload{std::byte{0x81}, std::byte{0x82}};
        const std::span<const std::byte> Empty;

        ASSERT_TRUE(Inbox.Enqueue(Empty));
        EXPECT_EQ(Inbox.PendingCount(), 1U);
        EXPECT_EQ(Inbox.PendingBytes(), 0U);
        EXPECT_FALSE(Inbox.Enqueue(Empty));
        EXPECT_EQ(Inbox.DroppedCount(), 1U);

        const auto DequeuedEmpty = Inbox.Dequeue();
        ASSERT_TRUE(DequeuedEmpty.has_value());
        EXPECT_TRUE(DequeuedEmpty->empty());
        EXPECT_EQ(Inbox.PendingCount(), 0U);
        EXPECT_EQ(Inbox.PendingBytes(), 0U);
        ASSERT_TRUE(Inbox.Enqueue(std::span<const std::byte>(Payload)));
        EXPECT_EQ(Inbox.PendingCount(), 1U);
        EXPECT_EQ(Inbox.PendingBytes(), 2U);
    }

    TEST(NativeDatagramInbox, OversizedDatagramIsDroppedWithoutChangingQueue)
    {
        DatagramInbox Inbox(DatagramInbox::Limits{.MaxDatagrams = 2, .MaxBytes = 3});
        const std::array<std::byte, 1> First{std::byte{0x81}};
        const std::array<std::byte, 4> Oversized{std::byte{0x91}, std::byte{0x92}, std::byte{0x93},
            std::byte{0x94}};
        const std::array<std::byte, 3> ExactBound{std::byte{0xA1}, std::byte{0xA2}, std::byte{0xA3}};

        ASSERT_TRUE(Inbox.Enqueue(std::span<const std::byte>(First)));
        EXPECT_FALSE(Inbox.Enqueue(std::span<const std::byte>(Oversized)));
        EXPECT_EQ(Inbox.PendingCount(), 1U);
        EXPECT_EQ(Inbox.PendingBytes(), 1U);
        EXPECT_EQ(Inbox.DroppedCount(), 1U);

        const auto DequeuedFirst = Inbox.Dequeue();
        ASSERT_TRUE(DequeuedFirst.has_value());
        EXPECT_EQ(*DequeuedFirst, (std::vector<std::byte>{std::byte{0x81}}));
        ASSERT_TRUE(Inbox.Enqueue(std::span<const std::byte>(ExactBound)));
        EXPECT_EQ(Inbox.PendingCount(), 1U);
        EXPECT_EQ(Inbox.PendingBytes(), 3U);
        EXPECT_EQ(Inbox.DroppedCount(), 1U);
    }

    TEST(NativeDatagramInbox, DroppedDatagramsDoNotChangeHealthStatus)
    {
        NativeConnectionHealth Health{.SocketReady = true,
            .ReceiveLoopReady = true,
            .HandshakeReady = true,
            .ProtocolReady = true,
            .Closed = false,
            .BoundedFailure = false,
            .DroppedDatagrams = 1};

        EXPECT_TRUE(Health.Healthy());
        Health.ProtocolReady = false;
        EXPECT_FALSE(Health.Healthy());
    }

    TEST(NativeDatagramInbox, ProviderCloseDrainsQueuedPacketsBeforeStickyBrokenPipe)
    {
        Net::io_context Io;
        std::exception_ptr Exception;
        std::optional<ClosedProviderObservation> Observation;
        Net::co_spawn(Io, RunClosedProviderQueue(Io.get_executor()),
            [&Exception, &Observation](std::exception_ptr Error, ClosedProviderObservation Value)
            {
                Exception = std::move(Error);
                Observation = std::move(Value);
            });
        Io.run();

        ASSERT_FALSE(Exception);
        ASSERT_TRUE(Observation.has_value());
        EXPECT_TRUE(Observation->Enqueued);
        EXPECT_TRUE(Observation->ClosedAfterCommand);
        EXPECT_EQ(Observation->ReceiveCounts[0], 2U);
        EXPECT_EQ(Observation->ReceiveCounts[1], 3U);
        EXPECT_EQ(Observation->ReceiveCounts[2], 0U);
        EXPECT_EQ(Observation->ReceiveCounts[3], 0U);
        EXPECT_EQ(Observation->Received,
            (std::vector<std::byte>{std::byte{0x11}, std::byte{0x12}, std::byte{0x21}, std::byte{0x22},
                std::byte{0x23}}));
        EXPECT_EQ(Observation->TerminalErrors[0], Prism::make_error_code(Prism::Error::BrokenPipe));
        EXPECT_EQ(Observation->TerminalErrors[1], Prism::make_error_code(Prism::Error::BrokenPipe));
        EXPECT_EQ(Observation->PendingDatagrams, 0U);
        EXPECT_EQ(Observation->PendingBytes, 0U);
    }

    TEST(NativeDatagramInbox, ConnectionCloseDrainsQueuedPacketBeforeStickyBrokenPipe)
    {
        Net::io_context Io;
        std::exception_ptr Exception;
        std::optional<ConnectionCloseObservation> Observation;
        Net::co_spawn(Io, RunConnectionCloseWithPendingReceive(Io.get_executor()),
            [&Exception, &Observation](std::exception_ptr Error, ConnectionCloseObservation Value)
            {
                Exception = std::move(Error);
                Observation = std::move(Value);
            });
        Io.run();

        ASSERT_FALSE(Exception);
        ASSERT_TRUE(Observation.has_value());
        EXPECT_TRUE(Observation->Queued);
        EXPECT_TRUE(Observation->ProviderClosed);
        EXPECT_EQ(Observation->First.Bytes, 3U);
        EXPECT_FALSE(Observation->First.Error);
        EXPECT_EQ(Observation->First.Buffer[0], std::byte{0x31});
        EXPECT_EQ(Observation->First.Buffer[1], std::byte{0x32});
        EXPECT_EQ(Observation->First.Buffer[2], std::byte{0x33});
        EXPECT_EQ(Observation->TerminalErrors[0], Prism::make_error_code(Prism::Error::BrokenPipe));
        EXPECT_EQ(Observation->TerminalErrors[1], Prism::make_error_code(Prism::Error::BrokenPipe));
        EXPECT_TRUE(Observation->OwnerDrained);
        EXPECT_TRUE(Observation->OwnerRetired);
    }

    TEST(NativeDatagramInbox, UnconsumedCancelDoesNotRejectQueuedDatagram)
    {
        Net::io_context Io;
        std::exception_ptr Exception;
        std::optional<CancelBeforeReceiveObservation> Observation;
        Net::co_spawn(Io, RunReceiveAfterUnconsumedCancel(Io.get_executor()),
            [&Exception, &Observation](std::exception_ptr Error, CancelBeforeReceiveObservation Value)
            {
                Exception = std::move(Error);
                Observation = std::move(Value);
            });
        Io.run();

        ASSERT_FALSE(Exception);
        ASSERT_TRUE(Observation.has_value());
        EXPECT_TRUE(Observation->Enqueued);
        EXPECT_EQ(Observation->Receive.Bytes, 3U);
        EXPECT_FALSE(Observation->Receive.Error);
        EXPECT_EQ(Observation->Receive.Buffer[0], std::byte{0xA1});
        EXPECT_EQ(Observation->Receive.Buffer[1], std::byte{0xA2});
        EXPECT_EQ(Observation->Receive.Buffer[2], std::byte{0xA3});
        EXPECT_TRUE(Observation->OwnerDrained);
        EXPECT_TRUE(Observation->OwnerRetired);
    }

    TEST(NativeDatagramInbox, SendDrainWaitReturnsFalseOnTerminalCancellation)
    {
        Net::io_context Io;
        std::exception_ptr Exception;
        std::optional<SendDrainCancellationObservation> Observation;
        Net::co_spawn(Io, RunCanceledSendDrain(Io.get_executor()),
            [&Exception, &Observation](std::exception_ptr Error, SendDrainCancellationObservation Value)
            {
                Exception = std::move(Error);
                Observation = std::move(Value);
            });
        Io.run();

        ASSERT_FALSE(Exception);
        ASSERT_TRUE(Observation.has_value());
        EXPECT_TRUE(Observation->WaitCompleted);
        EXPECT_FALSE(Observation->WaitException);
        ASSERT_TRUE(Observation->WaitResult.has_value());
        EXPECT_FALSE(*Observation->WaitResult);
        EXPECT_TRUE(Observation->DrainReturned);
        EXPECT_TRUE(Observation->OwnerRetired);
    }

    TEST(NativeDatagramInbox, AdvancePumpTimerOnlyMovesPendingWaitEarlier)
    {
        Net::io_context Io;
        std::exception_ptr Exception;
        std::optional<PumpTimerAdvanceObservation> Observation;
        Net::co_spawn(Io, RunAdvancePumpTimer(Io.get_executor()),
            [&Exception, &Observation](std::exception_ptr Error, PumpTimerAdvanceObservation Value)
            {
                Exception = std::move(Error);
                Observation = std::move(Value);
            });
        Io.run();

        ASSERT_FALSE(Exception);
        ASSERT_TRUE(Observation.has_value());
        EXPECT_EQ(Observation->ExpiryAfterLater, Observation->OriginalDeadline);
        EXPECT_TRUE(Observation->WaitCompleted);
        EXPECT_FALSE(Observation->WaitException);
        EXPECT_EQ(Observation->WaitError, Net::error::operation_aborted);
        EXPECT_EQ(Observation->ExpiryAfterEarlier, Observation->EarlierDeadline);
        EXPECT_LT(Observation->ExpiryAfterEarlier, Observation->OriginalDeadline);
        EXPECT_EQ(Observation->ExpiryAfterFinalLater, Observation->ExpiryAfterEarlier);
        EXPECT_TRUE(Observation->OwnerDrained);
        EXPECT_TRUE(Observation->OwnerRetired);
    }

    TEST(NativeDatagramInbox, PendingReceiveTerminalCancellationReturnsCanceledBeforeRetirement)
    {
        for (const bool CancelProvider : {false, true})
        {
            Net::io_context Io;
            std::exception_ptr Exception;
            std::optional<TerminalCancellationObservation> Observation;
            Net::co_spawn(Io, RunTerminalCanceledReceive(Io.get_executor(), CancelProvider),
                [&Exception, &Observation](std::exception_ptr Error, TerminalCancellationObservation Value)
                {
                    Exception = std::move(Error);
                    Observation = std::move(Value);
                });
            Io.run();

            ASSERT_FALSE(Exception);
            ASSERT_TRUE(Observation.has_value());
            EXPECT_TRUE(Observation->Suspended);
            EXPECT_FALSE(Observation->ReaderException);
            EXPECT_EQ(Observation->Receive.Bytes, 0U);
            EXPECT_EQ(Observation->Receive.Error, Prism::make_error_code(Prism::Error::Canceled));
            EXPECT_TRUE(Observation->OwnerDrained);
            EXPECT_TRUE(Observation->OwnerRetired);
        }
    }

} // namespace
