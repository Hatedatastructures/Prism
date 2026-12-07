/**
 * @file WaitRxTest.cpp
 * @brief NativeDatagram 多个挂起接收的取消与关闭唤醒测试。
 */

#include <Prism/Infra/Error.hpp>
#include <Prism/Protocols/Transport/Quic/Engine/Connection.hpp>
#include <Prism/Protocols/Transport/Quic/Engine/State.hpp>
#include <Prism/Protocols/Transport/Quic/Quic.hpp>
#include <Prism/Protocols/Transport/Quic/Session/Providers.hpp>
#include <Prism/Protocols/Transport/Quic/Session/State.hpp>

#include <boost/asio.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <system_error>
#include <thread>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    namespace Quic = Prism::Quic;
    namespace Detail = Prism::Quic::Detail;
    using DatagramSignal = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 唤醒挂起数据报接收的操作。 */
    enum class WakeAction
    {
        /** @brief 取消接收。 */
        Cancel,
        /** @brief 关闭 provider。 */
        Close
    };

    /** @brief 保存一次接收返回的字节数、错误或异常。 */
    struct ReceiveObservation final
    {
        std::size_t Bytes{0U};
        std::error_code Error;
        std::exception_ptr Exception;
    };

    /** @brief 保存接收缓冲、启动与完成信号。 */
    struct Reader final
    {
        explicit Reader(const Net::any_io_executor Executor) : Started(Executor, 1), Completed(Executor, 1)
        {
        }

        DatagramSignal Started;
        DatagramSignal Completed;
        std::array<std::byte, 1> Buffer{};
        ReceiveObservation Result;
    };

    /** @brief 保存两个接收者的唤醒和连接清理结果。 */
    struct ScenarioObservation final
    {
        bool ActionApplied{false};
        bool FirstWokeBeforeCleanup{false};
        bool SecondWokeBeforeCleanup{false};
        ReceiveObservation First;
        ReceiveObservation Second;
        bool Cleaned{false};
        bool Retired{false};
        std::exception_ptr CleanupException;
    };

    auto ReceiveAndComplete(Quic::SharedDatagramProvider Provider, std::shared_ptr<Reader> ReaderValue)
        -> Net::awaitable<void>
    {
        (void)ReaderValue->Started.try_send(boost::system::error_code{});
        try
        {
            ReaderValue->Result.Bytes =
                co_await Provider->Receive(ReaderValue->Buffer, ReaderValue->Result.Error);
        }
        catch (...)
        {
            ReaderValue->Result.Exception = std::current_exception();
        }
        (void)ReaderValue->Completed.try_send(boost::system::error_code{});
    }

    /**
     * @brief 尝试取走已发送的完成信号。
     * @param Signal 接收完成信号的通道。
     * @return 取到信号时返回 true，否则返回 false。
     */
    [[nodiscard]] auto TryTakeCompletion(DatagramSignal& Signal)
        -> bool
    {
        return Signal.try_receive([](boost::system::error_code) {});
    }

    auto RunScenario(const Net::any_io_executor Executor, const WakeAction Action)
        -> Net::awaitable<ScenarioObservation>
    {
        Quic::ClientOptions Options{};
        Options.Executor = Executor;
        auto Connection = std::make_shared<Detail::QuicSession>(Options);
        auto State = std::make_shared<Detail::DatagramState>(Executor, Executor,
            Detail::DgramInbox::Limits{.MaxDatagrams = 2U, .MaxBytes = 8U});
        auto Provider = std::make_shared<Detail::NativeDatagram>(Connection, State, Executor);
        auto First = std::make_shared<Reader>(Executor);
        auto Second = std::make_shared<Reader>(Executor);
        Net::co_spawn(Executor, ReceiveAndComplete(Provider, First), Net::detached);
        Net::co_spawn(Executor, ReceiveAndComplete(Provider, Second), Net::detached);

        (void)co_await First->Started.async_receive(Net::use_awaitable);
        (void)co_await Second->Started.async_receive(Net::use_awaitable);
        co_await Net::post(Executor, Net::use_awaitable);

        if (Action == WakeAction::Cancel)
        {
            Provider->Cancel();
        }
        else
        {
            Provider->Close();
        }
        co_await Net::post(Executor, Net::use_awaitable);

        ScenarioObservation Observation;
        if (Action == WakeAction::Cancel)
        {
            Observation.ActionApplied = State->CancelGeneration.load(std::memory_order_acquire) != 0U;
        }
        else
        {
            Observation.ActionApplied = State->Closed;
        }
        Observation.FirstWokeBeforeCleanup = TryTakeCompletion(First->Completed);
        Observation.SecondWokeBeforeCleanup = TryTakeCompletion(Second->Completed);
        if (!Observation.FirstWokeBeforeCleanup || !Observation.SecondWokeBeforeCleanup)
        {
            // 失效路径由测试 owner 直接关闭 channel，确保两个 reader 仍能确定退出。
            State->Notify.cancel();
            State->Notify.close();
            if (!Observation.FirstWokeBeforeCleanup)
            {
                (void)co_await First->Completed.async_receive(Net::use_awaitable);
            }
            if (!Observation.SecondWokeBeforeCleanup)
            {
                (void)co_await Second->Completed.async_receive(Net::use_awaitable);
            }
        }
        Observation.First = First->Result;
        Observation.Second = Second->Result;

        Connection->Close();
        try
        {
            Observation.Cleaned = (co_await Connection->Drain()).has_value();
        }
        catch (...)
        {
            Observation.CleanupException = std::current_exception();
        }
        Observation.Retired = Connection->IsRetired();
        co_return Observation;
    }

    auto VerifyProviderWake(const WakeAction Action, const std::error_code ExpectedError)
        -> void
    {
        Net::io_context Io;
        std::exception_ptr Exception;
        std::optional<ScenarioObservation> Observation;
        Net::co_spawn(Io, RunScenario(Io.get_executor(), Action),
            [&Exception, &Observation](std::exception_ptr Error, ScenarioObservation Value)
            {
                Exception = std::move(Error);
                Observation = std::move(Value);
            });
        Io.run();

        ASSERT_FALSE(Exception);
        ASSERT_TRUE(Observation.has_value());
        EXPECT_TRUE(Observation->ActionApplied);
        EXPECT_TRUE(Observation->FirstWokeBeforeCleanup);
        EXPECT_TRUE(Observation->SecondWokeBeforeCleanup);
        EXPECT_FALSE(Observation->First.Exception);
        EXPECT_FALSE(Observation->Second.Exception);
        EXPECT_EQ(Observation->First.Bytes, 0U);
        EXPECT_EQ(Observation->Second.Bytes, 0U);
        EXPECT_EQ(Observation->First.Error, ExpectedError);
        EXPECT_EQ(Observation->Second.Error, ExpectedError);
        EXPECT_FALSE(Observation->CleanupException);
        EXPECT_TRUE(Observation->Cleaned);
        EXPECT_TRUE(Observation->Retired);
    }

    using ConcurrentSignal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

    /** @brief 持有原生连接及独立协议执行线程的测试环境。 */
    struct CrossHarness final
    {
        CrossHarness()
            : ProtocolWork(Net::make_work_guard(Protocol)), ProtocolThread([this] { Protocol.run(); })
        {
            Quic::ClientOptions Options{};
            Options.Executor = Native.get_executor();
            Connection = std::make_shared<Detail::QuicSession>(Options);
            State = std::make_shared<Detail::DatagramState>(Native.get_executor(), Protocol.get_executor(),
                Detail::DgramInbox::Limits{.MaxDatagrams = 8U, .MaxBytes = 64U});
            Provider = std::make_shared<Detail::NativeDatagram>(Connection, State, Protocol.get_executor());
        }

        ~CrossHarness()
        {
            ProtocolWork.reset();
            Protocol.stop();
            if (ProtocolThread.joinable())
                ProtocolThread.join();
        }

        Net::io_context Native;
        Net::io_context Protocol;
        decltype(Net::make_work_guard(Protocol)) ProtocolWork;
        std::jthread ProtocolThread;
        std::shared_ptr<Detail::QuicSession> Connection;
        std::shared_ptr<Detail::DatagramState> State;
        std::shared_ptr<Detail::NativeDatagram> Provider;
    };

    /** @brief 保存跨执行器接收的缓冲、字节数和错误。 */
    struct CrossReceiveResult final
    {
        std::array<std::byte, 8> Buffer{};
        std::size_t Bytes{0U};
        std::error_code Error;
        std::exception_ptr Exception;
    };

    /** @brief 保存跨执行器接收的启动、完成信号和结果。 */
    struct CrossReader final
    {
        ConcurrentSignal Started;
        ConcurrentSignal Completed;
        CrossReceiveResult Result;

        explicit CrossReader(const Net::any_io_executor Executor)
            : Started(Executor, 1), Completed(Executor, 1)
        {
        }
    };

    auto RunCrossReceive(Quic::SharedDatagramProvider Provider, std::shared_ptr<CrossReader> Reader)
        -> Net::awaitable<void>
    {
        (void)Reader->Started.try_send(boost::system::error_code{});
        try
        {
            Reader->Result.Bytes = co_await Provider->Receive(Reader->Result.Buffer, Reader->Result.Error);
        }
        catch (...)
        {
            Reader->Result.Exception = std::current_exception();
        }
        (void)Reader->Completed.try_send(boost::system::error_code{});
    }

    auto WaitForCrossWaiters(std::shared_ptr<Detail::DatagramState> State, const std::size_t Expected,
        const Net::any_io_executor Executor)
        -> Net::awaitable<void>
    {
        while (State->CrossWaiters.load(std::memory_order_seq_cst) != Expected)
        {
            co_await Net::post(Executor, Net::use_awaitable);
        }
    }

    auto QueueCrossDatagram(const std::shared_ptr<Detail::DatagramState>& State,
        const std::span<const std::byte> Data)
        -> bool
    {
        Detail::DatagramWireBuffer Payload(Data.begin(), Data.end());
        return State->TryQueueCrossDatagram(std::move(Payload));
    }

    /** @brief 保存跨执行器接收和连接清理的观察结果。 */
    struct CrossScenarioObservation final
    {
        std::size_t WaitersAfter{0U};
        bool Drained{false};
        bool Retired{false};
        std::exception_ptr CleanupException;
        CrossReceiveResult First;
        CrossReceiveResult Second;

        CrossScenarioObservation() = default;
    };

    auto CloseCrossHarness(CrossHarness& Harness, CrossScenarioObservation& Observation)
        -> Net::awaitable<void>
    {
        Harness.Provider->Close();
        Harness.Connection->Close();
        try
        {
            Observation.Drained = (co_await Harness.Connection->Drain()).has_value();
        }
        catch (...)
        {
            Observation.CleanupException = std::current_exception();
        }
        Observation.Retired = Harness.Connection->IsRetired();
    }

    auto RunCrossCancel(CrossHarness& Harness)
        -> Net::awaitable<CrossScenarioObservation>
    {
        CrossScenarioObservation Observation;
        auto First = std::make_shared<CrossReader>(Harness.Native.get_executor());
        Net::co_spawn(Harness.Protocol, RunCrossReceive(Harness.Provider, First), Net::detached);
        (void)co_await First->Started.async_receive(Net::use_awaitable);
        co_await WaitForCrossWaiters(Harness.State, 1U, Harness.Native.get_executor());

        Harness.Provider->Cancel();
        (void)co_await First->Completed.async_receive(Net::use_awaitable);
        Observation.First = std::move(First->Result);
        Observation.WaitersAfter = Harness.State->CrossWaiters.load(std::memory_order_seq_cst);
        co_await CloseCrossHarness(Harness, Observation);
        co_return Observation;
    }

    auto RunCrossClose(CrossHarness& Harness)
        -> Net::awaitable<CrossScenarioObservation>
    {
        CrossScenarioObservation Observation;
        auto First = std::make_shared<CrossReader>(Harness.Native.get_executor());
        Net::co_spawn(Harness.Protocol, RunCrossReceive(Harness.Provider, First), Net::detached);
        (void)co_await First->Started.async_receive(Net::use_awaitable);
        // 该计数先于 async_receive 发布，作为 Close 进入 check/wait handoff 的确定性门。
        co_await WaitForCrossWaiters(Harness.State, 1U, Harness.Native.get_executor());

        Harness.Provider->Close();
        (void)co_await First->Completed.async_receive(Net::use_awaitable);
        Observation.First = std::move(First->Result);
        Observation.WaitersAfter = Harness.State->CrossWaiters.load(std::memory_order_seq_cst);
        co_await CloseCrossHarness(Harness, Observation);
        co_return Observation;
    }

    auto RunCrossSequential(CrossHarness& Harness)
        -> Net::awaitable<CrossScenarioObservation>
    {
        CrossScenarioObservation Observation;
        auto First = std::make_shared<CrossReader>(Harness.Native.get_executor());
        auto Second = std::make_shared<CrossReader>(Harness.Native.get_executor());
        Net::co_spawn(Harness.Protocol, RunCrossReceive(Harness.Provider, First), Net::detached);
        Net::co_spawn(Harness.Protocol, RunCrossReceive(Harness.Provider, Second), Net::detached);
        (void)co_await First->Started.async_receive(Net::use_awaitable);
        (void)co_await Second->Started.async_receive(Net::use_awaitable);
        co_await WaitForCrossWaiters(Harness.State, 2U, Harness.Native.get_executor());

        const std::array FirstPayload{std::byte{0x11}, std::byte{0x12}};
        const std::array SecondPayload{std::byte{0x21}, std::byte{0x22}};
        EXPECT_TRUE(QueueCrossDatagram(Harness.State, FirstPayload));
        co_await WaitForCrossWaiters(Harness.State, 1U, Harness.Native.get_executor());
        EXPECT_TRUE(QueueCrossDatagram(Harness.State, SecondPayload));
        (void)co_await First->Completed.async_receive(Net::use_awaitable);
        (void)co_await Second->Completed.async_receive(Net::use_awaitable);
        Observation.First = std::move(First->Result);
        Observation.Second = std::move(Second->Result);
        Observation.WaitersAfter = Harness.State->CrossWaiters.load(std::memory_order_seq_cst);
        co_await CloseCrossHarness(Harness, Observation);
        co_return Observation;
    }

    auto RunCrossEmpty(CrossHarness& Harness)
        -> Net::awaitable<CrossScenarioObservation>
    {
        CrossScenarioObservation Observation;
        auto First = std::make_shared<CrossReader>(Harness.Native.get_executor());
        EXPECT_TRUE(QueueCrossDatagram(Harness.State, std::span<const std::byte>{}));
        Net::co_spawn(Harness.Protocol, RunCrossReceive(Harness.Provider, First), Net::detached);
        (void)co_await First->Started.async_receive(Net::use_awaitable);
        (void)co_await First->Completed.async_receive(Net::use_awaitable);
        Observation.First = std::move(First->Result);
        Observation.WaitersAfter = Harness.State->CrossWaiters.load(std::memory_order_seq_cst);
        co_await CloseCrossHarness(Harness, Observation);
        co_return Observation;
    }

    auto RunCrossQueuedClose(CrossHarness& Harness)
        -> Net::awaitable<CrossScenarioObservation>
    {
        CrossScenarioObservation Observation;
        const std::array FirstPayload{std::byte{0x31}, std::byte{0x32}};
        const std::array SecondPayload{std::byte{0x41}, std::byte{0x42}};
        EXPECT_TRUE(QueueCrossDatagram(Harness.State, FirstPayload));
        EXPECT_TRUE(QueueCrossDatagram(Harness.State, SecondPayload));
        Harness.Provider->Close();

        auto First = std::make_shared<CrossReader>(Harness.Native.get_executor());
        Net::co_spawn(Harness.Protocol, RunCrossReceive(Harness.Provider, First), Net::detached);
        (void)co_await First->Started.async_receive(Net::use_awaitable);
        (void)co_await First->Completed.async_receive(Net::use_awaitable);
        Observation.First = std::move(First->Result);

        auto Second = std::make_shared<CrossReader>(Harness.Native.get_executor());
        Net::co_spawn(Harness.Protocol, RunCrossReceive(Harness.Provider, Second), Net::detached);
        (void)co_await Second->Started.async_receive(Net::use_awaitable);
        (void)co_await Second->Completed.async_receive(Net::use_awaitable);
        Observation.Second = std::move(Second->Result);
        Observation.WaitersAfter = Harness.State->CrossWaiters.load(std::memory_order_seq_cst);
        co_await CloseCrossHarness(Harness, Observation);
        co_return Observation;
    }

    auto VerifyCrossCleanup(const CrossScenarioObservation& Observation)
        -> void
    {
        EXPECT_EQ(Observation.WaitersAfter, 0U);
        EXPECT_FALSE(Observation.CleanupException);
        EXPECT_TRUE(Observation.Drained);
        EXPECT_TRUE(Observation.Retired);
    }

    [[nodiscard]] auto MatchesCrossPayload(const CrossReceiveResult& Result,
        const std::span<const std::byte> Expected)
        -> bool
    {
        return !Result.Exception && !Result.Error && Result.Bytes == Expected.size() &&
            std::equal(Expected.begin(), Expected.end(), Result.Buffer.begin());
    }

    TEST(NativeDatagramConcurrentReceive, CancelWakesAllPendingReceives)
    {
        VerifyProviderWake(WakeAction::Cancel, Prism::make_error_code(Prism::Error::Canceled));
    }

    TEST(NativeDatagramConcurrentReceive, CloseWakesAllPendingReceives)
    {
        VerifyProviderWake(WakeAction::Close, Prism::make_error_code(Prism::Error::BrokenPipe));
    }

    TEST(NativeDatagramCrossReceive, CancelWhileSuspendedReturnsCanceled)
    {
        CrossHarness Harness;
        std::exception_ptr Exception;
        std::optional<CrossScenarioObservation> Observation;
        Net::co_spawn(Harness.Native, RunCrossCancel(Harness),
            [&Exception, &Observation](std::exception_ptr Error, CrossScenarioObservation Value)
            {
                Exception = std::move(Error);
                Observation.emplace(std::move(Value));
            });
        Harness.Native.run();

        ASSERT_FALSE(Exception);
        ASSERT_TRUE(Observation.has_value());
        EXPECT_FALSE(Observation->First.Exception);
        EXPECT_EQ(Observation->First.Bytes, 0U);
        EXPECT_EQ(Observation->First.Error, Prism::make_error_code(Prism::Error::Canceled));
        VerifyCrossCleanup(*Observation);
    }

    TEST(NativeDatagramCrossReceive, CloseDuringWaiterHandoffReturnsBrokenPipe)
    {
        CrossHarness Harness;
        std::exception_ptr Exception;
        std::optional<CrossScenarioObservation> Observation;
        Net::co_spawn(Harness.Native, RunCrossClose(Harness),
            [&Exception, &Observation](std::exception_ptr Error, CrossScenarioObservation Value)
            {
                Exception = std::move(Error);
                Observation.emplace(std::move(Value));
            });
        Harness.Native.run();

        ASSERT_FALSE(Exception);
        ASSERT_TRUE(Observation.has_value());
        EXPECT_FALSE(Observation->First.Exception);
        EXPECT_EQ(Observation->First.Bytes, 0U);
        EXPECT_EQ(Observation->First.Error, Prism::make_error_code(Prism::Error::BrokenPipe));
        VerifyCrossCleanup(*Observation);
    }

    TEST(NativeDatagramCrossReceive, ConcurrentReceiversConsumeSequentialDatagrams)
    {
        CrossHarness Harness;
        std::exception_ptr Exception;
        std::optional<CrossScenarioObservation> Observation;
        Net::co_spawn(Harness.Native, RunCrossSequential(Harness),
            [&Exception, &Observation](std::exception_ptr Error, CrossScenarioObservation Value)
            {
                Exception = std::move(Error);
                Observation.emplace(std::move(Value));
            });
        Harness.Native.run();

        ASSERT_FALSE(Exception);
        ASSERT_TRUE(Observation.has_value());
        const std::array First{std::byte{0x11}, std::byte{0x12}};
        const std::array Second{std::byte{0x21}, std::byte{0x22}};
        const auto Forward = MatchesCrossPayload(Observation->First, First) &&
            MatchesCrossPayload(Observation->Second, Second);
        const auto Reverse = MatchesCrossPayload(Observation->First, Second) &&
            MatchesCrossPayload(Observation->Second, First);
        EXPECT_TRUE(Forward || Reverse);
        VerifyCrossCleanup(*Observation);
    }

    TEST(NativeDatagramCrossReceive, EmptyDatagramReturnsZeroWithClearError)
    {
        CrossHarness Harness;
        std::exception_ptr Exception;
        std::optional<CrossScenarioObservation> Observation;
        Net::co_spawn(Harness.Native, RunCrossEmpty(Harness),
            [&Exception, &Observation](std::exception_ptr Error, CrossScenarioObservation Value)
            {
                Exception = std::move(Error);
                Observation.emplace(std::move(Value));
            });
        Harness.Native.run();

        ASSERT_FALSE(Exception);
        ASSERT_TRUE(Observation.has_value());
        EXPECT_FALSE(Observation->First.Exception);
        EXPECT_EQ(Observation->First.Bytes, 0U);
        EXPECT_FALSE(Observation->First.Error);
        VerifyCrossCleanup(*Observation);
    }

    TEST(NativeDatagramCrossReceive, QueuedDatagramsDrainBeforeCloseError)
    {
        CrossHarness Harness;
        std::exception_ptr Exception;
        std::optional<CrossScenarioObservation> Observation;
        Net::co_spawn(Harness.Native, RunCrossQueuedClose(Harness),
            [&Exception, &Observation](std::exception_ptr Error, CrossScenarioObservation Value)
            {
                Exception = std::move(Error);
                Observation.emplace(std::move(Value));
            });
        Harness.Native.run();

        ASSERT_FALSE(Exception);
        ASSERT_TRUE(Observation.has_value());
        const std::array First{std::byte{0x31}, std::byte{0x32}};
        const std::array Second{std::byte{0x41}, std::byte{0x42}};
        EXPECT_TRUE(MatchesCrossPayload(Observation->First, First));
        EXPECT_TRUE(MatchesCrossPayload(Observation->Second, Second));
        VerifyCrossCleanup(*Observation);
    }
} // namespace
