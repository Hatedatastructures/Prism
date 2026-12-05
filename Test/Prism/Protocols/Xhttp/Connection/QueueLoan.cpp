/**
 * @file QueueLoan.cpp
 * @brief XHTTP Stream-one first-writer 借用与并发排队所有权测试。
 */

#include <Prism/Protocols/Xhttp/Detail/Stream/WriteQueue.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;
    using Byte = std::byte;
    using Queue = Prism::Xhttp::Detail::Detail::WriteQueue;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;
    using WriteOutcome = Prism::IoResult;

    constexpr std::int32_t TestStreamId = 3;

    /** @brief 记录写入缓冲的借用地址和载荷副本。 */
    struct CapturedWrite final
    {
        const Byte* Address{nullptr};
        std::vector<Byte> Payload;
    };

    /** @brief 保存写入完成时的异常及结果。 */
    struct WriteCompletion final
    {
        std::exception_ptr Exception;
        WriteOutcome Result;
    };

    template <typename Awaitable>
    auto RunScenario(Net::io_context& Io, Awaitable Scenario)
        -> void
    {
        Io.restart();
        std::exception_ptr Exception;
        Net::co_spawn(Io, std::move(Scenario),
                      [&Io, &Exception](std::exception_ptr Failure)
                      {
                          Exception = std::move(Failure);
                          Io.stop();
                      });
        Io.run();
        if (Exception)
        {
            std::rethrow_exception(Exception);
        }
    }

    [[nodiscard]] auto MakePayload(const std::size_t Size, const std::uint8_t Seed)
        -> std::vector<Byte>
    {
        std::vector<Byte> Payload(Size);
        for (std::size_t Index = 0; Index < Payload.size(); ++Index)
        {
            Payload[Index] = static_cast<Byte>((Index + Seed) & 0xFFU);
        }
        return Payload;
    }

    auto NotifySignal(const std::shared_ptr<Signal>& Channel)
        -> void
    {
        (void)Channel->try_send(boost::system::error_code{});
    }

    [[nodiscard]] auto ReceiveSignal(const std::shared_ptr<Signal>& Channel)
        -> Net::awaitable<boost::system::error_code>
    {
        boost::system::error_code Error;
        (void)co_await Channel->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        co_return Error;
    }

    [[nodiscard]] auto MakeCompletionHandler(const std::shared_ptr<WriteCompletion>& Completion,
                                             const std::shared_ptr<Signal>& Done)
        -> std::function<void(std::exception_ptr, WriteOutcome)>
    {
        return [Completion, Done](std::exception_ptr Exception, WriteOutcome Result)
        {
            Completion->Exception = std::move(Exception);
            Completion->Result = std::move(Result);
            NotifySignal(Done);
        };
    }

    [[nodiscard]] auto CaptureWrite(const std::shared_ptr<CapturedWrite>& Captured)
        -> Queue::WriteCallback
    {
        return [Captured](std::int32_t, std::span<const Byte> Data) -> Net::awaitable<Prism::IoResult>
        {
            Captured->Address = Data.data();
            Captured->Payload.assign(Data.begin(), Data.end());
            co_return Prism::IoResult{Data.size(), {}};
        };
    }

    auto WriteSequentialAndDrain(const std::shared_ptr<Queue>& QueueWriter,
                                 const std::span<const Byte> Payload, Prism::Fault::Failure& DrainFailure)
        -> Net::awaitable<void>
    {
        const auto Written = co_await QueueWriter->Write(Payload);
        EXPECT_TRUE(Written.Failure.Succeeded());
        EXPECT_EQ(Written.Bytes, Payload.size());
        QueueWriter->Close();
        const auto Drained = co_await QueueWriter->Drain();
        if (!Drained)
        {
            DrainFailure = Drained.error();
        }
    }

    TEST(StreamWriteQueueBorrow, SequentialWriteUsesCallerStorage)
    {
        Net::io_context Io;
        auto Captured = std::make_shared<CapturedWrite>();
        auto QueueWriter =
            std::make_shared<Queue>(Io.get_executor(), CaptureWrite(Captured), Queue::FinishCallback{});
        QueueWriter->BindStream(TestStreamId, {});
        auto Payload = MakePayload(64U * 1024U, 17U);
        Prism::Fault::Failure DrainFailure;

        RunScenario(Io, [&]() -> Net::awaitable<void>
                    { co_await WriteSequentialAndDrain(QueueWriter, Payload, DrainFailure); }());

        EXPECT_EQ(Captured->Address, Payload.data());
        EXPECT_EQ(Captured->Payload, Payload);
        EXPECT_TRUE(DrainFailure.Succeeded());
        EXPECT_TRUE(QueueWriter->IsRetired());
    }

    /** @brief 保存并发写入场景的开始和释放信号。 */
    struct ConcurrentScenario final
    {
        std::shared_ptr<Signal> FirstStarted;
        std::shared_ptr<Signal> SecondEntered;
        std::shared_ptr<Signal> ReleaseFirst;
        std::shared_ptr<Signal> FirstDone;
        std::shared_ptr<Signal> SecondDone;
        std::shared_ptr<WriteCompletion> FirstCompletion;
        std::shared_ptr<WriteCompletion> SecondCompletion;
        std::vector<Byte> FirstPayload;
        std::vector<Byte> SecondPayload;
        std::vector<CapturedWrite> Writes;
        bool FirstAccepted{false};
        bool SecondAccepted{false};
    };

    auto CaptureOrderedWrite(const std::shared_ptr<ConcurrentScenario>& State,
                             const std::span<const Byte> Data)
        -> Net::awaitable<Prism::IoResult>
    {
        const auto Index = State->Writes.size();
        State->Writes.push_back({Data.data(), std::vector<Byte>(Data.begin(), Data.end())});
        if (Index == 0U)
        {
            NotifySignal(State->FirstStarted);
            (void)co_await ReceiveSignal(State->ReleaseFirst);
        }
        co_return Prism::IoResult{Data.size(), {}};
    }

    [[nodiscard]] auto MakeOrderedWriter(const std::shared_ptr<ConcurrentScenario>& State)
        -> Queue::WriteCallback
    {
        return [State](std::int32_t, std::span<const Byte> Data) -> Net::awaitable<Prism::IoResult>
        { co_return co_await CaptureOrderedWrite(State, Data); };
    }

    auto WriteConcurrentSecond(const std::shared_ptr<Queue>& QueueWriter,
                               const std::shared_ptr<ConcurrentScenario>& State)
        -> Net::awaitable<WriteOutcome>
    {
        NotifySignal(State->SecondEntered);
        co_return co_await QueueWriter->Write(State->SecondPayload);
    }

    auto RunConcurrentScenario(const std::shared_ptr<Queue>& QueueWriter,
                               const std::shared_ptr<ConcurrentScenario>& State)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        Net::co_spawn(Executor, QueueWriter->Write(State->FirstPayload),
                      MakeCompletionHandler(State->FirstCompletion, State->FirstDone));
        (void)co_await ReceiveSignal(State->FirstStarted);
        Net::co_spawn(Executor, WriteConcurrentSecond(QueueWriter, State),
                      MakeCompletionHandler(State->SecondCompletion, State->SecondDone));
        (void)co_await ReceiveSignal(State->SecondEntered);
        NotifySignal(State->ReleaseFirst);
        (void)co_await ReceiveSignal(State->FirstDone);
        (void)co_await ReceiveSignal(State->SecondDone);
        State->FirstAccepted = !State->FirstCompletion->Exception &&
            State->FirstCompletion->Result.Failure.Succeeded() &&
            State->FirstCompletion->Result.Bytes == State->FirstPayload.size();
        State->SecondAccepted = !State->SecondCompletion->Exception &&
            State->SecondCompletion->Result.Failure.Succeeded() &&
            State->SecondCompletion->Result.Bytes == State->SecondPayload.size();
        QueueWriter->Close();
        const auto Drained = co_await QueueWriter->Drain();
        EXPECT_TRUE(Drained.has_value());
    }

    TEST(StreamWriteQueueBorrow, ConcurrentWriteIsCopiedAndOrdered)
    {
        Net::io_context Io;
        const auto Executor = Io.get_executor();
        auto State = std::make_shared<ConcurrentScenario>();
        State->FirstStarted = std::make_shared<Signal>(Executor, 1);
        State->SecondEntered = std::make_shared<Signal>(Executor, 1);
        State->ReleaseFirst = std::make_shared<Signal>(Executor, 1);
        State->FirstDone = std::make_shared<Signal>(Executor, 1);
        State->SecondDone = std::make_shared<Signal>(Executor, 1);
        State->FirstCompletion = std::make_shared<WriteCompletion>();
        State->SecondCompletion = std::make_shared<WriteCompletion>();
        State->FirstPayload = MakePayload(64U * 1024U, 31U);
        State->SecondPayload = MakePayload(64U * 1024U, 73U);
        auto QueueWriter =
            std::make_shared<Queue>(Executor, MakeOrderedWriter(State), Queue::FinishCallback{});
        QueueWriter->BindStream(TestStreamId, {});

        RunScenario(Io,
                    [&]() -> Net::awaitable<void> { co_await RunConcurrentScenario(QueueWriter, State); }());

        ASSERT_TRUE(State->FirstAccepted);
        ASSERT_TRUE(State->SecondAccepted);
        ASSERT_EQ(State->Writes.size(), 2U);
        EXPECT_EQ(State->Writes[0].Address, State->FirstPayload.data());
        EXPECT_EQ(State->Writes[0].Payload, State->FirstPayload);
        EXPECT_NE(State->Writes[1].Address, State->SecondPayload.data());
        EXPECT_EQ(State->Writes[1].Payload, State->SecondPayload);
    }

    /** @brief 持有未完成写入的载荷、期望值和信号。 */
    struct PendingScenario final
    {
        std::vector<Byte> Payload;
        std::vector<Byte> Expected;
        std::shared_ptr<Signal> Seen;
        std::shared_ptr<CapturedWrite> Captured;
    };

    auto CapturePendingWrite(const std::shared_ptr<PendingScenario>& State, const std::span<const Byte> Data)
        -> Net::awaitable<Prism::IoResult>
    {
        State->Captured->Address = Data.data();
        State->Captured->Payload.assign(Data.begin(), Data.end());
        NotifySignal(State->Seen);
        co_return Prism::IoResult{Data.size(), {}};
    }

    [[nodiscard]] auto MakePendingWriter(const std::shared_ptr<PendingScenario>& State)
        -> Queue::WriteCallback
    {
        return [State](std::int32_t, std::span<const Byte> Data) -> Net::awaitable<Prism::IoResult>
        { co_return co_await CapturePendingWrite(State, Data); };
    }

    auto RunPendingScenario(const std::shared_ptr<Queue>& QueueWriter,
                            const std::shared_ptr<PendingScenario>& State)
        -> Net::awaitable<void>
    {
        const auto Staged = co_await QueueWriter->Write(State->Payload);
        EXPECT_TRUE(Staged.Failure.Succeeded());
        EXPECT_EQ(Staged.Bytes, State->Payload.size());
        std::fill(State->Payload.begin(), State->Payload.end(), Byte{0});
        QueueWriter->BindStream(TestStreamId, {});
        (void)co_await ReceiveSignal(State->Seen);
        QueueWriter->Close();
        const auto Drained = co_await QueueWriter->Drain();
        EXPECT_TRUE(Drained.has_value());
    }

    TEST(StreamWriteQueueBorrow, PendingWriteKeepsOwnedCopyUntilBind)
    {
        Net::io_context Io;
        const auto Executor = Io.get_executor();
        auto State = std::make_shared<PendingScenario>();
        State->Seen = std::make_shared<Signal>(Executor, 1);
        State->Captured = std::make_shared<CapturedWrite>();
        State->Payload = MakePayload(4096U, 5U);
        State->Expected = State->Payload;
        auto QueueWriter =
            std::make_shared<Queue>(Executor, MakePendingWriter(State), Queue::FinishCallback{});

        RunScenario(Io, [&]() -> Net::awaitable<void> { co_await RunPendingScenario(QueueWriter, State); }());

        EXPECT_NE(State->Captured->Address, State->Payload.data());
        EXPECT_EQ(State->Captured->Payload, State->Expected);
    }

    /** @brief 保存并发写入失败场景的信号和状态。 */
    struct FailureScenario final
    {
        std::shared_ptr<Signal> FirstStarted;
        std::shared_ptr<Signal> SecondEntered;
        std::shared_ptr<Signal> ReleaseFirst;
        std::shared_ptr<Signal> FirstDone;
        std::shared_ptr<Signal> SecondDone;
        std::shared_ptr<WriteCompletion> FirstCompletion;
        std::shared_ptr<WriteCompletion> SecondCompletion;
        std::vector<Byte> FirstPayload;
        std::vector<Byte> SecondPayload;
        std::size_t Calls{0};
        Prism::Fault::Failure FirstFailure;
        Prism::Fault::Failure SecondFailure;
        const Prism::Fault::Failure Expected{Prism::Fault::Code::IoError};
    };

    auto WriteFailureFirst(const std::shared_ptr<FailureScenario>& State, const std::span<const Byte> Data)
        -> Net::awaitable<Prism::IoResult>
    {
        if (State->Calls++ != 0U)
        {
            co_return Prism::IoResult{Data.size(), {}};
        }
        NotifySignal(State->FirstStarted);
        (void)co_await ReceiveSignal(State->ReleaseFirst);
        co_return Prism::IoResult{0, State->Expected};
    }

    auto WriteFailureSecond(const std::shared_ptr<FailureScenario>& State,
                            const std::shared_ptr<Queue>& QueueWriter)
        -> Net::awaitable<WriteOutcome>
    {
        NotifySignal(State->SecondEntered);
        co_return co_await QueueWriter->Write(State->SecondPayload);
    }

    [[nodiscard]] auto MakeFailureWriter(const std::shared_ptr<FailureScenario>& State)
        -> Queue::WriteCallback
    {
        return [State](std::int32_t, std::span<const Byte> Data) -> Net::awaitable<Prism::IoResult>
        { co_return co_await WriteFailureFirst(State, Data); };
    }

    auto RunFailureScenario(const std::shared_ptr<Queue>& QueueWriter,
                            const std::shared_ptr<FailureScenario>& State)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        Net::co_spawn(Executor, QueueWriter->Write(State->FirstPayload),
                      MakeCompletionHandler(State->FirstCompletion, State->FirstDone));
        (void)co_await ReceiveSignal(State->FirstStarted);
        Net::co_spawn(Executor, WriteFailureSecond(State, QueueWriter),
                      MakeCompletionHandler(State->SecondCompletion, State->SecondDone));
        (void)co_await ReceiveSignal(State->SecondEntered);
        NotifySignal(State->ReleaseFirst);
        (void)co_await ReceiveSignal(State->FirstDone);
        (void)co_await ReceiveSignal(State->SecondDone);
        if (!State->FirstCompletion->Exception && State->FirstCompletion->Result.Failure.Failed())
            State->FirstFailure = State->FirstCompletion->Result.Failure;
        if (!State->SecondCompletion->Exception && State->SecondCompletion->Result.Failure.Failed())
            State->SecondFailure = State->SecondCompletion->Result.Failure;
        QueueWriter->Close();
        (void)co_await QueueWriter->Drain();
    }

    TEST(StreamWriteQueueBorrow, DirectFailureFailsQueuedWrite)
    {
        Net::io_context Io;
        const auto Executor = Io.get_executor();
        auto State = std::make_shared<FailureScenario>();
        State->FirstStarted = std::make_shared<Signal>(Executor, 1);
        State->SecondEntered = std::make_shared<Signal>(Executor, 1);
        State->ReleaseFirst = std::make_shared<Signal>(Executor, 1);
        State->FirstDone = std::make_shared<Signal>(Executor, 1);
        State->SecondDone = std::make_shared<Signal>(Executor, 1);
        State->FirstCompletion = std::make_shared<WriteCompletion>();
        State->SecondCompletion = std::make_shared<WriteCompletion>();
        State->FirstPayload = MakePayload(1024U, 11U);
        State->SecondPayload = MakePayload(1024U, 29U);
        auto QueueWriter =
            std::make_shared<Queue>(Executor, MakeFailureWriter(State), Queue::FinishCallback{});
        QueueWriter->BindStream(TestStreamId, {});

        RunScenario(Io, [&]() -> Net::awaitable<void> { co_await RunFailureScenario(QueueWriter, State); }());

        EXPECT_EQ(State->FirstFailure.Code, State->Expected.Code);
        EXPECT_EQ(State->SecondFailure.Code, State->Expected.Code);
        EXPECT_TRUE(QueueWriter->IsRetired());
    }

    /** @brief 保存写入取消场景使用的信号与观察状态。 */
    struct CancellationScenario final
    {
        std::shared_ptr<Signal> FirstStarted;
        std::shared_ptr<Signal> CallbackExited;
        std::shared_ptr<Signal> Done;
        std::shared_ptr<WriteCompletion> Completion;
        std::shared_ptr<Net::cancellation_signal> Cancellation;
        std::shared_ptr<Net::steady_timer> CallbackTimer;
        std::vector<Byte> Payload;
        const Byte* BorrowedAddress{nullptr};
        bool RetiredBeforeCancellation{true};
        bool ManualRelease{false};
    };

    auto WriteUntilCancelled(const std::shared_ptr<CancellationScenario>& State,
                             const std::span<const Byte> Data)
        -> Net::awaitable<Prism::IoResult>
    {
        State->BorrowedAddress = Data.data();
        NotifySignal(State->FirstStarted);
        try
        {
            State->CallbackTimer->expires_after(std::chrono::seconds{30});
            (void)co_await State->CallbackTimer->async_wait(Net::use_awaitable);
        }
        catch (...)
        {
            NotifySignal(State->CallbackExited);
            if (State->ManualRelease)
                co_return Prism::IoResult{Data.size(), {}};
            throw;
        }
        NotifySignal(State->CallbackExited);
        co_return Prism::IoResult{Data.size(), {}};
    }

    [[nodiscard]] auto MakeCancellationWriter(const std::shared_ptr<CancellationScenario>& State)
        -> Queue::WriteCallback
    {
        return [State](std::int32_t, std::span<const Byte> Data) -> Net::awaitable<Prism::IoResult>
        { co_return co_await WriteUntilCancelled(State, Data); };
    }

    auto RunCancellationScenario(const std::shared_ptr<Queue>& QueueWriter,
                                 const std::shared_ptr<CancellationScenario>& State)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        Net::co_spawn(Executor, QueueWriter->Write(State->Payload),
                      Net::bind_cancellation_slot(State->Cancellation->slot(),
                                                  MakeCompletionHandler(State->Completion, State->Done)));
        (void)co_await ReceiveSignal(State->FirstStarted);
        State->RetiredBeforeCancellation = QueueWriter->IsRetired();
        State->Cancellation->emit(Net::cancellation_type::terminal);
        EXPECT_FALSE(State->CallbackExited->try_receive([](boost::system::error_code) {}));
        State->ManualRelease = true;
        State->CallbackTimer->cancel();
        (void)co_await ReceiveSignal(State->CallbackExited);
        (void)co_await ReceiveSignal(State->Done);
        QueueWriter->Close();
        (void)co_await QueueWriter->Drain();
    }

    TEST(StreamWriteQueueBorrow, CancellationWaitsForDirectWriterExit)
    {
        Net::io_context Io;
        const auto Executor = Io.get_executor();
        auto State = std::make_shared<CancellationScenario>();
        State->FirstStarted = std::make_shared<Signal>(Executor, 1);
        State->CallbackExited = std::make_shared<Signal>(Executor, 1);
        State->Done = std::make_shared<Signal>(Executor, 1);
        State->Completion = std::make_shared<WriteCompletion>();
        State->Cancellation = std::make_shared<Net::cancellation_signal>();
        State->CallbackTimer = std::make_shared<Net::steady_timer>(Executor);
        State->Payload = MakePayload(64U * 1024U, 101U);
        auto QueueWriter =
            std::make_shared<Queue>(Executor, MakeCancellationWriter(State), Queue::FinishCallback{});
        QueueWriter->BindStream(TestStreamId, {});

        RunScenario(Io, [&]() -> Net::awaitable<void>
                    { co_await RunCancellationScenario(QueueWriter, State); }());

        EXPECT_EQ(State->BorrowedAddress, State->Payload.data());
        EXPECT_FALSE(State->RetiredBeforeCancellation);
        ASSERT_FALSE(State->Completion->Exception);
        ASSERT_TRUE(State->Completion->Result.Failure.Failed());
        EXPECT_EQ(State->Completion->Result.Bytes, State->Payload.size());
        EXPECT_EQ(State->Completion->Result.Failure.Code, Prism::Fault::Code::Canceled);
        EXPECT_TRUE(QueueWriter->IsRetired());
    }
} // namespace
