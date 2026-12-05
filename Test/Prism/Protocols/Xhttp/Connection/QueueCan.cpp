/**
 * @file QueueCan.cpp
 * @brief XHTTP Stream-one 单次写取消不得关闭共享写队列。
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

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <span>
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

    /** @brief 保存写入取消场景使用的信号与观察状态。 */
    struct CancellationScenario final
    {
        std::shared_ptr<Signal> FirstStarted;
        std::shared_ptr<Signal> SecondEntered;
        std::shared_ptr<Signal> FirstDone;
        std::shared_ptr<Signal> SecondDone;
        std::shared_ptr<WriteCompletion> FirstCompletion;
        std::shared_ptr<WriteCompletion> SecondCompletion;
        std::shared_ptr<Net::cancellation_signal> Cancellation;
        std::shared_ptr<Net::steady_timer> FirstTimer;
        std::vector<Byte> FirstPayload;
        std::vector<Byte> SecondPayload;
        std::size_t WriteCalls{0};
        bool FailureCallbackCalled{false};
        bool ManualRelease{false};
    };

    auto WriteAndWaitForRelease(const std::shared_ptr<CancellationScenario>& State,
                                const std::span<const Byte> Data)
        -> Net::awaitable<Prism::IoResult>
    {
        ++State->WriteCalls;
        if (State->WriteCalls == 1U)
        {
            NotifySignal(State->FirstStarted);
            try
            {
                State->FirstTimer->expires_after(std::chrono::seconds{30});
                (void)co_await State->FirstTimer->async_wait(Net::use_awaitable);
            }
            catch (...)
            {
                if (!State->ManualRelease)
                {
                    throw;
                }
            }
        }
        co_return Prism::IoResult{Data.size(), {}};
    }

    [[nodiscard]] auto MakeWriter(const std::shared_ptr<CancellationScenario>& State)
        -> Queue::WriteCallback
    {
        return [State](std::int32_t, std::span<const Byte> Data) -> Net::awaitable<Prism::IoResult>
        { co_return co_await WriteAndWaitForRelease(State, Data); };
    }

    auto WriteQueuedSecond(const std::shared_ptr<Queue>& QueueWriter,
                           const std::shared_ptr<CancellationScenario>& State)
        -> Net::awaitable<WriteOutcome>
    {
        NotifySignal(State->SecondEntered);
        co_return co_await QueueWriter->Write(State->SecondPayload);
    }

    auto RunCancellationScenario(const std::shared_ptr<Queue>& QueueWriter,
                                 const std::shared_ptr<CancellationScenario>& State)
        -> Net::awaitable<void>
    {
        const auto Executor = co_await Net::this_coro::executor;
        Net::co_spawn(
            Executor, QueueWriter->Write(State->FirstPayload),
            Net::bind_cancellation_slot(State->Cancellation->slot(),
                                        MakeCompletionHandler(State->FirstCompletion, State->FirstDone)));
        (void)co_await ReceiveSignal(State->FirstStarted);
        Net::co_spawn(Executor, WriteQueuedSecond(QueueWriter, State),
                      MakeCompletionHandler(State->SecondCompletion, State->SecondDone));
        (void)co_await ReceiveSignal(State->SecondEntered);
        State->Cancellation->emit(Net::cancellation_type::terminal);
        State->ManualRelease = true;
        State->FirstTimer->cancel();
        (void)co_await ReceiveSignal(State->FirstDone);
        (void)co_await ReceiveSignal(State->SecondDone);
        QueueWriter->Close();
        (void)co_await QueueWriter->Drain();
    }

    TEST(StreamWriteQueueCancellation, OperationCancelDoesNotFailQueuedWrite)
    {
        Net::io_context Io;
        const auto Executor = Io.get_executor();
        auto State = std::make_shared<CancellationScenario>();
        State->FirstStarted = std::make_shared<Signal>(Executor, 1);
        State->SecondEntered = std::make_shared<Signal>(Executor, 1);
        State->FirstDone = std::make_shared<Signal>(Executor, 1);
        State->SecondDone = std::make_shared<Signal>(Executor, 1);
        State->FirstCompletion = std::make_shared<WriteCompletion>();
        State->SecondCompletion = std::make_shared<WriteCompletion>();
        State->Cancellation = std::make_shared<Net::cancellation_signal>();
        State->FirstTimer = std::make_shared<Net::steady_timer>(Executor);
        State->FirstPayload = MakePayload(64U * 1024U, 131U);
        State->SecondPayload = MakePayload(64U * 1024U, 197U);
        auto QueueWriter = std::make_shared<Queue>(Executor, MakeWriter(State), Queue::FinishCallback{});
        QueueWriter->BindStream(TestStreamId,
                                [State](Prism::Fault::Failure) { State->FailureCallbackCalled = true; });

        RunScenario(Io, [&]() -> Net::awaitable<void>
                    { co_await RunCancellationScenario(QueueWriter, State); }());

        ASSERT_FALSE(State->FirstCompletion->Exception);
        ASSERT_TRUE(State->FirstCompletion->Result.Failure.Failed());
        EXPECT_EQ(State->FirstCompletion->Result.Bytes, State->FirstPayload.size());
        EXPECT_EQ(State->FirstCompletion->Result.Failure.Code, Prism::Fault::Code::Canceled);
        ASSERT_FALSE(State->SecondCompletion->Exception);
        ASSERT_TRUE(State->SecondCompletion->Result.Failure.Succeeded());
        EXPECT_EQ(State->SecondCompletion->Result.Bytes, State->SecondPayload.size());
        EXPECT_FALSE(State->FailureCallbackCalled);
    }
} // namespace
