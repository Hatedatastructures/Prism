/** @file BatchTest.cpp @brief 验证 H2Mux 合并写失败会交付给同批次的全部 Flush。 */
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/State.hpp>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <exception>
#include <memory>
#include <span>
#include <system_error>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    namespace Fault = Prism::Fault;
    namespace H2Mux = Prism::Mux::H2Mux;

    constexpr std::size_t BatchCallCount = 3U;
    constexpr std::size_t PingFrameBytes = 17U;

    [[nodiscard]] auto ExpectedWriteFailure()
        -> Fault::Failure
    {
        return {Fault::Code::IoError, std::make_error_code(std::errc::io_error)};
    }

    /** @brief 注入指定写入失败的测试载体。 */
    class FailingWriteTransmission final : public Prism::IoTransport
    {
    public:
        FailingWriteTransmission(Net::any_io_executor Executor, Fault::Failure InjectedFailure)
            : Prism::IoTransport(std::move(Executor)), InjectedFailure_(InjectedFailure)
        {
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !Closed_.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto RawWriteCalls() const noexcept
            -> std::size_t
        {
            return RawWriteCalls_.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto RawWriteBytes() const noexcept
            -> std::size_t
        {
            return RawWriteBytes_.load(std::memory_order_acquire);
        }

    protected:
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0U, Fault::Failure{Fault::Code::Canceled}});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            RawWriteCalls_.fetch_add(1U, std::memory_order_acq_rel);
            RawWriteBytes_.fetch_add(Buffer.size(), std::memory_order_acq_rel);
            Prism::IoTransport::PostResult(Executor(), std::move(Handler), {0U, InjectedFailure_});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            Prism::IoTransport::PostResult(Executor(), std::move(Handler),
                {0U, Fault::Failure{Fault::Code::Canceled}});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Closed_.store(true, std::memory_order_release);
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            return {};
        }

    private:
        Fault::Failure InjectedFailure_;
        std::atomic<bool> Closed_{false};
        std::atomic<std::size_t> RawWriteCalls_{0U};
        std::atomic<std::size_t> RawWriteBytes_{0U};
    };

    /** @brief 记录单个刷新调用方的结果和异常。 */
    struct CallerOutcome final
    {
        std::exception_ptr Exception;
        H2Mux::H2State::FlushResult Result;
    };

    /** @brief 记录批量刷新调用和排空结果。 */
    struct FlushBatchOutcome final
    {
        std::array<CallerOutcome, BatchCallCount> Callers;
        Fault::Failure DrainFailure{};
        std::exception_ptr Exception;
        std::size_t CallerCompletions{0U};
        std::size_t QueuedBytesBeforeRelease{0U};
        std::size_t RawWriteCallsBeforeRelease{0U};
        std::size_t RawWriteCallsAfterFlush{0U};
        std::size_t RawWriteBytesAfterFlush{0U};
        std::size_t PendingBytesAfterFlush{0U};
        std::size_t PendingBytesAfterDrain{0U};
        std::size_t RawWriteCallsAfterDrain{0U};
        std::size_t RawWriteBytesAfterDrain{0U};
        H2Mux::H2State::FlushResult FirstAfterClose;
        H2Mux::H2State::FlushResult SecondAfterClose;
        bool GateAcquired{false};
        bool BarrierReached{false};
        bool GateReleased{false};
        bool FlushInProgressCleared{false};
        bool DrainSucceeded{false};
        bool StateClosed{false};
        bool EngineRetired{false};
        bool RawClosed{false};
        bool RawActivityRetired{false};
    };

    /** @brief 持有批量刷新测试的载体、会话和通知。 */
    struct FlushBatchScenario final
    {
        using Signal = Net::experimental::channel<void(boost::system::error_code)>;

        explicit FlushBatchScenario(Net::io_context& Io)
            : Raw_(std::make_shared<FailingWriteTransmission>(Io.get_executor(), ExpectedWriteFailure())),
              State_(std::make_shared<H2Mux::H2State>(Raw_, BatchCallCount + 1U)),
              Barrier(State_->Strand, 1U), Done(State_->Strand, BatchCallCount)
        {
            State_->Session = std::make_shared<Prism::Http2::Session>(State_->Strand, true);
        }

        std::shared_ptr<FailingWriteTransmission> Raw_;
        std::shared_ptr<H2Mux::H2State> State_;
        Signal Barrier;
        Signal Done;
        FlushBatchOutcome Outcome;
    };

    auto AbortBatch(const std::shared_ptr<FlushBatchScenario>& Scenario)
        -> void
    {
        Scenario->State_->Close();
        Scenario->Barrier.close();
        Scenario->Done.close();
    }

    /** @brief 在测试未完成时中止批量刷新场景。 */
    struct BatchCleanup final
    {
        std::shared_ptr<FlushBatchScenario> Scenario;
        bool Completed{false};

        ~BatchCleanup()
        {
            if (!Completed)
                AbortBatch(Scenario);
        }
    };

    auto QueuePingAndFlush(std::shared_ptr<H2Mux::H2State> StateValue, const std::size_t CallerIndex)
        -> Net::awaitable<H2Mux::H2State::FlushResult>
    {
        std::array<std::byte, 8> Opaque{};
        Opaque[0] = static_cast<std::byte>(CallerIndex);
        StateValue->Session->SendPing(Opaque);
        co_return co_await StateValue->Flush();
    }

    auto RunFlushBatch(const std::shared_ptr<FlushBatchScenario>& Scenario)
        -> Net::awaitable<void>
    {
        BatchCleanup Cleanup{Scenario};
        boost::system::error_code GateError;
        co_await Scenario->State_->FlushGate->async_receive(
            Net::redirect_error(Net::use_awaitable, GateError));
        Scenario->Outcome.GateAcquired = !GateError;
        if (GateError)
            co_return;

        for (std::size_t Index = 0U; Index < BatchCallCount; ++Index)
        {
            Net::co_spawn(Scenario->State_->Strand, QueuePingAndFlush(Scenario->State_, Index),
                [Scenario, Index](std::exception_ptr Exception, H2Mux::H2State::FlushResult Result)
                {
                    Scenario->Outcome.Callers[Index].Exception = std::move(Exception);
                    Scenario->Outcome.Callers[Index].Result = std::move(Result);
                    ++Scenario->Outcome.CallerCompletions;
                    (void)Scenario->Done.try_send(boost::system::error_code{});
                });
        }

        Net::post(Scenario->State_->Strand,
            [Scenario]
            {
                Scenario->Outcome.QueuedBytesBeforeRelease = Scenario->State_->Session->PendingOutputBytes();
                Scenario->Outcome.RawWriteCallsBeforeRelease = Scenario->Raw_->RawWriteCalls();
                Scenario->Outcome.BarrierReached = Scenario->Barrier.try_send(boost::system::error_code{});
            });
        boost::system::error_code BarrierError;
        co_await Scenario->Barrier.async_receive(Net::redirect_error(Net::use_awaitable, BarrierError));
        if (BarrierError)
            co_return;

        Scenario->Outcome.GateReleased = Scenario->State_->FlushGate->try_send(boost::system::error_code{});
        if (!Scenario->Outcome.GateReleased)
            co_return;
        for (std::size_t Index = 0U; Index < BatchCallCount; ++Index)
        {
            boost::system::error_code CompletionError;
            co_await Scenario->Done.async_receive(Net::redirect_error(Net::use_awaitable, CompletionError));
            if (CompletionError)
                co_return;
        }

        Scenario->Outcome.RawWriteCallsAfterFlush = Scenario->Raw_->RawWriteCalls();
        Scenario->Outcome.RawWriteBytesAfterFlush = Scenario->Raw_->RawWriteBytes();
        Scenario->Outcome.PendingBytesAfterFlush = Scenario->State_->Session->PendingOutputBytes();
        Scenario->Outcome.FlushInProgressCleared =
            !Scenario->State_->FlushInProgress.load(std::memory_order_acquire);

        Scenario->State_->NotifyRunCompleted();
        const auto Drained = co_await Scenario->State_->Drain();
        Scenario->Outcome.DrainSucceeded = static_cast<bool>(Drained);
        if (!Drained)
            Scenario->Outcome.DrainFailure = Drained.error();
        Scenario->Outcome.PendingBytesAfterDrain = Scenario->State_->Session->PendingOutputBytes();
        Scenario->Outcome.RawWriteCallsAfterDrain = Scenario->Raw_->RawWriteCalls();
        Scenario->Outcome.RawWriteBytesAfterDrain = Scenario->Raw_->RawWriteBytes();
        Scenario->Outcome.StateClosed = Scenario->State_->Closed;
        Scenario->Outcome.EngineRetired = Scenario->State_->Retired.load(std::memory_order_acquire);
        Scenario->Outcome.RawClosed = !Scenario->Raw_->IsOpen();
        Scenario->Outcome.RawActivityRetired = Scenario->Raw_->Activity()->IsRetired();
        Scenario->Outcome.FirstAfterClose = co_await Scenario->State_->Flush();
        Scenario->Outcome.SecondAfterClose = co_await Scenario->State_->Flush();
        Cleanup.Completed = true;
    }

    /** @brief 为批量刷新测试提供超时保护。 */
    class Watchdog final
    {
    public:
        Watchdog(const std::shared_ptr<FlushBatchScenario>& Scenario, const std::chrono::milliseconds Budget)
            : Timer_(Scenario->State_->Strand)
        {
            Timer_.expires_after(Budget);
            Timer_.async_wait(
                [this, Scenario](const boost::system::error_code& Error)
                {
                    if (Error == Net::error::operation_aborted)
                        return;
                    TimedOut_ = true;
                    AbortBatch(Scenario);
                });
        }

        auto Cancel()
            -> void
        {
            (void)Timer_.cancel();
        }

        [[nodiscard]] auto TimedOut() const noexcept
            -> bool
        {
            return TimedOut_;
        }

    private:
        Net::steady_timer Timer_;
        bool TimedOut_{false};
    };
} // namespace

TEST(H2MuxFlushBatch, WriteFailureIsReturnedToEveryCallerInCollectedBatch)
{
    Net::io_context Io;
    auto Scenario = std::make_shared<FlushBatchScenario>(Io);
    Watchdog Guard(Scenario, std::chrono::seconds(5));
    Net::co_spawn(Scenario->State_->Strand, RunFlushBatch(Scenario),
        [Scenario, &Guard](std::exception_ptr Exception)
        {
            Scenario->Outcome.Exception = std::move(Exception);
            Guard.Cancel();
        });
    Io.run();

    EXPECT_FALSE(Guard.TimedOut());
    ASSERT_FALSE(Scenario->Outcome.Exception);
    EXPECT_TRUE(Scenario->Outcome.GateAcquired);
    EXPECT_TRUE(Scenario->Outcome.BarrierReached);
    EXPECT_EQ(Scenario->Outcome.QueuedBytesBeforeRelease, BatchCallCount * PingFrameBytes);
    EXPECT_EQ(Scenario->Outcome.RawWriteCallsBeforeRelease, 0U);
    EXPECT_TRUE(Scenario->Outcome.GateReleased);
    EXPECT_EQ(Scenario->Outcome.CallerCompletions, BatchCallCount);
    for (const auto& Caller : Scenario->Outcome.Callers)
    {
        EXPECT_FALSE(Caller.Exception);
        EXPECT_FALSE(Caller.Result);
        EXPECT_EQ(Caller.Result.Error.Code, Fault::Code::IoError);
        EXPECT_EQ(Caller.Result.Error.Native, std::make_error_code(std::errc::io_error));
        EXPECT_FALSE(Caller.Result.CloseCanceled);
    }
    EXPECT_EQ(Scenario->Outcome.RawWriteCallsAfterFlush, 1U);
    EXPECT_EQ(Scenario->Outcome.RawWriteBytesAfterFlush, BatchCallCount * PingFrameBytes);
    EXPECT_EQ(Scenario->Outcome.PendingBytesAfterFlush, 0U);
    EXPECT_TRUE(Scenario->Outcome.FlushInProgressCleared);
    EXPECT_TRUE(Scenario->Outcome.DrainSucceeded);
    EXPECT_EQ(Scenario->Outcome.DrainFailure.Code, Fault::Code::Success);
    EXPECT_EQ(Scenario->Outcome.PendingBytesAfterDrain, 0U);
    EXPECT_EQ(Scenario->Outcome.RawWriteCallsAfterDrain, 1U);
    EXPECT_EQ(Scenario->Outcome.RawWriteBytesAfterDrain, BatchCallCount * PingFrameBytes);
    EXPECT_FALSE(Scenario->State_->PendingFlush);
    for (const auto Result : {Scenario->Outcome.FirstAfterClose, Scenario->Outcome.SecondAfterClose})
    {
        EXPECT_EQ(Result.Error.Code, Fault::Code::IoError);
        EXPECT_EQ(Result.Error.Native, std::make_error_code(std::errc::io_error));
        EXPECT_FALSE(Result.CloseCanceled);
    }
    EXPECT_TRUE(Scenario->Outcome.StateClosed);
    EXPECT_TRUE(Scenario->Outcome.EngineRetired);
    EXPECT_TRUE(Scenario->Outcome.RawClosed);
    EXPECT_TRUE(Scenario->Outcome.RawActivityRetired);
}
