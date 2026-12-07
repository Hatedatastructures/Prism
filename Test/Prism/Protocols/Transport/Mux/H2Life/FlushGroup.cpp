/** @file FlushGroup.cpp @brief 验证已完成批次不被后续批次阻塞。 */
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Http/V2/Session.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/State.hpp>
#include <Prism/Protocols/Transport/Mux/H2Mux/Stream.hpp>

#include <boost/asio.hpp>
#include <gtest/gtest.h>

#include <array>
#include <barrier>
#include <chrono>
#include <cstddef>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <thread>
#include <utility>

namespace
{
    namespace Net = boost::asio;
    namespace H2Mux = Prism::Mux::H2Mux;
    namespace Fault = Prism::Fault;
    using Signal = Net::experimental::channel<void(boost::system::error_code)>;

    /** @brief 按测试信号控制写入进度的载体。 */
    class ControlledWrite final : public Prism::IoTransport
    {
    public:
        explicit ControlledWrite(Net::any_io_executor Executor)
            : Prism::IoTransport(Executor), Started_(Executor, 2), Cancelled_(std::move(Executor), 1)
        {
        }

        [[nodiscard]] auto Started()
            -> Signal&
        {
            return Started_;
        }

        [[nodiscard]] auto Cancelled()
            -> Signal&
        {
            return Cancelled_;
        }

        [[nodiscard]] auto WriteCalls() const noexcept
            -> std::size_t
        {
            return WriteCalls_;
        }

        [[nodiscard]] auto WriteBytes() const noexcept
            -> std::size_t
        {
            return WriteBytes_;
        }

        [[nodiscard]] auto WriteSize(const std::size_t Index) const noexcept
            -> std::size_t
        {
            if (Index < WriteSizes_.size())
                return WriteSizes_[Index];
            return 0;
        }

        /**
         * @brief 投递挂起写入的完成回调。
         * @return 有挂起写入并已投递时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CompleteWrite()
            -> bool
        {
            if (!Pending_)
                return false;
            auto Handler = std::move(*Pending_);
            Pending_.reset();
            PostResult(Executor(), std::move(Handler), {PendingBytes_, {}});
            return true;
        }

        [[nodiscard]] auto IsOpen() const
            -> bool override
        {
            return !Closed_;
        }

    protected:
        auto StartRead(std::span<std::byte>, Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {0, {Fault::Code::Canceled}});
        }

        auto StartWrite(std::span<const std::byte> Buffer, Completion Handler)
            -> void override
        {
            if (Closed_)
            {
                PostResult(Executor(), std::move(Handler), {0, {Fault::Code::Canceled}});
                return;
            }
            if (Pending_)
            {
                ADD_FAILURE() << "overlapping writes on shared transport";
                PostResult(Executor(), std::move(Handler), {0, {Fault::Code::IoError}});
                return;
            }
            PendingBytes_ = Buffer.size();
            if (WriteCalls_ < WriteSizes_.size())
                WriteSizes_[WriteCalls_] = Buffer.size();
            ++WriteCalls_;
            WriteBytes_ += Buffer.size();
            Pending_.emplace(std::move(Handler));
            (void)Started_.try_send(boost::system::error_code{});
        }

        auto StartWriteShutdown(Completion Handler)
            -> void override
        {
            PostResult(Executor(), std::move(Handler), {0, {}});
        }

        [[nodiscard]] auto OnClose()
            -> ControlResult override
        {
            Closed_ = true;
            CancelPending();
            return {};
        }

        [[nodiscard]] auto OnCancel()
            -> ControlResult override
        {
            (void)Cancelled_.try_send(boost::system::error_code{});
            CancelPending();
            return {};
        }

    private:
        auto CancelPending()
            -> void
        {
            if (!Pending_)
                return;
            auto Handler = std::move(*Pending_);
            Pending_.reset();
            PostResult(Executor(), std::move(Handler), {0, {Fault::Code::Canceled}});
        }

        Signal Started_;
        Signal Cancelled_;
        std::optional<Completion> Pending_;
        std::array<std::size_t, 4> WriteSizes_{};
        std::size_t WriteCalls_{0};
        std::size_t WriteBytes_{0};
        std::size_t PendingBytes_{0};
        bool Closed_{false};
    };

    /** @brief 持有刷新分组进度测试的载体和会话。 */
    struct FlushGroupScenario final
    {
        explicit FlushGroupScenario(Net::any_io_executor Executor)
            : Raw(std::make_shared<ControlledWrite>(Executor)),
              State(std::make_shared<H2Mux::H2State>(Raw, 4)), Started(State->Strand, 4),
              Done(State->Strand, 4), WatchdogDone(State->Strand, 1), Watchdog(State->Strand)
        {
            State->Session = std::make_shared<Prism::Http2::Session>(State->Strand, true);
        }

        std::shared_ptr<ControlledWrite> Raw;
        std::shared_ptr<H2Mux::H2State> State;
        Signal Started;
        Signal Done;
        Signal WatchdogDone;
        Net::steady_timer Watchdog;
        std::array<std::optional<H2Mux::H2State::FlushResult>, 4> Results;
        std::array<std::exception_ptr, 4> Exceptions;
        bool TimedOut{false};
        bool CompletedFirstBatchBeforeSecondRelease{false};
        bool RetiredBeforeBlockedWriteReleased{false};
        bool FourthPendingBeforeSecondRelease{false};
        bool Drained{false};
    };

    auto AbortTimedOut(const std::shared_ptr<FlushGroupScenario>& Scenario)
        -> void
    {
        Scenario->TimedOut = true;
        (void)Scenario->Watchdog.cancel();
        Scenario->State->Close();
        Scenario->Raw->Started().close();
        Scenario->Raw->Cancelled().close();
        Scenario->Started.close();
        Scenario->Done.close();
        Scenario->WatchdogDone.close();
    }

    /** @brief 在测试未完成时中止刷新分组场景。 */
    struct ScenarioCleanup final
    {
        std::shared_ptr<FlushGroupScenario> Scenario;
        bool Completed{false};

        ~ScenarioCleanup()
        {
            if (!Completed)
                AbortTimedOut(Scenario);
        }
    };

    auto SubmitPing(std::shared_ptr<FlushGroupScenario> Scenario, const std::size_t Index)
        -> Net::awaitable<H2Mux::H2State::FlushResult>
    {
        std::array<std::byte, 8> Data{};
        Data[0] = static_cast<std::byte>(Index);
        Scenario->State->Session->SendPing(Data);
        (void)Scenario->Started.try_send(boost::system::error_code{});
        co_return co_await Scenario->State->Flush();
    }

    auto LaunchPing(const std::shared_ptr<FlushGroupScenario>& Scenario, const std::size_t Index)
        -> void
    {
        Net::co_spawn(Scenario->State->Strand, SubmitPing(Scenario, Index),
            [Scenario, Index](std::exception_ptr Error, H2Mux::H2State::FlushResult Result)
            {
                Scenario->Exceptions[Index] = std::move(Error);
                Scenario->Results[Index] = std::move(Result);
                (void)Scenario->Done.try_send(boost::system::error_code{});
            });
    }

    auto RunFlushGroup(const std::shared_ptr<FlushGroupScenario>& Scenario)
        -> Net::awaitable<void>
    {
        ScenarioCleanup Cleanup{Scenario};
        co_await Scenario->State->FlushGate->async_receive(Net::use_awaitable);
        for (std::size_t Index = 0; Index < 3; ++Index)
            LaunchPing(Scenario, Index);
        for (std::size_t Index = 0; Index < 3; ++Index)
            co_await Scenario->Started.async_receive(Net::use_awaitable);
        co_await Net::post(Scenario->State->Strand, Net::use_awaitable);
        EXPECT_EQ(Scenario->State->Session->PendingOutputBytes(), 3U * 17U);
        EXPECT_TRUE(Scenario->State->FlushGate->try_send(boost::system::error_code{}));
        co_await Scenario->Raw->Started().async_receive(Net::use_awaitable);
        EXPECT_EQ(Scenario->Raw->WriteCalls(), 1U);
        EXPECT_EQ(Scenario->Raw->WriteSize(0), 3U * 17U);

        LaunchPing(Scenario, 3);
        co_await Scenario->Started.async_receive(Net::use_awaitable);
        EXPECT_TRUE(Scenario->Raw->CompleteWrite());
        co_await Scenario->Raw->Started().async_receive(Net::use_awaitable);
        EXPECT_EQ(Scenario->Raw->WriteCalls(), 2U);
        EXPECT_EQ(Scenario->Raw->WriteSize(1), 17U);
        Scenario->Watchdog.expires_after(std::chrono::seconds(1));
        Scenario->Watchdog.async_wait(
            [Scenario](const boost::system::error_code Error)
            {
                if (!Error)
                {
                    Scenario->TimedOut = true;
                    (void)Scenario->Raw->CompleteWrite();
                }
                (void)Scenario->WatchdogDone.try_send(boost::system::error_code{});
            });
        for (std::size_t Index = 0; Index < 3; ++Index)
            co_await Scenario->Done.async_receive(Net::use_awaitable);
        (void)Scenario->Watchdog.cancel();
        co_await Scenario->WatchdogDone.async_receive(Net::use_awaitable);
        Scenario->CompletedFirstBatchBeforeSecondRelease = Scenario->Results[0].has_value() &&
            Scenario->Results[1].has_value() && Scenario->Results[2].has_value() && !Scenario->TimedOut;
        Scenario->FourthPendingBeforeSecondRelease = !Scenario->Results[3].has_value();
        if (!Scenario->TimedOut)
            EXPECT_TRUE(Scenario->Raw->CompleteWrite());
        co_await Scenario->Done.async_receive(Net::use_awaitable);
        Scenario->State->NotifyRunCompleted();
        Scenario->Drained = (co_await Scenario->State->Drain()).has_value();
        Cleanup.Completed = true;
    }

    auto RunCloseGroup(const std::shared_ptr<FlushGroupScenario>& Scenario)
        -> Net::awaitable<void>
    {
        ScenarioCleanup Cleanup{Scenario};
        co_await Scenario->State->FlushGate->async_receive(Net::use_awaitable);
        for (std::size_t Index = 0; Index < 3; ++Index)
            LaunchPing(Scenario, Index);
        for (std::size_t Index = 0; Index < 3; ++Index)
            co_await Scenario->Started.async_receive(Net::use_awaitable);
        co_await Net::post(Scenario->State->Strand, Net::use_awaitable);
        EXPECT_EQ(Scenario->Raw->WriteCalls(), 0U);
        Scenario->State->Close();
        for (std::size_t Index = 0; Index < 3; ++Index)
            co_await Scenario->Done.async_receive(Net::use_awaitable);
        Scenario->State->NotifyRunCompleted();
        Scenario->Drained = (co_await Scenario->State->Drain()).has_value();
        Cleanup.Completed = true;
    }

    auto RunRetirementDuringBlockedFlush(const std::shared_ptr<FlushGroupScenario>& Scenario)
        -> Net::awaitable<void>
    {
        ScenarioCleanup Cleanup{Scenario};
        const auto Started = Scenario->State->StartRetirementPump();
        EXPECT_TRUE(Started);
        if (!Started)
            co_return;
        Scenario->State->Session->SendSettings();
        Scenario->State->QueueReceiveFlush();
        co_await Scenario->Raw->Started().async_receive(Net::use_awaitable);

        auto Stream = std::make_shared<H2Mux::Http2Stream>(Scenario->State, 1);
        Scenario->State->Streams.emplace(1, Stream);
        Stream->MarkIncomingPending(true);
        Scenario->Watchdog.expires_after(std::chrono::seconds(1));
        Scenario->Watchdog.async_wait(
            [Scenario](const boost::system::error_code Error)
            {
                if (!Error)
                {
                    Scenario->TimedOut = true;
                    (void)Scenario->Raw->CompleteWrite();
                }
                (void)Scenario->WatchdogDone.try_send(boost::system::error_code{});
            });
        Stream->SetRemoteReset(Prism::Http2::ErrorCancel);
        while (Scenario->State->Streams.contains(1))
        {
            Scenario->State->Notify.reset();
            if (!Scenario->State->Streams.contains(1))
                break;
            co_await Scenario->State->Notify.async_receive(Net::use_awaitable);
        }
        Scenario->RetiredBeforeBlockedWriteReleased = !Scenario->TimedOut;
        (void)Scenario->Watchdog.cancel();
        co_await Scenario->WatchdogDone.async_receive(Net::use_awaitable);
        if (!Scenario->TimedOut)
            EXPECT_TRUE(Scenario->Raw->CompleteWrite());
        Scenario->State->NotifyRunCompleted();
        Scenario->Drained = (co_await Scenario->State->Drain()).has_value();
        Cleanup.Completed = true;
    }

    auto RunReceiveFlushRequeue(const std::shared_ptr<FlushGroupScenario>& Scenario)
        -> Net::awaitable<void>
    {
        ScenarioCleanup Cleanup{Scenario};
        const auto Started = Scenario->State->StartRetirementPump();
        EXPECT_TRUE(Started);
        if (!Started)
            co_return;
        const std::array<std::byte, 8> First{};
        Scenario->State->Session->SendPing(First);
        Scenario->State->QueueReceiveFlush();
        co_await Scenario->Raw->Started().async_receive(Net::use_awaitable);
        EXPECT_EQ(Scenario->Raw->WriteCalls(), 1U);

        const std::array<std::byte, 8> Second{std::byte{1}};
        Scenario->State->Session->SendPing(Second);
        Scenario->State->QueueReceiveFlush();
        Scenario->State->QueueReceiveFlush();
        EXPECT_TRUE(Scenario->Raw->CompleteWrite());
        co_await Scenario->Raw->Started().async_receive(Net::use_awaitable);
        EXPECT_EQ(Scenario->Raw->WriteCalls(), 2U);
        EXPECT_EQ(Scenario->Raw->WriteSize(1), 17U);
        EXPECT_TRUE(Scenario->Raw->CompleteWrite());
        Scenario->State->NotifyRunCompleted();
        Scenario->Drained = (co_await Scenario->State->Drain()).has_value();
        Cleanup.Completed = true;
    }

    auto RunCloseBlockedReceiveFlush(const std::shared_ptr<FlushGroupScenario>& Scenario)
        -> Net::awaitable<void>
    {
        ScenarioCleanup Cleanup{Scenario};
        const auto Started = Scenario->State->StartRetirementPump();
        EXPECT_TRUE(Started);
        if (!Started)
            co_return;
        Scenario->State->Session->SendPing(std::array<std::byte, 8>{});
        Scenario->State->QueueReceiveFlush();
        co_await Scenario->Raw->Started().async_receive(Net::use_awaitable);
        Scenario->State->NotifyRunCompleted();
        Scenario->Drained = (co_await Scenario->State->Drain()).has_value();
        Cleanup.Completed = true;
    }

    auto RunCancelBlockedReceiveFlush(const std::shared_ptr<FlushGroupScenario>& Scenario)
        -> Net::awaitable<void>
    {
        ScenarioCleanup Cleanup{Scenario};
        const auto Started = Scenario->State->StartRetirementPump();
        EXPECT_TRUE(Started);
        if (!Started)
            co_return;
        Scenario->State->Session->SendPing(std::array<std::byte, 8>{});
        Scenario->State->QueueReceiveFlush();
        co_await Scenario->Raw->Started().async_receive(Net::use_awaitable);
        EXPECT_TRUE(Scenario->State->Tasks->Cancel());
        co_await Scenario->Raw->Cancelled().async_receive(Net::use_awaitable);
        EXPECT_TRUE(Scenario->State->Closed);
        Scenario->State->NotifyRunCompleted();
        Scenario->Drained = (co_await Scenario->State->Drain()).has_value();
        Cleanup.Completed = true;
    }

} // namespace

TEST(H2MuxFlushGroup, BlockedReceiveFlushDoesNotRetainResetStream)
{
    Net::io_context Io;
    auto Scenario = std::make_shared<FlushGroupScenario>(Io.get_executor());
    std::exception_ptr Exception;
    Net::steady_timer Guard(Scenario->State->Strand, std::chrono::seconds(5));
    Guard.async_wait(
        [Scenario](const boost::system::error_code Error)
        {
            if (!Error)
                AbortTimedOut(Scenario);
        });
    Net::co_spawn(Scenario->State->Strand, RunRetirementDuringBlockedFlush(Scenario),
        [&](std::exception_ptr Error)
        {
            Exception = std::move(Error);
            (void)Guard.cancel();
        });
    Io.run();
    EXPECT_FALSE(Exception);
    EXPECT_FALSE(Scenario->TimedOut);
    EXPECT_TRUE(Scenario->RetiredBeforeBlockedWriteReleased);
    EXPECT_TRUE(Scenario->State->Streams.empty());
    EXPECT_TRUE(Scenario->Drained);
}

TEST(H2MuxFlushGroup, ReceiveFlushRequeuesUpdatesDuringBlockedWrite)
{
    Net::io_context Io;
    auto Scenario = std::make_shared<FlushGroupScenario>(Io.get_executor());
    std::exception_ptr Exception;
    Net::steady_timer Guard(Scenario->State->Strand, std::chrono::seconds(5));
    Guard.async_wait(
        [Scenario](const boost::system::error_code Error)
        {
            if (!Error)
                AbortTimedOut(Scenario);
        });
    Net::co_spawn(Scenario->State->Strand, RunReceiveFlushRequeue(Scenario),
        [&](std::exception_ptr Error)
        {
            Exception = std::move(Error);
            (void)Guard.cancel();
        });
    Io.run();
    EXPECT_FALSE(Exception);
    EXPECT_FALSE(Scenario->TimedOut);
    EXPECT_TRUE(Scenario->Drained);
    EXPECT_EQ(Scenario->Raw->WriteCalls(), 2U);
}

TEST(H2MuxFlushGroup, ClosingCancelsBlockedReceiveFlushAndDrainsBothPumps)
{
    Net::io_context Io;
    auto Scenario = std::make_shared<FlushGroupScenario>(Io.get_executor());
    std::exception_ptr Exception;
    Net::steady_timer Guard(Scenario->State->Strand, std::chrono::seconds(5));
    Guard.async_wait(
        [Scenario](const boost::system::error_code Error)
        {
            if (!Error)
                AbortTimedOut(Scenario);
        });
    Net::co_spawn(Scenario->State->Strand, RunCloseBlockedReceiveFlush(Scenario),
        [&](std::exception_ptr Error)
        {
            Exception = std::move(Error);
            (void)Guard.cancel();
        });
    Io.run();
    EXPECT_FALSE(Exception);
    EXPECT_FALSE(Scenario->TimedOut);
    EXPECT_TRUE(Scenario->Drained);
    EXPECT_TRUE(Scenario->State->TasksDrained);
    EXPECT_TRUE(Scenario->State->Retired.load());
}

TEST(H2MuxFlushGroup, TaskCancellationClosesAndDrainsBlockedReceiveFlush)
{
    Net::io_context Io;
    auto Scenario = std::make_shared<FlushGroupScenario>(Io.get_executor());
    std::exception_ptr Exception;
    Net::steady_timer Guard(Scenario->State->Strand, std::chrono::seconds(5));
    Guard.async_wait(
        [Scenario](const boost::system::error_code Error)
        {
            if (!Error)
                AbortTimedOut(Scenario);
        });
    Net::co_spawn(Scenario->State->Strand, RunCancelBlockedReceiveFlush(Scenario),
        [&](std::exception_ptr Error)
        {
            Exception = std::move(Error);
            (void)Guard.cancel();
        });
    Io.run();
    EXPECT_FALSE(Exception);
    EXPECT_FALSE(Scenario->TimedOut);
    EXPECT_TRUE(Scenario->Drained);
    EXPECT_TRUE(Scenario->State->TasksDrained);
    EXPECT_TRUE(Scenario->State->Retired.load());
}

TEST(H2MuxFlushGroup, CompletedBatchIsNotHeldByLaterWrite)
{
    Net::io_context Io;
    auto Scenario = std::make_shared<FlushGroupScenario>(Io.get_executor());
    std::exception_ptr Exception;
    Net::steady_timer Guard(Scenario->State->Strand, std::chrono::seconds(5));
    Guard.async_wait(
        [Scenario](const boost::system::error_code Error)
        {
            if (!Error)
                AbortTimedOut(Scenario);
        });
    Net::co_spawn(Scenario->State->Strand, RunFlushGroup(Scenario),
        [&](std::exception_ptr Error)
        {
            Exception = std::move(Error);
            (void)Guard.cancel();
        });
    Io.run();
    EXPECT_FALSE(Exception);
    EXPECT_FALSE(Scenario->TimedOut);
    EXPECT_TRUE(Scenario->CompletedFirstBatchBeforeSecondRelease);
    EXPECT_TRUE(Scenario->FourthPendingBeforeSecondRelease);
    for (std::size_t Index = 0; Index < Scenario->Results.size(); ++Index)
    {
        EXPECT_FALSE(Scenario->Exceptions[Index]);
        ASSERT_TRUE(Scenario->Results[Index].has_value());
        EXPECT_TRUE(*Scenario->Results[Index]);
        EXPECT_FALSE(Scenario->Results[Index]->CloseCanceled);
    }
    EXPECT_TRUE(Scenario->Drained);
    EXPECT_EQ(Scenario->Raw->WriteCalls(), 2U);
    EXPECT_EQ(Scenario->Raw->WriteBytes(), 4U * 17U);
}

TEST(H2MuxFlushGroup, ClosingWhileBatchWaitsWakesEveryCaller)
{
    Net::io_context Io;
    auto Scenario = std::make_shared<FlushGroupScenario>(Io.get_executor());
    std::exception_ptr Exception;
    Net::steady_timer Guard(Scenario->State->Strand, std::chrono::seconds(5));
    Guard.async_wait(
        [Scenario](const boost::system::error_code Error)
        {
            if (!Error)
                AbortTimedOut(Scenario);
        });
    Net::co_spawn(Scenario->State->Strand, RunCloseGroup(Scenario),
        [&](std::exception_ptr Error)
        {
            Exception = std::move(Error);
            (void)Guard.cancel();
        });
    Io.run();
    EXPECT_FALSE(Exception);
    EXPECT_FALSE(Scenario->TimedOut);
    for (std::size_t Index = 0; Index < 3; ++Index)
    {
        EXPECT_FALSE(Scenario->Exceptions[Index]);
        ASSERT_TRUE(Scenario->Results[Index].has_value());
        EXPECT_EQ(Scenario->Results[Index]->Error.Code, Fault::Code::Canceled);
        EXPECT_TRUE(Scenario->Results[Index]->CloseCanceled);
    }
    EXPECT_TRUE(Scenario->Drained);
    EXPECT_EQ(Scenario->Raw->WriteCalls(), 0U);
}

TEST(H2MuxFlushGroup, BatchCompletesWithMultipleExecutorThreads)
{
    Net::io_context Io;
    auto Scenario = std::make_shared<FlushGroupScenario>(Net::make_strand(Io));
    std::exception_ptr Exception;
    Net::steady_timer Guard(Scenario->State->Strand, std::chrono::seconds(5));
    Guard.async_wait(
        [Scenario](const boost::system::error_code Error)
        {
            if (!Error)
                AbortTimedOut(Scenario);
        });
    Net::co_spawn(Scenario->State->Strand, RunFlushGroup(Scenario),
        [&](std::exception_ptr Error)
        {
            Exception = std::move(Error);
            (void)Guard.cancel();
        });
    std::array<std::jthread, 3> Workers;
    std::barrier Start(4);
    for (auto& Worker : Workers)
        Worker = std::jthread(
            [&Io, &Start]
            {
                Start.arrive_and_wait();
                Io.run();
            });
    Start.arrive_and_wait();
    Io.run();
    for (auto& Worker : Workers)
        Worker.join();
    EXPECT_FALSE(Exception);
    EXPECT_FALSE(Scenario->TimedOut);
    EXPECT_TRUE(Scenario->CompletedFirstBatchBeforeSecondRelease);
    EXPECT_TRUE(Scenario->FourthPendingBeforeSecondRelease);
    EXPECT_TRUE(Scenario->Drained);
    EXPECT_EQ(Scenario->Raw->WriteCalls(), 2U);
    EXPECT_EQ(Scenario->Raw->WriteBytes(), 4U * 17U);
    for (std::size_t Index = 0; Index < Scenario->Results.size(); ++Index)
    {
        EXPECT_FALSE(Scenario->Exceptions[Index]);
        ASSERT_TRUE(Scenario->Results[Index].has_value());
        EXPECT_TRUE(*Scenario->Results[Index]);
    }
}

TEST(H2MuxFlushGroup, FlushRetainsOwnerBeforeFirstSchedule)
{
    Net::io_context Io;
    auto Raw = std::make_shared<ControlledWrite>(Io.get_executor());
    auto State = std::make_shared<H2Mux::H2State>(Raw, 1);
    State->Session = std::make_shared<Prism::Http2::Session>(State->Strand, true);
    auto Operation = State->Flush();
    std::weak_ptr<H2Mux::H2State> Weak = State;
    State.reset();
    ASSERT_FALSE(Weak.expired());
    auto Retained = Weak.lock();
    std::optional<H2Mux::H2State::FlushResult> Result;
    std::exception_ptr Exception;
    bool TimedOut = false;
    Net::steady_timer Guard(Retained->Strand, std::chrono::seconds(5));
    Guard.async_wait(
        [&](const boost::system::error_code Error)
        {
            if (Error)
                return;
            TimedOut = true;
            Retained->Close();
        });
    Net::co_spawn(Io.get_executor(), std::move(Operation),
        [&](std::exception_ptr Error, H2Mux::H2State::FlushResult Value)
        {
            Exception = std::move(Error);
            Result = std::move(Value);
            (void)Guard.cancel();
        });
    Io.run();
    EXPECT_FALSE(Exception);
    EXPECT_TRUE(Result.has_value());
    if (Result)
        EXPECT_TRUE(*Result);
    Retained->NotifyRunCompleted();
    std::optional<std::expected<void, Fault::Failure>> Drained;
    Io.restart();
    Guard.expires_after(std::chrono::seconds(5));
    Guard.async_wait(
        [&](const boost::system::error_code Error)
        {
            if (Error)
                return;
            TimedOut = true;
            Retained->Close();
        });
    Net::co_spawn(Retained->Strand, Retained->Drain(),
        [&](std::exception_ptr Error, std::expected<void, Fault::Failure> Value)
        {
            Exception = std::move(Error);
            Drained = std::move(Value);
            (void)Guard.cancel();
        });
    Io.run();
    EXPECT_FALSE(TimedOut);
    EXPECT_FALSE(Exception);
    EXPECT_TRUE(Drained.has_value());
    if (Drained)
        EXPECT_TRUE(*Drained);
}
