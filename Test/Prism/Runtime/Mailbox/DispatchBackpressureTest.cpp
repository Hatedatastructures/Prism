/** @file DispatchBackpressureTest.cpp @brief 验证队列容量与关闭通知的竞争和生命周期。 */
#include <gtest/gtest.h>

#include <Prism/Runtime/Worker.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <atomic>
#include <chrono>
#include <exception>
#include <memory>
#include <thread>

namespace
{
    namespace Net = boost::asio;

    struct DispatchScenario final
    {
        explicit DispatchScenario(Net::io_context &Io)
            : Available(std::make_shared<Prism::Runtime::Worker::DispatchSignal>(Io.get_executor(), 1U)),
              Executed(std::make_shared<Prism::Runtime::Worker::DispatchSignal>(Io.get_executor(), 1U)),
              Watchdog(Io)
        {
        }

        std::shared_ptr<Prism::Runtime::Worker::DispatchSignal> Available;
        std::shared_ptr<Prism::Runtime::Worker::DispatchSignal> Executed;
        Net::steady_timer Watchdog;
        std::atomic<unsigned> Commands{0};
        bool Completed{false};
    };

    auto RunDispatchWake(std::shared_ptr<DispatchScenario> State, Prism::Runtime::Worker &Worker)
        -> Net::awaitable<void>
    {
        boost::system::error_code Error;
        co_await State->Available->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_FALSE(Error);
        if (Error) co_return;
        EXPECT_EQ(State->Commands.load(), 1U);
        const auto Result = Worker.Dispatch(Prism::GenerationId{7}, [State]
        {
            State->Commands.fetch_add(1);
            (void)State->Executed->try_send(boost::system::error_code{});
        });
        EXPECT_EQ(Result, Prism::Runtime::WorkerDispatchResult::Accepted);
        if (Result != Prism::Runtime::WorkerDispatchResult::Accepted) co_return;
        co_await State->Executed->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_FALSE(Error);
        State->Completed = !Error;
        State->Watchdog.cancel();
    }

    auto RunSignalWake(std::shared_ptr<DispatchScenario> State) -> Net::awaitable<void>
    {
        boost::system::error_code Error;
        co_await State->Available->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_FALSE(Error);
        State->Completed = !Error;
        State->Watchdog.cancel();
    }

    auto ArmWatchdog(const std::shared_ptr<DispatchScenario> &State) -> void
    {
        State->Watchdog.expires_after(std::chrono::seconds(5));
        State->Watchdog.async_wait([State](const boost::system::error_code Error)
        {
            if (Error) return;
            ADD_FAILURE() << "dispatch notification timed out";
            State->Available->close();
            State->Executed->close();
        });
    }

    auto Options() -> Prism::Runtime::Worker::Options
    {
        Prism::Runtime::Worker::Options Value;
        Value.Id = Prism::WorkerId{1};
        Value.Generation = Prism::GenerationId{7};
        Value.MailboxCapacity = 1U;
        return Value;
    }
}

TEST(WorkerDispatchBackpressure, FullQueueWakesAfterDrainAndAllowsRetry)
{
    Net::io_context Io;
    Prism::Runtime::Worker Worker(Options());
    auto State = std::make_shared<DispatchScenario>(Io);
    ASSERT_EQ(Worker.Dispatch(Prism::GenerationId{7}, [State] { State->Commands.fetch_add(1); }),
              Prism::Runtime::WorkerDispatchResult::Accepted);
    ASSERT_EQ(Worker.Dispatch(Prism::GenerationId{7}, [] {}), Prism::Runtime::WorkerDispatchResult::Full);
    ASSERT_TRUE(Worker.NotifyWhenDispatchAvailable(State->Available));
    ArmWatchdog(State);
    Net::co_spawn(Io, RunDispatchWake(State, Worker), [](std::exception_ptr Error) { EXPECT_FALSE(Error); });
    std::thread Driver([&Worker] { Worker.Run(); });
    Io.run();
    Worker.Stop();
    Driver.join();
    EXPECT_TRUE(State->Completed);
    EXPECT_EQ(State->Commands.load(), 2U);
}

TEST(WorkerDispatchBackpressure, ClosingFullQueueWakesWaiterWithoutWorkerDriver)
{
    Net::io_context Io;
    Prism::Runtime::Worker Worker(Options());
    auto State = std::make_shared<DispatchScenario>(Io);
    ASSERT_EQ(Worker.Dispatch(Prism::GenerationId{7}, [] {}), Prism::Runtime::WorkerDispatchResult::Accepted);
    ASSERT_TRUE(Worker.NotifyWhenDispatchAvailable(State->Available));
    Worker.CloseAdmission();
    ArmWatchdog(State);
    Net::co_spawn(Io, RunSignalWake(State), [](std::exception_ptr Error) { EXPECT_FALSE(Error); });
    Io.run();
    EXPECT_TRUE(State->Completed);
    EXPECT_FALSE(Worker.IsAccepting());
}

TEST(WorkerDispatchBackpressure, RegistrationAfterDrainCannotLoseNotification)
{
    Net::io_context Io;
    Prism::Runtime::Worker Worker(Options());
    auto State = std::make_shared<DispatchScenario>(Io);
    ASSERT_TRUE(Worker.NotifyWhenDispatchAvailable(State->Available));
    ArmWatchdog(State);
    Net::co_spawn(Io, RunSignalWake(State), [](std::exception_ptr Error) { EXPECT_FALSE(Error); });
    Io.run();
    EXPECT_TRUE(State->Completed);
}
