/** @file WaitTest.cpp @brief 验证队列容量与关闭通知的竞争和生命周期。 */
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

    /** @brief 保存投递背压测试的通知、计时器和命令状态。 */
    struct DispatchScenario final
    {
        /**
         * @brief 在事件循环上创建背压测试信号和计时器。
         * @param Io 借用的事件循环，须覆盖相关异步操作的生命周期。
         */
        explicit DispatchScenario(Net::io_context& Io)
            : Available(std::make_shared<Prism::Runtime::Worker::DispatchSignal>(Io.get_executor(), 1U)),
              Executed(std::make_shared<Prism::Runtime::Worker::DispatchSignal>(Io.get_executor(), 1U)),
              Watchdog(Io)
        {
        }

        /** @brief 接收邮箱可用通知的共享通道。 */
        std::shared_ptr<Prism::Runtime::Worker::DispatchSignal> Available;
        /** @brief 接收重试命令已执行通知的共享通道。 */
        std::shared_ptr<Prism::Runtime::Worker::DispatchSignal> Executed;
        /** @brief 等待通知时使用的超时计时器。 */
        Net::steady_timer Watchdog;
        /** @brief 已执行的测试命令次数。 */
        std::atomic<unsigned> Commands{0};
        /** @brief 通知等待或重试命令等待是否成功完成。 */
        bool Completed{false};
    };

    /**
     * @brief 等待容量通知并重试投递，然后等待命令执行。
     * @param State 按值保活的非空测试状态。
     * @param Worker 借用的工作线程，须保持有效直至协程结束。
     * @return 等待本轮通知及适用的重试命令完成；接收或投递失败时提前结束。
     */
    auto RunDispatchWake(std::shared_ptr<DispatchScenario> State, Prism::Runtime::Worker& Worker)
        -> Net::awaitable<void>
    {
        boost::system::error_code Error;
        co_await State->Available->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_FALSE(Error);
        if (Error)
            co_return;
        EXPECT_EQ(State->Commands.load(), 1U);
        const auto Result = Worker.Dispatch(Prism::GenerationId{7},
                                            [State]
                                            {
                                                State->Commands.fetch_add(1);
                                                (void)State->Executed->try_send(boost::system::error_code{});
                                            });
        EXPECT_EQ(Result, Prism::Runtime::WorkerDispatchResult::Accepted);
        if (Result != Prism::Runtime::WorkerDispatchResult::Accepted)
            co_return;
        co_await State->Executed->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_FALSE(Error);
        State->Completed = !Error;
        State->Watchdog.cancel();
    }

    /**
     * @brief 等待一次邮箱可用或关闭通知。
     * @param State 按值保活的非空测试状态。
     * @return 等待一次通知接收结束并记录结果。
     */
    auto RunSignalWake(std::shared_ptr<DispatchScenario> State)
        -> Net::awaitable<void>
    {
        boost::system::error_code Error;
        co_await State->Available->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        EXPECT_FALSE(Error);
        State->Completed = !Error;
        State->Watchdog.cancel();
    }

    /**
     * @brief 启动超时计时并在超时时关闭测试信号通道。
     * @param State 同步借用并复制到完成回调的非空测试状态。
     */
    auto ArmWatchdog(const std::shared_ptr<DispatchScenario>& State)
        -> void
    {
        State->Watchdog.expires_after(std::chrono::seconds(5));
        State->Watchdog.async_wait(
            [State](const boost::system::error_code Error)
            {
                if (Error)
                    return;
                ADD_FAILURE() << "dispatch notification timed out";
                State->Available->close();
                State->Executed->close();
            });
    }

    /**
     * @brief 构造容量为一的 worker 测试选项。
     * @return 包含固定 worker、代次和邮箱容量的选项。
     */
    auto Options()
        -> Prism::Runtime::Worker::Options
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
