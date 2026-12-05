/**
 * @file RaceTest.cpp
 * @brief 验证任务取消与完成之间的并发竞态。
 */

#include "TaskHelp.hpp"
#include "TaskAccess.hpp"

#include <Prism/Lifecycle/Task/TaskReg.hpp>

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>

#include <atomic>
#include <barrier>
#include <cstddef>
#include <memory>
#include <thread>
#include <vector>

TEST(TaskLifecycle, MultiThreadCancelAndCompletePublishesOneClassification)
{
    Net::io_context Ioc;
    auto Work = Net::make_work_guard(Ioc);
    Prism::Lifecycle::TaskReg Registry(Ioc.get_executor());
    auto Release = std::make_shared<Signal>(Ioc.get_executor(), 1);
    auto Started = std::make_shared<std::atomic<bool>>(false);
    auto Completed = std::make_shared<std::atomic<bool>>(false);

    auto Task = Registry.SpawnTracked(Request(Identity(Prism::TaskId{})),
                                      WaitForSignalAndMark(Release, Started, Completed));
    ASSERT_TRUE(Task);

    std::vector<std::thread> IoThreads;
    for (std::size_t Index = 0; Index < 2; ++Index)
    {
        IoThreads.emplace_back([&Ioc] { Ioc.run(); });
    }
    while (!Started->load(std::memory_order_acquire))
    {
        Started->wait(false, std::memory_order_acquire);
    }

    std::barrier Gate(3);
    std::atomic<bool> CancelResult{false};
    std::atomic<bool> CompleteResult{false};
    std::thread Canceller(
        [&]
        {
            Gate.arrive_and_wait();
            CancelResult.store(Registry.Cancel(), std::memory_order_release);
        });
    std::thread Completer(
        [&]
        {
            Gate.arrive_and_wait();
            CompleteResult.store(Prism::Lifecycle::TaskAccess::State(*Task)->Complete(),
                                 std::memory_order_release);
        });
    Gate.arrive_and_wait();
    Canceller.join();
    Completer.join();

    EXPECT_TRUE(CancelResult.load(std::memory_order_acquire));
    EXPECT_TRUE(CompleteResult.load(std::memory_order_acquire));
    EXPECT_TRUE(Release->try_send(boost::system::error_code{}));
    while (!Completed->load(std::memory_order_acquire))
    {
        Completed->wait(false, std::memory_order_acquire);
    }
    Work.reset();
    for (auto& IoThread : IoThreads)
    {
        IoThread.join();
    }

    EXPECT_TRUE(Task->IsCompleted());
    EXPECT_EQ(Task->CompletionCount(), 1U);
    EXPECT_EQ(Registry.Stats().Completed, 1U);
    EXPECT_EQ(Registry.Stats().Active, 0U);
    EXPECT_EQ(Registry.Stats().Cancelled + Registry.Stats().Failed +
                  (Registry.Stats().Completed - Registry.Stats().Cancelled - Registry.Stats().Failed),
              1U);
}
