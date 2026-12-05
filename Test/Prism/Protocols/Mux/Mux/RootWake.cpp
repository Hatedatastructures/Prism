/**
 * @file RootWake.cpp
 * @brief 真实 Mux Root 测量窗口的唤醒时序回归。
 */
#include <future>

#include "MatrixCtrl.hpp"

namespace Prism::Testing::MuxRealRoot
{
    /** @brief 协调并观察就绪唤醒竞态的测试状态。 */
    struct RealReadyWakeRace final
    {
        std::shared_ptr<RealMeasureWindow> Window{std::make_shared<RealMeasureWindow>(1U)};
        std::promise<void> PredicateObserved;
        std::promise<void> ReleasePredicate;
        std::promise<void> StatePublished;
        std::promise<void> NotifierReturned;
        std::promise<bool> WaitReturned;
        std::shared_future<void> Release{ReleasePredicate.get_future().share()};
        bool First{true};

        auto Check()
            -> bool
        {
            const auto Ready = RealMatrixWindowReady(Window);
            if (First)
            {
                First = false;
                PredicateObserved.set_value();
                Release.wait();
            }
            return Ready;
        }

        auto Wait()
            -> void
        {
            std::unique_lock Lock(Window->GateMutex);
            const auto Deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
            const auto Ready = Window->GateChanged.wait_until(Lock, Deadline, [this] { return Check(); });
            WaitReturned.set_value(Ready);
        }

        auto Publish()
            -> void
        {
            Window->ReadyOrFailed.fetch_add(1U, std::memory_order_release);
            StatePublished.set_value();
            NotifyRealMeasureWindow(Window);
            NotifierReturned.set_value();
        }
    };

    TEST(MuxRootWake, RealRootMatrixReadyNotificationCannotBeLost)
    {
        RealReadyWakeRace Race;
        auto PredicateObserved = Race.PredicateObserved.get_future();
        auto StatePublished = Race.StatePublished.get_future();
        auto NotifierReturned = Race.NotifierReturned.get_future();
        auto WaitReturned = Race.WaitReturned.get_future();
        std::thread Waiter(&RealReadyWakeRace::Wait, &Race);
        if (PredicateObserved.wait_for(std::chrono::seconds(2)) != std::future_status::ready)
        {
            Race.ReleasePredicate.set_value();
            Waiter.join();
            FAIL() << "waiter did not reach its first predicate";
        }
        std::thread Publisher;
        try
        {
            Publisher = std::thread(&RealReadyWakeRace::Publish, &Race);
        }
        catch (...)
        {
            Race.ReleasePredicate.set_value();
            Race.Window->GateChanged.notify_all();
            Waiter.join();
            throw;
        }
        if (StatePublished.wait_for(std::chrono::seconds(2)) != std::future_status::ready)
        {
            Race.ReleasePredicate.set_value();
            Race.Window->GateChanged.notify_all();
            Publisher.join();
            Waiter.join();
            FAIL() << "publisher did not publish readiness";
        }
        const auto NotifiedBeforeWait =
            NotifierReturned.wait_for(std::chrono::milliseconds(500)) == std::future_status::ready;
        Race.ReleasePredicate.set_value();
        const auto Woken = WaitReturned.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
        if (!Woken)
        {
            Race.Window->GateChanged.notify_all();
        }
        Publisher.join();
        Waiter.join();
        EXPECT_FALSE(NotifiedBeforeWait);
        ASSERT_TRUE(Woken);
        EXPECT_TRUE(WaitReturned.get());
    }

} // namespace Prism::Testing::MuxRealRoot
