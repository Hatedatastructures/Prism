/**
 * @file RealRootLifecycleTest.cpp
 * @brief 真实 Mux Root 认证失败、failure-before-drain 和收口测试。
 */

#include <future>

#include "RealRootFixture.hpp"
#include "RealRootMatrixControl.hpp"
#include "RealRootMeasurement.hpp"

namespace Prism::Testing::MuxRealRoot
{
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

        auto Check() -> bool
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

        auto Wait() -> void
        {
            std::unique_lock Lock(Window->GateMutex);
            const auto Deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
            const auto Ready = Window->GateChanged.wait_until(Lock, Deadline, [this] { return Check(); });
            WaitReturned.set_value(Ready);
        }

        auto Publish() -> void
        {
            Window->ReadyOrFailed.fetch_add(1U, std::memory_order_release);
            StatePublished.set_value();
            NotifyRealMeasureWindow(Window);
            NotifierReturned.set_value();
        }
    };

    TEST(MuxPerf, RealRootMatrixReadyNotificationCannotBeLost)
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

TEST(MuxPerf, RealRootBadAuthPublishesFailureBeforeDrain)
{
    Net::io_context IoContext;
    auto State = MakeRealRootState(RealRootMode::Smux, IoContext.get_executor());
    State->InvalidPassword = true;
    State->Window = std::make_shared<RealMeasureWindow>(1U);
    bool FailurePublishedBeforeDrain = false;
    std::exception_ptr Failure;
    Net::co_spawn(IoContext, RunRealScenario(State),
                  RealMatrixCompletion{State, &Failure});
    Net::co_spawn(IoContext,
                  ObserveRealFailureBeforeDrain(State, FailurePublishedBeforeDrain),
                  Net::detached);
    Net::co_spawn(IoContext, RootFixture::Watchdog(State->Harness), Net::detached);
    IoContext.run();

    EXPECT_FALSE(Failure);
    EXPECT_FALSE(State->Harness->TimedOut);
    EXPECT_FALSE(State->Authenticated);
    EXPECT_FALSE(State->RootFinished);
    EXPECT_TRUE(State->Drained);
    EXPECT_TRUE(FailurePublishedBeforeDrain);
    EXPECT_EQ(State->Window->MeasureCompleted.load(std::memory_order_acquire), 0U);
    EXPECT_EQ(State->Window->MeasureFailed.load(std::memory_order_acquire), 1U);
}

TEST(MuxPerf, RealRootMatrixFailureInjectionClosesEveryGate)
{
    constexpr std::array<RealMatrixFailurePoint, 5> FailurePoints{
        RealMatrixFailurePoint::BeforeReady,
        RealMatrixFailurePoint::Start,
        RealMatrixFailurePoint::Transfer,
        RealMatrixFailurePoint::End,
        RealMatrixFailurePoint::Close};
    for (const auto FailurePoint : FailurePoints)
    {
        const auto Result = RunRealMatrix(RealMatrixRequest{
            .Mode = RealRootMode::Smux, .Lanes = 1U, .Round = 1U,
            .FailurePoint = FailurePoint});
        ASSERT_TRUE(Result.Prepared);
        ASSERT_FALSE(Result.CloseTimedOut);
        ASSERT_EQ(Result.StartedLanes, 1U);
        ASSERT_EQ(Result.ExitedLanes, 1U);
        ASSERT_EQ(Result.Lanes.size(), 1U);
        const auto &Lane = Result.Lanes.front();
        EXPECT_TRUE(Lane.Failure);
        EXPECT_FALSE(Lane.FailureMessage.empty());
        EXPECT_TRUE(Lane.ScenarioCompleted);
        EXPECT_TRUE(Lane.Exited);
        EXPECT_TRUE(Lane.Drained);
        EXPECT_TRUE(Lane.QuotaZero);
        EXPECT_TRUE(Lane.WeakExpired);
        EXPECT_EQ(Lane.ReadyOrFailed, 1U);
        EXPECT_EQ(Lane.MeasureCompleted + Lane.MeasureFailed, 1U);
        if (FailurePoint == RealMatrixFailurePoint::BeforeReady)
        {
            EXPECT_FALSE(Lane.Ready);
        }
        else
        {
            EXPECT_TRUE(Lane.Ready);
        }
    }
}

TEST(MuxPerf, RealRootMatrixPartialThreadCreationCleansStartedLanes)
{
    const auto Result = RunRealMatrix(RealMatrixRequest{
        .Mode = RealRootMode::Smux, .Lanes = 2U, .Round = 1U,
        .FailurePoint = RealMatrixFailurePoint::ThreadCreation, .FailureLane = 1U});
    ASSERT_FALSE(Result.Prepared);
    ASSERT_TRUE(Result.ThreadCreationFailed);
    ASSERT_FALSE(Result.CloseTimedOut);
    ASSERT_EQ(Result.StartedLanes, 1U);
    ASSERT_EQ(Result.ExitedLanes, 1U);
    ASSERT_EQ(Result.Lanes.size(), 2U);
    EXPECT_TRUE(Result.Lanes[0].Exited);
    EXPECT_TRUE(Result.Lanes[0].ScenarioCompleted);
    EXPECT_TRUE(Result.Lanes[0].Failure);
    EXPECT_FALSE(Result.Lanes[1].Exited);
    EXPECT_FALSE(Result.Lanes[1].ScenarioCompleted);
    EXPECT_TRUE(Result.Lanes[1].Failure);
    EXPECT_EQ(Result.Lanes[1].ReadyOrFailed, 2U);
    EXPECT_EQ(Result.Lanes[1].MeasureCompleted + Result.Lanes[1].MeasureFailed, 2U);
}
} // namespace Prism::Testing::MuxRealRoot
