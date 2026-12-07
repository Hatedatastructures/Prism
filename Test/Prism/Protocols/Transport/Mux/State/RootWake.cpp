/**
 * @file RootWake.cpp
 * @brief 真实 Mux Root 测量窗口的唤醒时序回归。
 */
#include <chrono>
#include <cstddef>
#include <future>
#include <memory>
#include <mutex>
#include <thread>

#include "../Cause/MatrixCtrl.hpp"

namespace Prism::Testing::MuxRealRoot
{
    enum class WakeSignal
    {
        Ready,
        Completed,
        Failed,
        SamplerBeforeReady,
        SamplerBeforeOutcome
    };

    struct RealReadyWakeRace final
    {
        RealReadyWakeRace(std::size_t Lanes, WakeSignal Signal)
            : Window(std::make_shared<RealMeasureWindow>(Lanes)), Signal(Signal)
        {
            Window->ReadyOrFailed.store(Lanes - 1U);
            Window->MeasureCompleted.store((Lanes - 1U) / 2U);
            Window->MeasureFailed.store(Lanes - 1U - (Lanes - 1U) / 2U);
        }

        std::shared_ptr<RealMeasureWindow> Window;
        WakeSignal Signal;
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
            const bool ReadyGate = Signal == WakeSignal::Ready || Signal == WakeSignal::SamplerBeforeReady;
            bool Ready = false;
            if (ReadyGate)
            {
                Ready = RealMatrixWindowReady(Window);
            }
            else
            {
                Ready = RealMatrixWindowComplete(Window);
            }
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
            switch (Signal)
            {
            case WakeSignal::Ready:
                Window->ReadyOrFailed.fetch_add(1U, std::memory_order_release);
                break;
            case WakeSignal::Completed:
                Window->MeasureCompleted.fetch_add(1U, std::memory_order_release);
                break;
            case WakeSignal::Failed:
                Window->MeasureFailed.fetch_add(1U, std::memory_order_release);
                break;
            case WakeSignal::SamplerBeforeReady:
            case WakeSignal::SamplerBeforeOutcome:
                Window->SamplerFailed.store(true, std::memory_order_release);
                break;
            }
            StatePublished.set_value();
            NotifyRealMeasureWindow(Window);
            NotifierReturned.set_value();
        }
    };

    auto CheckWake(std::size_t Lanes, WakeSignal Signal)
        -> void
    {
        RealReadyWakeRace Race(Lanes, Signal);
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

    TEST(MuxRootWake, RealRootMatrixReadyNotificationCannotBeLost)
    {
        for (const auto Lanes : {1U, 4U})
        {
            for (const auto Signal : {WakeSignal::Ready, WakeSignal::Completed, WakeSignal::Failed,
                     WakeSignal::SamplerBeforeReady, WakeSignal::SamplerBeforeOutcome})
            {
                SCOPED_TRACE(::testing::Message() << Lanes << '/' << static_cast<unsigned>(Signal));
                ASSERT_NO_FATAL_FAILURE(CheckWake(Lanes, Signal));
            }
        }
    }
} // namespace Prism::Testing::MuxRealRoot
