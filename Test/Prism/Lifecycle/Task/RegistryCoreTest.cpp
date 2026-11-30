/**
 * @file RegistryCoreTest.cpp
 * @brief 按功能拆分的 GoogleTest 行为契约。
 */

#include "LifecycleTestSupport.hpp"

#include <boost/asio/strand.hpp>
#include <array>
#include <stdexcept>

namespace
{
    /**
     * @brief 执行被取消前置任务的操作体。
     * @param Executed 测试结果槽，保持到 Ioc.run() 完成。
     * @return 标记执行状态的异步操作。
     */
    auto RunCancelledOperation(bool &Executed) -> Net::awaitable<void>
    {
        Executed = true;
        co_return;
    }

    /**
     * @brief 执行一段固定 TaskId 输入的并发生产范围。
     * @param Input 生产者所属 registry、计数槽、结果槽和半开范围。
     */
    struct TaskProductionRange final
    {
        Prism::Lifecycle::TaskRegistry *Registry{};
        std::atomic<std::size_t> *Produced{};
        std::vector<Prism::Lifecycle::TaskHandle> *Tasks{};
        std::uint64_t First{};
        std::uint64_t Last{};
    };

    auto ProduceTasks(TaskProductionRange Input) -> void
    {
        for (std::uint64_t Value = Input.First; Value < Input.Last; ++Value)
        {
            auto Task = Input.Registry->SpawnTracked(
                Request(Identity(Prism::TaskId{Value})),
                []() -> Net::awaitable<void> { co_return; }());
            if (Task)
            {
                Input.Produced->fetch_add(1, std::memory_order_relaxed);
                Input.Tasks->push_back(std::move(*Task));
            }
        }
    }

    struct ConcurrentReservations final
    {
        std::shared_ptr<Prism::Lifecycle::Detail::TaskRegistryState> State;
        std::barrier<> *Start{};
        std::vector<Prism::Lifecycle::TaskReservation> *Reservations{};
        std::atomic<std::size_t> *Failures{};
    };

    auto ReserveConcurrent(ConcurrentReservations Input) -> void
    {
        Input.Start->arrive_and_wait();
        for (std::size_t Index = 0; Index < 128; ++Index)
        {
            auto Reservation = Prism::Lifecycle::TaskReservation::Acquire(Input.State);
            if (Reservation) Input.Reservations->push_back(std::move(*Reservation));
            else Input.Failures->fetch_add(1, std::memory_order_relaxed);
        }
    }

    struct ReclaimerProbeResult final
    {
        bool Invoked{false};
        bool Quarantined{false};
        bool Destroyed{false};
        std::size_t PendingAtDestruction{0};
    };

    struct ReclaimerActionProbe final
    {
        ReclaimerActionProbe(std::weak_ptr<Prism::Executor::ExecutorReclaimer> Value,
            ReclaimerProbeResult &ResultValue)
            : Owner(std::move(Value)), Result(&ResultValue)
        {
        }
        ReclaimerActionProbe(ReclaimerActionProbe &&) noexcept = default;
        ReclaimerActionProbe(const ReclaimerActionProbe &) = delete;
        ~ReclaimerActionProbe()
        {
            if (!Token) return;
            const auto Reclaimer = Owner.lock();
            Result->Destroyed = true;
            Result->PendingAtDestruction = Reclaimer ? Reclaimer->Pending() : 0;
        }
        auto operator()() noexcept -> void { Result->Invoked = true; }
        auto OnQuarantine() noexcept -> void { Result->Quarantined = true; }

        std::weak_ptr<Prism::Executor::ExecutorReclaimer> Owner;
        ReclaimerProbeResult *Result;
        std::unique_ptr<bool> Token{std::make_unique<bool>(true)};
    };
} // namespace

TEST(TaskLifecycle, ReservationsGrowByDemandAndReuseReleasedCapacity)
{
    namespace Lifecycle = Prism::Lifecycle;
    Net::io_context Ioc;
    auto State = std::make_shared<Lifecycle::Detail::TaskRegistryState>(Ioc.get_executor(), nullptr);
    for (const auto &Entry : State->Pool->Segments) EXPECT_EQ(Entry.load(), nullptr);
    std::vector<Lifecycle::TaskReservation> Reservations;
    Reservations.reserve(Lifecycle::Detail::TaskSlotPool::Capacity);
    for (std::size_t Index = 0; Index < Lifecycle::Detail::TaskSlotPool::Capacity; ++Index)
    {
        auto Reservation = Lifecycle::TaskReservation::Acquire(State);
        ASSERT_TRUE(Reservation);
        Reservations.push_back(std::move(*Reservation));
        if (Index == 0) EXPECT_EQ(State->Pool->Segments[1].load(), nullptr);
    }
    auto Full = Lifecycle::TaskReservation::Acquire(State);
    ASSERT_FALSE(Full);
    EXPECT_EQ(Full.error().Code, Prism::Fault::Code::ResourceUnavailable);
    Reservations.pop_back();
    {
        auto Reused = Lifecycle::TaskReservation::Acquire(State);
        ASSERT_TRUE(Reused);
    }
    Reservations.clear();
    EXPECT_EQ(State->Barrier.Active(), 0u);
}

TEST(TaskLifecycle, ConcurrentReservationsPublishDistinctSegments)
{
    namespace Lifecycle = Prism::Lifecycle;
    constexpr std::size_t ProducerCount = 8;
    Net::io_context Ioc;
    auto State = std::make_shared<Lifecycle::Detail::TaskRegistryState>(Ioc.get_executor(), nullptr);
    std::barrier Start(static_cast<std::ptrdiff_t>(ProducerCount));
    std::array<std::vector<Lifecycle::TaskReservation>, ProducerCount> Reservations;
    std::atomic<std::size_t> Failures{0};
    std::vector<std::thread> Producers;
    for (auto &Items : Reservations)
    {
        Items.reserve(128);
        Producers.emplace_back(ReserveConcurrent, ConcurrentReservations{State, &Start, &Items, &Failures});
    }
    for (auto &Producer : Producers) Producer.join();
    EXPECT_EQ(Failures.load(), 0u);
    EXPECT_EQ(State->Barrier.Active(), ProducerCount * 128);
    for (auto &Items : Reservations) Items.clear();
    EXPECT_EQ(State->Barrier.Active(), 0u);
}

TEST(TaskLifecycle, CancelBeforeStartSkipsOperationAndCompletesOnce)
    {
        Net::io_context Ioc;
        Prism::Lifecycle::TaskRegistry Registry(Ioc.get_executor());
        bool Executed = false;

        auto Task = Registry.SpawnTracked(
            Request(Identity()),
            RunCancelledOperation(Executed));
        ASSERT_TRUE(Task);

        (void)Registry.Cancel();
        const auto Failure = RunDrain(Ioc, Registry.Drain());

        ASSERT_TRUE(Failure);
        EXPECT_FALSE(Executed);
        EXPECT_TRUE(Task->IsCompleted());
        EXPECT_EQ(Task->Result().Outcome, Prism::Lifecycle::TaskOutcome::Cancelled);
        EXPECT_EQ(Task->CompletionCount(), 1U);
        EXPECT_EQ(Registry.Stats().Active, 0U);
        EXPECT_EQ(Registry.Stats().Completed, 1U);
        EXPECT_EQ(Registry.Stats().Cancelled, 1U);
    }

TEST(TaskLifecycle, ParentCancellationPropagatesToChildDomain)
    {
        Net::io_context Ioc;
        auto Parent = std::make_shared<Prism::Lifecycle::CancellationDomain>(Ioc.get_executor());
        auto Child = Parent->CreateChild();

        ASSERT_NE(Child, nullptr);
        EXPECT_FALSE(Child->IsCancelled());
        EXPECT_TRUE(Parent->Cancel());
        Ioc.run();
        EXPECT_TRUE(Parent->IsCancelled());
        EXPECT_TRUE(Child->IsCancelled());
        EXPECT_FALSE(Parent->Cancel());
        EXPECT_FALSE(Child->Cancel());
    }

TEST(TaskLifecycle, ChildRetainsCancellationRequestAfterParentScopeEnds)
    {
        Net::io_context Ioc;
        std::shared_ptr<Prism::Lifecycle::CancellationDomain> Child;
        {
            auto Parent = std::make_shared<Prism::Lifecycle::CancellationDomain>(Ioc.get_executor());
            Parent->RequestCancellation();
            Child = Parent->CreateChild();
            ASSERT_NE(Child, nullptr);
            Ioc.run();
        }

        EXPECT_TRUE(Child->IsCancellationRequested());
        EXPECT_FALSE(Child->IsCancelled());
    }

TEST(TaskLifecycle, ParentCancellationRequestPreventsTaskStateStart)
    {
        Net::io_context Ioc;
        auto Parent = std::make_shared<Prism::Lifecycle::CancellationDomain>(Ioc.get_executor());
        auto RegistryDomain = Parent->CreateChild();
        auto TaskDomain = RegistryDomain->CreateChild();
        auto Task = std::make_shared<Prism::Lifecycle::TaskState>(
            Prism::Lifecycle::TaskState::Options{Identity(), TaskDomain, {}, false, {}});

        Parent->RequestCancellation();
        const auto Started = Task->TryStart();
        if (Started)
        {
            (void)Task->Complete();
        }
        Ioc.run();

        EXPECT_TRUE(TaskDomain->IsCancellationRequested());
        EXPECT_FALSE(Started);
        EXPECT_TRUE(Task->IsCancelRequested());
    }

TEST(TaskLifecycle, CancellationStatePrecedesDomainSignalOnMultiThreadExecutor)
    {
        Net::io_context Ioc;
        auto Work = Net::make_work_guard(Ioc);
        auto Release = std::make_shared<Signal>(Ioc.get_executor(), 1);
        auto Started = std::make_shared<std::atomic<bool>>(false);
        auto Completed = std::make_shared<std::atomic<bool>>(false);
        auto CancelStateAtHook = std::make_shared<std::promise<bool>>();
        auto CancelStateFuture = CancelStateAtHook->get_future();
        auto TaskState = std::make_shared<std::weak_ptr<Prism::Lifecycle::TaskState>>();
        Prism::Lifecycle::TaskRegistry Registry(Ioc.get_executor());
        auto Task = Registry.SpawnTracked(
            Request(
                Identity(),
                [TaskState, CancelStateAtHook]
                {
                    const auto Value = TaskState->lock();
                    CancelStateAtHook->set_value(Value && Value->IsCancelRequested());
                }),
            WaitForSignalAndMark(Release, Started, Completed));
        ASSERT_TRUE(Task);
        *TaskState = Prism::Lifecycle::TaskHandleTestAccess::State(*Task);

        std::thread IoThread([&Ioc] { Ioc.run(); });
        while (!Started->load(std::memory_order_acquire))
        {
            Started->wait(false, std::memory_order_acquire);
        }

        EXPECT_TRUE(Registry.Cancel());
        const auto CancelStatus = CancelStateFuture.wait_for(std::chrono::seconds(1));
        std::optional<bool> CancelledBeforeSignal;
        if (CancelStatus == std::future_status::ready)
        {
            CancelledBeforeSignal = CancelStateFuture.get();
        }

        (void)Release->try_send(boost::system::error_code{});
        auto DrainReady = std::make_shared<std::promise<std::exception_ptr>>();
        auto DrainFuture = DrainReady->get_future();
        Net::co_spawn(
            Ioc, Registry.Drain(),
            [DrainReady](std::exception_ptr Failure,
                         std::expected<void, Prism::Fault::Failure> Result)
            {
                DrainReady->set_value(Failure || !Result
                                          ? std::make_exception_ptr(std::runtime_error("drain blocked"))
                                          : std::exception_ptr{});
            });
        const auto DrainStatus = DrainFuture.wait_for(std::chrono::seconds(1));
        if (DrainStatus != std::future_status::ready)
        {
            Ioc.stop();
        }
        Work.reset();
        IoThread.join();

        EXPECT_EQ(CancelStatus, std::future_status::ready);
        ASSERT_TRUE(CancelledBeforeSignal.has_value());
        EXPECT_TRUE(*CancelledBeforeSignal);
        ASSERT_EQ(DrainStatus, std::future_status::ready);
        EXPECT_EQ(DrainFuture.get(), nullptr);
        EXPECT_TRUE(Completed->load(std::memory_order_acquire));
        EXPECT_TRUE(Task->IsCompleted());
    }

TEST(TaskLifecycle, CancelAndCompleteRaceCountsOneCompletion)
    {
        Net::io_context Ioc;
        Prism::Lifecycle::TaskRegistry Registry(Ioc.get_executor());
        auto Release = std::make_shared<Signal>(Ioc.get_executor(), 1);
        std::size_t CancelCalls = 0;

        auto Task = Registry.SpawnTracked(
            Request(Identity(), [&CancelCalls] { ++CancelCalls; }),
            WaitForSignal(Release));
        ASSERT_TRUE(Task);

        Net::post(Ioc, [&Registry] { (void)Registry.Cancel(); });
        Net::post(Ioc, [Release] { Release->try_send(boost::system::error_code{}); });

        const auto Failure = RunDrain(Ioc, Registry.Drain());

        ASSERT_TRUE(Failure);
        EXPECT_TRUE(Task->IsCompleted());
        EXPECT_EQ(Task->CompletionCount(), 1U);
        EXPECT_EQ(Registry.Stats().Active, 0U);
        EXPECT_EQ(Registry.Stats().Completed, 1U);
        EXPECT_TRUE(Task->Result().Outcome == Prism::Lifecycle::TaskOutcome::Cancelled ||
                    Task->Result().Outcome == Prism::Lifecycle::TaskOutcome::Succeeded);
        EXPECT_EQ(CancelCalls,
                  Task->Result().Outcome == Prism::Lifecycle::TaskOutcome::Cancelled ? 1U : 0U);
        EXPECT_EQ(Registry.Stats().Cancelled + Registry.Stats().Failed +
                      (Registry.Stats().Completed - Registry.Stats().Cancelled -
                       Registry.Stats().Failed),
                  1U);
    }

TEST(TaskLifecycle, ExceptionCompletionReportsTheOriginalFailureOnce)
    {
        Net::io_context Ioc;
        std::size_t FailureCalls = 0;
        Prism::Fault::Code ObservedFailure = Prism::Fault::Code::Success;
        Prism::Lifecycle::TaskRegistry Registry(
            Ioc.get_executor(),
            [&FailureCalls, &ObservedFailure](
                const Prism::Lifecycle::TaskIdentity &, Prism::Fault::Failure Failure)
            {
                ++FailureCalls;
                ObservedFailure = Failure.Code;
            });

        auto Task = Registry.SpawnTracked(
            Request(Identity()),
            []() -> Net::awaitable<void>
            {
                throw std::runtime_error("lifecycle failure");
                co_return;
            }());
        ASSERT_TRUE(Task);

        const auto Failure = RunDrain(Ioc, Registry.Drain());

        ASSERT_TRUE(Failure);
        EXPECT_EQ(FailureCalls, 1U);
        EXPECT_EQ(ObservedFailure, Prism::Fault::Code::IoError);
        EXPECT_EQ(Task->Result().Outcome, Prism::Lifecycle::TaskOutcome::Failed);
        EXPECT_EQ(Task->CompletionCount(), 1U);
        EXPECT_EQ(Registry.Stats().Failed, 1U);
        EXPECT_EQ(Registry.Stats().Active, 0U);
    }

TEST(TaskLifecycle, CompletionBeforeQueuedStartStillReportsFailureExactlyOnce)
    {
        Net::io_context Ioc;
        std::size_t FailureCalls = 0;
        Prism::Fault::Code ObservedFailure = Prism::Fault::Code::Success;
        Prism::Lifecycle::TaskRegistry Registry(Ioc.get_executor(),
            [&FailureCalls, &ObservedFailure](
                const Prism::Lifecycle::TaskIdentity &, Prism::Fault::Failure Failure)
            {
                ++FailureCalls;
                ObservedFailure = Failure.Code;
            });
        bool Executed = false;
        auto Operation = [&Executed]() -> Net::awaitable<void>
        { Executed = true; co_return; };
        auto Task = Registry.SpawnTracked(Request(Identity()), Operation());
        ASSERT_TRUE(Task);
        const Prism::Fault::Failure Original{Prism::Fault::Code::IoError};
        ASSERT_TRUE(Prism::Lifecycle::TaskHandleTestAccess::State(*Task)->Complete(Original));
        EXPECT_FALSE(Prism::Lifecycle::TaskHandleTestAccess::State(*Task)->Complete(Original));
        const auto DrainFailure = RunDrain(Ioc, Registry.Drain());
        EXPECT_TRUE(DrainFailure);
        EXPECT_FALSE(Executed);
        EXPECT_EQ(Task->CompletionCount(), 1U);
        EXPECT_EQ(Registry.Stats().Started, 0U);
        EXPECT_EQ(Registry.Stats().Active, 0U);
        EXPECT_EQ(Registry.Stats().Completed, 1U);
        EXPECT_EQ(Registry.Stats().Failed, 1U);
        EXPECT_EQ(FailureCalls, 1U);
        EXPECT_EQ(ObservedFailure, Prism::Fault::Code::IoError);
    }

TEST(TaskLifecycle, DrainWaitsForTheActualActiveCounterToReachZero)
    {
        Net::io_context Ioc;
        Prism::Lifecycle::TaskRegistry Registry(Ioc.get_executor());
        auto Release = std::make_shared<Signal>(Ioc.get_executor(), 1);
        auto DrainFinished = std::make_shared<bool>(false);
        bool ObservedPending = false;

        auto Task = Registry.SpawnTracked(Request(Identity()), WaitForSignal(Release));
        ASSERT_TRUE(Task);
        (void)Registry.Cancel();

        Net::co_spawn(
            Ioc,
            Registry.Drain(),
            [DrainFinished](std::exception_ptr Failure,
                            std::expected<void, Prism::Fault::Failure> Result)
            {
                EXPECT_FALSE(Failure);
                EXPECT_TRUE(Result);
                *DrainFinished = true;
            });
        Net::post(
            Ioc,
            [&ObservedPending, Release]
            {
                ObservedPending = true;
                Release->try_send(boost::system::error_code{});
            });

        const auto Failure = RunCoro(Ioc, []() -> Net::awaitable<void> { co_return; }());

        ASSERT_EQ(Failure, nullptr);
        EXPECT_TRUE(ObservedPending);
        EXPECT_TRUE(*DrainFinished);
        EXPECT_EQ(Registry.Stats().Active, 0U);
    }

TEST(TaskLifecycle, RegistryTeardownQuarantinesLateCompletion)
    {
        Net::io_context Ioc;
        std::size_t FailureCalls = 0;
        std::optional<Prism::Lifecycle::TaskHandle> Task;

        {
            auto Registry = std::make_unique<Prism::Lifecycle::TaskRegistry>(
                Ioc.get_executor(),
                [&FailureCalls](const Prism::Lifecycle::TaskIdentity &, Prism::Fault::Failure)
                { ++FailureCalls; });
            auto Submitted = Registry->SpawnTracked(
                Request(Identity()),
                []() -> Net::awaitable<void>
                {
                    co_return;
                }());
            ASSERT_TRUE(Submitted);
            Task.emplace(std::move(*Submitted));
        }

        EXPECT_EQ(Task->Result().Outcome, Prism::Lifecycle::TaskOutcome::Pending);
        (void)Prism::Lifecycle::TaskHandleTestAccess::State(*Task)->Complete();
        Ioc.run();
        EXPECT_EQ(Task->Result().Outcome, Prism::Lifecycle::TaskOutcome::Succeeded);
        EXPECT_EQ(Task->CompletionCount(), 1U);
        EXPECT_EQ(FailureCalls, 0U);
    }

TEST(TaskLifecycle, ReclaimerRunsOnBoundExecutorAndQuarantinesQueuedWork)
    {
        Net::io_context Ioc;
        auto Reclaimer = Prism::Executor::ExecutorReclaimer::Create(Ioc.get_executor());
        const auto Caller = std::this_thread::get_id();
        std::thread::id ExecutorThread;
        std::atomic<bool> Posted{false};
        std::atomic<bool> Accepted{false};

        std::thread Producer(
            [&Reclaimer, &ExecutorThread, &Posted, &Accepted]
            {
                Accepted.store(static_cast<bool>(Reclaimer->Post(
                    [&ExecutorThread, &Posted]
                    {
                        ExecutorThread = std::this_thread::get_id();
                        Posted.store(true, std::memory_order_release);
                    })),
                    std::memory_order_release);
            });
        Producer.join();
        ASSERT_TRUE(Accepted.load(std::memory_order_acquire));
        Ioc.run();

        EXPECT_TRUE(Posted.load(std::memory_order_acquire));
        EXPECT_EQ(ExecutorThread, Caller);

        Ioc.restart();
        Posted.store(false, std::memory_order_release);
        ASSERT_TRUE(Reclaimer->Post([&Posted] { Posted.store(true, std::memory_order_release); }));
        Reclaimer->Quarantine();
        Ioc.run();

        EXPECT_FALSE(Posted.load(std::memory_order_acquire));
        EXPECT_EQ(Reclaimer->QuarantinedCount(), 1U);
        EXPECT_EQ(Reclaimer->Pending(), 0U);
    }

TEST(TaskLifecycle, ReclaimerRemainsAliveUntilPostedHandlerIsDestroyed)
    {
        Net::io_context Ioc;
        auto Reclaimer = Prism::Executor::ExecutorReclaimer::Create(Ioc.get_executor());
        std::weak_ptr<Prism::Executor::ExecutorReclaimer> Weak = Reclaimer;
        bool Invoked = false;
        ASSERT_TRUE(Reclaimer->Post([&Weak, &Invoked]
        {
            EXPECT_FALSE(Weak.expired());
            Invoked = true;
        }));
        EXPECT_EQ(Reclaimer->Pending(), 1U);
        Reclaimer.reset();
        EXPECT_FALSE(Weak.expired());
        Ioc.run();
        EXPECT_TRUE(Invoked);
        EXPECT_TRUE(Weak.expired());
    }

TEST(TaskLifecycle, ReclaimerIsolationDoesNotQuarantineAnotherOwner)
    {
        Net::io_context Ioc;
        auto First = Prism::Executor::ExecutorReclaimer::Create(Ioc.get_executor());
        auto Second = Prism::Executor::ExecutorReclaimer::Create(Ioc.get_executor());
        bool Invoked = false;
        First->Quarantine();
        EXPECT_FALSE(First->Post([] {}));
        ASSERT_TRUE(Second->Post([&Invoked] { Invoked = true; }));
        Ioc.run();
        EXPECT_TRUE(Invoked);
        EXPECT_FALSE(Second->IsQuarantined());
        EXPECT_EQ(Second->Pending(), 0U);
    }

TEST(TaskLifecycle, ReclaimerReleasesReservationWhenExecutorDropsHandler)
    {
        std::weak_ptr<Prism::Executor::ExecutorReclaimer> Weak;
        bool Invoked = false;
        {
            Net::io_context Ioc;
            auto Reclaimer = Prism::Executor::ExecutorReclaimer::Create(Ioc.get_executor());
            Weak = Reclaimer;
            ASSERT_TRUE(Reclaimer->Post([&Invoked] { Invoked = true; }));
            Reclaimer.reset();
            EXPECT_FALSE(Weak.expired());
        }
        EXPECT_FALSE(Invoked);
        EXPECT_TRUE(Weak.expired());
    }

TEST(TaskLifecycle, ReclaimerKeepsReservationDuringActionDestruction)
    {
        Net::io_context Ioc;
        auto Reclaimer = Prism::Executor::ExecutorReclaimer::Create(Ioc.get_executor());
        std::weak_ptr<Prism::Executor::ExecutorReclaimer> Weak = Reclaimer;
        ReclaimerProbeResult Result;
        ASSERT_TRUE(Reclaimer->Post(ReclaimerActionProbe(Weak, Result)));
        Reclaimer.reset();
        Ioc.run();
        EXPECT_TRUE(Result.Invoked);
        EXPECT_FALSE(Result.Quarantined);
        EXPECT_TRUE(Result.Destroyed);
        EXPECT_EQ(Result.PendingAtDestruction, 1U);
        EXPECT_TRUE(Weak.expired());
    }

TEST(TaskLifecycle, ReclaimerKeepsReservationWhenExecutorDropsAction)
    {
        std::weak_ptr<Prism::Executor::ExecutorReclaimer> Weak;
        ReclaimerProbeResult Result;
        {
            Net::io_context Ioc;
            auto Reclaimer = Prism::Executor::ExecutorReclaimer::Create(Ioc.get_executor());
            Weak = Reclaimer;
            ASSERT_TRUE(Reclaimer->Post(ReclaimerActionProbe(Weak, Result)));
            Reclaimer.reset();
        }
        EXPECT_FALSE(Result.Invoked);
        EXPECT_FALSE(Result.Quarantined);
        EXPECT_TRUE(Result.Destroyed);
        EXPECT_EQ(Result.PendingAtDestruction, 1U);
        EXPECT_TRUE(Weak.expired());
    }

TEST(TaskLifecycle, ReclaimerKeepsReservationWhenActionIsQuarantined)
    {
        Net::io_context Ioc;
        auto Reclaimer = Prism::Executor::ExecutorReclaimer::Create(Ioc.get_executor());
        std::weak_ptr<Prism::Executor::ExecutorReclaimer> Weak = Reclaimer;
        ReclaimerProbeResult Result;
        ASSERT_TRUE(Reclaimer->Post(ReclaimerActionProbe(Weak, Result)));
        Reclaimer->Quarantine();
        Reclaimer.reset();
        Ioc.run();
        EXPECT_FALSE(Result.Invoked);
        EXPECT_TRUE(Result.Quarantined);
        EXPECT_TRUE(Result.Destroyed);
        EXPECT_EQ(Result.PendingAtDestruction, 1U);
        EXPECT_TRUE(Weak.expired());
    }

TEST(TaskLifecycle, ReclaimerKeepsReservationWhenPostIsRejected)
    {
        Net::io_context Ioc;
        auto Reclaimer = Prism::Executor::ExecutorReclaimer::Create(Ioc.get_executor());
        std::weak_ptr<Prism::Executor::ExecutorReclaimer> Weak = Reclaimer;
        ReclaimerProbeResult Result;
        Reclaimer->Quarantine();

        const auto Posted = Reclaimer->Post(ReclaimerActionProbe(Weak, Result));

        EXPECT_FALSE(Posted);
        EXPECT_TRUE(Result.Destroyed);
        EXPECT_EQ(Result.PendingAtDestruction, 1U);
        EXPECT_EQ(Reclaimer->Pending(), 0U);
    }

    TEST(TaskLifecycle, ReclaimerSupportsConcurrentPostsAndQuarantine)
    {
        Net::io_context Ioc;
        auto Reclaimer = Prism::Executor::ExecutorReclaimer::Create(Ioc.get_executor());
        constexpr std::size_t ProducerCount = 4;
        constexpr std::size_t PostsPerProducer = 32;
        constexpr auto TotalPosts = ProducerCount * PostsPerProducer;
        std::barrier Start(static_cast<std::ptrdiff_t>(ProducerCount + 1U));
        std::atomic<std::size_t> Accepted{0};
        std::atomic<std::size_t> Invoked{0};
        std::vector<std::thread> Producers;
        Producers.reserve(ProducerCount);
        const auto PostOne = [&Reclaimer, &Accepted, &Invoked]
        {
            const auto Result =
                Reclaimer->Post([&Invoked] { Invoked.fetch_add(1U, std::memory_order_relaxed); });
            if (Result)
                Accepted.fetch_add(1U, std::memory_order_relaxed);
        };
        for (std::size_t Index = 0; Index < ProducerCount; ++Index)
        {
            Producers.emplace_back(
                [&PostOne, &Start]
                {
                    PostOne();
                    Start.arrive_and_wait();
                    for (std::size_t PostIndex = 1; PostIndex < PostsPerProducer; ++PostIndex)
                        PostOne();
                });
        }
        Start.arrive_and_wait();
        Reclaimer->Quarantine();
        for (auto& Producer : Producers)
            Producer.join();

        EXPECT_GE(Accepted.load(std::memory_order_relaxed), ProducerCount);
        EXPECT_LE(Accepted.load(std::memory_order_relaxed), TotalPosts);
        EXPECT_EQ(Reclaimer->Pending(), Accepted.load(std::memory_order_relaxed));
        Ioc.run();
        EXPECT_EQ(Invoked.load(std::memory_order_relaxed), 0U);
        EXPECT_GE(Reclaimer->QuarantinedCount(), Accepted.load(std::memory_order_relaxed));
        EXPECT_EQ(Reclaimer->Pending(), 0U);
    }

TEST(TaskLifecycle, ReclaimerReleasesStrandActionDuringContextDestruction)
    {
        std::weak_ptr<Prism::Executor::ExecutorReclaimer> Weak;
        ReclaimerProbeResult Result;
        {
            Net::io_context Ioc;
            auto Reclaimer = Prism::Executor::ExecutorReclaimer::Create(Net::make_strand(Ioc));
            Weak = Reclaimer;
            ASSERT_TRUE(Reclaimer->Post(ReclaimerActionProbe(Weak, Result)));
            Reclaimer.reset();
        }
        EXPECT_FALSE(Result.Invoked);
        EXPECT_FALSE(Result.Quarantined);
        EXPECT_TRUE(Result.Destroyed);
        EXPECT_EQ(Result.PendingAtDestruction, 1U);
        EXPECT_TRUE(Weak.expired());
    }

TEST(TaskLifecycle, ReclaimerRecordsActionFailureAndReleasesReservation)
    {
        Net::io_context Ioc;
        auto Reclaimer = Prism::Executor::ExecutorReclaimer::Create(Ioc.get_executor());
        ASSERT_TRUE(Reclaimer->Post([] { throw std::runtime_error("reclaimer action failure"); }));
        Ioc.run();
        EXPECT_EQ(Reclaimer->ActionFailures(), 1U);
        EXPECT_EQ(Reclaimer->Pending(), 0U);
    }

TEST(TaskLifecycle, MultiThreadCancelAndCompletePublishesOneClassification)
    {
        Net::io_context Ioc;
        auto Work = Net::make_work_guard(Ioc);
        Prism::Lifecycle::TaskRegistry Registry(Ioc.get_executor());
        auto Release = std::make_shared<Signal>(Ioc.get_executor(), 1);
        auto Started = std::make_shared<std::atomic<bool>>(false);
        auto Completed = std::make_shared<std::atomic<bool>>(false);

        auto Task = Registry.SpawnTracked(
            Request(Identity(Prism::TaskId{})),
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
                CompleteResult.store(
                    Prism::Lifecycle::TaskHandleTestAccess::State(*Task)->Complete(),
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
        for (auto &IoThread : IoThreads)
        {
            IoThread.join();
        }

        EXPECT_TRUE(Task->IsCompleted());
        EXPECT_EQ(Task->CompletionCount(), 1U);
        EXPECT_EQ(Registry.Stats().Completed, 1U);
        EXPECT_EQ(Registry.Stats().Active, 0U);
        EXPECT_EQ(
            Registry.Stats().Cancelled + Registry.Stats().Failed +
                (Registry.Stats().Completed - Registry.Stats().Cancelled - Registry.Stats().Failed),
            1U);
    }

TEST(TaskLifecycle, MultiThreadProducersUseOneRegistryCommandPath)
    {
        Net::io_context Ioc;
        auto Work = Net::make_work_guard(Ioc);
        Prism::Lifecycle::TaskRegistry Registry(Ioc.get_executor());
        std::atomic<std::size_t> Produced{0};
        std::vector<Prism::Lifecycle::TaskHandle> TasksA;
        std::vector<Prism::Lifecycle::TaskHandle> TasksB;
        std::vector<std::thread> IoThreads;
        for (std::size_t Index = 0; Index < 2; ++Index)
        {
            IoThreads.emplace_back([&Ioc] { Ioc.run(); });
        }

        std::thread ProducerA(
            ProduceTasks,
            TaskProductionRange{&Registry, &Produced, &TasksA, 101, 181});
        std::thread ProducerB(
            ProduceTasks,
            TaskProductionRange{&Registry, &Produced, &TasksB, 201, 281});
        ProducerA.join();
        ProducerB.join();
        (void)Registry.Cancel();
        Work.reset();
        for (auto &IoThread : IoThreads)
        {
            IoThread.join();
        }

        EXPECT_EQ(Produced.load(std::memory_order_acquire), 160U);
        EXPECT_EQ(Registry.Stats().Active, 0U);
        EXPECT_EQ(Registry.Stats().Completed, 160U);
        TasksA.insert(
            TasksA.end(),
            std::make_move_iterator(TasksB.begin()),
            std::make_move_iterator(TasksB.end()));
        for (const auto &Task : TasksA)
        {
            EXPECT_EQ(Task.CompletionCount(), 1U);
        }
    }
