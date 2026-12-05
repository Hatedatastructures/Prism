/**
 * @file AuditTest.cpp
 * @brief TaskReg 所有者隔离审计。
 */
#include <gtest/gtest.h>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <atomic>
#include <barrier>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <thread>
#include <utility>
#include <vector>

#include <Prism/Lifecycle/Task/TaskReg.hpp>
#include "TaskAccess.hpp"
#include <TestSupport/Fixtures/RegAccess.hpp>

namespace
{
    namespace Net = boost::asio;

    using ReleaseSignal = Net::experimental::concurrent_channel<void(boost::system::error_code)>;

    auto CompleteTask()
        -> boost::asio::awaitable<void>
    {
        co_return;
    }

    [[nodiscard]] auto MakeRequest()
        -> Prism::Lifecycle::TaskRequest
    {
        return {.Context = Prism::Lifecycle::TaskContext{.SessionId = Prism::SessionId{1701},
                                                         .StreamId = Prism::StreamId{1702},
                                                         .WorkerId = Prism::WorkerId{1703},
                                                         .Generation = Prism::GenerationId{1704}},
                .StartOnSubmit = true};
    }

    [[nodiscard]] auto HoldForRelease(std::shared_ptr<ReleaseSignal> Release,
                                      std::shared_ptr<std::atomic<std::size_t>> Started,
                                      std::shared_ptr<std::atomic<std::size_t>> Completed)
        -> Net::awaitable<void>
    {
        Started->fetch_add(1, std::memory_order_release);
        Started->notify_all();
        boost::system::error_code Error;
        co_await Release->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        Completed->fetch_add(1, std::memory_order_release);
        Completed->notify_all();
    }

    [[nodiscard]] auto ReleaseMessages(ReleaseSignal& Release, const std::size_t Count) noexcept
        -> bool
    {
        try
        {
            for (std::size_t Index = 0; Index < Count; ++Index)
                if (!Release.try_send(boost::system::error_code{}))
                    return false;
        }
        catch (...)
        {
            return false;
        }
        return true;
    }

    auto WaitForCount(std::atomic<std::size_t>& Value, const std::size_t Target)
        -> void
    {
        auto Observed = Value.load(std::memory_order_acquire);
        while (Observed < Target)
        {
            Value.wait(Observed, std::memory_order_acquire);
            Observed = Value.load(std::memory_order_acquire);
        }
    }

    auto WaitForFlag(std::atomic<bool>& Value)
        -> void
    {
        auto Observed = Value.load(std::memory_order_acquire);
        while (!Observed)
        {
            Value.wait(Observed, std::memory_order_acquire);
            Observed = Value.load(std::memory_order_acquire);
        }
    }

    /** @brief 记录批量持有任务时的活动峰值和完成增量。 */
    struct HeldBatchResult final
    {
        std::size_t PeakActive{0};
        std::size_t CompletedDelta{0};
    };

    /** @brief 记录驱动注册表退休时的未决数量和尾部动作。 */
    struct RetirementDriveResult final
    {
        std::size_t Pending{0};
        bool TailRan{false};
    };

    [[nodiscard]] auto DriveRegistryRetirement(Net::io_context& Io,
                                               std::shared_ptr<Prism::Executor::ExecReaper>& Reclaimer)
        -> RetirementDriveResult
    {
        std::atomic<bool> TailRan{false};
        Net::post(Reclaimer->Executor(), [&TailRan] { TailRan.store(true, std::memory_order_release); });
        Io.restart();
        Io.run();
        const auto Pending = Reclaimer->Pending();
        Reclaimer.reset();
        return RetirementDriveResult{Pending, TailRan.load(std::memory_order_acquire)};
    }

    [[nodiscard]] auto RunHeldReservationBatch(Net::io_context& Io, Prism::Lifecycle::TaskReg& Registry,
                                               const std::size_t Count)
        -> std::expected<HeldBatchResult, Prism::Fault::Failure>
    {
        auto Release = std::make_shared<ReleaseSignal>(Io.get_executor(), Count);
        auto Started = std::make_shared<std::atomic<std::size_t>>(0);
        auto Completed = std::make_shared<std::atomic<std::size_t>>(0);
        const auto CompletedBefore = Registry.Stats().Completed;
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            auto Submitted =
                Registry.SpawnTracked(MakeRequest(), HoldForRelease(Release, Started, Completed));
            if (!Submitted)
            {
                (void)Registry.Cancel();
                (void)ReleaseMessages(*Release, Count);
                Io.run();
                return std::unexpected(Submitted.error());
            }
        }

        const auto PeakActive = Registry.Stats().Active;
        if (PeakActive != Count)
        {
            (void)Registry.Cancel();
            (void)ReleaseMessages(*Release, Count);
            Io.run();
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        if (!ReleaseMessages(*Release, Count))
        {
            (void)Registry.Cancel();
            Io.run();
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        }

        Io.run();
        const auto After = Registry.Stats();
        const auto CompletedCalls = Completed->load(std::memory_order_acquire);
        if (After.Active != 0 || CompletedCalls != Count)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        const auto CompletedDelta = After.Completed - CompletedBefore;
        if (CompletedDelta != Count)
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        return HeldBatchResult{PeakActive, CompletedDelta};
    }

    /** @brief 保存并发预约场景的任务、信号和计数状态。 */
    struct ReservationScenario final
    {
        static constexpr std::size_t ProducerCount = 8;
        static constexpr std::size_t IoThreadCount = 4;

        ReservationScenario(Prism::Lifecycle::TaskReg& RegistryValue, Net::io_context& Io,
                            const std::size_t Count)
            : Registry(RegistryValue), Release(std::make_shared<ReleaseSignal>(Io.get_executor(), Count)),
              Started(std::make_shared<std::atomic<std::size_t>>(0)),
              Completed(std::make_shared<std::atomic<std::size_t>>(0)),
              InFlight(std::make_shared<std::atomic<std::size_t>>(0)),
              Admitted(std::make_shared<std::atomic<std::size_t>>(0)), StartGate(ProducerCount)
        {
        }

        Prism::Lifecycle::TaskReg& Registry;
        std::shared_ptr<ReleaseSignal> Release;
        std::shared_ptr<std::atomic<std::size_t>> Started;
        std::shared_ptr<std::atomic<std::size_t>> Completed;
        std::atomic<std::size_t> Spawned{0};
        std::atomic<bool> SpawnFailed{false};
        std::shared_ptr<std::atomic<std::size_t>> InFlight;
        std::shared_ptr<std::atomic<std::size_t>> Admitted;
        std::atomic<bool> ChurnFailed{false};
        std::barrier<> StartGate;
    };

    auto ProduceReservations(ReservationScenario& Scenario, const std::size_t Count)
        -> void
    {
        Scenario.StartGate.arrive_and_wait();
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            auto Submitted = Scenario.Registry.SpawnTracked(
                MakeRequest(), HoldForRelease(Scenario.Release, Scenario.Started, Scenario.Completed));
            if (!Submitted)
            {
                Scenario.SpawnFailed.store(true, std::memory_order_release);
                Scenario.SpawnFailed.notify_all();
                return;
            }
            Scenario.Spawned.fetch_add(1, std::memory_order_release);
        }
    }

    /** @brief 交给单个预约任务持有的释放信号和计数器。 */
    struct ChurnTaskInput final
    {
        /** @brief 控制任务退出的共享信号。 */
        std::shared_ptr<ReleaseSignal> Release;
        /** @brief 已启动任务数。 */
        std::shared_ptr<std::atomic<std::size_t>> Started;
        /** @brief 已经过等待的任务数。 */
        std::shared_ptr<std::atomic<std::size_t>> Completed;
        /** @brief 尚未归还的预约数。 */
        std::shared_ptr<std::atomic<std::size_t>> InFlight;
    };

    /**
     * @brief 等待释放信号并记录任务结束和预约归还。
     * @param Input 协程按值持有的信号与计数器。
     * @return 等待接收结束后更新计数；接收出错也会执行收尾。
     */
    [[nodiscard]] auto HoldForChurn(ChurnTaskInput Input)
        -> Net::awaitable<void>
    {
        Input.Started->fetch_add(1, std::memory_order_release);
        Input.Started->notify_all();
        boost::system::error_code Error;
        co_await Input.Release->async_receive(Net::redirect_error(Net::use_awaitable, Error));
        Input.Completed->fetch_add(1, std::memory_order_release);
        Input.Completed->notify_all();
        Input.InFlight->fetch_sub(1, std::memory_order_acq_rel);
        Input.InFlight->notify_all();
    }

    [[nodiscard]] auto AcquireChurnPermit(ReservationScenario& Scenario, const std::size_t Limit) noexcept
        -> bool
    {
        auto Current = Scenario.InFlight->load(std::memory_order_acquire);
        while (!Scenario.ChurnFailed.load(std::memory_order_acquire))
        {
            if (Current >= Limit)
            {
                Scenario.InFlight->wait(Current, std::memory_order_acquire);
                Current = Scenario.InFlight->load(std::memory_order_acquire);
                continue;
            }
            if (Scenario.InFlight->compare_exchange_weak(Current, Current + 1U, std::memory_order_acq_rel,
                                                         std::memory_order_acquire))
                return true;
        }
        return false;
    }

    auto FailChurn(ReservationScenario& Scenario) noexcept
        -> void
    {
        if (!Scenario.ChurnFailed.exchange(true, std::memory_order_acq_rel))
        {
            Scenario.InFlight->notify_all();
            Scenario.Started->notify_all();
        }
    }

    auto ProduceInterleavedReservations(ReservationScenario& Scenario, const std::size_t Count,
                                        const std::size_t Limit)
        -> void
    {
        Scenario.StartGate.arrive_and_wait();
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            if (!AcquireChurnPermit(Scenario, Limit))
                return;
            auto Submitted = Scenario.Registry.SpawnTracked(
                MakeRequest(),
                HoldForChurn({Scenario.Release, Scenario.Started, Scenario.Completed, Scenario.InFlight}));
            if (!Submitted)
            {
                Scenario.InFlight->fetch_sub(1, std::memory_order_acq_rel);
                Scenario.InFlight->notify_all();
                FailChurn(Scenario);
                return;
            }
            Scenario.Admitted->fetch_add(1, std::memory_order_release);
            Scenario.Admitted->notify_all();
            try
            {
                if (!Scenario.Release->try_send(boost::system::error_code{}))
                {
                    FailChurn(Scenario);
                    return;
                }
            }
            catch (...)
            {
                FailChurn(Scenario);
                return;
            }
        }
    }

    [[nodiscard]] auto RunDrainAfterSignal(Prism::Lifecycle::TaskReg& Registry,
                                           std::atomic<bool>& Started)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        Started.store(true, std::memory_order_release);
        Started.notify_all();
        co_return co_await Registry.Drain();
    }

    /** @brief 把排空完成及失败状态写入测试观察量。 */
    struct DrainCompletion final
    {
        std::atomic<bool>& Completed;
        std::atomic<bool>& Failed;

        auto operator()(const std::exception_ptr Error,
                        const std::expected<void, Prism::Fault::Failure> Result) noexcept
            -> void
        {
            Failed.store(Error || !Result, std::memory_order_release);
            Completed.store(true, std::memory_order_release);
            Completed.notify_all();
        }
    };

    /**
     * @brief 使用测试种子覆盖任务标识分配序列。
     * @details 离开作用域时恢复原序列。
     */
    class NextTaskIdGuard final
    {
    public:
        explicit NextTaskIdGuard(const std::uint64_t Seed)
            : Saved_(Prism::Lifecycle::RegAccess::ExchangeNextId(Seed))
        {
        }

        ~NextTaskIdGuard()
        {
            (void)Prism::Lifecycle::RegAccess::ExchangeNextId(Saved_);
        }

    private:
        std::uint64_t Saved_;
    };
}

TEST(OwnershipAudit, TaskRegistryDanglingOwner)
{
    auto IoContext = std::make_unique<boost::asio::io_context>();
    NextTaskIdGuard IdGuard{701U};
    std::optional<Prism::Lifecycle::TaskHandle> Task;
    {
        Prism::Lifecycle::TaskReg Registry(IoContext->get_executor());
        auto Submitted = Registry.SpawnTracked(
            Prism::Lifecycle::TaskRequest{
                .Context = Prism::Lifecycle::TaskContext{.SessionId = Prism::SessionId{701},
                                                         .StreamId = Prism::StreamId{701},
                                                         .WorkerId = Prism::WorkerId{701},
                                                         .Generation = Prism::GenerationId{701}},
                .Cancel = {},
                .StartOnSubmit = true},
            CompleteTask());
        ASSERT_TRUE(Submitted);
        Task.emplace(std::move(*Submitted));
    } // registry 析构；排队任务由 Lifecycle owner 隔离

    IoContext->run();
    ASSERT_TRUE(Task.has_value());
    EXPECT_TRUE(Task->IsCompleted());
    EXPECT_EQ(Task->Result().Outcome, Prism::Lifecycle::TaskOutcome::Quarantined);
    EXPECT_EQ(Task->CompletionCount(), 1U);
    const std::weak_ptr<Prism::Lifecycle::TaskState> WeakTask{
        Prism::Lifecycle::TaskAccess::State(*Task)};
    Task.reset();
    EXPECT_TRUE(WeakTask.expired());
    // TaskState 的 cancellation domain 与 reclaimer 借用 executor，先释放再销毁 context。
    IoContext.reset();
}

TEST(TaskRegistryReservationAudit, HoldsTenThousandAndReusesReleasedSlots)
{
    constexpr std::size_t RequiredReservations = 10000U;
    Net::io_context Io;
    std::shared_ptr<Prism::Executor::ExecReaper> RegistryReclaimer;
    std::optional<Prism::Fault::Failure> BatchFailure;
    {
        Prism::Lifecycle::TaskReg Registry(Io.get_executor());
        RegistryReclaimer = Registry.Reclaimer();

        const auto First = RunHeldReservationBatch(Io, Registry, RequiredReservations);
        if (!First)
        {
            BatchFailure = First.error();
        }
        else
        {
            EXPECT_EQ(First->PeakActive, RequiredReservations);
            EXPECT_EQ(First->CompletedDelta, RequiredReservations);
            Io.restart();
            const auto Second = RunHeldReservationBatch(Io, Registry, RequiredReservations);
            if (!Second)
            {
                BatchFailure = Second.error();
            }
            else
            {
                EXPECT_EQ(Second->PeakActive, RequiredReservations);
                EXPECT_EQ(Second->CompletedDelta, RequiredReservations);
                EXPECT_EQ(Registry.Stats().Active, 0U);
                EXPECT_EQ(Registry.Stats().Completed, RequiredReservations * 2U);
            }
        }
    }
    const auto Retirement = DriveRegistryRetirement(Io, RegistryReclaimer);
    EXPECT_TRUE(Retirement.TailRan);
    EXPECT_EQ(Retirement.Pending, 0U);
    if (BatchFailure)
        ADD_FAILURE() << Prism::Fault::Describe(BatchFailure->Code);
}

TEST(TaskRegistryReservationAudit, ConcurrentlyHoldsAndReleasesBeforeDrainCompletes)
{
    constexpr std::size_t ConcurrentReservations = 2048U;
    static_assert(ConcurrentReservations % ReservationScenario::ProducerCount == 0U);

    Net::io_context Io;
    std::shared_ptr<Prism::Executor::ExecReaper> RegistryReclaimer;
    bool SetupFailed = false;
    bool DrainCompletedEarly = false;
    bool DrainFailed = false;
    std::size_t FinalActive = 0;
    std::size_t FinalCompleted = 0;
    {
        Prism::Lifecycle::TaskReg Registry(Io.get_executor());
        RegistryReclaimer = Registry.Reclaimer();
        ReservationScenario Scenario(Registry, Io, ConcurrentReservations);
        std::vector<std::thread> Producers;
        Producers.reserve(ReservationScenario::ProducerCount);
        for (std::size_t Index = 0; Index < ReservationScenario::ProducerCount; ++Index)
            Producers.emplace_back(ProduceReservations, std::ref(Scenario),
                                   ConcurrentReservations / ReservationScenario::ProducerCount);
        for (auto& Producer : Producers)
            Producer.join();

        SetupFailed = Scenario.SpawnFailed.load(std::memory_order_acquire) ||
            Scenario.Spawned.load(std::memory_order_acquire) != ConcurrentReservations;
        if (SetupFailed)
        {
            (void)Registry.Cancel();
            (void)ReleaseMessages(*Scenario.Release, ConcurrentReservations);
            Io.run();
        }
        else
        {
            EXPECT_EQ(Registry.Stats().Active, ConcurrentReservations);
            std::vector<std::thread> IoThreads;
            IoThreads.reserve(ReservationScenario::IoThreadCount);
            for (std::size_t Index = 0; Index < ReservationScenario::IoThreadCount; ++Index)
                IoThreads.emplace_back([&Io] { Io.run(); });
            WaitForCount(*Scenario.Started, ConcurrentReservations);

            std::atomic<bool> DrainStarted{false};
            std::atomic<bool> DrainFinished{false};
            std::atomic<bool> DrainErrored{false};
            Net::co_spawn(Io, RunDrainAfterSignal(Registry, DrainStarted),
                          DrainCompletion{DrainFinished, DrainErrored});
            WaitForFlag(DrainStarted);
            DrainCompletedEarly = DrainFinished.load(std::memory_order_acquire);

            constexpr std::size_t FirstRelease = ConcurrentReservations / 2U;
            if (!ReleaseMessages(*Scenario.Release, FirstRelease))
            {
                SetupFailed = true;
            }
            else
            {
                WaitForCount(*Scenario.Completed, FirstRelease);
                DrainCompletedEarly = DrainCompletedEarly || DrainFinished.load(std::memory_order_acquire);
                if (!ReleaseMessages(*Scenario.Release, ConcurrentReservations - FirstRelease))
                    SetupFailed = true;
                else
                {
                    WaitForCount(*Scenario.Completed, ConcurrentReservations);
                    WaitForFlag(DrainFinished);
                    DrainFailed = DrainErrored.load(std::memory_order_acquire);
                }
            }
            Io.stop();
            for (auto& IoThread : IoThreads)
                IoThread.join();
        }

        FinalActive = Registry.Stats().Active;
        FinalCompleted = Registry.Stats().Completed;
    }
    const auto Retirement = DriveRegistryRetirement(Io, RegistryReclaimer);
    EXPECT_TRUE(Retirement.TailRan);
    EXPECT_EQ(Retirement.Pending, 0U);
    EXPECT_FALSE(SetupFailed);
    EXPECT_FALSE(DrainCompletedEarly);
    EXPECT_FALSE(DrainFailed);
    EXPECT_EQ(FinalActive, 0U);
    EXPECT_EQ(FinalCompleted, ConcurrentReservations);
}

TEST(TaskRegistryReservationAudit, ConcurrentInterleavingReusesSlotsWithoutDoubleHolding)
{
    constexpr std::size_t ChurnWindow = 12000U;
    constexpr std::size_t TotalReservations = 24000U;
    static_assert(TotalReservations % ReservationScenario::ProducerCount == 0U);
    static_assert(ChurnWindow < TotalReservations);

    Net::io_context Io;
    std::shared_ptr<Prism::Executor::ExecReaper> RegistryReclaimer;
    bool SetupFailed = false;
    bool DrainFailed = false;
    std::size_t FinalActive = 0;
    std::size_t FinalCompleted = 0;
    std::size_t FinalInFlight = 0;
    {
        Prism::Lifecycle::TaskReg Registry(Io.get_executor());
        RegistryReclaimer = Registry.Reclaimer();
        ReservationScenario Scenario(Registry, Io, ChurnWindow);
        auto Guard = Net::make_work_guard(Io);
        std::vector<std::thread> IoThreads;
        IoThreads.reserve(ReservationScenario::IoThreadCount);
        for (std::size_t Index = 0; Index < ReservationScenario::IoThreadCount; ++Index)
            IoThreads.emplace_back([&Io] { Io.run(); });

        std::vector<std::thread> Producers;
        Producers.reserve(ReservationScenario::ProducerCount);
        for (std::size_t Index = 0; Index < ReservationScenario::ProducerCount; ++Index)
            Producers.emplace_back(ProduceInterleavedReservations, std::ref(Scenario),
                                   TotalReservations / ReservationScenario::ProducerCount, ChurnWindow);
        for (auto& Producer : Producers)
            Producer.join();

        SetupFailed = Scenario.ChurnFailed.load(std::memory_order_acquire) ||
            Scenario.Admitted->load(std::memory_order_acquire) != TotalReservations;
        if (SetupFailed)
            (void)Registry.Cancel();

        std::atomic<bool> DrainStarted{false};
        std::atomic<bool> DrainFinished{false};
        std::atomic<bool> DrainErrored{false};
        Net::co_spawn(Io, RunDrainAfterSignal(Registry, DrainStarted),
                      DrainCompletion{DrainFinished, DrainErrored});
        WaitForFlag(DrainStarted);
        WaitForFlag(DrainFinished);
        DrainFailed = DrainErrored.load(std::memory_order_acquire);

        Io.stop();
        for (auto& IoThread : IoThreads)
            IoThread.join();
        Guard.reset();

        FinalActive = Registry.Stats().Active;
        FinalCompleted = Registry.Stats().Completed;
        FinalInFlight = Scenario.InFlight->load(std::memory_order_acquire);
    }
    const auto Retirement = DriveRegistryRetirement(Io, RegistryReclaimer);
    EXPECT_TRUE(Retirement.TailRan);
    EXPECT_EQ(Retirement.Pending, 0U);
    EXPECT_FALSE(SetupFailed);
    EXPECT_FALSE(DrainFailed);
    EXPECT_EQ(FinalActive, 0U);
    EXPECT_EQ(FinalCompleted, TotalReservations);
    EXPECT_EQ(FinalInFlight, 0U);
}
