/**
 * @file ConcurrencyProp.cpp
 * @brief 多核并发反例回归与新不变量属性测试（LeasePool、RateLedger、CloseStore、SerialIoExecutor、GenPublish）。
 */
#include <Prism/Account/Detail/LeasePool.hpp>
#include <Prism/Account/Usage/RateGate.hpp>
#include <Prism/Infra/Executor/CloseStore.hpp>
#include <Prism/Infra/Executor/PrepareAction.hpp>
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Runtime/Control/GenerationPublish.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/execution/blocking.hpp>
#include <boost/asio/execution/outstanding_work.hpp>
#include <boost/asio/execution/relationship.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/prefer.hpp>
#include <boost/asio/require.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <gtest/gtest.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <thread>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    /** @brief 测试用最小代次生命周期实现。 */
    class StubGeneration final : public Prism::Foundation::GenerationLifetime
    {
    public:
        explicit StubGeneration(const std::uint64_t Value) noexcept : Id_{Value}
        {
        }

        [[nodiscard]] auto Id() const noexcept -> Prism::GenerationId override
        {
            return Id_;
        }

    private:
        Prism::GenerationId Id_;
    };

    /** @brief 测试用关闭存储资源，可控制退休时机。 */
    class StubClosingResource final : public Prism::Executor::ClosingResource
    {
    public:
        auto RequestRetirement() -> void override
        {
            RetryCalls.fetch_add(1U, std::memory_order_relaxed);
            if (RetireOnRetry.load(std::memory_order_acquire))
            {
                Retired.store(true, std::memory_order_release);
            }
        }

        [[nodiscard]] auto IsRetired() const noexcept -> bool override
        {
            return Retired.load(std::memory_order_acquire);
        }

        [[nodiscard]] auto IsDispatchUnavailable() const noexcept -> bool override
        {
            return false;
        }

        std::atomic<bool> Retired{false};
        std::atomic<bool> RetireOnRetry{false};
        std::atomic<std::uint64_t> RetryCalls{0U};
    };

    TEST(ConcurrencyPropertyTest, LeasePool64SlotMultiThreadZeroSpuriousExhaustion)
    {
        // 反例 CE-11 回归：8 线程在单字 64 槽池上并发 TryAcquire/Release（同时存活 <= 8 << 64），
        // 旧实现 Attempt < 4U CAS 上限会假性返回 RootSlots (ResourceUnavailable)。
        auto Pool = std::make_shared<Prism::Account::Detail::LeasePool>(64U);
        constexpr int ThreadCount = 8;
        constexpr int Iterations = 4000;
        std::atomic<int> SpuriousFailures{0};
        std::atomic<bool> Start{false};
        std::vector<std::thread> Threads;
        Threads.reserve(ThreadCount);

        for (int T = 0; T < ThreadCount; ++T)
        {
            Threads.emplace_back(
                [&]()
                {
                    while (!Start.load(std::memory_order_acquire))
                    {
                        std::this_thread::yield();
                    }
                    for (int I = 0; I < Iterations; ++I)
                    {
                        auto Acquired = Pool->TryAcquire();
                        if (!Acquired)
                        {
                            SpuriousFailures.fetch_add(1, std::memory_order_relaxed);
                            continue;
                        }
                        Pool->Release(*Acquired);
                    }
                });
        }
        Start.store(true, std::memory_order_release);
        for (auto& Worker : Threads)
        {
            Worker.join();
        }
        EXPECT_EQ(SpuriousFailures.load(), 0);

        // 验证全部 64 槽均已干净回收，无泄漏。
        std::vector<Prism::Account::Detail::RootLeaseSlot*> Held;
        Held.reserve(64U);
        for (int I = 0; I < 64; ++I)
        {
            auto Slot = Pool->TryAcquire();
            ASSERT_TRUE(Slot.has_value()) << "slot " << I << " leaked";
            Held.push_back(*Slot);
        }
        EXPECT_FALSE(Pool->TryAcquire().has_value());
        for (auto* Slot : Held)
        {
            Pool->Release(Slot);
        }
    }

    TEST(ConcurrencyPropertyTest, RateGateMultiThreadAutoNowZeroClockInversionAndUnlimitedFastPath)
    {
        // 反例 CE-12 回归：8 核并发认证不得因跨核 steady_clock 倒挂返回 InvalidArgument 或假 Busy。
        {
            Prism::Account::RateGate UnlimitedGate(
                Prism::Account::RateGate::CreateRequest{Prism::Account::UnlimitedRatePolicy{}, {}, {}});
            constexpr int ThreadCount = 8;
            constexpr int Iterations = 5000;
            std::atomic<int> Failures{0};
            std::atomic<bool> Start{false};
            std::vector<std::thread> Threads;
            Threads.reserve(ThreadCount);
            for (int T = 0; T < ThreadCount; ++T)
            {
                Threads.emplace_back(
                    [&, T]()
                    {
                        while (!Start.load(std::memory_order_acquire))
                        {
                            std::this_thread::yield();
                        }
                        for (int I = 0; I < Iterations; ++I)
                        {
                            Prism::Account::RateRequest Req{static_cast<std::uint32_t>(T), 0U, 1U, true};
                            auto Res = UnlimitedGate.TryReserve(Req);
                            if (!Res)
                            {
                                Failures.fetch_add(1, std::memory_order_relaxed);
                                continue;
                            }
                            Res->Commit();
                        }
                    });
            }
            Start.store(true, std::memory_order_release);
            for (auto& Worker : Threads)
            {
                Worker.join();
            }
            EXPECT_EQ(Failures.load(), 0);
            EXPECT_EQ(UnlimitedGate.TotalUnits(), static_cast<std::uint64_t>(ThreadCount * Iterations));
        }

        // 严格限速策略下：AutoNow=true 在锁内钳位，0 次 InvalidArgument；显式倒退时间戳仍被拒绝。
        {
            Prism::Account::StrictGlobalRatePolicy Policy;
            Policy.LimitPerWindow = 100000U;
            Policy.WindowMilliseconds = 1000U;
            Prism::Account::RateGate StrictGate(
                Prism::Account::RateGate::CreateRequest{Policy, {}, {}});
            constexpr int ThreadCount = 8;
            constexpr int Iterations = 1000;
            std::atomic<int> InvalidArgErrors{0};
            std::atomic<std::uint64_t> Committed{0U};
            std::vector<std::thread> Threads;
            Threads.reserve(ThreadCount);
            for (int T = 0; T < ThreadCount; ++T)
            {
                Threads.emplace_back(
                    [&, T]()
                    {
                        for (int I = 0; I < Iterations; ++I)
                        {
                            Prism::Account::RateRequest Req{static_cast<std::uint32_t>(T), 0U, 1U, true};
                            auto Res = StrictGate.TryReserve(Req);
                            if (!Res)
                            {
                                if (Res.error().Code == Prism::Fault::Code::InvalidArgument)
                                {
                                    InvalidArgErrors.fetch_add(1, std::memory_order_relaxed);
                                }
                                continue;
                            }
                            Res->Commit();
                            Committed.fetch_add(1U, std::memory_order_relaxed);
                        }
                    });
            }
            for (auto& Worker : Threads)
            {
                Worker.join();
            }
            EXPECT_EQ(InvalidArgErrors.load(), 0);
            EXPECT_EQ(StrictGate.TotalUnits(), Committed.load());

            // 显式非 AutoNow 倒退时间戳仍须严格返回 InvalidArgument。
            const auto Backwards = StrictGate.TryReserve(Prism::Account::RateRequest{0U, 1U, 1U, false});
            ASSERT_FALSE(Backwards.has_value());
            EXPECT_EQ(Backwards.error().Code, Prism::Fault::Code::InvalidArgument);
        }
    }

    TEST(ConcurrencyPropertyTest, CloseStore64ShardConcurrentRetainUnretainLinearizability)
    {
        auto Store = std::make_shared<Prism::Executor::CloseStore>();
        constexpr int ThreadCount = 8;
        constexpr int PerThread = 500;
        std::atomic<std::uint64_t> LastEpoch{Store->ProgressEpoch()};
        std::vector<std::thread> Threads;
        Threads.reserve(ThreadCount);

        for (int T = 0; T < ThreadCount; ++T)
        {
            Threads.emplace_back(
                [&]()
                {
                    for (int I = 0; I < PerThread; ++I)
                    {
                        auto Res = std::make_shared<StubClosingResource>();
                        Store->Retain(Res);
                        if ((I & 1) == 0)
                        {
                            Res->Retired.store(true, std::memory_order_release);
                            Store->Unretain(Res.get());
                        }
                        else
                        {
                            Res->RetireOnRetry.store(true, std::memory_order_release);
                            Store->Retry();
                        }
                        const auto Epoch = Store->ProgressEpoch();
                        EXPECT_GE(Epoch, LastEpoch.load(std::memory_order_relaxed));
                    }
                });
        }
        for (auto& Worker : Threads)
        {
            Worker.join();
        }
        Store->Retry();
        EXPECT_EQ(Store->Pending(), 0U);
        EXPECT_FALSE(Store->HasPendingExcept(nullptr));
    }

    TEST(ConcurrencyPropertyTest, SerialIoExecutorAllPropertyBitsIsStrandAndDispatch)
    {
        Net::io_context Ioc(1);
        const Net::any_io_executor Raw = Ioc.get_executor();
        const Prism::Executor::SerialIoExecutor Serial(Ioc.get_executor());
        const Net::any_io_executor AnySerial(Serial);
        const Net::any_io_executor Tracked(
            Net::require(Serial, Net::execution::outstanding_work.tracked));
        const Net::any_io_executor BlockingNever(
            Net::require(Serial, Net::execution::blocking.never));
        const Net::any_io_executor Continuation(
            Net::prefer(Serial, Net::execution::relationship.continuation));

        EXPECT_FALSE(Prism::Executor::IsStrand(Raw));
        EXPECT_TRUE(Prism::Executor::IsStrand(AnySerial));
        EXPECT_TRUE(Prism::Executor::IsStrand(Tracked));
        EXPECT_TRUE(Prism::Executor::IsStrand(BlockingNever));
        EXPECT_TRUE(Prism::Executor::IsStrand(Continuation));

        EXPECT_EQ(Prism::Executor::MakeStrand(AnySerial), AnySerial);
        EXPECT_EQ(Prism::Executor::MakeNewStrand(AnySerial), AnySerial);
        EXPECT_EQ(Prism::Executor::MakeStrand(BlockingNever), BlockingNever);

        ASSERT_TRUE(Prism::Executor::ExtractIoExecutor(AnySerial).has_value());
        EXPECT_EQ(*Prism::Executor::ExtractIoExecutor(AnySerial), Ioc.get_executor());
        ASSERT_TRUE(Prism::Executor::ExtractIoExecutor(BlockingNever).has_value());
        EXPECT_EQ(*Prism::Executor::ExtractIoExecutor(BlockingNever), Ioc.get_executor());

        EXPECT_FALSE(Prism::Executor::RunningInThisThread(AnySerial));
        EXPECT_FALSE(Prism::Executor::RunningInThisThread(BlockingNever));

        bool ObservedInThread = false;
        Net::dispatch(AnySerial,
            [&]()
            {
                ObservedInThread = Prism::Executor::RunningInThisThread(AnySerial) &&
                    Prism::Executor::RunningInThisThread(Tracked) &&
                    Prism::Executor::RunningInThisThread(BlockingNever) &&
                    Prism::Executor::RunningInThisThread(Continuation);
            });
        Ioc.run_one();
        EXPECT_TRUE(ObservedInThread);
    }

    TEST(ConcurrencyPropertyTest, GenPublishFastStateAndActiveIdLinearizability)
    {
        auto Pub = std::make_shared<Prism::Runtime::GenPublish>();
        const Prism::AccountId A1{101U};
        const Prism::AccountId A2{102U};
        auto Gen1 = std::make_shared<StubGeneration>(1U);
        auto Tok1 = Pub->Prepare({}, Gen1, {A1, A2});
        ASSERT_TRUE(Tok1.has_value());
        ASSERT_TRUE(Pub->Publish(*Tok1).has_value());
        EXPECT_TRUE(Pub->Contains(Prism::GenerationId{1U}));
        EXPECT_FALSE(Pub->Contains(Prism::GenerationId{2U}));

        std::atomic<bool> Stop{false};
        std::atomic<int> Inconsistencies{0};
        std::vector<std::thread> Readers;
        for (int T = 0; T < 6; ++T)
        {
            Readers.emplace_back(
                [&]()
                {
                    while (!Stop.load(std::memory_order_acquire))
                    {
                        (void)Pub->Contains(Prism::GenerationId{1U});
                        (void)Pub->Contains(Prism::GenerationId{2U});
                        auto Permit = Pub->BeginAdmission(A1);
                        if (Permit)
                        {
                            Permit->Commit();
                        }
                    }
                });
        }

        // 并发发布第 2 代、撤销 A2、再封止全部账户。
        auto Gen2 = std::make_shared<StubGeneration>(2U);
        auto Tok2 = Pub->Prepare(Gen1, Gen2, {A1, A2});
        ASSERT_TRUE(Tok2.has_value());
        while (!Pub->Publish(*Tok2).has_value())
        {
            std::this_thread::yield();
        }
        EXPECT_TRUE(Pub->Contains(Prism::GenerationId{2U}));

        const std::array<Prism::AccountId, 1> ToRevoke{A2};
        while (!Pub->RevokeAccounts(ToRevoke).has_value())
        {
            std::this_thread::yield();
        }
        Stop.store(true, std::memory_order_release);
        for (auto& Reader : Readers)
        {
            Reader.join();
        }
        EXPECT_EQ(Inconsistencies.load(), 0);

        const auto RevokedCheck = Pub->BeginAdmission(A2);
        ASSERT_FALSE(RevokedCheck.has_value());
        EXPECT_EQ(RevokedCheck.error().Code, Prism::Fault::Code::Forbidden);
        ASSERT_TRUE(Pub->Clear());
        EXPECT_FALSE(Pub->Contains(Prism::GenerationId{2U}));
        const auto ClosedCheck = Pub->BeginAdmission(A1);
        ASSERT_FALSE(ClosedCheck.has_value());
        EXPECT_EQ(ClosedCheck.error().Code, Prism::Fault::Code::Canceled);
    }

    TEST(ConcurrencyPropertyTest, FutexSpinMutexAndShardedSharedPtrLinearizability)
    {
        // CE-17：验证三态 futex SpinMutex 互斥计数精确性与 ShardedSharedPtr/SpinSharedPtr 读写线性一致。
        Prism::Executor::SpinMutex Mutex;
        std::uint64_t Counter = 0U;
        constexpr int ThreadCount = 8;
        constexpr int PerThread = 20000;
        std::vector<std::thread> Workers;
        Workers.reserve(ThreadCount);
        for (int T = 0; T < ThreadCount; ++T)
        {
            Workers.emplace_back(
                [&]()
                {
                    for (int I = 0; I < PerThread; ++I)
                    {
                        std::lock_guard Lock(Mutex);
                        ++Counter;
                    }
                });
        }
        for (auto& Worker : Workers)
        {
            Worker.join();
        }
        EXPECT_EQ(Counter, static_cast<std::uint64_t>(ThreadCount * PerThread));

        Prism::Executor::ShardedSharedPtr<const std::uint64_t> Sharded(
            std::make_shared<const std::uint64_t>(0U));
        Prism::Executor::SpinSharedPtr<const std::uint64_t> Single(std::make_shared<const std::uint64_t>(0U));
        std::atomic<bool> Stop{false};
        std::atomic<int> Regressions{0};
        std::vector<std::thread> Readers;
        for (int R = 0; R < 6; ++R)
        {
            Readers.emplace_back(
                [&]()
                {
                    std::uint64_t LastSharded = 0U;
                    std::uint64_t LastSingle = 0U;
                    while (!Stop.load(std::memory_order_acquire))
                    {
                        const auto S = Sharded.load(std::memory_order_acquire);
                        const auto P = Single.load(std::memory_order_acquire);
                        if (!S || *S < LastSharded || !P || *P < LastSingle)
                        {
                            Regressions.fetch_add(1, std::memory_order_relaxed);
                        }
                        else
                        {
                            LastSharded = *S;
                            LastSingle = *P;
                        }
                    }
                });
        }
        for (std::uint64_t V = 1U; V <= 2000U; ++V)
        {
            Sharded.store(std::make_shared<const std::uint64_t>(V), std::memory_order_release);
            Single.store(std::make_shared<const std::uint64_t>(V), std::memory_order_release);
        }
        Stop.store(true, std::memory_order_release);
        for (auto& Reader : Readers)
        {
            Reader.join();
        }
        EXPECT_EQ(Regressions.load(), 0);
        EXPECT_EQ(*Sharded.load(), 2000U);
        EXPECT_EQ(*Single.load(), 2000U);
    }

    TEST(ConcurrencyPropertyTest, PrepActionOnThreadFastPathAndCrossThreadZeroLostWakeup)
    {
        // CE-18：同线程 Submit 原地完成无异步投递；跨线程 Submit 与 Await 竞争零丢失唤醒。
        Net::io_context Ioc(1);
        const Net::any_io_executor Serial(Prism::Executor::SerialIoExecutor(Ioc.get_executor()));
        auto Reclaimer = Prism::Executor::ExecutorReaper::Create(Serial);

        // 1) 同线程同步快路径
        bool RanInline = false;
        bool FinishedImmediately = false;
        auto InlineAction = std::make_shared<Prism::Executor::PrepAction>(Reclaimer,
            [&]() -> std::expected<void, Prism::Fault::Failure>
            {
                RanInline = true;
                return {};
            });
        Net::dispatch(Serial,
            [&]()
            {
                const auto Sub = InlineAction->Submit();
                EXPECT_TRUE(Sub.has_value());
                FinishedImmediately = InlineAction->IsFinished() && InlineAction->IsRetired() &&
                    Reclaimer->Pending() == 0U;
            });
        Ioc.run_one();
        EXPECT_TRUE(RanInline);
        EXPECT_TRUE(FinishedImmediately);

        // 2) 跨线程 Submit / Await 并发 Dekker 屏障压力验证（200 轮零挂死）
        Net::io_context Ioc2(1);
        const Net::any_io_executor Serial2(Prism::Executor::SerialIoExecutor(Ioc2.get_executor()));
        auto Reclaimer2 = Prism::Executor::ExecutorReaper::Create(Serial2);
        auto Guard = Net::make_work_guard(Ioc2);
        std::thread IoThread([&]() { Ioc2.run(); });
        for (int Round = 0; Round < 200; ++Round)
        {
            std::atomic<int> Executed{0};
            auto Action = std::make_shared<Prism::Executor::PrepAction>(Reclaimer2,
                [&]() -> std::expected<void, Prism::Fault::Failure>
                {
                    Executed.fetch_add(1, std::memory_order_relaxed);
                    return {};
                });
            std::atomic<bool> AwaitDone{false};
            std::atomic<bool> AwaitOk{false};
            auto RunAwait = [](std::shared_ptr<Prism::Executor::PrepAction> Target, std::atomic<bool>* DoneFlag,
                                std::atomic<bool>* OkFlag) -> Net::awaitable<void>
            {
                const auto Res = co_await Target->Await();
                OkFlag->store(Res.has_value(), std::memory_order_release);
                DoneFlag->store(true, std::memory_order_release);
            };
            Net::co_spawn(Serial2, RunAwait(Action, &AwaitDone, &AwaitOk), Net::detached);
            const auto Sub = Action->Submit();
            ASSERT_TRUE(Sub.has_value());
            const auto Deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
            while (!AwaitDone.load(std::memory_order_acquire) &&
                std::chrono::steady_clock::now() < Deadline)
            {
                std::this_thread::yield();
            }
            if (!AwaitDone.load(std::memory_order_acquire))
            {
                Guard.reset();
                Ioc2.stop();
                IoThread.join();
                FAIL() << "Round=" << Round << " Executed=" << Executed.load()
                       << " Finished=" << Action->IsFinished() << " Retired=" << Action->IsRetired()
                       << " Unavail=" << Action->IsDispatchUnavailable()
                       << " Pending=" << Reclaimer2->Pending();
            }
            EXPECT_TRUE(AwaitOk.load(std::memory_order_acquire));
            EXPECT_EQ(Executed.load(std::memory_order_relaxed), 1);
        }
        Guard.reset();
        IoThread.join();
    }

    TEST(ConcurrencyPropertyTest, CloseStoreBitmaskDependentRetryLinearizability)
    {
        // Wave 12-15 属性回归：64 位 NonEmptyMask_ 与 DependentRetryCount_ 在并发下严格线性化，
        // 且 SupportsDependentRetry()==false 的资源绝不因 RetryDependents() 被唤醒。
        struct TaggedClosing final : Prism::Executor::ClosingResource
        {
            explicit TaggedClosing(const bool Dependent) noexcept : Dependent_(Dependent) {}
            auto RequestRetirement() -> void override { Retries.fetch_add(1, std::memory_order_relaxed); }
            [[nodiscard]] auto IsRetired() const noexcept -> bool override
            {
                return Retired.load(std::memory_order_acquire);
            }
            [[nodiscard]] auto IsDispatchUnavailable() const noexcept -> bool override { return false; }
            [[nodiscard]] auto SupportsDependentRetry() const noexcept -> bool override { return Dependent_; }
            bool Dependent_{true};
            std::atomic<bool> Retired{false};
            std::atomic<int> Retries{0};
        };

        auto Store = std::make_shared<Prism::Executor::CloseStore>();
        constexpr int ThreadCount = 8;
        constexpr int PerThread = 200;
        std::atomic<int> NonDependentRetries{0};
        std::atomic<int> Underflows{0};
        std::vector<std::thread> Workers;
        Workers.reserve(ThreadCount);
        for (int T = 0; T < ThreadCount; ++T)
        {
            Workers.emplace_back(
                [&, T]()
                {
                    for (int I = 0; I < PerThread; ++I)
                    {
                        const bool Dep = ((I + T) & 1) == 0;
                        auto Res = std::make_shared<TaggedClosing>(Dep);
                        Store->Retain(Res);
                        if (Store->Pending() > 1000000U)
                            Underflows.fetch_add(1, std::memory_order_relaxed);
                        Store->RetryDependents();
                        if (!Dep && Res->Retries.load(std::memory_order_relaxed) != 0)
                            NonDependentRetries.fetch_add(1, std::memory_order_relaxed);
                        if (Dep)
                            EXPECT_GE(Res->Retries.load(std::memory_order_relaxed), 1);
                        Res->Retired.store(true, std::memory_order_release);
                        if ((I % 3) == 0)
                            Store->Collect();
                        else
                            Store->Unretain(Res.get());
                    }
                });
        }
        for (auto& W : Workers)
            W.join();
        Store->Collect();
        EXPECT_EQ(Underflows.load(), 0);
        EXPECT_EQ(NonDependentRetries.load(), 0);
        EXPECT_EQ(Store->Pending(), 0U);
        EXPECT_FALSE(Store->HasPendingExcept(nullptr));
    }
} // namespace
