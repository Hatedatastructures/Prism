/**
 * @file SnapshotPoolTest.cpp
 * @brief 验证诊断快照池的按需分配、缓存复用、工厂失败和并发独占交付。
 */

#include <Prism/Foundation/Utility/Diagnose/Detail/AsyncBackendState.hpp>

#include <gtest/gtest.h>

#include <atomic>
#include <barrier>
#include <cstddef>
#include <memory>
#include <mutex>
#include <new>
#include <set>
#include <thread>
#include <utility>
#include <vector>

namespace
{

    namespace Detail = Prism::Diagnose::Detail;

    constexpr std::size_t ConcurrentThreadCount = 8U;
    constexpr std::size_t ConcurrentIterations = 64U;
    constexpr std::size_t ConcurrentPoolLimit = 6U;
    constexpr std::size_t TrimRetainCount = 2U;
    constexpr std::size_t TrimInterval = 8U;

    struct ConcurrentProbe final
    {
        std::atomic<std::size_t> SuccessfulAcquires{0U};
        std::atomic<std::size_t> FailedAcquires{0U};
        std::atomic<std::size_t> Errors{0U};
        std::mutex ActiveGate;
        std::set<Detail::SubmissionSnapshot*> ActiveAddresses;
    };

    [[nodiscard]] auto ReturnNullSnapshot() -> std::unique_ptr<Detail::SubmissionSnapshot>
    {
        return {};
    }

    [[nodiscard]] auto ThrowBadAllocSnapshot() -> std::unique_ptr<Detail::SubmissionSnapshot>
    {
        throw std::bad_alloc{};
    }

    [[nodiscard]] auto TrackActiveAddress(ConcurrentProbe& Probe, Detail::SubmissionSnapshot* Address) -> bool
    {
        std::lock_guard Lock(Probe.ActiveGate);
        const bool Inserted = Probe.ActiveAddresses.insert(Address).second;
        if (!Inserted)
        {
            Probe.Errors.fetch_add(1U, std::memory_order_relaxed);
        }
        return Inserted;
    }

    auto ClearActiveAddress(ConcurrentProbe& Probe, Detail::SubmissionSnapshot* Address) -> void
    {
        std::lock_guard Lock(Probe.ActiveGate);
        Probe.ActiveAddresses.erase(Address);
    }

    auto RunPoolWorker(Detail::SnapshotPool& Pool, ConcurrentProbe& Probe) -> void
    {
        for (std::size_t Iteration = 0U; Iteration < ConcurrentIterations; ++Iteration)
        {
            auto Snapshot = Pool.Acquire();
            if (Snapshot)
            {
                auto* Address = Snapshot->get();
                const bool Tracked = TrackActiveAddress(Probe, Address);
                Probe.SuccessfulAcquires.fetch_add(1U, std::memory_order_relaxed);
                std::this_thread::yield();
                if (Tracked)
                {
                    ClearActiveAddress(Probe, Address);
                }
                Pool.Recycle(std::move(*Snapshot));
            }
            else
            {
                Probe.FailedAcquires.fetch_add(1U, std::memory_order_relaxed);
            }
            if (Iteration % TrimInterval == 0U)
            {
                Pool.Trim(TrimRetainCount);
            }
        }
    }

    TEST(SnapshotPoolTest, AllocatesOnDemandReusesCapacityAndReleasesOnTrim)
    {
        Detail::SnapshotPool Pool(2U);
        EXPECT_EQ(Pool.Allocated(), 0U);

        auto First = Pool.Acquire();
        ASSERT_TRUE(First);
        EXPECT_EQ(Pool.Allocated(), 1U);
        auto* FirstAddress = First->get();

        Pool.Recycle(std::move(*First));
        EXPECT_EQ(Pool.Allocated(), 1U);
        auto Reused = Pool.Acquire();
        ASSERT_TRUE(Reused);
        EXPECT_EQ(Reused->get(), FirstAddress);

        auto Second = Pool.Acquire();
        ASSERT_TRUE(Second);
        EXPECT_EQ(Pool.Allocated(), 2U);
        const auto Exhausted = Pool.Acquire();
        ASSERT_FALSE(Exhausted);
        EXPECT_EQ(Exhausted.error(), Detail::SnapshotAcquireFailure::Capacity);
        EXPECT_EQ(Pool.Allocated(), 2U);

        Pool.Recycle(std::move(*Reused));
        Pool.Recycle(std::move(*Second));
        EXPECT_EQ(Pool.Allocated(), 2U);
        Pool.Trim(1U);
        EXPECT_EQ(Pool.Allocated(), 1U);
        Pool.Trim(0U);
        EXPECT_EQ(Pool.Allocated(), 0U);
    }

    TEST(SnapshotPoolTest, FactoryFailuresReleaseReservedCapacity)
    {
        Detail::SnapshotPool NullPool(1U, &ReturnNullSnapshot);
        EXPECT_EQ(NullPool.Allocated(), 0U);
        const auto NullResult = NullPool.Acquire();
        ASSERT_FALSE(NullResult);
        EXPECT_EQ(NullResult.error(), Detail::SnapshotAcquireFailure::Allocation);
        EXPECT_EQ(NullPool.Allocated(), 0U);

        Detail::SnapshotPool ThrowingPool(1U, &ThrowBadAllocSnapshot);
        EXPECT_EQ(ThrowingPool.Allocated(), 0U);
        const auto ThrowingResult = ThrowingPool.Acquire();
        ASSERT_FALSE(ThrowingResult);
        EXPECT_EQ(ThrowingResult.error(), Detail::SnapshotAcquireFailure::Allocation);
        EXPECT_EQ(ThrowingPool.Allocated(), 0U);
    }

    TEST(SnapshotPoolTest, ConcurrentWorkersReceiveDistinctActiveSnapshots)
    {
        Detail::SnapshotPool Pool(ConcurrentPoolLimit);
        ConcurrentProbe Probe;
        std::barrier StartGate(static_cast<std::ptrdiff_t>(ConcurrentThreadCount));
        std::vector<std::jthread> Workers;
        Workers.reserve(ConcurrentThreadCount);
        for (std::size_t Index = 0U; Index < ConcurrentThreadCount; ++Index)
        {
            Workers.emplace_back(
                [&Pool, &Probe, &StartGate]
                {
                    StartGate.arrive_and_wait();
                    RunPoolWorker(Pool, Probe);
                });
        }
        for (auto& Worker : Workers)
        {
            Worker.join();
        }

        const auto SuccessfulAcquires = Probe.SuccessfulAcquires.load(std::memory_order_relaxed);
        const auto FailedAcquires = Probe.FailedAcquires.load(std::memory_order_relaxed);
        bool ActiveAddressesEmpty = false;
        {
            std::lock_guard Lock(Probe.ActiveGate);
            ActiveAddressesEmpty = Probe.ActiveAddresses.empty();
        }
        EXPECT_EQ(Probe.Errors.load(std::memory_order_relaxed), 0U);
        EXPECT_EQ(SuccessfulAcquires + FailedAcquires, ConcurrentThreadCount * ConcurrentIterations);
        EXPECT_GT(SuccessfulAcquires, ConcurrentThreadCount);
        EXPECT_TRUE(ActiveAddressesEmpty);
        EXPECT_GT(Pool.Allocated(), 0U);

        Pool.Trim(0U);
        EXPECT_EQ(Pool.Allocated(), 0U);
    }

} // namespace
