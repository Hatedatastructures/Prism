/**
 * @file PoolTest.cpp
 * @brief 验证字节池空闲零提交、首次请求提交和按需分段增长。
 */

#include <Prism/Infra/Memory/Pool/Bytes.hpp>

#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <barrier>
#include <cstddef>
#include <cstring>
#include <latch>
#include <random>
#include <set>
#include <thread>
#include <utility>
#include <vector>

namespace
{
    /**
     * @brief 持有字节池租约直到获取失败。
     * @param Pool 由测试持有的字节池。
     * @param Leases 接收当前线程获取的租约。
     */
    auto CollectLeases(Prism::Memory::BytePool& Pool, std::vector<Prism::Memory::OwnedBytes>& Leases)
        -> void
    {
        for (;;)
        {
            auto Lease = Pool.TryAcquire(1U);
            if (!Lease)
            {
                break;
            }
            Leases.push_back(std::move(*Lease));
        }
    }

    /**
     * @brief 按屏障阶段获取和释放字节池租约。
     * @tparam Rounds 每个线程执行的轮数。
     * @param Pool 由测试持有的字节池。
     * @param Phase 同步各线程获取和释放阶段的屏障。
     * @param Failures 当前线程的获取失败次数。
     */
    template <std::size_t Rounds>
    auto ReserveInPhases(Prism::Memory::BytePool& Pool, std::barrier<>& Phase, std::size_t& Failures)
        -> void
    {
        for (std::size_t Round = 0; Round < Rounds; ++Round)
        {
            Phase.arrive_and_wait();
            auto Lease = Pool.TryAcquire(1U);
            if (!Lease)
            {
                ++Failures;
            }
            Phase.arrive_and_wait();
            if (Lease)
            {
                Lease->Release();
            }
            Phase.arrive_and_wait();
        }
    }

    /** @brief 在并发回收时记录整块租约的获取和数据校验结果。 */
    struct ConcurrentReclaimProbe final
    {
        /** @brief 由工作线程与回收线程共同访问的字节池。 */
        Prism::Memory::BytePool Pool{Prism::Memory::BytePoolOptions{.BlockSize = 64U,
            .BlockCount = 8U,
            .InitialBlockCount = 3U,
            .GrowthBlockCount = 3U}};
        /** @brief 控制所有线程开始工作的闩锁。 */
        std::latch Start{1};
        /** @brief 获取租约失败的次数。 */
        std::atomic<std::size_t> Failures{0};
        /** @brief 与写入值不一致的字节数。 */
        std::atomic<std::size_t> Corruptions{0};

        /**
         * @brief 反复获取整块租约并校验写入的数据。
         * @param Index 当前工作线程的索引，用于生成填充值。
         */
        auto Work(const std::size_t Index)
            -> void
        {
            Start.wait();
            for (std::size_t Round = 0; Round < 10000U; ++Round)
            {
                auto Lease = Pool.TryAcquire(64U);
                if (!Lease)
                {
                    Failures.fetch_add(1, std::memory_order_relaxed);
                    continue;
                }
                const auto Value = static_cast<std::byte>(Index + 1U);
                for (auto& Byte : Lease->WritableBytes())
                    Byte = Value;
                for (const auto Byte : Lease->Bytes())
                {
                    if (Byte != Value)
                        Corruptions.fetch_add(1, std::memory_order_relaxed);
                }
            }
        }

        /** @brief 等待开始信号后反复回收空闲块。 */
        auto Maintain()
            -> void
        {
            Start.wait();
            for (std::size_t Round = 0; Round < 30000U; ++Round)
                Pool.ReclaimIdle();
        }
    };

    /** @brief 在并发回收时记录紧凑租约的获取和数据校验结果。 */
    struct ConcurrentCompactProbe final
    {
        /** @brief 由工作线程与回收线程共同访问的字节池。 */
        Prism::Memory::BytePool Pool{Prism::Memory::BytePoolOptions{.BlockSize = 4096U, .BlockCount = 8U}};
        /** @brief 控制所有线程开始工作的闩锁。 */
        std::latch Start{1};
        /** @brief 获取租约失败的次数。 */
        std::atomic<std::size_t> Failures{0};
        /** @brief 与写入值不一致的字节数。 */
        std::atomic<std::size_t> Corruptions{0};
        /** @brief 获取失败时快照容量低于上限的次数。 */
        std::atomic<std::size_t> UnderLimit{0};
        /** @brief 首次获取失败后立即重试成功的次数。 */
        std::atomic<std::size_t> ImmediateRecoveries{0};

        /**
         * @brief 反复获取紧凑租约并校验写入的数据。
         * @param Index 当前工作线程的索引，用于生成填充值。
         */
        auto Work(const std::size_t Index)
            -> void
        {
            Start.wait();
            for (std::size_t Round = 0; Round < 6000U; ++Round)
            {
                auto Lease = Pool.TryAcquireCompact(512U);
                if (!Lease)
                {
                    Failures.fetch_add(1, std::memory_order_relaxed);
                    const auto Snapshot = Pool.Snapshot();
                    if (Snapshot.CapacityBytes < Snapshot.LimitBytes)
                        UnderLimit.fetch_add(1, std::memory_order_relaxed);
                    if (Pool.TryAcquireCompact(512U))
                        ImmediateRecoveries.fetch_add(1, std::memory_order_relaxed);
                    continue;
                }
                const auto Value = static_cast<std::byte>(Index + 1U);
                for (auto& Byte : Lease->WritableBytes())
                    Byte = Value;
                for (const auto Byte : Lease->Bytes())
                    if (Byte != Value)
                        Corruptions.fetch_add(1, std::memory_order_relaxed);
            }
        }

        /** @brief 等待开始信号后反复回收空闲块。 */
        auto Maintain()
            -> void
        {
            Start.wait();
            for (std::size_t Round = 0; Round < 12000U; ++Round)
                Pool.ReclaimIdle();
        }
    };

    /** @brief 比较并发整块和紧凑申请对单个块的占用。 */
    struct WholeCompactRaceProbe final
    {
        /** @brief 只包含一个块的共享字节池。 */
        Prism::Memory::BytePool Pool{Prism::Memory::BytePoolOptions{.BlockSize = 4096U, .BlockCount = 1U}};
        /** @brief 控制两次申请开始的闩锁。 */
        std::latch Start{1};
        /** @brief 等待两条线程均完成申请的闩锁。 */
        std::latch Attempted{2};
        /** @brief 控制持有租约的线程继续校验的闩锁。 */
        std::latch Release{1};
        /** @brief 分别记录整块和紧凑申请是否成功。 */
        std::array<bool, 2> Acquired{};
        /** @brief 分别记录失败申请的错误码。 */
        std::array<Prism::Fault::Code, 2> Errors{};
        /** @brief 与写入值不一致的字节数。 */
        std::atomic<std::size_t> Corruptions{0};

        /**
         * @brief 申请租约并在释放信号后校验数据。
         * @param Index 为零时申请整块，否则申请紧凑租约。
         */
        auto Work(const std::size_t Index)
            -> void
        {
            Start.wait();
            decltype(Pool.TryAcquire(4096U)) Lease;
            if (Index == 0)
            {
                Lease = Pool.TryAcquire(4096U);
            }
            else
            {
                Lease = Pool.TryAcquireCompact(256U);
            }
            Acquired[Index] = Lease.has_value();
            if (Lease)
                for (auto& Byte : Lease->WritableBytes())
                    Byte = std::byte{42};
            else
                Errors[Index] = Lease.error().Code;
            Attempted.count_down();
            Release.wait();
            if (Lease)
                for (const auto Byte : Lease->Bytes())
                    if (Byte != std::byte{42})
                        Corruptions.fetch_add(1, std::memory_order_relaxed);
        }
    };

    TEST(BytePool, DefaultStaysEmptyUntilFirstAcquire)
    {
        Prism::Memory::BytePool Pool;
        auto Snapshot = Pool.Snapshot();
        EXPECT_EQ(Pool.CapacityBytes(), 0U);
        EXPECT_EQ(Pool.LimitBytes(), 128U * 1024U * 1024U);
        EXPECT_EQ(Snapshot.CapacityBytes, 0U);
        EXPECT_EQ(Snapshot.LimitBytes, 128U * 1024U * 1024U);
        EXPECT_EQ(Snapshot.AvailableBytes, 0U);
        EXPECT_EQ(Snapshot.PeakCapacityBytes, 0U);
        EXPECT_EQ(Snapshot.GrowthCount, 0U);

        auto Lease = Pool.TryAcquire(1U);
        ASSERT_TRUE(Lease);
        Snapshot = Pool.Snapshot();
        EXPECT_EQ(Pool.CapacityBytes(), 64U * 1024U);
        EXPECT_EQ(Snapshot.UsedBytes, 64U * 1024U);
        EXPECT_EQ(Snapshot.PeakCapacityBytes, 64U * 1024U);
        EXPECT_EQ(Snapshot.GrowthCount, 1U);

        auto Second = Pool.TryAcquire(1U);
        ASSERT_TRUE(Second);
        Snapshot = Pool.Snapshot();
        EXPECT_EQ(Pool.CapacityBytes(), 128U * 1024U);
        EXPECT_EQ(Snapshot.GrowthCount, 2U);
    }

    TEST(BytePool, GrowsOnDemandAndRetainsAllocatedSegments)
    {
        Prism::Memory::BytePool Pool(
            {.BlockSize = 64U, .BlockCount = 5U, .InitialBlockCount = 2U, .GrowthBlockCount = 2U});

        auto Snapshot = Pool.Snapshot();
        EXPECT_EQ(Pool.CapacityBytes(), 0U);
        EXPECT_EQ(Pool.LimitBytes(), 320U);
        EXPECT_EQ(Snapshot.CapacityBytes, 0U);
        EXPECT_EQ(Snapshot.LimitBytes, 320U);
        EXPECT_EQ(Snapshot.AvailableBytes, 0U);
        EXPECT_EQ(Snapshot.GrowthCount, 0U);

        auto First = Pool.TryAcquire(64U);
        ASSERT_TRUE(First);
        Snapshot = Pool.Snapshot();
        EXPECT_EQ(Snapshot.CapacityBytes, 128U);
        EXPECT_EQ(Snapshot.GrowthCount, 1U);

        auto Second = Pool.TryAcquire(64U);
        ASSERT_TRUE(Second);
        Snapshot = Pool.Snapshot();
        EXPECT_EQ(Snapshot.UsedBytes, 128U);
        EXPECT_EQ(Snapshot.AvailableBytes, 0U);
        EXPECT_EQ(Snapshot.CapacityBytes, 128U);

        auto Third = Pool.TryAcquire(64U);
        ASSERT_TRUE(Third);
        Snapshot = Pool.Snapshot();
        EXPECT_EQ(Snapshot.CapacityBytes, 256U);
        EXPECT_EQ(Snapshot.GrowthCount, 2U);

        auto Fourth = Pool.TryAcquire(64U);
        ASSERT_TRUE(Fourth);
        auto Fifth = Pool.TryAcquire(64U);
        ASSERT_TRUE(Fifth);
        Snapshot = Pool.Snapshot();
        EXPECT_EQ(Snapshot.CapacityBytes, 320U);
        EXPECT_EQ(Snapshot.PeakCapacityBytes, 320U);
        EXPECT_EQ(Snapshot.GrowthCount, 3U);
        EXPECT_EQ(Snapshot.UsedBytes, 320U);
        EXPECT_EQ(Snapshot.AvailableBytes, 0U);

        const auto Exhausted = Pool.TryAcquire(1U);
        EXPECT_FALSE(Exhausted);
        EXPECT_EQ(Exhausted.error().Code, Prism::Fault::Code::ResourceUnavailable);

        const auto ReturnedAddress = Third->Bytes().data();
        Third->Release();
        Snapshot = Pool.Snapshot();
        EXPECT_EQ(Snapshot.CapacityBytes, 320U);
        EXPECT_EQ(Snapshot.AvailableBytes, 64U);
        EXPECT_EQ(Snapshot.GrowthCount, 3U);
        auto Reused = Pool.TryAcquire(1U);
        ASSERT_TRUE(Reused);
        EXPECT_EQ(Reused->Bytes().data(), ReturnedAddress);
        EXPECT_EQ(Pool.Snapshot().GrowthCount, 3U);
    }

    TEST(BytePool, FirstRequestUsesInitialSegmentInsteadOfGrowthSegment)
    {
        Prism::Memory::BytePool Pool(
            {.BlockSize = 64U, .BlockCount = 5U, .InitialBlockCount = 3U, .GrowthBlockCount = 2U});

        auto Lease = Pool.TryAcquire(1U);
        ASSERT_TRUE(Lease);
        auto Snapshot = Pool.Snapshot();
        EXPECT_EQ(Snapshot.CapacityBytes, 192U);
        EXPECT_EQ(Snapshot.UsedBytes, 64U);
        EXPECT_EQ(Snapshot.GrowthCount, 1U);
    }

    TEST(BytePool, SmallConfiguredLimitIsCommittedOnlyOnDemand)
    {
        Prism::Memory::BytePool Pool({.BlockSize = 64U, .BlockCount = 3U});
        auto Snapshot = Pool.Snapshot();
        EXPECT_EQ(Snapshot.CapacityBytes, 0U);
        EXPECT_EQ(Snapshot.LimitBytes, 192U);
        EXPECT_EQ(Snapshot.AvailableBytes, 0U);
        EXPECT_EQ(Snapshot.GrowthCount, 0U);

        auto Lease = Pool.TryAcquire(1U);
        ASSERT_TRUE(Lease);
        Snapshot = Pool.Snapshot();
        EXPECT_EQ(Snapshot.CapacityBytes, 64U);
        EXPECT_EQ(Snapshot.AvailableBytes, 0U);
        EXPECT_EQ(Snapshot.GrowthCount, 1U);
    }

    TEST(BytePool, ConcurrentGrowthStopsAtConfiguredLimit)
    {
        constexpr std::size_t ThreadCount = 8U;
        constexpr std::size_t MaxBlocks = 65U;
        Prism::Memory::BytePool Pool(
            {.BlockSize = 64U, .BlockCount = MaxBlocks, .InitialBlockCount = 3U, .GrowthBlockCount = 7U});

        std::vector<std::vector<Prism::Memory::OwnedBytes>> Leases(ThreadCount);
        std::vector<std::thread> Threads;
        Threads.reserve(ThreadCount);
        std::latch Start(1);
        std::latch Finished(ThreadCount);
        for (std::size_t Index = 0; Index < ThreadCount; ++Index)
        {
            Threads.emplace_back(
                [&, Index]
                {
                    Start.wait();
                    CollectLeases(Pool, Leases[Index]);
                    Finished.count_down();
                });
        }
        Start.count_down();
        Finished.wait();
        for (auto& Thread : Threads)
        {
            Thread.join();
        }

        std::size_t Total = 0;
        std::set<const std::byte*> Addresses;
        for (const auto& OwnerLeases : Leases)
        {
            for (const auto& Lease : OwnerLeases)
            {
                ++Total;
                Addresses.insert(Lease.Bytes().data());
            }
        }
        EXPECT_EQ(Total, MaxBlocks);
        EXPECT_EQ(Addresses.size(), MaxBlocks);

        const auto Snapshot = Pool.Snapshot();
        EXPECT_EQ(Snapshot.CapacityBytes, Snapshot.LimitBytes);
        EXPECT_EQ(Snapshot.UsedBytes, MaxBlocks * 64U);
        EXPECT_EQ(Snapshot.AvailableBytes, 0U);
        EXPECT_GT(Snapshot.GrowthCount, 0U);
    }

    TEST(BytePool, ConcurrentReservationsDoNotMistakeContentionForExhaustion)
    {
        constexpr std::size_t ThreadCount = 64U;
        constexpr std::size_t Rounds = 8U;
        Prism::Memory::BytePool Pool(
            {.BlockSize = 64U, .BlockCount = 64U, .InitialBlockCount = 64U, .GrowthBlockCount = 64U});
        std::barrier Phase(static_cast<std::ptrdiff_t>(ThreadCount));
        std::vector<std::size_t> Failures(ThreadCount, 0U);
        std::vector<std::thread> Threads;
        Threads.reserve(ThreadCount);
        for (std::size_t Index = 0; Index < ThreadCount; ++Index)
        {
            Threads.emplace_back([&, Index] { ReserveInPhases<Rounds>(Pool, Phase, Failures[Index]); });
        }
        for (auto& Thread : Threads)
        {
            Thread.join();
        }

        std::size_t TotalFailures = 0U;
        for (const auto FailureCount : Failures)
        {
            TotalFailures += FailureCount;
        }
        const auto Snapshot = Pool.Snapshot();
        EXPECT_EQ(TotalFailures, 0U);
        EXPECT_EQ(Snapshot.CapacityBytes, 64U * 64U);
        EXPECT_EQ(Snapshot.GrowthCount, 1U);
        EXPECT_EQ(Snapshot.AllocationCount, ThreadCount * Rounds);
        EXPECT_EQ(Snapshot.ReleaseCount, ThreadCount * Rounds);
        EXPECT_EQ(Snapshot.UsedBytes, 0U);
    }

    TEST(BytePool, ReclaimsInBoundedStepsAndRegrowsOnDemand)
    {
        Prism::Memory::BytePool Pool({.BlockSize = 64U, .BlockCount = 70U});
        std::vector<Prism::Memory::OwnedBytes> Leases;
        for (std::size_t Index = 0; Index < 70U; ++Index)
        {
            auto Lease = Pool.TryAcquire(1U);
            ASSERT_TRUE(Lease);
            Leases.push_back(std::move(*Lease));
        }
        Leases.clear();
        EXPECT_EQ(Pool.UsedBytes(), 0U);
        Pool.ReclaimIdle();
        EXPECT_EQ(Pool.CapacityBytes(), 70U * 64U);
        Pool.ReclaimIdle();
        EXPECT_EQ(Pool.CapacityBytes(), 38U * 64U);
        Pool.ReclaimIdle();
        EXPECT_EQ(Pool.CapacityBytes(), 6U * 64U);
        Pool.ReclaimIdle();
        EXPECT_EQ(Pool.CapacityBytes(), 0U);
        auto Lease = Pool.TryAcquire(1U);
        ASSERT_TRUE(Lease);
        Lease->WritableBytes()[0] = std::byte{42};
        EXPECT_EQ(Lease->Bytes()[0], std::byte{42});
        EXPECT_EQ(Pool.CapacityBytes(), 64U);
    }

    TEST(BytePool, PreservesLiveLeasesAcrossBitmapWordsAndPartialSegments)
    {
        Prism::Memory::BytePool Pool(
            {.BlockSize = 64U, .BlockCount = 70U, .InitialBlockCount = 63U, .GrowthBlockCount = 3U});
        std::vector<Prism::Memory::OwnedBytes> Leases;
        for (std::size_t Index = 0; Index < 70U; ++Index)
        {
            auto Lease = Pool.TryAcquire(1U);
            ASSERT_TRUE(Lease);
            Leases.push_back(std::move(*Lease));
        }
        Leases.front().WritableBytes()[0] = std::byte{11};
        Leases.back().WritableBytes()[0] = std::byte{22};
        for (std::size_t Index = 1; Index + 1 < Leases.size(); ++Index)
            Leases[Index].Release();
        Pool.ReclaimIdle();
        Pool.ReclaimIdle();
        EXPECT_EQ(Pool.CapacityBytes(), 64U * 64U);
        EXPECT_EQ(Leases.back().Bytes()[0], std::byte{22});
        EXPECT_EQ(Leases.front().Bytes()[0], std::byte{11});
        Leases.back().Release();
        Pool.ReclaimIdle();
        Pool.ReclaimIdle();
        EXPECT_EQ(Pool.CapacityBytes(), 63U * 64U);
        EXPECT_EQ(Leases.front().Bytes()[0], std::byte{11});
        Leases.front().Release();
        Pool.ReclaimIdle();
        Pool.ReclaimIdle();
        EXPECT_EQ(Pool.CapacityBytes(), 0U);
        Leases.clear();
        for (std::size_t Index = 0; Index < 70U; ++Index)
        {
            auto Lease = Pool.TryAcquire(1U);
            ASSERT_TRUE(Lease);
            Leases.push_back(std::move(*Lease));
        }
        EXPECT_EQ(Pool.UsedBytes(), 70U * 64U);
        EXPECT_EQ(Pool.CapacityBytes(), 70U * 64U);
    }

    TEST(BytePool, RegrowsReclaimedSegmentsWhileLaterLeaseRemainsLive)
    {
        constexpr std::size_t BlockSize = 64U;
        constexpr std::size_t BlockCount = 6U;
        Prism::Memory::BytePool Pool({.BlockSize = BlockSize, .BlockCount = BlockCount});
        std::vector<Prism::Memory::OwnedBytes> Leases;
        for (std::size_t Index = 0; Index < BlockCount; ++Index)
        {
            auto Lease = Pool.TryAcquire(1U);
            ASSERT_TRUE(Lease);
            Leases.push_back(std::move(*Lease));
        }
        Leases.back().WritableBytes()[0] = std::byte{42};
        for (std::size_t Index = 0; Index + 1U < BlockCount; ++Index)
            Leases[Index].Release();
        Pool.ReclaimIdle();
        Pool.ReclaimIdle();
        EXPECT_EQ(Pool.CapacityBytes(), BlockSize);
        EXPECT_EQ(Leases.back().Bytes()[0], std::byte{42});

        std::set<const std::byte*> Addresses{Leases.back().Bytes().data()};
        for (std::size_t Index = 0; Index + 1U < BlockCount; ++Index)
        {
            auto Lease = Pool.TryAcquire(1U);
            ASSERT_TRUE(Lease);
            Lease->WritableBytes()[0] = static_cast<std::byte>(Index + 1U);
            Addresses.insert(Lease->Bytes().data());
            Leases[Index] = std::move(*Lease);
        }
        EXPECT_EQ(Addresses.size(), BlockCount);
        EXPECT_EQ(Pool.CapacityBytes(), BlockCount * BlockSize);
        EXPECT_EQ(Pool.UsedBytes(), BlockCount * BlockSize);
        EXPECT_EQ(Leases.back().Bytes()[0], std::byte{42});
        const auto Exhausted = Pool.TryAcquire(1U);
        ASSERT_FALSE(Exhausted);
        EXPECT_EQ(Exhausted.error().Code, Prism::Fault::Code::ResourceUnavailable);
    }

    TEST(BytePool, ReclaimsLargeIdleSurplusFasterWithoutInvalidatingLiveLeases)
    {
        constexpr std::size_t BlockSize = 64U * 1024U;
        Prism::Memory::BytePool Pool({.BlockSize = BlockSize, .BlockCount = 320U});
        std::vector<Prism::Memory::OwnedBytes> Leases;
        for (std::size_t Index = 0; Index < 320U; ++Index)
        {
            auto Lease = Pool.TryAcquire(1U);
            ASSERT_TRUE(Lease);
            Leases.push_back(std::move(*Lease));
        }
        Leases.front().WritableBytes()[0] = std::byte{42};
        for (std::size_t Index = 32U; Index < Leases.size(); ++Index)
            Leases[Index].Release();
        Pool.ReclaimIdle();
        EXPECT_EQ(Pool.CapacityBytes(), 320U * BlockSize);
        Pool.ReclaimIdle();
        EXPECT_EQ(Pool.CapacityBytes(), 192U * BlockSize);
        EXPECT_EQ(Pool.UsedBytes(), 32U * BlockSize);
        EXPECT_EQ(Leases.front().Bytes()[0], std::byte{42});
        Pool.ReclaimIdle();
        EXPECT_EQ(Pool.CapacityBytes(), 64U * BlockSize);
        EXPECT_EQ(Leases.front().Bytes()[0], std::byte{42});
    }

    TEST(BytePool, CompactLeasesShareTheSameBoundedBlockAndReuseReleasedSlices)
    {
        constexpr std::size_t BlockSize = 64U * 1024U;
        constexpr std::size_t SliceSize = BlockSize / 16U;
        Prism::Memory::BytePool Pool({.BlockSize = BlockSize, .BlockCount = 1U});
        std::vector<Prism::Memory::OwnedBytes> Leases;
        for (std::size_t Index = 0; Index < 16U; ++Index)
        {
            auto Lease = Pool.TryAcquireCompact(1U);
            ASSERT_TRUE(Lease);
            EXPECT_EQ(Lease->Capacity(), SliceSize);
            EXPECT_TRUE(Lease->Resize(SliceSize));
            for (auto& Byte : Lease->WritableBytes())
                Byte = static_cast<std::byte>(Index + 1U);
            Leases.push_back(std::move(*Lease));
        }
        EXPECT_EQ(Pool.CapacityBytes(), BlockSize);
        EXPECT_EQ(Pool.UsedBytes(), BlockSize);
        EXPECT_FALSE(Pool.TryAcquireCompact(1U));
        EXPECT_FALSE(Pool.TryAcquire(BlockSize));
        Pool.ReclaimIdle();
        Pool.ReclaimIdle();
        EXPECT_EQ(Pool.CapacityBytes(), BlockSize);
        Leases[4].Release();
        auto Reused = Pool.TryAcquireCompact(SliceSize);
        ASSERT_TRUE(Reused);
        for (auto& Byte : Reused->WritableBytes())
            Byte = std::byte{42};
        EXPECT_FALSE(Reused->Resize(SliceSize + 1U));
        for (std::size_t Index = 0; Index < Leases.size(); ++Index)
        {
            if (Index == 4U)
                continue;
            for (const auto Byte : Leases[Index].Bytes())
                EXPECT_EQ(Byte, static_cast<std::byte>(Index + 1U));
        }
        Leases.clear();
        Reused->Release();
        EXPECT_EQ(Pool.UsedBytes(), 0U);
        auto Whole = Pool.TryAcquire(BlockSize);
        ASSERT_TRUE(Whole);
        EXPECT_EQ(Whole->Capacity(), BlockSize);
    }

    TEST(BytePool, CompactReservationRequiresContiguousFreeSlices)
    {
        constexpr std::size_t BlockSize = 4096U;
        constexpr std::size_t SliceSize = BlockSize / 16U;
        Prism::Memory::BytePool Pool({.BlockSize = BlockSize, .BlockCount = 1U});
        std::vector<Prism::Memory::OwnedBytes> Leases;
        for (std::size_t Index = 0; Index < 16U; ++Index)
        {
            auto Lease = Pool.TryAcquireCompact(SliceSize);
            ASSERT_TRUE(Lease);
            Lease->WritableBytes()[0] = static_cast<std::byte>(Index + 1U);
            Leases.push_back(std::move(*Lease));
        }
        Leases[3].Release();
        Leases[5].Release();
        EXPECT_FALSE(Pool.TryAcquireCompact(2U * SliceSize));
        Leases[4].Release();
        auto Combined = Pool.TryAcquireCompact(3U * SliceSize);
        ASSERT_TRUE(Combined);
        EXPECT_EQ(Combined->Capacity(), 3U * SliceSize);
        for (std::size_t Index = 0; Index < Leases.size(); ++Index)
        {
            if (Leases[Index].Capacity() == 0U)
                continue;
            EXPECT_EQ(Leases[Index].Bytes()[0], static_cast<std::byte>(Index + 1U));
        }
    }

    TEST(BytePool, CompactLeasesRemainExclusiveDuringConcurrentReleaseAndReclaim)
    {
        ConcurrentCompactProbe Probe;
        std::vector<std::thread> Threads;
        for (std::size_t Index = 0; Index < 12U; ++Index)
            Threads.emplace_back([&Probe, Index] { Probe.Work(Index); });
        std::thread Maintenance([&Probe] { Probe.Maintain(); });
        Probe.Start.count_down();
        for (auto& Thread : Threads)
            Thread.join();
        Maintenance.join();
        EXPECT_EQ(Probe.Failures.load(), 0U) << "under limit=" << Probe.UnderLimit.load()
                                             << ", immediate recoveries=" << Probe.ImmediateRecoveries.load();
        EXPECT_EQ(Probe.Corruptions.load(), 0U);
        EXPECT_EQ(Probe.Pool.UsedBytes(), 0U);
        EXPECT_EQ(Probe.Pool.Snapshot().AllocationCount, Probe.Pool.Snapshot().ReleaseCount);
        Probe.Pool.ReclaimIdle();
        Probe.Pool.ReclaimIdle();
        EXPECT_EQ(Probe.Pool.CapacityBytes(), 0U);
    }

    TEST(BytePool, WholeAndCompactConcurrentClaimsRemainExclusive)
    {
        WholeCompactRaceProbe Probe;
        std::thread Whole([&Probe] { Probe.Work(0); });
        std::thread Compact([&Probe] { Probe.Work(1); });
        Probe.Start.count_down();
        Probe.Attempted.wait();
        EXPECT_NE(Probe.Acquired[0], Probe.Acquired[1]);
        if (!Probe.Acquired[0])
            EXPECT_EQ(Probe.Errors[0], Prism::Fault::Code::ResourceUnavailable);
        if (!Probe.Acquired[1])
            EXPECT_EQ(Probe.Errors[1], Prism::Fault::Code::ResourceUnavailable);
        Probe.Release.count_down();
        Whole.join();
        Compact.join();
        EXPECT_EQ(Probe.Corruptions.load(), 0U);
        EXPECT_EQ(Probe.Pool.UsedBytes(), 0U);
        auto WholeLease = Probe.Pool.TryAcquire(4096U);
        ASSERT_TRUE(WholeLease);
        EXPECT_FALSE(Probe.Pool.TryAcquireCompact(256U));
        WholeLease->Release();
        auto CompactLease = Probe.Pool.TryAcquireCompact(256U);
        ASSERT_TRUE(CompactLease);
        EXPECT_FALSE(Probe.Pool.TryAcquire(4096U));
        CompactLease->Release();
        EXPECT_TRUE(Probe.Pool.TryAcquire(4096U));
    }

    TEST(BytePool, ConcurrentReclamationKeepsLeasesExclusiveAndAvailable)
    {
        ConcurrentReclaimProbe Probe;
        std::vector<std::thread> Threads;
        for (std::size_t Index = 0; Index < 8U; ++Index)
        {
            Threads.emplace_back([&Probe, Index] { Probe.Work(Index); });
        }
        std::thread Maintenance([&Probe] { Probe.Maintain(); });
        Probe.Start.count_down();
        for (auto& Thread : Threads)
            Thread.join();
        Maintenance.join();
        EXPECT_EQ(Probe.Failures.load(), 0U);
        EXPECT_EQ(Probe.Corruptions.load(), 0U);
        EXPECT_EQ(Probe.Pool.UsedBytes(), 0U);
        EXPECT_EQ(Probe.Pool.Snapshot().AllocationCount, Probe.Pool.Snapshot().ReleaseCount);
        Probe.Pool.ReclaimIdle();
        Probe.Pool.ReclaimIdle();
        EXPECT_EQ(Probe.Pool.CapacityBytes(), 0U);
    }

    TEST(BytePool, PropertyWholeCompactAndReclaimConserveBudget)
    {
        constexpr std::size_t BlockSize = 256U;
        constexpr std::size_t BlockCount = 6U;
        Prism::Memory::BytePool Pool(Prism::Memory::BytePoolOptions{.BlockSize = BlockSize,
            .BlockCount = BlockCount,
            .InitialBlockCount = 1U,
            .GrowthBlockCount = 2U});

        struct ActiveLease
        {
            Prism::Memory::OwnedBytes Bytes;
            std::size_t Size{0};
            std::byte Cookie{};
        };

        std::vector<ActiveLease> Active;
        std::mt19937_64 Rng(0x504F4F4CULL);
        for (int Step = 0; Step < 400; ++Step)
        {
            const auto Op = Rng() % 10;
            if (Op < 5)
            {
                if ((Rng() % 2) == 0)
                {
                    const std::size_t Size = static_cast<std::size_t>((Rng() % 96U) + 1U);
                    if (auto Lease = Pool.TryAcquireCompact(Size))
                    {
                        const auto Cookie = static_cast<std::byte>((Step % 251) + 1);
                        auto Writable = Lease->WritableBytes();
                        ASSERT_GE(Writable.size(), Size);
                        std::memset(Writable.data(), static_cast<int>(Cookie), Size);
                        Active.push_back({std::move(*Lease), Size, Cookie});
                    }
                }
                else if (auto Lease = Pool.TryAcquire(BlockSize))
                {
                    const auto Cookie = static_cast<std::byte>((Step % 251) + 1);
                    auto Writable = Lease->WritableBytes();
                    ASSERT_GE(Writable.size(), BlockSize);
                    std::memset(Writable.data(), static_cast<int>(Cookie), BlockSize);
                    Active.push_back({std::move(*Lease), BlockSize, Cookie});
                }
            }
            else if (Op < 9 && !Active.empty())
            {
                const auto Index = static_cast<std::size_t>(Rng() % Active.size());
                const auto View = Active[Index].Bytes.WritableBytes().first(Active[Index].Size);
                for (const auto Byte : View)
                {
                    ASSERT_EQ(Byte, Active[Index].Cookie);
                }
                Active[Index] = std::move(Active.back());
                Active.pop_back();
            }
            else
            {
                Pool.ReclaimIdle();
            }
            EXPECT_LE(Pool.UsedBytes(), Pool.CapacityBytes());
            EXPECT_LE(Pool.CapacityBytes(), BlockSize * BlockCount);
        }
        Active.clear();
        Pool.ReclaimIdle();
        Pool.ReclaimIdle();
        EXPECT_EQ(Pool.UsedBytes(), 0U);
        EXPECT_EQ(Pool.CapacityBytes(), 0U);
    }
} // namespace
