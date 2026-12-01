/** @file BufferPoolResourceTest.cpp @brief 有界缓冲租约的耗尽和回收。 */
#include <Prism/Transport/BufferPool.hpp>

#include <boost/asio/io_context.hpp>

#include <gtest/gtest.h>

#include <array>
#include <memory>
#include <optional>
#include <utility>

namespace
{
    TEST(ByteStreamResource, BufferPoolRejectsExhaustionAndReusesReleasedBlocks)
    {
        auto Backing =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 1});
        Prism::Transport::BufferPool Pool(Backing);
        Prism::Transport::BufferPool Other(Backing);
        std::array<std::optional<Prism::Transport::BufferLease>, 4> Leases;
        for (auto& Lease : Leases)
        {
            auto Acquired = Pool.Acquire(Prism::Transport::BufferPool::SizeClass::Small);
            ASSERT_TRUE(Acquired);
            Lease.emplace(std::move(*Acquired));
        }
        const auto Exhausted = Pool.Acquire(Prism::Transport::BufferPool::SizeClass::Small);
        ASSERT_FALSE(Exhausted);
        EXPECT_EQ(Exhausted.error().Code, Prism::Fault::Code::ResourceUnavailable);
        EXPECT_FALSE(Pool.Acquire(Prism::Transport::BufferPool::SizeClass::Block));
        EXPECT_FALSE(Other.Acquire(Prism::Transport::BufferPool::SizeClass::Block));
        for (auto& Lease : Leases)
            Lease.reset();
        {
            auto Whole = Other.Acquire(Prism::Transport::BufferPool::SizeClass::Block);
            ASSERT_TRUE(Whole);
            EXPECT_EQ(Whole->Bytes().size(), Prism::Transport::BufferPool::BlockSize);
            Other.Trim();
            EXPECT_EQ(Other.CapacityBytes(), Prism::Transport::BufferPool::BlockSize);
        }
        Pool.Trim();
        EXPECT_EQ(Pool.CapacityBytes(), 0U);
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
        EXPECT_EQ(Other.CapacityBytes(), 0U);
    }

    TEST(ByteStreamResource, FragmentedPoolReusesReleasedSlicesAmongFullBlocks)
    {
        auto Backing =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 33});
        Prism::Transport::BufferPool Pool(Backing);
        std::array<std::optional<Prism::Transport::BufferLease>, 8> Small;
        for (std::size_t Index = 0; Index < Small.size(); ++Index)
        {
            auto Acquired = Pool.Acquire(Prism::Transport::BufferPool::SizeClass::Small);
            ASSERT_TRUE(Acquired);
            Small[Index].emplace(std::move(*Acquired));
            Small[Index]->Bytes()[0] = static_cast<std::byte>(Index + 1U);
        }
        std::array<std::optional<Prism::Transport::BufferLease>, 31> Whole;
        for (auto& Lease : Whole)
        {
            auto Acquired = Pool.Acquire(Prism::Transport::BufferPool::SizeClass::Block);
            ASSERT_TRUE(Acquired);
            Lease.emplace(std::move(*Acquired));
        }
        auto* const FirstReleased = Small[1]->Bytes().data();
        auto* const SecondReleased = Small[5]->Bytes().data();
        Small[1].reset();
        Small[5].reset();
        {
            auto FirstReused = Pool.Acquire(Prism::Transport::BufferPool::SizeClass::Small);
            auto SecondReused = Pool.Acquire(Prism::Transport::BufferPool::SizeClass::Small);
            ASSERT_TRUE(FirstReused);
            ASSERT_TRUE(SecondReused);
            EXPECT_EQ(FirstReused->Bytes().data(), SecondReleased);
            EXPECT_EQ(SecondReused->Bytes().data(), FirstReleased);
            EXPECT_EQ(Small[0]->Bytes()[0], std::byte{1});
            EXPECT_EQ(Small[2]->Bytes()[0], std::byte{3});
            EXPECT_EQ(Small[3]->Bytes()[0], std::byte{4});
            EXPECT_EQ(Small[4]->Bytes()[0], std::byte{5});
            EXPECT_EQ(Small[6]->Bytes()[0], std::byte{7});
            EXPECT_EQ(Small[7]->Bytes()[0], std::byte{8});
            EXPECT_FALSE(Pool.Acquire(Prism::Transport::BufferPool::SizeClass::Small));
        }
        for (auto& Lease : Small)
            Lease.reset();
        for (auto& Lease : Whole)
            Lease.reset();
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
        EXPECT_EQ(Pool.CapacityBytes(), 0U);
    }

    TEST(ByteStreamResource, ExecutorPoolRetainsOneWarmBlockUntilTrim)
    {
        auto Backing =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 1});
        boost::asio::io_context Io;
        Prism::Transport::BufferPool Pool(Backing, Io.get_executor());
        {
            auto Lease = Pool.Acquire(Prism::Transport::BufferPool::SizeClass::Block);
            ASSERT_TRUE(Lease);
        }
        EXPECT_EQ(Pool.ActiveLeases(), 0U);
        EXPECT_EQ(Pool.CapacityBytes(), Prism::Transport::BufferPool::BlockSize);
        EXPECT_EQ(Backing->UsedBytes(), Prism::Transport::BufferPool::BlockSize);
        Pool.Trim();
        EXPECT_EQ(Pool.CapacityBytes(), 0U);
        EXPECT_EQ(Backing->UsedBytes(), 0U);
        EXPECT_EQ(Backing->CapacityBytes(), Prism::Transport::BufferPool::BlockSize);
        Backing->ReclaimIdle();
        Backing->ReclaimIdle();
        EXPECT_EQ(Backing->CapacityBytes(), 0U);
    }

    TEST(ByteStreamResource, ExhaustedSharedPoolReturnsUnusedBlocksWhileAnotherLeaseIsActive)
    {
        auto Backing =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 3});
        boost::asio::io_context Io;
        Prism::Transport::BufferPool Pool(Backing, Io.get_executor());
        Prism::Transport::BufferPool Other(Backing);
        std::array<std::optional<Prism::Transport::BufferLease>, 3> Leases;
        for (auto& Lease : Leases)
        {
            auto Acquired = Pool.Acquire(Prism::Transport::BufferPool::SizeClass::Block);
            ASSERT_TRUE(Acquired);
            Lease.emplace(std::move(*Acquired));
        }
        Leases[0]->Bytes()[0] = std::byte{0x42};
        Leases[1].reset();
        Leases[2].reset();
        {
            auto Available = Other.Acquire(Prism::Transport::BufferPool::SizeClass::Block);
            ASSERT_TRUE(Available);
            EXPECT_EQ(Leases[0]->Bytes()[0], std::byte{0x42});
            EXPECT_EQ(Pool.ActiveLeases(), 1U);
        }
        Leases[0].reset();
        Pool.Trim();
        EXPECT_EQ(Backing->UsedBytes(), 0U);
        Io.run();
    }

    TEST(ByteStreamResource, ExecutorPoolReusesFreeBlocksAndPreservesActiveSlicesDuringTrim)
    {
        auto Backing =
            std::make_shared<Prism::Memory::BytePool>(Prism::Memory::BytePoolOptions{.BlockCount = 3});
        boost::asio::io_context Io;
        Prism::Transport::BufferPool Pool(Backing, Io.get_executor());
        std::array<std::optional<Prism::Transport::BufferLease>, 3> Whole;
        for (auto& Lease : Whole)
        {
            auto Acquired = Pool.Acquire(Prism::Transport::BufferPool::SizeClass::Block);
            ASSERT_TRUE(Acquired);
            Lease.emplace(std::move(*Acquired));
        }
        auto* const Reused = Whole[0]->Bytes().data();
        Whole[1].reset();
        Whole[0].reset();

        {
            auto First = Pool.Acquire(Prism::Transport::BufferPool::SizeClass::Small);
            auto Second = Pool.Acquire(Prism::Transport::BufferPool::SizeClass::Small);
            ASSERT_TRUE(First);
            ASSERT_TRUE(Second);
            EXPECT_EQ(First->Bytes().data(), Reused);
            EXPECT_EQ(Second->Bytes().data(), Reused + Prism::Transport::BufferPool::SmallSize);
            Pool.Trim();
            EXPECT_EQ(Pool.CapacityBytes(), 2U * Prism::Transport::BufferPool::BlockSize);
            EXPECT_EQ(Pool.ActiveLeases(), 3U);
        }
        {
            auto Reacquired = Pool.Acquire(Prism::Transport::BufferPool::SizeClass::Block);
            ASSERT_TRUE(Reacquired);
            EXPECT_EQ(Reacquired->Bytes().data(), Reused);
            Pool.Trim();
            EXPECT_EQ(Pool.CapacityBytes(), 2U * Prism::Transport::BufferPool::BlockSize);
        }
        Whole[2].reset();
        Pool.Trim();
        EXPECT_EQ(Pool.CapacityBytes(), 0U);
        EXPECT_EQ(Backing->UsedBytes(), 0U);
        Io.run();
    }
} // namespace
