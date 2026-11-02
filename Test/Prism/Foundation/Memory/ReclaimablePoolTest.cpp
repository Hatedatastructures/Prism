/** @file ReclaimablePoolTest.cpp @brief 按需创建与空闲回收的资源生命周期验证。 */
#include <Prism/Foundation/Memory/ReclaimablePool.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <memory_resource>

namespace
{
    class CountingUpstream final : public std::pmr::memory_resource
    {
    public:
        [[nodiscard]] auto Outstanding() const noexcept -> std::size_t
        {
            return Outstanding_;
        }

    private:
        auto do_allocate(std::size_t Bytes, std::size_t Alignment) -> void* override
        {
            auto* Result = std::pmr::new_delete_resource()->allocate(Bytes, Alignment);
            Outstanding_ += Bytes;
            return Result;
        }

        auto do_deallocate(void* Pointer, std::size_t Bytes, std::size_t Alignment) -> void override
        {
            Outstanding_ -= Bytes;
            std::pmr::new_delete_resource()->deallocate(Pointer, Bytes, Alignment);
        }

        [[nodiscard]] auto do_is_equal(const std::pmr::memory_resource& Other) const noexcept -> bool override
        {
            return this == &Other;
        }

        std::size_t Outstanding_{0U};
    };

    TEST(ReclaimablePool, AllocatesOnDemandAndReclaimsOnlyAfterAllLeasesAreIdle)
    {
        CountingUpstream Upstream;
        Prism::Memory::ReclaimablePool Pool({}, &Upstream);
        EXPECT_EQ(Upstream.Outstanding(), 0U);
        EXPECT_FALSE(Pool.NeedsReclamation());
        auto* First = static_cast<std::byte*>(Pool.allocate(4096U));
        auto* Second = static_cast<std::byte*>(Pool.allocate(128U));
        std::fill_n(First, 4096U, std::byte{0x5a});
        const auto Retained = Upstream.Outstanding();
        ASSERT_GT(Retained, 0U);
        EXPECT_TRUE(Pool.NeedsReclamation());
        for (int Sample = 0; Sample < 8; ++Sample)
            EXPECT_FALSE(Pool.ReclaimIdle());
        Pool.deallocate(Second, 128U);
        for (int Sample = 0; Sample < 8; ++Sample)
            EXPECT_FALSE(Pool.ReclaimIdle());
        EXPECT_EQ(Upstream.Outstanding(), Retained);
        EXPECT_TRUE(
            std::all_of(First, First + 4096U, [](std::byte Value) { return Value == std::byte{0x5a}; }));
        Pool.deallocate(First, 4096U);
        for (int Sample = 0; Sample < 4; ++Sample)
            EXPECT_FALSE(Pool.ReclaimIdle());
        EXPECT_TRUE(Pool.ReclaimIdle());
        EXPECT_EQ(Upstream.Outstanding(), 0U);
        EXPECT_FALSE(Pool.NeedsReclamation());
        auto* Reused = Pool.allocate(128U);
        ASSERT_NE(Reused, nullptr);
        Pool.deallocate(Reused, 128U);
    }

    TEST(ReclaimablePool, ZeroByteLeaseAndInterveningAllocationsPreventEarlyRelease)
    {
        CountingUpstream Upstream;
        Prism::Memory::ReclaimablePool Pool({}, &Upstream);
        auto* Empty = Pool.allocate(0U);
        for (int Sample = 0; Sample < 8; ++Sample)
            EXPECT_FALSE(Pool.ReclaimIdle());
        Pool.deallocate(Empty, 0U);
        for (int Sample = 0; Sample < 4; ++Sample)
            EXPECT_FALSE(Pool.ReclaimIdle());
        auto* Value = Pool.allocate(64U);
        Pool.deallocate(Value, 64U);
        EXPECT_FALSE(Pool.ReclaimIdle());
        for (int Sample = 0; Sample < 4; ++Sample)
            EXPECT_FALSE(Pool.ReclaimIdle());
        EXPECT_TRUE(Pool.ReclaimIdle());
        EXPECT_EQ(Upstream.Outstanding(), 0U);
    }
} // namespace
