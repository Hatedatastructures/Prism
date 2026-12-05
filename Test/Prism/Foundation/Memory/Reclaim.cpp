/** @file Reclaim.cpp @brief 按需创建与空闲回收的资源生命周期验证。 */
#include <Prism/Foundation/Memory/IdlePool.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <memory_resource>

namespace
{
    /** @brief 统计上游内存资源当前未归还的字节数。 */
    class CountingUpstream final : public std::pmr::memory_resource
    {
    public:
        /**
         * @brief 获取尚未归还给上游资源的字节数。
         * @return 当前未归还的字节数。
         */
        [[nodiscard]] auto Outstanding() const noexcept
            -> std::size_t
        {
            return Outstanding_;
        }

    private:
        /**
         * @brief 从上游分配内存并登记字节数。
         * @param Bytes 请求的字节数。
         * @param Alignment 请求的对齐值。
         * @return 成功时返回内存指针；上游分配异常直接传播。
         */
        auto do_allocate(std::size_t Bytes, std::size_t Alignment)
            -> void* override
        {
            auto* Result = std::pmr::new_delete_resource()->allocate(Bytes, Alignment);
            Outstanding_ += Bytes;
            return Result;
        }

        /**
         * @brief 归还上游内存并扣减字节数。
         * @param Pointer 要归还的内存。
         * @param Bytes 该分配的字节数。
         * @param Alignment 该分配的对齐值。
         */
        auto do_deallocate(void* Pointer, std::size_t Bytes, std::size_t Alignment)
            -> void override
        {
            Outstanding_ -= Bytes;
            std::pmr::new_delete_resource()->deallocate(Pointer, Bytes, Alignment);
        }

        /**
         * @brief 按对象身份比较内存资源。
         * @param Other 待比较的资源。
         * @return 为同一对象时为 true，否则为 false。
         */
        [[nodiscard]] auto do_is_equal(const std::pmr::memory_resource& Other) const noexcept
            -> bool override
        {
            return this == &Other;
        }

        /** @brief 尚未归还上游的字节数。 */
        std::size_t Outstanding_{0U};
    };

    /** @brief 检查按需分配、活动租约保留和空闲回收。 */
    TEST(ReclaimablePool, AllocatesOnDemandAndReclaimsOnlyAfterAllLeasesAreIdle)
    {
        CountingUpstream Upstream;
        Prism::Memory::IdlePool Pool({}, &Upstream);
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

    /** @brief 检查零字节租约及后续分配延迟回收。 */
    TEST(ReclaimablePool, ZeroByteLeaseAndInterveningAllocationsPreventEarlyRelease)
    {
        CountingUpstream Upstream;
        Prism::Memory::IdlePool Pool({}, &Upstream);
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
