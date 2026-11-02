/** @file ReclaimablePool.hpp @brief 按需创建并在完全空闲后回收的执行域内存池。 */
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory_resource>
#include <optional>

namespace Prism::Memory
{
    /**
     * @brief 可跟踪全部租约的单执行域 PMR 资源。
     * @details 分配和归还必须在同一执行域串行进行，上游资源须活到本池析构。
     *          所有返回的块必须在资源析构前归还；
     *          空闲采样仅在没有任何活跃块且连续五次没有新分配时释放整个底层池。
     *          分配失败沿用上游异常，回收不取消操作、不关闭 executor。
     */
    class ReclaimablePool final : public std::pmr::memory_resource
    {
    public:
        explicit ReclaimablePool(std::pmr::pool_options Options = {},
            std::pmr::memory_resource* Upstream = std::pmr::new_delete_resource()) noexcept
            : Options_(Options), Upstream_(Upstream ? Upstream : std::pmr::new_delete_resource())
        {
        }

        /** @brief 可跨线程读取；从未分配或已回收的池不需要投递维护任务。 */
        [[nodiscard]] auto NeedsReclamation() const noexcept -> bool
        {
            return HasPool_.load(std::memory_order_acquire);
        }

        /** @brief 在所属执行域采样空闲状态；实际释放整个池时返回 true。 */
        [[nodiscard]] auto ReclaimIdle() noexcept -> bool
        {
            if (!Pool_)
                return false;
            if (Outstanding_ != 0U || AllocationEpoch_ != LastEpoch_)
            {
                LastEpoch_ = AllocationEpoch_;
                IdleSamples_ = 0U;
                return false;
            }
            if (++IdleSamples_ < 5U)
                return false;
            Pool_->release();
            Pool_.reset();
            HasPool_.store(false, std::memory_order_release);
            IdleSamples_ = 0U;
            return true;
        }

    protected:
        auto do_allocate(std::size_t Bytes, std::size_t Alignment) -> void* override
        {
            if (!Pool_)
            {
                Pool_.emplace(Options_, Upstream_);
                HasPool_.store(true, std::memory_order_release);
            }
            auto* Result = Pool_->allocate(Bytes, Alignment);
            ++Outstanding_;
            ++AllocationEpoch_;
            return Result;
        }

        auto do_deallocate(void* Pointer, std::size_t Bytes, std::size_t Alignment) -> void override
        {
            Pool_->deallocate(Pointer, Bytes, Alignment);
            --Outstanding_;
        }

        [[nodiscard]] auto do_is_equal(const std::pmr::memory_resource& Other) const noexcept -> bool override
        {
            return this == &Other;
        }

    private:
        std::pmr::pool_options Options_;
        std::pmr::memory_resource* Upstream_;
        std::optional<std::pmr::unsynchronized_pool_resource> Pool_;
        std::atomic<bool> HasPool_{false};
        std::size_t Outstanding_{0U};
        std::uint64_t AllocationEpoch_{0U};
        std::uint64_t LastEpoch_{0U};
        std::size_t IdleSamples_{0U};
    };
} // namespace Prism::Memory
