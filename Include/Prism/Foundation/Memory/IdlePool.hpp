/** @file IdlePool.hpp @brief 按需创建并在完全空闲后回收的执行域内存池。 */
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory_resource>
#include <optional>

namespace Prism::Memory
{
    /**
     * @brief 可跟踪全部分配的单执行域 PMR 资源。
     * @details 分配和归还须在同一执行域串行进行。
     * @note 所有已分配块须在本资源析构前归还；分配失败沿用上游异常。
     */
    class IdlePool final : public std::pmr::memory_resource
    {
    public:
        /**
         * @brief 配置按需创建的底层内存池。
         * @param Options 底层池配置。
         * @param Upstream 非拥有的上游资源，须活到本池析构；为空时使用 new_delete_resource。
         */
        explicit IdlePool(
            std::pmr::pool_options Options = {},
            std::pmr::memory_resource* Upstream = std::pmr::new_delete_resource()) noexcept
            : Options_(Options), Upstream_(
                                     [Upstream]() noexcept -> std::pmr::memory_resource*
                                     {
                                         if (Upstream)
                                         {
                                             return Upstream;
                                         }
                                         return std::pmr::new_delete_resource();
                                     }())
        {
        }

        /**
         * @brief 跨线程观察底层池是否存在。
         * @return 观察到存在底层池时返回 true，否则返回 false。
         * @note 此观察值不保证池已空闲或后续维护一定回收。
         */
        [[nodiscard]] auto NeedsReclamation() const noexcept
            -> bool
        {
            return HasPool_.load(std::memory_order_acquire);
        }

        /**
         * @brief 在所属执行域采样空闲状态。
         * @return 没有活动块且连续五次无新分配并释放底层池时返回 true，否则返回 false。
         */
        [[nodiscard]] auto ReclaimIdle() noexcept
            -> bool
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
        /**
         * @brief 按需创建底层池并分配存储。
         * @param Bytes 请求的字节数。
         * @param Alignment 请求的对齐量。
         * @return 分配的存储地址；分配失败时传播异常。
         */
        auto do_allocate(std::size_t Bytes, std::size_t Alignment)
            -> void* override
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

        /**
         * @brief 将存储归还底层池。
         * @param Pointer 此资源分配且尚未归还的地址。
         * @param Bytes 分配时使用的字节数。
         * @param Alignment 分配时使用的对齐量。
         */
        auto do_deallocate(void* Pointer, std::size_t Bytes, std::size_t Alignment)
            -> void override
        {
            Pool_->deallocate(Pointer, Bytes, Alignment);
            --Outstanding_;
        }

        /**
         * @brief 按资源对象身份比较。
         * @param Other 待比较的资源。
         * @return 为同一对象时返回 true，否则返回 false。
         */
        [[nodiscard]] auto do_is_equal(const std::pmr::memory_resource& Other) const noexcept
            -> bool override
        {
            return this == &Other;
        }

    private:
        /** @brief 创建底层池时使用的配置。 */
        std::pmr::pool_options Options_;
        /** @brief 借用的上游内存资源。 */
        std::pmr::memory_resource* Upstream_;
        /** @brief 按需创建的底层池。 */
        std::optional<std::pmr::unsynchronized_pool_resource> Pool_;
        /** @brief 供跨线程读取的底层池存在标记。 */
        std::atomic<bool> HasPool_{false};
        /** @brief 尚未归还的分配数量。 */
        std::size_t Outstanding_{0U};
        /** @brief 成功分配后推进的计数。 */
        std::uint64_t AllocationEpoch_{0U};
        /** @brief 上次维护观察到的分配计数。 */
        std::uint64_t LastEpoch_{0U};
        /** @brief 连续空闲且无新分配的维护采样数。 */
        std::size_t IdleSamples_{0U};
    };
} // namespace Prism::Memory
