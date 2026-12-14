/**
 * @file TrackedResource.hpp
 * @brief 以固定原子计数跟踪 Prism PMR 请求的透明资源包装器。
 */
#pragma once

#include <Prism/Infra/Memory/Container.hpp>
#include <Prism/Infra/Memory/Metrics.hpp>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory_resource>

namespace Prism::Memory
{
    /**
     * @brief 转发上游 PMR 请求并记录尚未释放的请求量。
     * @details 只统计经过本对象的请求。
     * @note 计数过程不加锁或分配，峰值每次最多更新一次；上游操作仍由上游资源实现。
     */
    class TrackedResource final : public std::pmr::memory_resource
    {
    public:
        static_assert(std::atomic<std::uint64_t>::is_always_lock_free);

        /**
         * @brief 绑定非拥有的上游内存资源。
         * @param Upstream 借用的上游资源；为空时使用当前默认资源，须活到本对象析构。
         * @details 经由本对象分配的内存须先归还。
         */
        explicit TrackedResource(ResourcePointer Upstream = std::pmr::get_default_resource()) noexcept;

        /**
         * @brief 禁止复制统计资源。
         * @param 1 被禁止复制的资源。
         */
        TrackedResource(const TrackedResource&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的资源。
         * @return 此操作已禁用。
         */
        auto operator=(const TrackedResource&) -> TrackedResource& = delete;

        /**
         * @brief 禁止移动统计资源。
         * @param 1 被禁止移动的资源。
         */
        TrackedResource(TrackedResource&&) = delete;

        /**
         * @brief 禁止移动赋值。
         * @param 1 被禁止移动的资源。
         * @return 此操作已禁用。
         */
        auto operator=(TrackedResource&&) -> TrackedResource& = delete;

        /**
         * @brief 读取计数快照，不访问上游资源。
         * @return 按值返回当前量、峰值和调用次数；竞争时峰值可能低估，各字段并非原子整体。
         */
        [[nodiscard]] auto Snapshot() const noexcept
            -> AllocStats
        {
            const auto Current = CurrentBytes_.load(std::memory_order_relaxed);
            const auto RecordedPeak = PeakBytes_.load(std::memory_order_relaxed);
            return AllocStats{Current, std::max(Current, RecordedPeak),
                AllocationCount_.load(std::memory_order_relaxed),
                DeallocationCount_.load(std::memory_order_relaxed)};
        }

    protected:
        /**
         * @brief 转发上游分配，并在成功后记录请求量。
         * @param Bytes 请求字节数。
         * @param Alignment 请求的对齐值。
         * @return 上游分配的内存；上游失败时传播其异常。
         */
        auto do_allocate(const std::size_t Bytes, const std::size_t Alignment)
            -> void* override;

        /**
         * @brief 转发上游释放，并在释放后更新计数。
         * @param Pointer 先前通过本资源分配的内存。
         * @param Bytes 分配时使用的字节数。
         * @param Alignment 分配时使用的对齐值。
         */
        auto do_deallocate(void* Pointer, const std::size_t Bytes, const std::size_t Alignment)
            -> void override;

        /**
         * @brief 比较资源实例身份。
         * @param Other 要比较的资源。
         * @return 为同一实例时返回 true，否则返回 false。
         */
        [[nodiscard]] auto do_is_equal(const std::pmr::memory_resource& Other) const noexcept
            -> bool override
        {
            return this == &Other;
        }

    private:
        /**
         * @brief 尝试以当前值更新峰值；竞争时不重试。
         * @param Current 已观察到的当前字节数。
         */
        auto RecordPeak(const std::uint64_t Current) noexcept
            -> void;

        /** @brief 不拥有的上游资源。 */
        ResourcePointer Upstream_;
        /** @brief 当前未释放的请求字节数。 */
        alignas(64) std::atomic<std::uint64_t> CurrentBytes_{0};
        /** @brief 已记录的请求字节峰值。 */
        std::atomic<std::uint64_t> PeakBytes_{0};
        /** @brief 成功分配次数。 */
        std::atomic<std::uint64_t> AllocationCount_{0};
        /** @brief 释放次数。 */
        alignas(64) std::atomic<std::uint64_t> DeallocationCount_{0};
    };
} // namespace Prism::Memory
