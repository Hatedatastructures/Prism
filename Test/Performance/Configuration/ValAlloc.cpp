/**
 * @file ValAlloc.cpp
 * @brief 配置校验对照工具的进程级分配统计和全局 new 所有者。
 */

#include "ValAlloc.hpp"

#include <atomic>
#include <cstdlib>
#include <new>

#if defined(_WIN32)
#    include <malloc.h>
#endif

namespace Prism::Application::Configuration::Perf::Allocation
{

    /**
     * @brief 分配并在跟踪启用时累计普通分配。
     * @param Size 请求的字节数；零请求实际分配一字节，统计仍使用请求值。
     * @return 新分配的内存；分配失败时抛出 std::bad_alloc。
     */
    auto Allocate(const std::size_t Size)
        -> void *
    {
        auto ActualSize = Size;
        if (Size == 0)
        {
            ActualSize = 1U;
        }
        auto *Memory = std::malloc(ActualSize);
        if (Memory == nullptr)
        {
            throw std::bad_alloc{};
        }
        if (Tracking.load(std::memory_order_relaxed))
        {
            AllocationCount.fetch_add(1, std::memory_order_relaxed);
            AllocationBytes.fetch_add(static_cast<std::uint64_t>(Size),
                                      std::memory_order_relaxed);
        }
        return Memory;
    }

    /**
     * @brief 分配并在跟踪启用时累计对齐分配。
     * @param Size 请求的字节数；零请求实际分配至少一字节，统计仍使用请求值。
     * @param Alignment 分配所用的字节对齐要求。
     * @return 新分配的对齐内存；分配失败时抛出 std::bad_alloc。
     */
    auto AllocateAligned(const std::size_t Size, const std::size_t Alignment)
        -> void *
    {
        auto ActualSize = Size;
        if (Size == 0)
        {
            ActualSize = 1U;
        }
        void *Memory = nullptr;
#if defined(_WIN32)
        Memory = _aligned_malloc(ActualSize, Alignment);
#else
        const auto RoundedSize =
            ((ActualSize + Alignment - 1U) / Alignment) * Alignment;
        Memory = std::aligned_alloc(Alignment, RoundedSize);
#endif
        if (Memory == nullptr)
        {
            throw std::bad_alloc{};
        }
        if (Tracking.load(std::memory_order_relaxed))
        {
            AlignedAllocationCount.fetch_add(1, std::memory_order_relaxed);
            AlignedAllocationBytes.fetch_add(static_cast<std::uint64_t>(Size),
                                             std::memory_order_relaxed);
        }
        return Memory;
    }

    /**
     * @brief 按当前平台释放对齐分配的内存。
     * @param Memory 待释放的对齐分配地址，可以为空。
     */
    auto ReleaseAligned(void *Memory) noexcept
        -> void
    {
#if defined(_WIN32)
        _aligned_free(Memory);
#else
        std::free(Memory);
#endif
    }

} // namespace Prism::Application::Configuration::Perf::Allocation

/**
 * @brief 为单个对象分配并统计普通内存。
 * @param Size 请求的字节数。
 * @return 已分配内存；失败时抛出 std::bad_alloc。
 */
auto operator new(const std::size_t Size)
    -> void *
{
    return Prism::Application::Configuration::Perf::Allocation::Allocate(Size);
}

/**
 * @brief 为数组分配并统计普通内存。
 * @param Size 请求的字节数。
 * @return 已分配内存；失败时抛出 std::bad_alloc。
 */
auto operator new[](const std::size_t Size)
    -> void *
{
    return Prism::Application::Configuration::Perf::Allocation::Allocate(Size);
}

/**
 * @brief 以不抛异常的形式分配普通内存。
 * @param Size 请求的字节数。
 * @param 2 选择不抛异常分配形式的标记。
 * @return 已分配内存；分配抛出异常时为空指针。
 */
auto operator new(const std::size_t Size, const std::nothrow_t &) noexcept
    -> void *
{
    try
    {
        return ::operator new(Size);
    }
    catch (...)
    {
        return nullptr;
    }
}

/**
 * @brief 以不抛异常的形式为数组分配普通内存。
 * @param Size 请求的字节数。
 * @param Tag 选择不抛异常分配形式的标记。
 * @return 已分配内存；分配失败时为空指针。
 */
auto operator new[](const std::size_t Size, const std::nothrow_t &Tag) noexcept
    -> void *
{
    return ::operator new(Size, Tag);
}

/**
 * @brief 为单个对象分配并统计对齐内存。
 * @param Size 请求的字节数。
 * @param Alignment 请求的对齐字节数。
 * @return 已分配内存；失败时抛出 std::bad_alloc。
 */
auto operator new(const std::size_t Size, const std::align_val_t Alignment)
    -> void *
{
    return Prism::Application::Configuration::Perf::Allocation::AllocateAligned(
        Size, static_cast<std::size_t>(Alignment));
}

/**
 * @brief 为数组分配并统计对齐内存。
 * @param Size 请求的字节数。
 * @param Alignment 请求的对齐字节数。
 * @return 已分配内存；失败时抛出 std::bad_alloc。
 */
auto operator new[](const std::size_t Size, const std::align_val_t Alignment)
    -> void *
{
    return ::operator new(Size, Alignment);
}

/**
 * @brief 以不抛异常的形式分配对齐内存。
 * @param Size 请求的字节数。
 * @param Alignment 请求的对齐字节数。
 * @param 3 选择不抛异常分配形式的标记。
 * @return 已分配内存；分配抛出异常时为空指针。
 */
auto operator new(const std::size_t Size, const std::align_val_t Alignment,
                  const std::nothrow_t &) noexcept
    -> void *
{
    try
    {
        return Prism::Application::Configuration::Perf::Allocation::AllocateAligned(
            Size, static_cast<std::size_t>(Alignment));
    }
    catch (...)
    {
        return nullptr;
    }
}

/**
 * @brief 以不抛异常的形式为数组分配对齐内存。
 * @param Size 请求的字节数。
 * @param Alignment 请求的对齐字节数。
 * @param Tag 选择不抛异常分配形式的标记。
 * @return 已分配内存；分配失败时为空指针。
 */
auto operator new[](const std::size_t Size, const std::align_val_t Alignment,
                    const std::nothrow_t &Tag) noexcept
    -> void *
{
    return ::operator new(Size, Alignment, Tag);
}

/**
 * @brief 释放普通单对象分配的内存。
 * @param Memory 待释放的内存地址，可以为空。
 */
auto operator delete(void *Memory) noexcept
    -> void
{
    std::free(Memory);
}

/**
 * @brief 释放普通数组分配的内存。
 * @param Memory 待释放的内存地址，可以为空。
 */
auto operator delete[](void *Memory) noexcept
    -> void
{
    std::free(Memory);
}

/**
 * @brief 释放带大小参数的普通单对象内存。
 * @param Memory 待释放的内存地址，可以为空。
 * @param 2 编译器提供的大小；当前释放实现不读取。
 */
auto operator delete(void *Memory, const std::size_t) noexcept
    -> void
{
    std::free(Memory);
}

/**
 * @brief 释放带大小参数的普通数组内存。
 * @param Memory 待释放的内存地址，可以为空。
 * @param 2 编译器提供的大小；当前释放实现不读取。
 */
auto operator delete[](void *Memory, const std::size_t) noexcept
    -> void
{
    std::free(Memory);
}

/**
 * @brief 释放不抛异常分配形式对应的普通单对象内存。
 * @param Memory 待释放的内存地址，可以为空。
 * @param 2 区分不抛异常分配形式的标记。
 */
auto operator delete(void *Memory, const std::nothrow_t &) noexcept
    -> void
{
    std::free(Memory);
}

/**
 * @brief 释放不抛异常分配形式对应的普通数组内存。
 * @param Memory 待释放的内存地址，可以为空。
 * @param 2 区分不抛异常分配形式的标记。
 */
auto operator delete[](void *Memory, const std::nothrow_t &) noexcept
    -> void
{
    std::free(Memory);
}

/**
 * @brief 释放对齐的单对象内存。
 * @param Memory 待释放的对齐内存地址，可以为空。
 * @param 2 对齐标记；当前释放实现不读取。
 */
auto operator delete(void *Memory, const std::align_val_t) noexcept
    -> void
{
    Prism::Application::Configuration::Perf::Allocation::ReleaseAligned(Memory);
}

/**
 * @brief 释放对齐的数组内存。
 * @param Memory 待释放的对齐内存地址，可以为空。
 * @param 2 对齐标记；当前释放实现不读取。
 */
auto operator delete[](void *Memory, const std::align_val_t) noexcept
    -> void
{
    Prism::Application::Configuration::Perf::Allocation::ReleaseAligned(Memory);
}

/**
 * @brief 释放带大小参数的对齐单对象内存。
 * @param Memory 待释放的对齐内存地址，可以为空。
 * @param 2 编译器提供的大小；当前释放实现不读取。
 * @param 3 对齐标记；当前释放实现不读取。
 */
auto operator delete(void *Memory, const std::size_t,
                     const std::align_val_t) noexcept
    -> void
{
    Prism::Application::Configuration::Perf::Allocation::ReleaseAligned(Memory);
}

/**
 * @brief 释放带大小参数的对齐数组内存。
 * @param Memory 待释放的对齐内存地址，可以为空。
 * @param 2 编译器提供的大小；当前释放实现不读取。
 * @param 3 对齐标记；当前释放实现不读取。
 */
auto operator delete[](void *Memory, const std::size_t,
                       const std::align_val_t) noexcept
    -> void
{
    Prism::Application::Configuration::Perf::Allocation::ReleaseAligned(Memory);
}
