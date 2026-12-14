/**
 * @file ThreadCache.hpp
 * @brief 让当前执行线程及周期维护点收回本地与无人持有堆槽的空页。
 */
#pragma once

#include <atomic>

namespace Prism::Memory
{
    /** @brief 回收回调的函数指针类型；不分配且不抛异常。 */
    using TrimCallback = void (*)() noexcept;

    /** @brief 分配器在首次取得本线程缓存时登记，归还前清空，回调不分配也不跨线程调用。 */
    inline thread_local TrimCallback TrimThreadCache{nullptr};

    /** @brief 进程级无人持有堆槽回收回调；由全局小对象分配器登记。 */
    inline std::atomic<TrimCallback> TrimOrphanedCaches{nullptr};

    /** @brief 仅在当前线程安装了缓存时执行本地回收。 */
    inline auto ReclaimThreadCache() noexcept
        -> void
    {
        if (TrimThreadCache)
        {
            TrimThreadCache();
        }
    }

    /** @brief 在维护线程安全接管已退出线程归还的空闲堆槽，排空远端释放链并退还空页。 */
    inline auto ReclaimOrphanedThreadCaches() noexcept
        -> void
    {
        if (const auto Callback = TrimOrphanedCaches.load(std::memory_order_acquire))
        {
            Callback();
        }
    }
} // namespace Prism::Memory
