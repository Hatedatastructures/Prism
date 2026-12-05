/**
 * @file ValAlloc.hpp
 * @brief 配置校验对照工具的进程级分配统计所有者。
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <atomic>

namespace Prism::Application::Configuration::Perf::Allocation
{

    /** @brief 记录一次采样的进程内分配统计。 */
    struct Stats final
    {
        /** @brief 普通分配次数。 */
        std::uint64_t Count{0};
        /** @brief 普通分配请求的总字节数。 */
        std::uint64_t Bytes{0};
        /** @brief 对齐分配次数。 */
        std::uint64_t AlignedCount{0};
        /** @brief 对齐分配请求的总字节数。 */
        std::uint64_t AlignedBytes{0};
    };

    /** @brief 进程级分配 hook 是否记录本次分配。 */
    inline std::atomic<bool> Tracking{false};
    /** @brief 采样期间普通分配次数。 */
    inline std::atomic<std::uint64_t> AllocationCount{0};
    /** @brief 采样期间普通分配请求字节数。 */
    inline std::atomic<std::uint64_t> AllocationBytes{0};
    /** @brief 采样期间对齐分配次数。 */
    inline std::atomic<std::uint64_t> AlignedAllocationCount{0};
    /** @brief 采样期间对齐分配请求字节数。 */
    inline std::atomic<std::uint64_t> AlignedAllocationBytes{0};

    /** @brief 将分配计数清零，不改变采样开关。 */
    inline auto Reset() noexcept
        -> void
    {
        AllocationCount.store(0, std::memory_order_relaxed);
        AllocationBytes.store(0, std::memory_order_relaxed);
        AlignedAllocationCount.store(0, std::memory_order_relaxed);
        AlignedAllocationBytes.store(0, std::memory_order_relaxed);
    }

    /**
     * @brief 读取当前分配计数。
     * @return 各计数器分别加载得到的统计值。
     * @details 并发分配期间结果不是整体原子快照。
     */
    inline auto Read() noexcept
        -> Stats
    {
        return Stats{
            AllocationCount.load(std::memory_order_relaxed),
            AllocationBytes.load(std::memory_order_relaxed),
            AlignedAllocationCount.load(std::memory_order_relaxed),
            AlignedAllocationBytes.load(std::memory_order_relaxed)};
    }

    /**
     * @brief 控制一次进程级分配采样窗口。
     * @details 采样窗口不可嵌套或并发使用。
     */
    class Window final
    {
    public:
        /** @brief 清零计数并开启进程级分配采样。 */
        Window()
        {
            Reset();
            Tracking.store(true, std::memory_order_release);
        }

        /**
         * @brief 禁止复制采样窗口。
         * @param 1 被禁止复制的窗口。
         */
        Window(const Window &) = delete;

        /**
         * @brief 禁止复制赋值采样窗口。
         * @param 1 被禁止复制的窗口。
         * @return 此操作已禁用。
         */
        auto operator=(const Window &)
            -> Window & = delete;

        /** @brief 关闭进程级分配采样。 */
        ~Window()
        {
            Tracking.store(false, std::memory_order_release);
        }

        /**
         * @brief 停止计数并读取统计值。
         * @return 各计数器分别加载得到的统计值。
         */
        auto Stop()
            -> Stats
        {
            Tracking.store(false, std::memory_order_release);
            return Read();
        }
    };

} // namespace Prism::Application::Configuration::Perf::Allocation
