/**
 * @file DnsPerf.hpp
 * @brief DNS 性能基准入口与 allocation 边界。
 */

#pragma once

#include <Prism/Network/Dns/Cache.hpp>
#include <Prism/Network/Dns/Message/Answer.hpp>
#include <Prism/Network/Dns/Resolver.hpp>

#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace DnsPerfAllocation
{
    /** @brief 保存一次窗口内记录的普通和对齐分配计数。 */
    struct Snapshot final
    {
        /** @brief 普通分配次数。 */
        std::size_t OrdinaryAllocations{0};
        /** @brief 对齐分配次数。 */
        std::size_t AlignedAllocations{0};
        /** @brief 普通分配请求的字节数。 */
        std::size_t OrdinaryBytes{0};
        /** @brief 对齐分配请求的字节数。 */
        std::size_t AlignedBytes{0};
    };

    /** @brief 全局分配 hook 的采样开关。 */
    inline std::atomic<bool> Active{false};
    /** @brief 采样窗口内成功的普通分配次数。 */
    inline std::atomic<std::size_t> OrdinaryAllocations{0};
    /** @brief 采样窗口内成功的对齐分配次数。 */
    inline std::atomic<std::size_t> AlignedAllocations{0};
    /** @brief 采样窗口内普通分配请求的累计字节数。 */
    inline std::atomic<std::size_t> OrdinaryBytes{0};
    /** @brief 采样窗口内对齐分配请求的累计字节数。 */
    inline std::atomic<std::size_t> AlignedBytes{0};

    /** @brief 重置各计数器并开启采样；调用方须避免并发或嵌套的采样窗口。 */
    inline auto Start() noexcept
        -> void
    {
        OrdinaryAllocations.store(0, std::memory_order_relaxed);
        AlignedAllocations.store(0, std::memory_order_relaxed);
        OrdinaryBytes.store(0, std::memory_order_relaxed);
        AlignedBytes.store(0, std::memory_order_relaxed);
        Active.store(true, std::memory_order_release);
    }

    /**
     * @brief 关闭分配采样开关。
     * @note 不等待已观察到开关开启的并发分配完成，计数之后仍可能变化。
     */
    inline auto Stop() noexcept
        -> void
    {
        Active.store(false, std::memory_order_release);
    }

    /**
     * @brief 分别读取各分配计数器。
     * @return 当前计数值；并发分配时不是整体原子快照。
     */
    [[nodiscard]] inline auto Read() noexcept
        -> Snapshot
    {
        return {OrdinaryAllocations.load(std::memory_order_relaxed),
            AlignedAllocations.load(std::memory_order_relaxed), OrdinaryBytes.load(std::memory_order_relaxed),
            AlignedBytes.load(std::memory_order_relaxed)};
    }
} // namespace DnsPerfAllocation

namespace DnsPerf
{
}
