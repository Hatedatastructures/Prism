/**
 * @file Metrics.hpp
 * @brief 内存逻辑域、PMR 分配统计与进程驻留内存查询契约。
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>

namespace Prism::Memory
{

    /** @brief 值语义内存域，不携带资源所有权。 */
    enum class Domain : std::uint8_t
    {
        /** @brief 全局内存域。 */
        Global,
        /** @brief 进程内存域，与 Global 使用相同枚举值。 */
        Process = Global,
        /** @brief 工作单元内存域。 */
        Worker,
        /** @brief 会话内存域。 */
        Session,
        /** @brief 流内存域。 */
        Stream,
        /** @brief 请求内存域。 */
        Request,
        /** @brief 快照内存域。 */
        Snapshot,
    };

    /** @brief 内存域的命名别名。 */
    using MemoryDomain = Domain;

} // namespace Prism::Memory

namespace Prism
{

    /** @brief 内存域的公开别名。 */
    using MemoryDomain = Memory::Domain;

} // namespace Prism

namespace Prism::Memory
{
    /**
     * @brief 对应 TrackedResource 的请求字节与调用计数。
     * @details 请求量不代表池或进程的物理占用。
     * @note 并发快照各字段并非原子整体，记录的峰值可能低估。
     */
    struct AllocStats final
    {
        /** @brief 尚未归还的请求字节数。 */
        std::uint64_t CurrentBytes{0};
        /** @brief 已观察到的请求字节峰值。 */
        std::uint64_t PeakBytes{0};
        /** @brief 成功分配的累计次数。 */
        std::uint64_t AllocationCount{0};
        /** @brief 归还的累计次数。 */
        std::uint64_t DeallocationCount{0};
    };
} // namespace Prism::Memory

namespace Prism::Memory
{
    /**
     * @brief 由操作系统读取的当前与峰值驻留内存值。
     * @details 驻留量包含共享页，不是私有分配量。
     */
    struct ProcessUsage final
    {
        /** @brief 当前驻留字节数。 */
        std::uint64_t CurrentResidentBytes{0};
        /** @brief 峰值驻留字节数。 */
        std::uint64_t PeakResidentBytes{0};
    };

    /**
     * @brief 在调用方指定的冷快照边界读取当前进程驻留内存。
     * @return Windows working set 或 Linux RSS 的值快照；不支持或查询失败时返回空值。
     * @details 仅用于冷快照，不用于数据热路径。
     * @note Windows 查询 K32GetProcessMemoryInfo；Linux 读取 statm 和 getrusage。
     */
    [[nodiscard]] auto ReadProcessMemoryUsage() noexcept
        -> std::optional<ProcessUsage>;
} // namespace Prism::Memory
