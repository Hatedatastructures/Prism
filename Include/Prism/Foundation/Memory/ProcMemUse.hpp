/**
 * @file ProcMemUse.hpp
 * @brief 在显式冷快照时读取当前进程 RSS / working set。
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>

namespace Prism::Memory
{
    /**
     * @brief 由操作系统读取的当前与峰值驻留内存值。
     * @details 驻留量包含共享页，不是私有分配量。
     */
    struct ProcMemUse final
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
        -> std::optional<ProcMemUse>;
}
