/**
 * @file AllocStats.hpp
 * @brief Prism PMR 分配跟踪器的独立值快照。
 */
#pragma once

#include <cstdint>

namespace Prism::Memory
{
    /**
     * @brief 对应 TrackRes 的请求字节与调用计数。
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
}
