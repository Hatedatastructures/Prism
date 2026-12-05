/**
 * @file PoolModels.hpp
 * @brief 字节池创建配置与只读容量指标。
 */
#pragma once

#include <cstddef>
#include <cstdint>

namespace Prism::Memory
{
    /**
     * @brief 字节池容量、块占用及历史计数的观察值。
     * @details 并发变化时各字段不是同一时刻的快照。
     */
    struct BytePoolMetrics final
    {
        /** @brief 当前已分配的块容量，单位为字节。 */
        std::size_t CapacityBytes{0};
        /** @brief 已占用块的总容量；同一块内的多个分片只计一次。 */
        std::size_t UsedBytes{0};
        /** @brief 当前容量减去占用量的观察值，最小为零。 */
        std::size_t AvailableBytes{0};
        /** @brief 块由空闲变为占用的累计次数，不逐个统计共享块的分片。 */
        std::uint64_t AllocationCount{0};
        /** @brief 块由占用恢复空闲的累计次数，最后一个分片归还时计一次。 */
        std::uint64_t ReleaseCount{0};
        /** @brief 观察到的占用峰值，至少为本次观察到的占用量；竞争时可能低估。 */
        std::size_t PeakUsedBytes{0};
        /** @brief 配置允许的最大块容量，单位为字节。 */
        std::size_t LimitBytes{0};
        /** @brief 记录的已分配容量峰值，竞争时可能低估。 */
        std::size_t PeakCapacityBytes{0};
        /** @brief 成功分配存储段的累计次数，包含首次分配和回收后的再次分配。 */
        std::uint64_t GrowthCount{0};
    };

    /**
     * @brief 字节池的块尺寸、容量上限和分段增长配置。
     * @details 构造池时不分配字节块存储。
     * @note 四个字段须非零；容量或状态大小溢出会抛出 BytePoolError。
     */
    struct BytePoolOptions final
    {
        /** @brief 单个字节块的容量，单位为字节。 */
        std::size_t BlockSize{64 * 1024};
        /** @brief 字节池允许分配的块数上限。 */
        std::size_t BlockCount{2048};
        /** @brief 首次分配的块数，大于上限时按上限截取。 */
        std::size_t InitialBlockCount{1};
        /** @brief 后续每段增长的块数，末段不超过容量上限。 */
        std::size_t GrowthBlockCount{1};
    };
} // namespace Prism::Memory
