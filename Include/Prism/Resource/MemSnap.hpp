/**
 * @file MemSnap.hpp
 * @brief 进程与 worker 可序列化的 owner 内存值快照。
 */
#pragma once

#include <Prism/Foundation/Memory/PoolModels.hpp>
#include <Prism/Foundation/Memory/AllocStats.hpp>

namespace Prism::Resource
{
    /**
     * @brief 进程或工作线程使用的 Prism 内存统计快照。
     * @details 字节池统计可能来自共享池。
     */
    struct MemSnap final
    {
        /** @brief 所属资源的 PMR 分配统计。 */
        Prism::Memory::AllocStats Pmr;
        /** @brief 所用字节池的统计。 */
        Prism::Memory::BytePoolMetrics BytePool;
    };
}
