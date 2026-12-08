/**
 * @file WsBulkAlloc.hpp
 * @brief WebSocket bulk benchmark 的 allocation 测量接口。
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <iosfwd>

namespace Prism::Tests::WsBulkPerf
{
    /** @brief 快照最多保存的分配位置数。 */
    inline constexpr std::size_t AllocationSiteCapacity = 32;
    /** @brief 快照最多保存的调用栈位置数。 */
    inline constexpr std::size_t AllocationCallerCapacity = 512;
    /** @brief 每个调用栈最多保存的帧数。 */
    inline constexpr std::size_t AllocationCallerFrameCapacity = 8;
    /** @brief 调用栈采样使用的哈希掩码对应 1/256 的筛选比例。 */
    inline constexpr std::size_t AllocationCallerSampleStride = 256;

    /** @brief 保存一个分配位置的统计与可用的符号信息。 */
    struct AllocationSiteSnapshot final
    {
        /** @brief 分配调用位置的进程地址。 */
        std::uintptr_t Address{0};
        /** @brief 调用位置相对所属模块的偏移；无法解析时为零。 */
        std::uintptr_t ModuleOffset{0};
        /** @brief 此位置记录的分配次数。 */
        std::size_t Calls{0};
        /** @brief 此位置记录的请求分配字节数。 */
        std::size_t Bytes{0};
        /** @brief 可解析时对应的源码行号。 */
        std::uint32_t Line{0};
        /** @brief 可解析时保存的符号名称，末尾为零字符。 */
        std::array<char, 192> Symbol{};
        /** @brief 可解析时保存的源码文件名，末尾为零字符。 */
        std::array<char, 160> File{};
    };

    /** @brief 保存采样窗口的分配总量和有限数量的位置结果。 */
    struct AllocationSnapshot final
    {
        /** @brief 窗口内被记录的成功分配次数。 */
        std::size_t Calls{0};
        /** @brief 窗口内被记录的请求分配字节数。 */
        std::size_t Bytes{0};
        /** @brief 未能归入分配位置的调用次数。 */
        std::size_t UnsitedCalls{0};
        /** @brief 未能归入分配位置的请求字节数。 */
        std::size_t UnsitedBytes{0};
        /** @brief 哈希筛选出的调用栈样本数，并非固定间隔采样。 */
        std::size_t CallerSampledCalls{0};
        /** @brief 调用栈样本对应的请求分配字节数。 */
        std::size_t CallerSampledBytes{0};
        /** @brief 未能归入调用栈位置的样本次数。 */
        std::size_t CallerUnsitedCalls{0};
        /** @brief 未能归入调用栈位置的样本请求字节数。 */
        std::size_t CallerUnsitedBytes{0};
        /** @brief 快照中统计到的不同调用栈位置数。 */
        std::size_t CallerDistinctSites{0};
        /** @brief 按记录次数排序后保留的分配位置。 */
        std::array<AllocationSiteSnapshot, AllocationSiteCapacity> Sites{};
        /** @brief Sites 中有效的位置数。 */
        std::size_t SiteCount{0};

        /** @brief 保存一组采样调用栈的分配统计。 */
        struct CallerSite final
        {
            /** @brief 样本关联的主要分配调用地址。 */
            std::uintptr_t PrimaryAddress{0};
            /** @brief 主要地址相对所属模块的偏移；无法解析时为零。 */
            std::uintptr_t PrimaryModuleOffset{0};
            /** @brief 此调用栈位置记录的样本次数。 */
            std::size_t Calls{0};
            /** @brief 此调用栈位置记录的请求分配字节数。 */
            std::size_t Bytes{0};
            /** @brief 地址数组中有效的调用栈帧数。 */
            std::uint8_t FrameCount{0};
            /** @brief 采集到的调用栈帧地址。 */
            std::array<std::uintptr_t, AllocationCallerFrameCapacity> Addresses{};
            /** @brief 各帧相对所属模块的偏移；无法解析时为零。 */
            std::array<std::uintptr_t, AllocationCallerFrameCapacity> ModuleOffsets{};
        };

        /** @brief 容量限制内保留的调用栈位置统计。 */
        std::array<CallerSite, AllocationCallerCapacity> CallerSites{};
        /** @brief CallerSites 中有效的位置数。 */
        std::size_t CallerSiteCount{0};
    };

    /**
     * @brief 清零进程级分配统计并开始采样。
     * @details 采样窗口不可嵌套或并发使用。
     */
    auto BeginAllocationWindow() noexcept
        -> void;

    /**
     * @brief 停止分配采样并生成结果。
     * @return 分配总量及容量限制内的位置和调用栈统计。
     * @note 不等待已进入记录逻辑的其他线程退出。
     */
    [[nodiscard]] auto EndAllocationWindow() noexcept
        -> AllocationSnapshot;

    /**
     * @brief 写出分配位置的逗号分隔对象片段。
     * @param Output 接收输出的流。
     * @param Snapshot 带有效位置数量和位置数据的采样结果。
     */
    auto WriteAllocationSites(std::ostream& Output, const AllocationSnapshot& Snapshot)
        -> void;

    /**
     * @brief 写出调用栈采样统计对象。
     * @param Output 接收输出的流。
     * @param Snapshot 带有效调用栈数量和数据的采样结果。
     */
    auto WriteAllocationCallers(std::ostream& Output, const AllocationSnapshot& Snapshot)
        -> void;
} // namespace Prism::Tests::WsBulkPerf
