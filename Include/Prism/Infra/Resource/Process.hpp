/**
 * @file Process.hpp
 * @brief Prism 进程级资源句柄。
 */

#pragma once

#include <Prism/Infra/Memory/Container.hpp>
#include <Prism/Infra/Memory/Metrics.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Memory/Pool/Models.hpp>
#include <Prism/Infra/Memory/Pool/TrackedResource.hpp>
#include <Prism/Infra/Support/EntityId.hpp>

#include <atomic>
#include <memory>

namespace Prism::Resource
{
    /**
     * @brief 进程或工作线程使用的 Prism 内存统计快照。
     * @details 字节池统计可能来自共享池。
     */
    struct ResourceSnapshot final
    {
        /** @brief 所属资源的 PMR 分配统计。 */
        Prism::Memory::AllocStats Pmr;
        /** @brief 所用字节池的统计。 */
        Prism::Memory::BytePoolMetrics BytePool;
    };

    /** @brief 持有进程身份、内存跟踪器和共享字节池。 */
    struct ProcessResource final
    {
        /** @brief 进程资源的构造参数。 */
        struct Options final
        {
            /** @brief 进程标识。 */
            Prism::ProcessId Id{};
            /** @brief 进程所属代次。 */
            Prism::GenerationId Generation{};
            /** @brief PMR 上游资源；须比进程资源活得更久，空指针使用默认资源。 */
            Prism::Memory::ResourcePointer MemoryResource{Prism::Memory::CurrentResource()};
            /** @brief 进程共享字节池的容量配置。 */
            Prism::Memory::BytePoolOptions Bytes{};
        };

        /** @brief 使用默认参数创建进程资源。 */
        ProcessResource();

        /**
         * @brief 使用指定参数创建进程资源。
         * @param Value 进程身份、上游资源和字节池配置。
         */
        explicit ProcessResource(Options Value);

        /**
         * @brief 禁止复制进程资源。
         * @param 1 被禁止复制的资源。
         */
        ProcessResource(const ProcessResource&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的资源。
         * @return 此操作已禁用。
         */
        auto operator=(const ProcessResource&) -> ProcessResource& = delete;

        /**
         * @brief 禁止移动进程资源。
         * @param 1 被禁止移动的资源。
         */
        ProcessResource(ProcessResource&&) = delete;

        /**
         * @brief 禁止移动赋值。
         * @param 1 被禁止移动的资源。
         * @return 此操作已禁用。
         */
        auto operator=(ProcessResource&&) -> ProcessResource& = delete;

        /**
         * @brief 标记进程开始停止。
         * @return 首次标记时返回 true，已经标记时返回 false。
         * @details 此调用不执行资源关闭。
         */
        [[nodiscard]] auto BeginStop() noexcept
            -> bool;

        /**
         * @brief 查询是否已标记停止。
         * @return 已标记时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsStopping() const noexcept
            -> bool;

        /**
         * @brief 获取进程资源的内存统计。
         * @return PMR 请求和字节池租约的值快照；池可由多个 worker 共享，为空时池统计为零。
         */
        [[nodiscard]] auto MemorySnapshot() const noexcept
            -> ResourceSnapshot;

        /** @brief 进程标识。 */
        Prism::ProcessId Id{};
        /** @brief 进程所属代次。 */
        Prism::GenerationId Generation{};
        /** @brief 统计经由本进程 PMR 资源的分配请求。 */
        Prism::Memory::TrackedResource AllocationMetrics;
        /** @brief 借用本对象的 PMR 跟踪器。 */
        Prism::Memory::ResourcePointer MemoryResource{&AllocationMetrics};
        /** @brief 是否已标记进程停止。 */
        std::atomic<bool> Stopping{false};
        /** @brief 进程、worker 和协议视图共享的按需增长字节池。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
    };

} // namespace Prism::Resource
