/**
 * @file Worker.hpp
 * @brief Prism worker 的执行上下文与通用资源所有者。
 */

#pragma once

#include <Prism/Infra/Lifecycle/TaskRegistry.hpp>
#include <Prism/Infra/Memory/Container.hpp>
#include <Prism/Infra/Memory/Pool/Bytes.hpp>
#include <Prism/Infra/Memory/Pool/TrackedResource.hpp>
#include <Prism/Infra/Resource/Process.hpp>
#include <Prism/Infra/Support/EntityId.hpp>

#include <memory>
#include <memory_resource>

namespace Prism::Executor
{
    class CloseStore;
    class IoContextOwner;
} // namespace Prism::Executor

namespace Prism::Resource
{
    class WorkerMemory;

    /** @brief 持有 worker 的执行上下文、内存资源与任务注册表。 */
    struct WorkerResource final
    {
        /** @brief worker 资源的构造参数。 */
        struct Options final
        {
            /** @brief 所属进程标识。 */
            Prism::ProcessId Process{};
            /** @brief worker 标识。 */
            Prism::WorkerId Id{};
            /** @brief worker 所属代次。 */
            Prism::GenerationId Generation{};
            /** @brief 未提供共享池时使用的字节池配置。 */
            Prism::Memory::BytePoolOptions Bytes{};
            /** @brief 可选的进程共享字节池；为空时创建本地池。 */
            std::shared_ptr<Prism::Memory::BytePool> SharedBytes;
            /** @brief 可选的关闭存储；为空时使用进程存储。 */
            std::shared_ptr<Prism::Executor::CloseStore> Storage;
        };

        /** @brief 使用默认参数创建 worker 资源。 */
        WorkerResource();

        /**
         * @brief 使用指定参数创建 worker 资源。
         * @param Value 按值接收的 worker 身份及可选共享资源。
         * @note 创建本地字节池时配置无效抛 BytePoolError；资源分配失败可抛异常。
         */
        explicit WorkerResource(Options Value);

        /** @brief 按成员所有权顺序释放 worker 资源。 */
        ~WorkerResource() noexcept;

        /**
         * @brief 禁止复制 worker 资源。
         * @param 1 被禁止复制的资源。
         */
        WorkerResource(const WorkerResource&) = delete;

        /**
         * @brief 禁止复制赋值。
         * @param 1 被禁止复制的资源。
         * @return 此操作已禁用。
         */
        auto operator=(const WorkerResource&) -> WorkerResource& = delete;

        /**
         * @brief 禁止移动 worker 资源。
         * @param 1 被禁止移动的资源。
         */
        WorkerResource(WorkerResource&&) = delete;

        /**
         * @brief 禁止移动赋值。
         * @param 1 被禁止移动的资源。
         * @return 此操作已禁用。
         */
        auto operator=(WorkerResource&&) -> WorkerResource& = delete;

        /**
         * @brief 获取 worker 资源的内存统计。
         * @return PMR 请求和字节池租约的值快照；字节池可能由多个 worker 共享。
         */
        [[nodiscard]] auto MemorySnapshot() const noexcept
            -> ResourceSnapshot;

        /** @brief 所属进程标识。 */
        Prism::ProcessId Process{};
        /** @brief worker 标识。 */
        Prism::WorkerId Id{};
        /** @brief worker 所属代次。 */
        Prism::GenerationId Generation{};

    private:
        /** @brief 强持有注入或进程终态 storage；context service 仅保存 weak 关联。 */
        std::shared_ptr<Prism::Executor::CloseStore> Storage_;

    public:
        /** @brief worker 执行上下文的共享所有者。 */
        std::shared_ptr<Prism::Executor::IoContextOwner> Execution;

    private:
        /** @brief 借用由执行上下文持有的 PMR 跟踪服务。 */
        Prism::Resource::WorkerMemory* AllocationMetrics{nullptr};

    public:
        /** @brief 借用执行上下文持有的 PMR 跟踪器。 */
        Prism::Memory::ResourcePointer MemoryResource{nullptr};
        /** @brief 持有共享字节池；未注入时持有独立创建的池。 */
        std::shared_ptr<Prism::Memory::BytePool> Bytes;
        /** @brief 由 Runtime::Worker 在建立 scheduler 后转移的 root task registry。 */
        std::unique_ptr<Prism::Lifecycle::TaskRegistry> Tasks;

    private:
        /**
         * @brief 将计数器服务注册到执行上下文。
         * @param Owner 调用期间借用的执行上下文所有者。
         * @return 上下文拥有的服务指针，有效期不超过该上下文。
         */
        [[nodiscard]] static auto AttachMemoryMetrics(
            const std::shared_ptr<Prism::Executor::IoContextOwner>& Owner)
            -> Prism::Resource::WorkerMemory*;
    };

} // namespace Prism::Resource
