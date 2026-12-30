/**
 * @file Worker.cpp
 * @brief worker 通用执行上下文与内存资源实现。
 */
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Resource/Worker.hpp>
#include <Prism/Infra/Resource/WorkerMemory.hpp>

#include <memory>
#include <utility>

namespace Prism::Resource
{
    namespace
    {
        /**
         * @brief 选择 worker 的关闭存储。
         * @param Value 构造参数；非空存储会被移交。
         * @return 已注入的存储或进程级存储。
         */
        [[nodiscard]] auto SelectStorage(WorkerResource::Options& Value)
            -> std::shared_ptr<Prism::Executor::CloseStore>
        {
            if (Value.Storage)
            {
                return std::move(Value.Storage);
            }
            return Prism::Executor::CloseStore::ProcessStorage();
        }

        /**
         * @brief 选择 worker 使用的字节池。
         * @param Value 构造参数；非空共享池会被移交。
         * @return 已注入的池，或按配置新建的池。
         */
        [[nodiscard]] auto SelectBytePool(WorkerResource::Options& Value)
            -> std::shared_ptr<Prism::Memory::BytePool>
        {
            if (Value.SharedBytes)
            {
                return std::move(Value.SharedBytes);
            }
            return std::make_shared<Prism::Memory::BytePool>(Value.Bytes);
        }
    } // namespace

    WorkerResource::WorkerResource() : WorkerResource(Options{})
    {
    }

    WorkerResource::WorkerResource(Options Value)
        : Process(Value.Process), Id(Value.Id), Generation(Value.Generation), Storage_(SelectStorage(Value)),
          Execution(Prism::Executor::IoContextOwner::Create(Storage_)),
          AllocationMetrics(AttachMemoryMetrics(Execution)), MemoryResource(&AllocationMetrics->Tracker()),
          Bytes(SelectBytePool(Value))
    {
    }

    WorkerResource::~WorkerResource() noexcept = default;

    auto WorkerResource::MemorySnapshot() const noexcept
        -> ResourceSnapshot
    {
        const auto Pmr = AllocationMetrics->Snapshot();
        if (Bytes)
        {
            return {Pmr, Bytes->Snapshot()};
        }
        return {Pmr, Prism::Memory::BytePoolMetrics{}};
    }

    auto WorkerResource::AttachMemoryMetrics(const std::shared_ptr<Prism::Executor::IoContextOwner>& Owner)
        -> Prism::Resource::WorkerMemory*
    {
        return Prism::Resource::WorkerMemory::Attach(*Owner);
    }
} // namespace Prism::Resource
