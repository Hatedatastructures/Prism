/** @file WorkerResources.cpp @brief worker 通用执行上下文与内存资源实现。 */
#include <Prism/Foundation/Executor/ContextOwner.hpp>
#include <Prism/Resource/WorkerMemory/Detail/Service.hpp>
#include <Prism/Resource/WorkerResources.hpp>

#include <memory>

namespace Prism::Resource
{
    WorkerResources::WorkerResources() : WorkerResources(Options{})
    {
    }

    WorkerResources::WorkerResources(Options Value)
        : Process(Value.Process), Id(Value.Id), Generation(Value.Generation),
          Storage_(Value.Storage ? std::move(Value.Storage)
                                 : Prism::Executor::ClosingStorage::ProcessStorage()),
          Execution(Prism::Executor::ContextOwner::Create(Storage_)),
          AllocationMetrics(AttachMemoryMetrics(Execution)), MemoryResource(&AllocationMetrics->Tracker()),
          Bytes(Value.SharedBytes ? std::move(Value.SharedBytes)
                                  : std::make_shared<Prism::Memory::BytePool>(Value.Bytes))
    {
    }

    WorkerResources::~WorkerResources() noexcept = default;

    auto WorkerResources::MemorySnapshot() const noexcept -> ResourceMemorySnapshot
    {
        return {AllocationMetrics->Snapshot(), Bytes ? Bytes->Snapshot() : Prism::Memory::BytePoolMetrics{}};
    }

    auto WorkerResources::AttachMemoryMetrics(const std::shared_ptr<Prism::Executor::ContextOwner>& Owner)
        -> Prism::Resource::WorkerMemoryResourceService*
    {
        return Prism::Resource::WorkerMemoryResourceService::Attach(*Owner);
    }
} // namespace Prism::Resource
