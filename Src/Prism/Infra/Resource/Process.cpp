/**
 * @file Process.cpp
 * @brief 进程级池、停止门与内存快照实现。
 */
#include <Prism/Infra/Resource/Process.hpp>

#include <atomic>
#include <memory>

namespace Prism::Resource
{
    ProcessResource::ProcessResource() : ProcessResource(Options{})
    {
    }

    ProcessResource::ProcessResource(Options Value)
        : Id(Value.Id), Generation(Value.Generation), AllocationMetrics(Value.MemoryResource),
          MemoryResource(&AllocationMetrics), Bytes(std::make_shared<Prism::Memory::BytePool>(Value.Bytes))
    {
    }

    auto ProcessResource::BeginStop() noexcept
        -> bool
    {
        return Stopping.exchange(true, std::memory_order_acq_rel) == false;
    }

    auto ProcessResource::IsStopping() const noexcept
        -> bool
    {
        return Stopping.load(std::memory_order_acquire);
    }

    auto ProcessResource::MemorySnapshot() const noexcept
        -> ResourceSnapshot
    {
        const auto Pmr = AllocationMetrics.Snapshot();
        if (Bytes)
        {
            return {Pmr, Bytes->Snapshot()};
        }
        return {Pmr, Prism::Memory::BytePoolMetrics{}};
    }
} // namespace Prism::Resource
