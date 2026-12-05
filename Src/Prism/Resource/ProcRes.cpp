/** @file ProcRes.cpp @brief 进程级池、停止门与内存快照实现。 */
#include <Prism/Resource/ProcRes.hpp>

#include <atomic>
#include <memory>

namespace Prism::Resource
{
    ProcRes::ProcRes() : ProcRes(Options{})
    {
    }

    ProcRes::ProcRes(Options Value)
        : Id(Value.Id), Generation(Value.Generation), AllocationMetrics(Value.MemoryResource),
          MemoryResource(&AllocationMetrics), Bytes(std::make_shared<Prism::Memory::BytePool>(Value.Bytes))
    {
    }

    auto ProcRes::BeginStop() noexcept
        -> bool
    {
        return Stopping.exchange(true, std::memory_order_acq_rel) == false;
    }

    auto ProcRes::IsStopping() const noexcept
        -> bool
    {
        return Stopping.load(std::memory_order_acquire);
    }

    auto ProcRes::MemorySnapshot() const noexcept
        -> MemSnap
    {
        const auto Pmr = AllocationMetrics.Snapshot();
        if (Bytes)
        {
            return {Pmr, Bytes->Snapshot()};
        }
        return {Pmr, Prism::Memory::BytePoolMetrics{}};
    }
} // namespace Prism::Resource
