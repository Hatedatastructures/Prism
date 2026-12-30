/**
 * @file WorkerMemory.cpp
 * @brief worker 内存跟踪 service 生命周期实现。
 */
#include <Prism/Infra/Executor/IoContextOwner.hpp>
#include <Prism/Infra/Resource/WorkerMemory.hpp>

namespace Prism::Resource
{
    WorkerMemory::WorkerMemory(Net::execution_context& Context, Prism::Memory::ResourcePointer Upstream)
        : service(Context), Tracker_(Upstream)
    {
    }

    auto WorkerMemory::Attach(Prism::Executor::IoContextOwner& Owner)
        -> WorkerMemory*
    {
        auto* Service = new WorkerMemory(Owner.Io, &Owner.Pool);
        Net::add_service<WorkerMemory>(Owner.Io, Service);
        return Service;
    }

    auto WorkerMemory::shutdown()
        -> void
    {
    }
} // namespace Prism::Resource
