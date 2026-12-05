/** @file WorkMem.cpp @brief worker 内存跟踪 service 生命周期实现。 */
#include <Prism/Resource/WorkerMemory/Detail/WorkMem.hpp>

#include <Prism/Foundation/Executor/IoCtxOwner.hpp>

namespace Prism::Resource
{
    WorkMem::WorkMem(Net::execution_context& Context, Prism::Memory::ResourcePointer Upstream)
        : service(Context), Tracker_(Upstream)
    {
    }

    auto WorkMem::Attach(Prism::Executor::IoCtxOwner& Owner)
        -> WorkMem*
    {
        auto* Service = new WorkMem(Owner.Io, &Owner.Pool);
        Net::add_service<WorkMem>(Owner.Io, Service);
        return Service;
    }

    auto WorkMem::shutdown()
        -> void
    {
    }
} // namespace Prism::Resource
