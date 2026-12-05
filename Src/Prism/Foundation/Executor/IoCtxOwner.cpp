/** @file IoCtxOwner.cpp @brief executor context 与 allocator owner 实现。 */
#include <Prism/Foundation/Executor/IoCtxOwner.hpp>

#include <boost/asio/query.hpp>
#include <boost/asio/execution_context.hpp>
#include <utility>

namespace Prism::Executor
{
    ContextOwnership::ContextOwnership(Net::execution_context& Context) : service(Context)
    {
    }

    auto ContextOwnership::shutdown()
        -> void
    {
        Owner.reset();
        Storage.reset();
    }

    IoCtxOwner::IoCtxOwner() : Pool(std::pmr::pool_options{}, std::pmr::new_delete_resource()), Io(1)
    {
        Fatal = FatalState::Bind(Io);
    }

    auto IoCtxOwner::Create(std::shared_ptr<CloseStore> Storage)
        -> std::shared_ptr<IoCtxOwner>
    {
        auto Owner = std::make_shared<IoCtxOwner>();
        auto& Service = Net::use_service<ContextOwnership>(Owner->Io);
        Service.Owner = Owner;
        Service.Storage = std::move(Storage);
        return Owner;
    }

    auto IoCtxOwner::Find(const Net::any_io_executor& Executor)
        -> std::shared_ptr<IoCtxOwner>
    {
        auto& Context = Net::query(Executor, Net::execution::context);
        if (!Net::has_service<ContextOwnership>(Context))
            return {};
        return Net::use_service<ContextOwnership>(Context).Owner.lock();
    }

    auto IoCtxOwner::Storage(const Net::any_io_executor& Executor)
        -> std::shared_ptr<CloseStore>
    {
        auto& Context = Net::query(Executor, Net::execution::context);
        if (Net::has_service<ContextOwnership>(Context))
            if (auto Value = Net::use_service<ContextOwnership>(Context).Storage.lock())
                return Value;
        return CloseStore::ProcessStorage();
    }
}
