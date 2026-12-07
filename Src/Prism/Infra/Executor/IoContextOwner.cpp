/** @file IoContextOwner.cpp @brief executor context 与 allocator owner 实现。 */
#include <Prism/Infra/Executor/IoContextOwner.hpp>

#include <boost/asio/execution_context.hpp>
#include <boost/asio/query.hpp>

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

    IoContextOwner::IoContextOwner() : Pool(std::pmr::pool_options{}, std::pmr::new_delete_resource()), Io(1)
    {
        Fatal = FatalState::Bind(Io);
    }

    auto IoContextOwner::Create(std::shared_ptr<CloseStore> Storage)
        -> std::shared_ptr<IoContextOwner>
    {
        auto Owner = std::make_shared<IoContextOwner>();
        auto& Service = Net::use_service<ContextOwnership>(Owner->Io);
        Service.Owner = Owner;
        Service.Storage = std::move(Storage);
        return Owner;
    }

    auto IoContextOwner::Find(const Net::any_io_executor& Executor)
        -> std::shared_ptr<IoContextOwner>
    {
        auto& Context = Net::query(Executor, Net::execution::context);
        if (!Net::has_service<ContextOwnership>(Context))
            return {};
        return Net::use_service<ContextOwnership>(Context).Owner.lock();
    }

    auto IoContextOwner::Storage(const Net::any_io_executor& Executor)
        -> std::shared_ptr<CloseStore>
    {
        auto& Context = Net::query(Executor, Net::execution::context);
        if (Net::has_service<ContextOwnership>(Context))
            if (auto Value = Net::use_service<ContextOwnership>(Context).Storage.lock())
                return Value;
        return CloseStore::ProcessStorage();
    }
} // namespace Prism::Executor
