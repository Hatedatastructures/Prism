/**
 * @file IoContextOwner.cpp
 * @brief executor context 与 allocator owner 实现。
 */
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

    namespace
    {
        struct ThreadContextCache final
        {
            const Net::execution_context* Context{nullptr};
            std::weak_ptr<IoContextOwner> Owner;
            std::weak_ptr<CloseStore> Store;
        };

        [[nodiscard]] auto GetThreadContextCache() noexcept
            -> ThreadContextCache&
        {
            thread_local ThreadContextCache Cache;
            return Cache;
        }
    } // namespace

    auto IoContextOwner::Find(const Net::any_io_executor& Executor)
        -> std::shared_ptr<IoContextOwner>
    {
        auto& Context = Net::query(Executor, Net::execution::context);
        auto& Cache = GetThreadContextCache();
        if (Cache.Context == &Context)
        {
            if (auto Cached = Cache.Owner.lock())
                return Cached;
        }
        if (!Net::has_service<ContextOwnership>(Context))
            return {};
        auto& Service = Net::use_service<ContextOwnership>(Context);
        auto Owner = Service.Owner.lock();
        if (Owner)
        {
            Cache.Context = &Context;
            Cache.Owner = Service.Owner;
            Cache.Store = Service.Storage;
        }
        return Owner;
    }

    auto IoContextOwner::Storage(const Net::any_io_executor& Executor)
        -> std::shared_ptr<CloseStore>
    {
        auto& Context = Net::query(Executor, Net::execution::context);
        auto& Cache = GetThreadContextCache();
        if (Cache.Context == &Context)
        {
            if (auto Cached = Cache.Store.lock())
                return Cached;
        }
        if (Net::has_service<ContextOwnership>(Context))
        {
            auto& Service = Net::use_service<ContextOwnership>(Context);
            if (auto Value = Service.Storage.lock())
            {
                Cache.Context = &Context;
                Cache.Owner = Service.Owner;
                Cache.Store = Service.Storage;
                return Value;
            }
        }
        return CloseStore::ProcessStorage();
    }
} // namespace Prism::Executor
