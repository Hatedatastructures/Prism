/** @file ExecReaper.cpp @brief executor 回收交付 owner 实现。 */
#include <Prism/Foundation/Executor/ExecReaper.hpp>

#include <boost/asio/strand.hpp>

namespace Prism::Executor
{
    auto ExecReaper::FindIo(const boost::asio::any_io_executor& Executor) noexcept
        -> boost::asio::io_context*
    {
        if (auto Value = Executor.target<boost::asio::io_context::executor_type>())
            return &Value->context();
        if (auto Value = Executor.target<boost::asio::strand<boost::asio::any_io_executor>>())
            return FindIo(Value->get_inner_executor());
        if (auto Value = Executor.target<boost::asio::strand<boost::asio::io_context::executor_type>>())
            return &Value->get_inner_executor().context();
        return nullptr;
    }

    ExecReaper::State::State(boost::asio::any_io_executor Value)
        : Context(IoCtxOwner::Find(Value)), Executor(std::move(Value)),
          RegisteredContext(!Context.expired()), ExternalIo(FindIo(Executor))
    {
    }

    ExecReaper::PendingReservation::PendingReservation(std::shared_ptr<ExecReaper> Value)
        : Owner(std::move(Value))
    {
        Owner->State_.Pending.fetch_add(1);
    }

    ExecReaper::PendingReservation::PendingReservation(PendingReservation&& Other) noexcept
        : Owner(std::move(Other.Owner))
    {
    }

    ExecReaper::PendingReservation::~PendingReservation()
    {
        if (Owner)
            Owner->State_.Pending.fetch_sub(1);
    }

    auto ExecReaper::Create(boost::asio::any_io_executor Value)
        -> std::shared_ptr<ExecReaper>
    {
        return std::make_shared<ExecReaper>(Construction{}, std::move(Value));
    }

    auto ExecReaper::CanDispatch(const boost::asio::any_io_executor& Executor) noexcept
        -> bool
    {
        if (!Executor)
            return false;
        if (const auto Context = IoCtxOwner::Find(Executor))
            return Context->CanDispatch();
        if (auto* ExternalIo = FindIo(Executor))
            return !ExternalIo->stopped();
        return true;
    }

    ExecReaper::ExecReaper(Construction, boost::asio::any_io_executor Value)
        : State_(std::move(Value))
    {
    }

    auto ExecReaper::Quarantine() noexcept
        -> void
    {
        State_.Quarantined.store(true);
    }

    auto ExecReaper::CanDispatch() const noexcept
        -> bool
    {
        if (State_.Quarantined.load())
            return false;
        if (!State_.RegisteredContext)
        {
            if (State_.ExternalIo)
                return !State_.ExternalIo->stopped();
            return true;
        }
        auto Context = State_.Context.lock();
        return Context && Context->CanDispatch();
    }
} // namespace Prism::Executor
