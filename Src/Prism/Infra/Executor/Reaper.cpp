/**
 * @file Reaper.cpp
 * @brief executor 回收交付 owner 实现。
 */
#include <Prism/Infra/Executor/Reaper.hpp>
#include <Prism/Infra/Executor/Strand.hpp>

#include <boost/asio/strand.hpp>

namespace Prism::Executor
{
    auto ExecutorReaper::FindIo(const boost::asio::any_io_executor& Executor) noexcept
        -> boost::asio::io_context*
    {
        if (const auto Io = ExtractIoExecutor(Executor))
            return &Io->context();
        return nullptr;
    }

    ExecutorReaper::State::State(boost::asio::any_io_executor Value)
        : Context(IoContextOwner::Find(Value)), Executor(std::move(Value)),
          RegisteredContext(!Context.expired()), ExternalIo(FindIo(Executor))
    {
    }

    ExecutorReaper::PendingReservation::PendingReservation(std::shared_ptr<ExecutorReaper> Value)
        : Owner(std::move(Value))
    {
        Owner->State_.Pending.fetch_add(1);
    }

    ExecutorReaper::PendingReservation::PendingReservation(PendingReservation&& Other) noexcept
        : Owner(std::move(Other.Owner))
    {
    }

    ExecutorReaper::PendingReservation::~PendingReservation()
    {
        if (Owner)
            Owner->State_.Pending.fetch_sub(1);
    }

    auto ExecutorReaper::Create(boost::asio::any_io_executor Value)
        -> std::shared_ptr<ExecutorReaper>
    {
        return std::make_shared<ExecutorReaper>(Construction{}, std::move(Value));
    }

    auto ExecutorReaper::CanDispatch(const boost::asio::any_io_executor& Executor) noexcept
        -> bool
    {
        try
        {
            if (!Executor)
                return false;
            if (const auto Context = IoContextOwner::Find(Executor))
                return Context->CanDispatch();
            if (auto* ExternalIo = FindIo(Executor))
                return !ExternalIo->stopped();
            return true;
        }
        catch (...)
        {
            return false;
        }
    }

    ExecutorReaper::ExecutorReaper(Construction, boost::asio::any_io_executor Value)
        : State_(std::move(Value))
    {
    }

    auto ExecutorReaper::Quarantine() noexcept
        -> void
    {
        State_.Quarantined.store(true);
    }

    auto ExecutorReaper::CanDispatch() const noexcept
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
