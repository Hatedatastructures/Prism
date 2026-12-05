/** @file TaskReg.cpp @brief 非模板 registry 查询、取消及生命周期实现。 */
#include <Prism/Lifecycle/Task/TaskReg.hpp>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <system_error>
#include <utility>
#include <vector>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/system/system_error.hpp>

namespace Prism::Lifecycle
{
    std::atomic<std::uint64_t> TaskReg::NextTaskId_{1};

    auto TaskReg::AllocateId() noexcept
        -> std::expected<Prism::TaskId, Prism::Fault::Failure>
    {
        auto Current = NextTaskId_.load();
        while (Current != 0)
        {
            std::uint64_t Next = 0;
            if (Current != std::numeric_limits<std::uint64_t>::max())
                Next = Current + 1;
            if (NextTaskId_.compare_exchange_weak(Current, Next))
                return Prism::TaskId{Current};
        }
        return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
    }

    auto TaskReg::CancelOnExecutor(const std::shared_ptr<State>& Value)
        -> void
    {
        (void)Value->Domain->Cancel();
        if (Value->Barrier.IsSealed() && Value->Barrier.Active() == 0U)
            return;
        for (const auto& Entry : Value->Pool->Segments)
        {
            const auto* Segment = Entry.load(std::memory_order_acquire);
            if (!Segment)
                continue;
            for (const auto& Slot : Segment->Slots)
                if (Slot.Scope.load() == Value.get())
                    Detail::RequestTaskCancel(Value, Slot.Task);
        }
    }

    auto TaskReg::BelongsToRootScope(const State* Root, const State* Scope) noexcept
        -> bool
    {
        for (auto Current = Scope; Current; Current = Current->Parent.get())
            if (Current == Root)
                return true;
        return false;
    }

    auto TaskReg::FindTaskOnExecutor(std::shared_ptr<State> Root, const TaskIdentity Identity)
        -> Net::awaitable<TaskLookupResult>
    {
        if (!Root || Root->Parent || !Identity.TaskId)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        if (!Root->Reclaimer->CanDispatch())
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        for (const auto& Entry : Root->Pool->Segments)
        {
            const auto* Segment = Entry.load(std::memory_order_acquire);
            if (!Segment)
                continue;
            for (const auto& Slot : Segment->Slots)
            {
                if (!Slot.Used.load(std::memory_order_acquire))
                    continue;
                const auto* Scope = Slot.Scope.load(std::memory_order_acquire);
                if (!Scope || !BelongsToRootScope(Root.get(), Scope))
                    continue;
                const auto Task = Slot.Task;
                if (Task && Task->Identity() == Identity)
                    co_return std::optional<TaskHandle>{TaskHandle{Task}};
            }
        }
        co_return std::optional<TaskHandle>{};
    }

    auto TaskReg::MatchesListScope(const TaskObservation& Observation,
                                        const TaskRegistryListRequest& Request) noexcept
        -> bool
    {
        const auto& Identity = Observation.Identity;
        return Identity.SessionId == Request.Session && Identity.WorkerId == Request.Worker &&
            Identity.Generation == Request.Generation && Identity.TaskId.Value() > Request.Cursor;
    }

    auto TaskReg::ListTasksOnExecutor(std::shared_ptr<State> Root, TaskRegistryListRequest Request)
        -> Net::awaitable<std::expected<TaskRegistryListPage, Prism::Fault::Failure>>
    {
        using Failure = Prism::Fault::Failure;
        if (!Root || Root->Parent || !Request.Session || !Request.Worker || !Request.Generation)
            co_return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
        if (!Root->Reclaimer->CanDispatch())
            co_return std::unexpected(Failure{Prism::Fault::Code::Blocked});
        constexpr std::size_t MaxPageSize{256U};
        const auto Limit = (std::min)(Request.Limit, MaxPageSize);
        std::vector<TaskObservation> Matches;
        for (const auto& Entry : Root->Pool->Segments)
        {
            const auto* Segment = Entry.load(std::memory_order_acquire);
            if (!Segment)
                continue;
            for (const auto& Slot : Segment->Slots)
            {
                if (!Slot.Used.load(std::memory_order_acquire))
                    continue;
                const auto* Scope = Slot.Scope.load(std::memory_order_acquire);
                if (!Scope || !BelongsToRootScope(Root.get(), Scope))
                    continue;
                const auto Task = Slot.Task;
                if (!Task)
                    continue;
                auto Observation = Task->Observation();
                if (MatchesListScope(Observation, Request))
                    Matches.push_back(std::move(Observation));
            }
        }
        std::sort(Matches.begin(), Matches.end(), [](const auto& Left, const auto& Right)
                  { return Left.Identity.TaskId.Value() < Right.Identity.TaskId.Value(); });
        TaskRegistryListPage Result;
        Result.NextCursor = Request.Cursor;
        Result.HasMore = Matches.size() > Limit;
        if (Matches.size() > Limit)
            Matches.resize(Limit);
        if (!Matches.empty())
            Result.NextCursor = Matches.back().Identity.TaskId.Value();
        Result.Items = std::move(Matches);
        co_return Result;
    }

    auto TaskReg::ListTasksOnOwner(std::shared_ptr<State> Root, TaskRegistryListRequest Request)
        -> Net::awaitable<std::expected<TaskRegistryListPage, Prism::Fault::Failure>>
    {
        if (!Root || Root->Parent || !Root->Reclaimer->CanDispatch())
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        try
        {
            co_return co_await Net::co_spawn(
                Root->CommandExecutor, ListTasksOnExecutor(Root, std::move(Request)), Net::use_awaitable);
        }
        catch (const std::bad_alloc&)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        }
        catch (const boost::system::system_error& Error)
        {
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (const std::system_error& Error)
        {
            co_return std::unexpected(Prism::Fault::FromNative(Error.code()));
        }
    }

    auto TaskReg::FindTaskOnOwner(std::shared_ptr<State> Root, const TaskIdentity Identity)
        -> Net::awaitable<TaskLookupResult>
    {
        if (!Root || Root->Parent || !Identity.TaskId)
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        if (!Root->Reclaimer->CanDispatch())
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        try
        {
            co_return co_await Net::co_spawn(Root->CommandExecutor, FindTaskOnExecutor(Root, Identity),
                                             Net::use_awaitable);
        }
        catch (const boost::system::system_error& Error)
        {
            co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error.code())));
        }
        catch (const std::system_error& Error)
        {
            co_return std::unexpected(Prism::Fault::FromNative(Error.code()));
        }
        catch (...)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::IoError});
        }
    }

    auto TaskReg::CancelCommand::operator()() const noexcept
        -> void
    {
        try
        {
            CancelOnExecutor(Value);
        }
        catch (...)
        {
            if (Value)
                Detail::MarkTaskRegistryBlocked(Value);
        }
    }

    auto TaskReg::CancelCommand::OnQuarantine() const noexcept
        -> void
    {
        if (Value)
            Detail::MarkTaskRegistryBlocked(Value);
    }

    TaskReg::TaskReg(Net::any_io_executor Executor, FailureHandler Failure)
        : State_(std::make_shared<State>(std::move(Executor), std::move(Failure)))
    {
    }

    TaskReg::TaskReg(std::shared_ptr<State> Parent, FailureHandler Failure)
        : State_(std::make_shared<State>(Parent->Executor, std::move(Failure), Parent))
    {
    }

    TaskReg::~TaskReg()
    {
        const bool SealedBeforeDestruction = State_->Barrier.IsSealed();
        Seal();
        State_->CancelRequested.store(true, std::memory_order_release);
        State_->TearingDown.store(true, std::memory_order_release);
        if (SealedBeforeDestruction && State_->IsRetired())
            return;
        State_->RetainClosing();
        const auto Self = State_;
        if (!State_->Reclaimer->Post(Detail::TaskRegistryRetirementCommand(Self)))
        {
            State_->RetainUnavailableRetirement();
        }
    }

    auto TaskReg::BindTrafficSink(std::shared_ptr<Prism::Foundation::FlowSink> Sink)
        -> std::expected<void, Prism::Fault::Failure>
    {
        using Failure = Prism::Fault::Failure;
        if (!Sink || State_->Parent || !State_->Accepting.load(std::memory_order_acquire))
            return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
        if (State_->Traffic || State_->Barrier.Active() != 0U ||
            State_->Descendants.Active.load(std::memory_order_acquire) != 0U)
            return std::unexpected(Failure{Prism::Fault::Code::Blocked});
        State_->Traffic = std::move(Sink);
        return {};
    }

    auto TaskReg::CreateChild(FailureHandler Failure)
        -> std::shared_ptr<TaskReg>
    {
        return std::shared_ptr<TaskReg>(new TaskReg(State_, std::move(Failure)));
    }

    auto TaskReg::FindTask(TaskIdentity Identity) const
        -> Net::awaitable<std::expected<std::optional<TaskHandle>, Prism::Fault::Failure>>
    {
        return FindTaskOnOwner(State_, Identity);
    }

    auto TaskReg::ListTasks(TaskRegistryListRequest Request) const
        -> Net::awaitable<std::expected<TaskRegistryListPage, Prism::Fault::Failure>>
    {
        return ListTasksOnOwner(State_, std::move(Request));
    }

    auto TaskReg::Cancel()
        -> bool
    {
        if (State_->CancelRequested.exchange(true))
            return false;
        Seal();
        State_->Domain->RequestCancellation();
        if (!State_->Reclaimer->Post(CancelCommand{State_}))
        {
            State_->RetainClosing();
            State_->RetainUnavailableRetirement();
        }
        return true;
    }

    auto TaskReg::Seal() noexcept
        -> void
    {
        Detail::SealTaskRegistryState(State_);
    }

    auto TaskReg::Drain()
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        auto Value = State_;
        Detail::SealTaskRegistryState(Value);
        if (Value->Blocked.load())
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        co_return co_await Value->Barrier.Drain();
    }

    auto TaskReg::Stats() const noexcept
        -> TaskStats
    {
        TaskStats Value;
        Detail::AddTaskStats(Value, State_);
        return Value;
    }

    auto TaskReg::Block() noexcept
        -> void
    {
        Detail::MarkTaskRegistryBlocked(State_);
    }
}
