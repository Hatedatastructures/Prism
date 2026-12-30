/**
 * @file Process.cpp
 * @brief 进程所有者构造与工作线程生命周期实现。
 */
#include <Prism/Infra/Memory/Container.hpp>
#include <Prism/Runtime/Process.hpp>
#include <Prism/Runtime/WorkGroup.hpp>

#include <boost/asio/this_coro.hpp>

#include <memory>
#include <utility>

namespace Prism::Runtime
{
    Process::Process() : Process(Options{})
    {
    }

    Process::Process(Options Value)
        : Resources_(Prism::Resource::ProcessResource::Options{Value.Id, Value.Generation,
              Prism::Memory::CurrentResource(), Value.Bytes}),
          WorkerGroup_(std::make_unique<WorkGroup>(
              WorkGroup::Options{Value.Id, Value.Generation, Value.WorkerCount, Value.MailboxCapacity,
                  Value.Dns, Value.Publication, Value.Bytes, Resources_.Bytes, std::move(Value.Storage),
                  Value.Outbound, Value.EnableIpv6}))
    {
    }

    Process::~Process() noexcept
    {
        Stop();
    }

    auto Process::Generation() const noexcept
        -> Prism::GenerationId
    {
        if (WorkerGroup_)
        {
            return WorkerGroup_->Generation();
        }
        return Resources_.Generation;
    }

    auto Process::Workers() noexcept
        -> WorkGroup&
    {
        return *WorkerGroup_;
    }

    auto Process::Workers() const noexcept
        -> const WorkGroup&
    {
        return *WorkerGroup_;
    }

    auto Process::Stop() noexcept
        -> void
    {
        (void)Resources_.BeginStop();
        if (WorkerGroup_)
        {
            WorkerGroup_->Stop();
        }
    }

    auto Process::ShutdownWorkers(const std::chrono::steady_clock::time_point Deadline)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_await Net::this_coro::reset_cancellation_state(Net::disable_cancellation());
        (void)Resources_.BeginStop();
        if (!WorkerGroup_)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked});
        }
        co_return co_await WorkerGroup_->Shutdown(Deadline);
    }

    auto Process::Snapshot() const
        -> std::vector<WorkerSnapshot>
    {
        if (WorkerGroup_)
        {
            return WorkerGroup_->Snapshot();
        }
        return {};
    }

    auto Process::QuerySessionTrace(const SessionTraceQuery& QueryValue) const
        -> SessionTraceSnapshot
    {
        if (WorkerGroup_)
        {
            return WorkerGroup_->QuerySessionTrace(QueryValue);
        }
        SessionTraceSnapshot Result;
        Result.Process = Resources_.Id;
        return Result;
    }
} // namespace Prism::Runtime
