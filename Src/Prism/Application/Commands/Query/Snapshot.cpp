/** @file Snapshot.cpp @brief Operations 运行快照查询实现。 */
#include <Prism/Application/Commands/Query/Snapshot.hpp>
#include <Prism/Runtime/Session/Lifecycle/Registry.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <variant>

namespace Prism::Application::OperationsStartup
{

    [[nodiscard]] auto MakeOperationsGeneration(const std::shared_ptr<App::AppState>& State,
        const Prism::Operations::GenerationQuery& QueryValue)
        -> Prism::Operations::QueryRes
    {
        const auto Generation = State->ActiveGenerationSnapshot();
        if (!State->Process || !Generation ||
            (QueryValue.Process && QueryValue.Process != State->Process->Id()) ||
            (QueryValue.Id && QueryValue.Id != Generation->Id()))
        {
            return Prism::Operations::QueryRes::Unavailable(QueryValue.Correlation);
        }
        Prism::Statistics::GenerationSnapshot Snapshot;
        Snapshot.Id = Generation->Id();
        const auto Phase = State->Phase.load(std::memory_order_acquire);
        Snapshot.Active = Phase == RuntimePhase::Ready;
        Snapshot.Retiring = Phase == RuntimePhase::Stopping;
        const auto HealthResult =
            MakeOperationsHealth(State, Prism::Operations::HealthQuery{QueryValue.Correlation});
        if (const auto* Health = std::get_if<Prism::Operations::HealthSnapshot>(&HealthResult.Value))
        {
            Snapshot.Health = *Health;
        }
        return Prism::Operations::QueryRes::Generation(QueryValue.Correlation, std::move(Snapshot));
    }

    [[nodiscard]] auto MakeOperationsSessions(const std::shared_ptr<App::AppState>& State,
        const Prism::Operations::SessionQuery& QueryValue)
        -> Prism::Operations::QueryRes
    {
        Prism::Operations::Page<Prism::Operations::SessionSnapshot> Page;
        if (State->Listeners.empty() || !State->Process)
        {
            return Prism::Operations::QueryRes::Sessions(QueryValue.Correlation, std::move(Page));
        }
        const auto Snapshot = State->Listeners.front()->Registry().Snapshot();
        for (const auto& [RawId, Source] : *Snapshot)
        {
            const Prism::SessionId Id{RawId};
            if (QueryValue.Id && QueryValue.Id != Id)
            {
                continue;
            }
            if (RawId <= QueryValue.Page.Cursor)
            {
                continue;
            }
            if (Page.Items.size() >= QueryValue.Page.BoundedLimit())
            {
                Page.HasMore = true;
                break;
            }
            Prism::Operations::SessionSnapshot Item;
            Item.Id = Id;
            Item.Process = State->Process->Id();
            Item.Account = Source.AccountId;
            Item.Worker = Source.Worker;
            Item.Generation = Source.Generation;
            Item.StartedAt = Source.StartedAtUnixMilliseconds;
            Item.Identity = Source.identity;
            Item.SourceAddress = Source.peer;
            Item.Protocol = std::to_string(Source.Protocol);
            Item.Target = Source.Target;
            Item.Active = true;
            Item.Draining = State->Phase.load(std::memory_order_acquire) != RuntimePhase::Ready;
            Item.ActiveTasks = State->Listeners.front()->Registry().ActiveTasks(Id);
            if (State->Traffic)
                Item.Traffic = State->Traffic->Value(Prism::Statistics::Scope::Session, Id.Value());
            Page.Items.push_back(std::move(Item));
        }
        if (!Page.Items.empty())
        {
            Page.NextCursor = Page.Items.back().Id.Value();
        }
        else
        {
            Page.NextCursor = QueryValue.Page.Cursor;
        }
        return Prism::Operations::QueryRes::Sessions(QueryValue.Correlation, std::move(Page));
    }

    [[nodiscard]] auto MakeOperationsAccount(const OperationsAccountQuerySnapshot& Snapshot,
        const std::shared_ptr<const Prism::Account::AccountBinding>& Binding)
        -> Prism::Operations::AccountSnapshot
    {
        Prism::Operations::AccountSnapshot Item;
        Item.Id = Binding->AccountId();
        Item.Generation = Snapshot.Generation->Id();
        Item.ActiveSessions = Binding->Runtime()->ActiveConnections();
        Item.Label = std::string(Binding->Materials()->DisplayIdentity());
        const auto& ConfiguredAccounts = Snapshot.Generation->Generation->Configuration().Accounts;
        const auto Configured = std::find_if(ConfiguredAccounts.begin(), ConfiguredAccounts.end(),
            [&Item](const auto& Value) { return Value.Id == Item.Label; });
        if (Configured != ConfiguredAccounts.end())
            Item.GroupId = Configured->GroupId;
        Item.Revoked = !Snapshot.Admission->IsAdmitted(Binding->AccountId());
        if (Snapshot.State->Traffic)
            Item.Traffic = Snapshot.State->Traffic->Value(Prism::Statistics::Scope::Account, Item.Id.Value());
        return Item;
    }

    [[nodiscard]] auto ShouldIncludeAccount(const Prism::Operations::AccountQuery& QueryValue,
        const Prism::Account::AccountBinding& Binding) noexcept
        -> bool
    {
        return (!QueryValue.Id || QueryValue.Id == Binding.AccountId()) &&
            Binding.AccountId().Value() > QueryValue.Page.Cursor;
    }

    [[nodiscard]] auto MakeOperationsAccounts(const std::shared_ptr<App::AppState>& State,
        const Prism::Operations::AccountQuery& QueryValue)
        -> Prism::Operations::QueryRes
    {
        Prism::Operations::Page<Prism::Operations::AccountSnapshot> Page;
        if (!State || !State->GenerationPublisher)
            return Prism::Operations::QueryRes::Unavailable(QueryValue.Correlation);
        const auto Publication = State->GenerationPublisher->Read();
        const auto Generation = std::dynamic_pointer_cast<const RunGenSnap>(Publication.Active);
        if (!Generation || !Generation->Accounts.Store || !Publication.Accounts)
            return Prism::Operations::QueryRes::Unavailable(QueryValue.Correlation);
        const OperationsAccountQuerySnapshot Snapshot{State, Generation, Publication.Accounts};
        Generation->Accounts.Store->ForEach(
            [&](const auto& Binding)
            {
                if (!ShouldIncludeAccount(QueryValue, *Binding))
                    return;
                if (Page.Items.size() >= QueryValue.Page.BoundedLimit())
                    Page.HasMore = true;
                else
                    Page.Items.push_back(MakeOperationsAccount(Snapshot, Binding));
            });
        if (!Page.Items.empty())
            Page.NextCursor = Page.Items.back().Id.Value();
        else
            Page.NextCursor = QueryValue.Page.Cursor;
        return Prism::Operations::QueryRes::Accounts(QueryValue.Correlation, std::move(Page));
    }

    [[nodiscard]] auto MakeOperationsWorkers(const std::shared_ptr<App::AppState>& State,
        const Prism::Operations::WorkerQuery& QueryValue)
        -> Prism::Operations::QueryRes
    {
        Prism::Operations::Page<Prism::Operations::WorkerSnapshot> Page;
        if (State->Process)
        {
            for (const auto& Source : State->Process->Snapshot())
            {
                if (QueryValue.Id && QueryValue.Id != Source.Id)
                {
                    continue;
                }
                if (Source.Id.Value() <= QueryValue.Page.Cursor)
                {
                    continue;
                }
                if (Page.Items.size() >= QueryValue.Page.BoundedLimit())
                {
                    Page.HasMore = true;
                    break;
                }
                Prism::Operations::WorkerSnapshot Item;
                Item.Process = Source.Process;
                Item.Id = Source.Id;
                Item.Generation = Source.Generation;
                if (Source.Running)
                {
                    Item.Health.Status = Prism::Operations::HealthStatus::Healthy;
                }
                else
                {
                    Item.Health.Status = Prism::Operations::HealthStatus::Draining;
                }
                Item.Health.Ready = Source.Running;
                Item.Health.Active = Source.ActiveTasks;
                Item.Running = Source.Running;
                Item.Accepting = Source.Accepting;
                if (State->Traffic)
                {
                    Item.Traffic = State->Traffic->Value(Prism::Statistics::Scope::Worker, Source.Id.Value());
                    Item.DroppedEvents =
                        State->Traffic->Dropped(Source.Id) + State->Traffic->AggregationFailures(Source.Id);
                }
                Item.ActiveTasks = Source.ActiveTasks;
                Item.MailboxDepth = Source.MailboxSize;
                Item.MailboxCapacity = Source.MailboxCapacity;
                Item.StartedTasks = Source.StartedTasks;
                Item.CompletedTasks = Source.CompletedTasks;
                Item.CancelledTasks = Source.CancelledTasks;
                Item.DispatchAccepted = Source.DispatchAccepted;
                Item.DispatchFull = Source.DispatchFull;
                Item.DispatchClosed = Source.DispatchClosed;
                Item.DispatchUnavailable = Source.DispatchWorkerUnavailable;
                Item.DispatchGenerationRejected = Source.DispatchGenerationRejected;
                Item.CommandsExecuted = Source.CommandsExecuted;
                Item.CommandsFailed = Source.CommandsFailed;
                Page.Items.push_back(std::move(Item));
            }
        }
        if (!Page.Items.empty())
        {
            Page.NextCursor = Page.Items.back().Id.Value();
        }
        else
        {
            Page.NextCursor = QueryValue.Page.Cursor;
        }
        return Prism::Operations::QueryRes::Workers(QueryValue.Correlation, std::move(Page));
    }

    [[nodiscard]] auto MakeOperationsHealth(const std::shared_ptr<App::AppState>& State,
        const Prism::Operations::HealthQuery& QueryValue)
        -> Prism::Operations::QueryRes
    {
        Prism::Operations::HealthSnapshot Health;
        const auto Phase = State->Phase.load(std::memory_order_acquire);
        switch (Phase)
        {
        case RuntimePhase::Ready:
            Health.Status = Prism::Operations::HealthStatus::Healthy;
            Health.Ready = true;
            break;
        case RuntimePhase::Stopping:
            Health.Status = Prism::Operations::HealthStatus::Draining;
            break;
        case RuntimePhase::Failed:
            Health.Status = Prism::Operations::HealthStatus::Unhealthy;
            Health.Errors = 1;
            break;
        case RuntimePhase::Created:
        case RuntimePhase::Stopped:
            Health.Status = Prism::Operations::HealthStatus::Unknown;
            break;
        }
        Health.CheckedAt = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch())
                .count());
        if (!State->Listeners.empty())
        {
            Health.Active = State->Listeners.front()->Registry().Size();
        }
        Health.TcpReady = State->IsTcpReady();
        const auto DatagramReady = State->DatagramListener && State->DatagramListener->IsReady();
        const auto DatagramBound = State->DatagramListener && State->DatagramListener->IsBound();
        Health.UdpReady = DatagramReady;
        Health.UdpSocketReady = DatagramBound;
        Health.QuicReady = State->QuicConfigured && DatagramReady && State->Ready.QuicHandshakeReady &&
            State->Ready.QuicProtocolReady;
        Health.QuicSocketReady = State->QuicConfigured && DatagramBound;
        Health.QuicHandshakeReady = State->Ready.QuicHandshakeReady;
        Health.QuicProtocolReady = State->Ready.QuicProtocolReady;
        Health.Ready = false;
        if (Phase == RuntimePhase::Ready && Health.TcpReady &&
            (!State->DatagramListener || Health.UdpReady) && (!State->QuicConfigured || Health.QuicReady))
        {
            Health.Ready = true;
        }
        if (Phase == RuntimePhase::Ready && !Health.Ready)
        {
            if (Health.TcpReady)
            {
                Health.Status = Prism::Operations::HealthStatus::Degraded;
            }
            else
            {
                Health.Status = Prism::Operations::HealthStatus::Unhealthy;
            }
        }
        if (State->Traffic)
        {
            Health.ProcessRetirementFailures.Session = State->Traffic->SessionRetirementFailures();
            Health.ProcessRetirementFailures.Stream = State->Traffic->StreamRetirementFailures();
            Health.ProcessRetirementFailures.Task = State->Traffic->TaskRetirementFailures();
        }
        return Prism::Operations::QueryRes::Health(QueryValue.Correlation, std::move(Health));
    }

} // namespace Prism::Application::OperationsStartup
