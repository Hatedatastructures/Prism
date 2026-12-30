/**
 * @file Snapshot.cpp
 * @brief Operations 运行快照查询实现。
 */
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
    namespace
    {
        [[nodiscard]] auto BuildSessionSnapshot(const App::AppState& State, const std::uint64_t RawId,
            const Prism::Runtime::SessionInfo& Source)
            -> Prism::Operations::SessionSnapshot
        {
            const auto& Registry = State.Listeners.front()->Registry();
            const Prism::SessionId Id{RawId};
            Prism::Operations::SessionSnapshot Item;
            Item.Id = Id;
            Item.Process = State.Process->Id();
            Item.Account = Source.AccountId;
            Item.Worker = Source.Worker;
            Item.Generation = Source.Generation;
            Item.StartedAt = Source.StartedAtUnixMilliseconds;
            Item.Identity = Source.identity;
            Item.SourceAddress = Source.peer;
            Item.Protocol = std::to_string(Source.Protocol);
            Item.Target = Source.Target;
            Item.Active = true;
            Item.Draining = State.Phase.load(std::memory_order_acquire) != RuntimePhase::Ready;
            if (const auto Activity = Registry.ReadActivity(Id))
            {
                Item.ActiveTasks = Activity->Tasks;
                Item.StreamsAvailable = Activity->Streams;
            }
            if (State.Traffic)
                Item.Traffic = State.Traffic->Value(Prism::Statistics::Scope::Session, Id.Value());
            return Item;
        }
    } // namespace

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
        const auto& Registry = State->Listeners.front()->Registry();
        const auto BuildItem = [&State](const std::uint64_t RawId,
                                   const Prism::Runtime::SessionInfo& Source)
        { return BuildSessionSnapshot(*State, RawId, Source); };
        if (QueryValue.Id)
        {
            const auto RawId = QueryValue.Id.Value();
            Prism::Runtime::SessionInfo Source;
            if (RawId > QueryValue.Page.Cursor && Registry.Find(RawId, Source))
            {
                if (QueryValue.Page.BoundedLimit() > 0U)
                {
                    Page.Items.push_back(BuildItem(RawId, Source));
                }
                else
                {
                    Page.HasMore = true;
                }
            }
        }
        else
        {
            const auto Snapshot = Registry.Snapshot();
            for (auto It = Snapshot->upper_bound(QueryValue.Page.Cursor); It != Snapshot->end(); ++It)
            {
                if (Page.Items.size() >= QueryValue.Page.BoundedLimit())
                {
                    Page.HasMore = true;
                    break;
                }
                Page.Items.push_back(BuildItem(It->first, It->second));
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
        return Prism::Operations::QueryRes::Sessions(QueryValue.Correlation, std::move(Page));
    }

    namespace
    {
        using Origin = Prism::Statistics::PolicyOrigin;
        using Setting = Prism::Account::LimitConfiguration;
        using PolicyConfig = Prism::Account::PolicyConfig;

        [[nodiscard]] auto Limit(const Setting& Account, const Setting& Group,
            const std::optional<std::uint64_t> Effective)
            -> Prism::Statistics::LimitReading
        {
            if (Account.Mode != Prism::Account::LimitMode::Inherit)
            {
                return {Effective, Origin::Account};
            }
            if (Group.Mode != Prism::Account::LimitMode::Inherit)
            {
                return {Effective, Origin::Group};
            }
            return {Effective, Origin::System};
        }

        [[nodiscard]] auto ReadPolicy(const PolicyConfig& Account, const PolicyConfig& Group,
            const Prism::Account::PolicySettings& Policy)
            -> Prism::Statistics::PolicyReading
        {
            Prism::Statistics::PolicyReading Value;
            Value.Connections = Limit(Account.Connections, Group.Connections, Policy.Quota.MaxConnections);
            Value.Streams = Limit(Account.Streams, Group.Streams, Policy.Quota.MaxStreams);
            Value.Traffic = Limit(Account.TrafficBytes, Group.TrafficBytes, Policy.Transfer.TrafficBytes);
            Value.Upload = Limit(Account.UploadBytesPerSecond, Group.UploadBytesPerSecond,
                Policy.Transfer.UploadBytesPerSecond);
            Value.Download = Limit(Account.DownloadBytesPerSecond, Group.DownloadBytesPerSecond,
                Policy.Transfer.DownloadBytesPerSecond);
            std::optional<std::uint64_t> Rate;
            if (const auto* Global = std::get_if<Prism::Account::StrictGlobalRatePolicy>(&Policy.Rate))
            {
                Rate = Global->LimitPerWindow;
            }
            Value.Admissions = Limit(Account.AdmissionsPerSecond, Group.AdmissionsPerSecond, Rate);
            if (Account.Cycle)
            {
                Value.CycleOrigin = Origin::Account;
            }
            else if (Group.Cycle)
            {
                Value.CycleOrigin = Origin::Group;
            }
            using Kind = Prism::Account::CycleKind;
            switch (Policy.Transfer.Cycle.Kind)
            {
            case Kind::Day:
                Value.Cycle = "day";
                break;
            case Kind::Week:
                Value.Cycle = "week";
                break;
            case Kind::Month:
                Value.Cycle = "month";
                break;
            case Kind::None:
                Value.Cycle = "none";
                break;
            }
            Value.OffsetMinutes = Policy.Transfer.Cycle.OffsetMinutes;
            return Value;
        }
    } // namespace

    [[nodiscard]] auto MakeOperationsAccount(const OperationsAccountQuerySnapshot& Snapshot,
        const std::shared_ptr<const Prism::Account::AccountBinding>& Binding)
        -> Prism::Operations::AccountSnapshot
    {
        Prism::Operations::AccountSnapshot Item;
        Item.Id = Binding->AccountId();
        Item.Generation = Snapshot.Generation->Id();
        Item.ActiveSessions = Binding->Runtime()->ActiveConnections();
        Item.Label = std::string(Binding->Materials()->DisplayIdentity());
        Item.ActiveStreams = Binding->Runtime()->ActiveStreams();
        const auto& Directory = Snapshot.Generation->Accounts.Directory;
        if (Directory)
        {
            const auto& Config = Snapshot.Generation->Generation->Configuration();
            const auto& Account = Config.Accounts.at(Directory->Accounts.at(Item.Label));
            Item.GroupId = Account.GroupId;
            PolicyConfig Group;
            if (Item.GroupId)
            {
                Group = Config.AccountGroups.at(Directory->Groups.at(*Item.GroupId)).Policy;
            }
            Item.Policy = ReadPolicy(Account.Policy, Group, Binding->Policy()->Settings());
        }
        if (const auto Transfer = Binding->Runtime()->Transfer())
        {
            Item.AccountKey = Transfer->AccountKey();
        }
        Item.Revoked = !Snapshot.Admission->IsAdmitted(Binding->AccountId());
        if (const auto& Traffic = Snapshot.State->Traffic)
        {
            Item.Traffic = Traffic->Value(Prism::Statistics::Scope::Account, Item.Id.Value());
            if (const auto Rate = Traffic->Analysis().Rate(Item.Id))
            {
                Item.UploadRate = Rate->Up;
                Item.DownloadRate = Rate->Down;
            }
        }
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
            const auto CheckedAtMs = static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::system_clock::now().time_since_epoch())
                    .count());
            const auto TcpReady = State->IsTcpReady();
            const auto DatagramReady = State->DatagramListener && State->DatagramListener->IsReady();
            const auto DatagramBound = State->DatagramListener && State->DatagramListener->IsBound();
            const auto QuicReady = State->QuicConfigured && DatagramReady && State->Ready.QuicHandshakeReady &&
                State->Ready.QuicProtocolReady;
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
                Item.Health.CheckedAt = CheckedAtMs;
                Item.Health.Ready = Source.Running;
                Item.Health.Active = Source.ActiveTasks;
                Item.Health.TcpReady = TcpReady;
                Item.Health.UdpReady = DatagramReady;
                Item.Health.UdpSocketReady = DatagramBound;
                Item.Health.QuicReady = QuicReady;
                Item.Health.QuicSocketReady = State->QuicConfigured && DatagramBound;
                Item.Health.QuicHandshakeReady = State->Ready.QuicHandshakeReady;
                Item.Health.QuicProtocolReady = State->Ready.QuicProtocolReady;
                Item.Running = Source.Running;
                Item.Accepting = Source.Accepting;
                if (State->Traffic)
                {
                    Item.Traffic = State->Traffic->Value(Prism::Statistics::Scope::Worker, Source.Id.Value());
                    Item.DroppedEvents = State->Traffic->Dropped(Source.Id);
                    Item.AggregationFailures = State->Traffic->AggregationFailures(Source.Id);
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
                const auto Slot = Source.Id.Value() - 1U;
                if (Slot < State->WorkerCpu.size())
                {
                    Item.CpuBasisPoints = State->WorkerCpu[Slot].BasisPoints;
                }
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
