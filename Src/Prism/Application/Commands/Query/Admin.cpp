/** @file Admin.cpp @brief Operations 管理面查询快照构造实现。 */
#include <Prism/Application/Commands/Query/Admin.hpp>
#include <Prism/Application/Commands/Query/SnapshotBuilder.hpp>
#include <Prism/Application/Composition/ProtocolCatalog.hpp>
#include <Prism/Runtime/Session/Lifecycle/Registry.hpp>
#include <Prism/Runtime/WorkGroup.hpp>

#include <boost/unordered/unordered_flat_map.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace Prism::Application::OperationsManagementQueries
{
    namespace
    {
        [[nodiscard]] auto OperationCommand(const Prism::Statistics::DetailedEvent& Event) noexcept
            -> const char*
        {
            using enum Prism::Statistics::Scope;
            using Action = Prism::Statistics::ProcessAction;
            switch (Event.Action)
            {
            case Action::Validate:
                return "configuration_validate";
            case Action::Apply:
                return "configuration_apply";
            case Action::Persist:
                return "configuration_persist";
            case Action::Drain:
                return "process_drain";
            case Action::None:
                break;
            }
            switch (Event.ScopeValue)
            {
            case Worker:
                return "worker_drain";
            case Account:
                return "account_revoke";
            case Session:
                return "session_cancel";
            case Stream:
                return "stream_reset";
            case Task:
                return "task_cancel";
            default:
                return "process_operation";
            }
        }

        struct OperationHit final
        {
            const Prism::Statistics::DetailedEvent* Last_{};
            const Prism::Statistics::DetailedEvent* Accepted_{};
        };

        auto UpdateOperation(Prism::Operations::OperationSnapshot& Item, const OperationHit& Hit)
            -> void
        {
            using enum Prism::Statistics::EventKind;
            const auto& Event = *Hit.Last_;
            Item.Id = Event.Operation;
            Item.Correlation = Event.Correlation;
            Item.Generation = Event.Generation;
            Item.Process = Event.Process;
            Item.Worker = Event.Worker;
            Item.Account = Event.Account;
            Item.Session = Event.Session;
            Item.Stream = Event.Stream;
            Item.Task = Event.Task;
            Item.Command = OperationCommand(Event);
            Item.UpdatedAt = Event.Timestamp;
            if (Hit.Accepted_)
            {
                Item.AcceptedAt = Hit.Accepted_->Timestamp;
            }
            switch (Event.Kind)
            {
            case OperationAccepted:
                Item.Status = "accepted";
                break;
            case OperationCompleted:
                Item.Status = "completed";
                break;
            default:
                Item.Status = "failed";
                break;
            }
        }

        /**
         * @brief 转换会话追踪结果为管理接口使用的名称。
         * @param Outcome 追踪结果。
         * @param Default 未完成结果使用的名称。
         * @return 成功、失败或调用方指定的默认名称。
         */
        [[nodiscard]] auto TraceOutcomeName(const Prism::Runtime::SessionTraceOutcome Outcome,
            const char* Default) noexcept
            -> const char*
        {
            if (Outcome == Prism::Runtime::SessionTraceOutcome::Succeeded)
            {
                return "succeeded";
            }
            if (Outcome == Prism::Runtime::SessionTraceOutcome::Failed)
            {
                return "failed";
            }
            return Default;
        }

        /**
         * @brief 转换运行阶段为管理接口使用的名称。
         * @param Phase 当前运行阶段。
         * @return 阶段名称；未列出的阶段返回 created。
         */
        [[nodiscard]] auto RuntimePhaseName(const RuntimePhase Phase) noexcept
            -> const char*
        {
            switch (Phase)
            {
            case RuntimePhase::Ready:
                return "ready";
            case RuntimePhase::Stopping:
                return "stopping";
            case RuntimePhase::Failed:
                return "failed";
            case RuntimePhase::Stopped:
                return "stopped";
            default:
                return "created";
            }
        }
    } // namespace

    [[nodiscard]] auto FindProtocol(const Prism::Application::Configuration::PrismConfig& Configuration,
        const std::string_view Id)
        -> const Prism::Contract::ProtocolConfig*
    {
        const auto It = std::find_if(Configuration.Protocols.begin(), Configuration.Protocols.end(),
            [Id](const auto& Value) { return Value.Id == Id; });
        if (It == Configuration.Protocols.end())
        {
            return nullptr;
        }
        return std::addressof(*It);
    }

    [[nodiscard]] auto FindCarrier(const Prism::Application::Configuration::PrismConfig& Configuration,
        const std::string_view Id)
        -> const Prism::Contract::TransportConfig*
    {
        const auto It = std::find_if(Configuration.Carriers.begin(), Configuration.Carriers.end(),
            [Id](const auto& Value) { return Value.Id == Id; });
        if (It == Configuration.Carriers.end())
        {
            return nullptr;
        }
        return std::addressof(*It);
    }

    [[nodiscard]] auto BindingMatchesTransport(const Prism::Contract::ProtocolBindingConfiguration& Binding,
        const Prism::Contract::ProtocolConfig& Protocol, const std::string_view Transport)
        -> bool
    {
        if (Transport == "tcp")
            return Binding.TcpEnabled && !Protocol.Quic;
        if (Transport == "quic")
            return Binding.UdpEnabled && Protocol.Quic.has_value();
        return Binding.UdpEnabled && !Protocol.Quic;
    }

    [[nodiscard]] auto MatchEventProjection(const Prism::Operations::EventsRead& Read,
        const Prism::Statistics::EventRing::Projection Fields, const Prism::Statistics::DetailedEvent& Event)
        -> Prism::Statistics::EventRing::Projection
    {
        if ((Read.Process && Event.Process != *Read.Process) ||
            (Read.Worker && Event.Worker != *Read.Worker) ||
            (Read.Account && Event.Account != *Read.Account) ||
            (Read.Session && Event.Session != *Read.Session) ||
            (Read.Severity && Event.Severity != *Read.Severity))
        {
            return Prism::Statistics::EventRing::Projection::Skip;
        }
        return Fields;
    }

    [[nodiscard]] auto MakeEvents(const std::shared_ptr<RuntimeState>& State,
        const Prism::Operations::EventsRead& Read, const Prism::RequestId Correlation)
        -> QueryRes
    {
        if (!State || !State->Events)
            return QueryRes::Unavailable(Correlation);
        using Projection = Prism::Statistics::EventRing::Projection;
        const auto Fields = Read.IncludeDetails ? Projection::Full : Projection::Metadata;
        const auto Choose = [&Read, Fields](const Prism::Statistics::DetailedEvent& Event)
        { return MatchEventProjection(Read, Fields, Event); };
        auto Page = State->Events->Select(Read.Page.Cursor, Read.Page.BoundedLimit(), Choose);
        return QueryRes::Events(Correlation, std::move(Page));
    }

    [[nodiscard]] auto MakeTrace(const std::shared_ptr<RuntimeState>& State,
        const Prism::Operations::SessionTraceRead& Read, const Prism::RequestId Correlation)
        -> QueryRes
    {
        if (!State || !State->Process || Read.Process != State->Process->Id())
            return QueryRes::Unavailable(Correlation);
        Prism::Runtime::SessionTraceQuery QueryValue;
        QueryValue.Process = Read.Process;
        QueryValue.Session = Read.Session;
        QueryValue.LimitPerWorker = Read.Page.BoundedLimit();
        for (const auto& Cursor : Read.Cursors)
            QueryValue.Cursors.push_back({Cursor.Worker, Cursor.Sequence});
        const auto Snapshot = State->Process->QuerySessionTrace(QueryValue);
        Prism::Operations::TracePageSnapshot Result;
        Result.Items.reserve(Snapshot.Records.size());
        for (const auto& Record : Snapshot.Records)
        {
            Prism::Operations::TraceSpanSnapshot Item;
            Item.SpanId =
                std::to_string(Record.Identity.Worker.Value()) + "-" + std::to_string(Record.Sequence);
            Item.Sequence = Record.Sequence;
            Item.Name = std::string(StageName(Record.Stage));
            Item.StartTimeUnixNanoseconds = 0U;
            if (Record.UtcUnixNanoseconds > 0)
            {
                Item.StartTimeUnixNanoseconds = static_cast<std::uint64_t>(Record.UtcUnixNanoseconds);
            }
            Item.DurationMilliseconds = std::nullopt;
            Item.Status = TraceOutcomeName(Record.Outcome, "event");
            Item.Process = Record.Identity.Process;
            Item.Generation = Record.Identity.Generation;
            Item.Session = Record.Identity.Session;
            if (Record.Identity.Worker)
                Item.Worker = Record.Identity.Worker;
            Item.Account = Record.Identity.Account;
            Item.Task = Record.Identity.Task;
            Item.ParentTask = Record.Identity.ParentTask;
            Item.Stream = Record.Identity.Stream;
            Item.Stage = std::string(StageName(Record.Stage));
            Item.Outcome = TraceOutcomeName(Record.Outcome, "none");
            if (Record.Failure != Prism::Fault::Code::Success)
                Item.FailureCode = static_cast<std::int32_t>(Record.Failure);
            Item.ElapsedNanoseconds = Record.ElapsedNanoseconds;
            Result.Items.push_back(std::move(Item));
        }
        for (const auto& Cursor : Snapshot.Cursors)
            Result.Cursors.push_back({Cursor.Worker, Cursor.Sequence});
        for (const auto& Loss : Snapshot.Loss)
            Result.Loss.push_back(
                {Loss.Worker, Loss.OverwrittenRecords, Loss.LostSinceCursor, Loss.ConcurrentReadSkips});
        Result.HasMore = Snapshot.HasMore;
        for (const auto& Cursor : Result.Cursors)
        {
            if (!Result.NextCursor.empty())
                Result.NextCursor.push_back(',');
            Result.NextCursor +=
                std::to_string(Cursor.Worker.Value()) + ":" + std::to_string(Cursor.Sequence);
        }
        if (Result.NextCursor.empty())
            Result.NextCursor = "0";
        return QueryRes{Correlation, Prism::Operations::QueryStatus::Ok,
            Prism::Operations::ManagementPayload{std::move(Result)}, {}};
    }

    [[nodiscard]] auto StageName(const Prism::Runtime::SessionTraceStage Stage)
        -> std::string_view
    {
        using StageType = Prism::Runtime::SessionTraceStage;
        switch (Stage)
        {
        case StageType::TcpAccepted:
            return "tcp.accepted";
        case StageType::WorkerDispatchAccepted:
            return "worker.dispatch.accepted";
        case StageType::SessionAdmissionStarted:
            return "session.admission.started";
        case StageType::SessionStarted:
            return "session.started";
        case StageType::CarrierProbeStarted:
            return "carrier.probe.started";
        case StageType::CarrierProbeCompleted:
            return "carrier.probe.completed";
        case StageType::RecognitionStarted:
            return "recognition.started";
        case StageType::RecognitionCompleted:
            return "recognition.completed";
        case StageType::ProtocolAcceptStarted:
            return "protocol.accept.started";
        case StageType::ProtocolAcceptCompleted:
            return "protocol.accept.completed";
        case StageType::AuthenticationConfirmed:
            return "authentication.confirmed";
        case StageType::OutboundResolveDialStarted:
            return "outbound.resolve_dial.started";
        case StageType::OutboundResolveDialCompleted:
            return "outbound.resolve_dial.completed";
        case StageType::RelayStarted:
            return "relay.started";
        case StageType::RelayFirstUploadByte:
            return "relay.first_upload_byte";
        case StageType::RelayFirstDownloadByte:
            return "relay.first_download_byte";
        case StageType::RelayCompleted:
            return "relay.completed";
        case StageType::SessionClosed:
            return "session.closed";
        }
        return "unknown";
    }

    [[nodiscard]] auto MakeOperations(const std::shared_ptr<RuntimeState>& State,
        const Prism::Operations::OperationsRead& QueryValue, const Prism::RequestId Correlation)
        -> QueryRes
    {
        if (!State || !State->Events)
            return QueryRes::Unavailable(Correlation);
        const auto OpEvents = State->Events->OperationCount();
        if (OpEvents == 0U)
        {
            return QueryRes{Correlation, Prism::Operations::QueryStatus::Ok,
                Prism::Operations::ManagementPayload{
                    Prism::Operations::Page<Prism::Operations::OperationSnapshot>{}},
                {}};
        }
        boost::unordered_flat_map<std::uint64_t, OperationHit> Hits;
        Hits.reserve((std::min)(OpEvents, std::size_t{1024U}));
        State->Events->ForEach(
            [&Hits](const Prism::Statistics::DetailedEvent& Event)
            {
                if (Event.Operation == 0U)
                    return;
                auto& Hit = Hits[Event.Operation];
                Hit.Last_ = &Event;
                if (Event.Kind == Prism::Statistics::EventKind::OperationAccepted)
                    Hit.Accepted_ = &Event;
            });
        Prism::Operations::Page<Prism::Operations::OperationSnapshot> Page;
        const auto Start =
            static_cast<std::size_t>((std::min<std::uint64_t>)(QueryValue.Page.Cursor, Hits.size()));
        const auto Count = (std::min)(QueryValue.Page.BoundedLimit(), Hits.size() - Start);
        Page.NextCursor = Start + Count;
        Page.HasMore = Page.NextCursor < Hits.size();
        if (Count == 1U && Start == 0U)
        {
            const auto Best =
                std::ranges::max_element(Hits, {}, [](const auto& Entry) { return Entry.first; });
            Page.Items.reserve(1U);
            UpdateOperation(Page.Items.emplace_back(), Best->second);
        }
        else if (Count != 0U)
        {
            using OrderedEntry = std::pair<std::uint64_t, OperationHit>;
            std::vector<OrderedEntry> Ordered;
            Ordered.reserve(Hits.size());
            for (const auto& [Id, Hit] : Hits)
            {
                Ordered.emplace_back(Id, Hit);
            }
            const auto GreaterId = [](const OrderedEntry& Left, const OrderedEntry& Right) noexcept
            { return Left.first > Right.first; };
            const auto Begin = Ordered.begin();
            const auto First = Begin + static_cast<std::ptrdiff_t>(Start);
            const auto Last = Begin + static_cast<std::ptrdiff_t>(Page.NextCursor);
            if (Start > 0U)
            {
                std::nth_element(Begin, First, Ordered.end(), GreaterId);
            }
            if (Page.NextCursor < Ordered.size())
            {
                std::nth_element(First, Last, Ordered.end(), GreaterId);
            }
            std::sort(First, Last, GreaterId);
            Page.Items.reserve(Count);
            for (auto It = First; It != Last; ++It)
            {
                UpdateOperation(Page.Items.emplace_back(), It->second);
            }
        }
        return QueryRes{Correlation, Prism::Operations::QueryStatus::Ok,
            Prism::Operations::ManagementPayload{std::move(Page)}, {}};
    }

    namespace
    {
        [[nodiscard]] auto RawAssociations(const RunGenSnap& Generation)
            -> std::optional<std::uint64_t>
        {
            const auto& Selection = Generation.Services.DatagramSelection;
            if (!Selection || !Selection->Raw())
            {
                return std::nullopt;
            }
            const auto& Raw = *Selection->Raw();
            std::uint64_t Count{0};
            for (const auto& Bindings : {Raw.Bindings(), Raw.RetiredBindings()})
            {
                for (const auto& Binding : Bindings)
                {
                    if (!Binding.Owner)
                    {
                        continue;
                    }
                    const auto Current = Binding.Owner->ActiveAssociationCount();
                    if (!Current)
                    {
                        return std::nullopt;
                    }
                    Count += *Current;
                }
            }
            return Count;
        }
    } // namespace

    auto ConfigureHistory(RuntimeState& State)
        -> void
    {
        const auto Generation = State.ActiveGenerationSnapshot();
        const bool Enabled = State.Traffic && Generation && State.StorageOwner &&
            Generation->Accounts.Directory && State.Process;
        if (!Enabled)
        {
            return;
        }
        const auto& Configuration = Generation->Generation->Configuration();
        if (!Configuration.Operations.Enabled)
        {
            return;
        }
        Prism::Statistics::HistogramCatalog Catalog;
        Catalog.InstanceKey = State.StorageOwner->InstanceKey();
        Catalog.Incarnation = State.StorageOwner->Incarnation();
        Catalog.Generation = Generation->Id().Value();
        Catalog.Workers = State.Process->Workers().Size();
        Catalog.Interval = Configuration.Statistics.Interval;
        Catalog.MemoryBudgetBytes = Configuration.Storage.HistoryMaxBytes;
        const auto& Mappings = *Generation->Accounts.Directory;
        Catalog.Accounts.reserve(Mappings.Active.size());
        for (const auto& [Name, Id] : Mappings.Active)
        {
            const auto& Entry = Configuration.Accounts.at(Mappings.Accounts.at(Name));
            Catalog.Accounts.push_back({Id.Value(), Name, Entry.GroupId.value_or("")});
        }
        for (const auto& Listener : Configuration.Listeners.Tcp)
        {
            Catalog.Ingresses.push_back({Catalog.Ingresses.size() + 1U, Listener.Id,
                static_cast<std::uint8_t>(Prism::Foundation::TrafficTransport::Tcp)});
        }
        using Transport = Prism::Foundation::TrafficTransport;
        if (!Configuration.Listeners.Udp.empty())
        {
            Catalog.Ingresses.push_back({1U, Configuration.Listeners.Udp.front().Id,
                static_cast<std::uint8_t>(Transport::Udp)});
        }
        if (!Configuration.Listeners.Quic.empty())
        {
            Catalog.Ingresses.push_back({1U, Configuration.Listeners.Quic.front().Id,
                static_cast<std::uint8_t>(Transport::Quic)});
        }
        for (const auto& Protocol : Configuration.Protocols)
        {
            const auto Type = ProtocolTypeForBuiltin(Protocol.Builtin);
            if (!Type)
            {
                continue;
            }
            Catalog.Protocols.push_back({Catalog.Protocols.size() + 1U, Protocol.Id, *Type});
        }
        State.Traffic->ConfigureHistory(std::move(Catalog), UnixMilliseconds());
    }

    [[nodiscard]] auto MakeIngresses(const std::shared_ptr<RuntimeState>& State,
        const IngressesQueryRequest& Request)
        -> QueryRes
    {
        if (!State)
        {
            return QueryRes::Unavailable(Request.Correlation);
        }
        const auto Generation = State->ActiveGenerationSnapshot();
        if (!Generation)
            return QueryRes::Unavailable(Request.Correlation);
        const auto& Configuration = Generation->Generation->Configuration();
        std::vector<Prism::Operations::IngressSnapshot> Values;
        const IngressSnapshotBuilder Builder{Configuration, Values};
        Builder.AppendTcp(Configuration.Listeners.Tcp, State->Listeners);
        if (!State->Listeners.empty())
        {
            std::vector<std::uint64_t> Counts(Values.size());
            State->Listeners.front()->Registry().CountActive(Counts, {});
            for (std::size_t Index = 0; Index < Counts.size() && Index < State->Listeners.size(); ++Index)
            {
                if (State->Listeners[Index])
                {
                    Values[Index].ActiveConnections = Counts[Index];
                }
            }
        }
        std::optional<std::string> UdpBound;
        if (State->DatagramListener)
        {
            UdpBound = EndpointText(State->DatagramListener->LocalEndpoint());
        }
        Builder.Append(Configuration.Listeners.Udp,
            IngressTransportSnapshot{"udp", Request.Health.UdpReady, UdpBound, RawAssociations(*Generation)});
        std::optional<std::uint64_t> QuicCount;
        if (State->QuicConnectionRegistry)
        {
            QuicCount = State->QuicConnectionRegistry->ActiveConnectionCount();
        }
        Builder.Append(Configuration.Listeners.Quic,
            IngressTransportSnapshot{"quic", Request.Health.QuicReady, UdpBound, QuicCount});
        const auto Page = PageByOffset(Values, Request.Query.Page);
        return QueryRes{Request.Correlation, Prism::Operations::QueryStatus::Ok,
            Prism::Operations::ManagementPayload{Page}, {}};
    }

    [[nodiscard]] auto MakeGroups(const std::shared_ptr<RuntimeState>& State,
        const Prism::Operations::GroupsRead& QueryValue, const Prism::RequestId Correlation)
        -> QueryRes
    {
        if (!State)
        {
            return QueryRes::Unavailable(Correlation);
        }
        const auto Generation = State->ActiveGenerationSnapshot();
        if (!Generation)
            return QueryRes::Unavailable(Correlation);
        const auto& Configuration = Generation->Generation->Configuration();
        std::vector<Prism::Operations::GroupSnapshot> Values;
        const auto& Directory = Generation->Accounts.Directory;
        if (!Directory || !Generation->Accounts.Store)
        {
            return QueryRes::Unavailable(Correlation);
        }
        Values.reserve(Configuration.AccountGroups.size());
        for (const auto& Group : Configuration.AccountGroups)
        {
            auto& Item = Values.emplace_back();
            Item.Id = Group.Id;
            Item.Name = Group.Name;
            Item.ActiveSessions = 0U;
            if (State->Traffic)
            {
                Item.Traffic.emplace();
            }
        }
        for (const auto& Account : Configuration.Accounts)
        {
            if (!Account.GroupId)
            {
                continue;
            }
            auto& Group = Values.at(Directory->Groups.at(*Account.GroupId));
            ++Group.ConfiguredAccounts;
            const auto Found = Directory->Active.find(Account.Id);
            if (Found == Directory->Active.end())
            {
                continue;
            }
            const auto Binding = Generation->Accounts.Store->FindById(Found->second);
            if (!Binding)
            {
                continue;
            }
            const auto Sessions = Binding->Runtime()->ActiveConnections();
            if (Sessions > 0U)
            {
                ++Group.ActiveAccounts;
            }
            *Group.ActiveSessions += Sessions;
            if (Group.Traffic)
            {
                *Group.Traffic += State->Traffic->Value(Prism::Statistics::Scope::Account,
                    Found->second.Value());
            }
        }
        const auto Page = PageByOffset(Values, QueryValue.Page);
        return QueryRes{Correlation, Prism::Operations::QueryStatus::Ok,
            Prism::Operations::ManagementPayload{Page}, {}};
    }

    [[nodiscard]] auto MakeOverview(const std::shared_ptr<RuntimeState>& State,
        const Prism::RequestId Correlation, const Prism::Statistics::HealthSnapshot& Health)
        -> QueryRes
    {
        if (!State)
        {
            return QueryRes::Unavailable(Correlation);
        }
        const auto Generation = State->ActiveGenerationSnapshot();
        if (!State->Process || !Generation)
            return QueryRes::Unavailable(Correlation);
        Prism::Operations::OverviewSnapshot Result;
        Result.Process = State->Process->Id();
        Result.Generation = Generation->Id();
        const auto Phase = State->Phase.load(std::memory_order_acquire);
        Result.Phase = RuntimePhaseName(Phase);
        Result.SampledAt = UnixMilliseconds();
        Result.Health = Health;
        const auto& Configuration = Generation->Generation->Configuration();
        Result.ConfiguredAccounts = Configuration.Accounts.size();
        for (const auto& Account : Configuration.Accounts)
            if (!Account.GroupId)
                ++Result.UngroupedAccounts;
        const auto Workers = State->Process->Snapshot();
        Result.WorkersTotal = Workers.size();
        for (const auto& Worker : Workers)
            if (Worker.Accepting)
                ++Result.WorkersAccepting;
        if (State->Listeners.empty())
        {
            Result.TcpSessions = 0U;
        }
        else
        {
            Result.TcpSessions = State->Listeners.front()->Registry().Size();
        }
        if (State->QuicConfigured && State->QuicConnectionRegistry)
            Result.QuicConnections = State->QuicConnectionRegistry->ActiveConnectionCount();
        else if (!State->QuicConfigured)
            Result.QuicConnections = 0U;
        Result.UdpConnections = RawAssociations(*Generation);
        if (State->Traffic)
        {
            Result.Traffic = State->Traffic->Value(Prism::Statistics::Scope::Process, Result.Process.Value());
            Result.History = State->Traffic->History();
            Result.AcceptedObservations = State->Traffic->Accepted();
            Result.ConsumedObservations = State->Traffic->ConsumedObservations();
            Result.DroppedObservations = State->Traffic->Dropped();
            Result.AggregationFailures = State->Traffic->AggregationFailures();
            Result.SampleIntervalMilliseconds = static_cast<std::uint64_t>(
                (std::max)(State->StatisticsFlushArmedIntervalMilliseconds.load(std::memory_order_acquire),
                    std::int64_t{0}));
            if (Result.History.size() >= 2U)
            {
                const auto& Previous = Result.History[Result.History.size() - 2U];
                const auto& Last = Result.History.back();
                const auto Elapsed = Last.Timestamp - Previous.Timestamp;
                if (Elapsed != 0U && Last.Value.UpBytes >= Previous.Value.UpBytes &&
                    Last.Value.DownBytes >= Previous.Value.DownBytes)
                {
                    Result.UploadBytesPerSecond =
                        ((Last.Value.UpBytes - Previous.Value.UpBytes) / Elapsed) * 1000U +
                        (((Last.Value.UpBytes - Previous.Value.UpBytes) % Elapsed) * 1000U) / Elapsed;
                    Result.DownloadBytesPerSecond =
                        ((Last.Value.DownBytes - Previous.Value.DownBytes) / Elapsed) * 1000U +
                        (((Last.Value.DownBytes - Previous.Value.DownBytes) % Elapsed) * 1000U) / Elapsed;
                }
            }
            const auto Latency = State->Traffic->RecognitionLatency(Result.Generation);
            Result.RecognitionAdmission.Name = "recognition_admission";
            Result.RecognitionAdmission.Available = Latency.SampleCount != 0U;
            Result.RecognitionAdmission.SampleCount = Latency.SampleCount;
            if (Latency.P50BucketLowerBoundMicroseconds)
                Result.RecognitionAdmission.P50Milliseconds =
                    *Latency.P50BucketLowerBoundMicroseconds / 1000U;
            if (Latency.P95BucketLowerBoundMicroseconds)
                Result.RecognitionAdmission.P95Milliseconds =
                    *Latency.P95BucketLowerBoundMicroseconds / 1000U;
            if (Latency.P99BucketLowerBoundMicroseconds)
                Result.RecognitionAdmission.P99Milliseconds =
                    *Latency.P99BucketLowerBoundMicroseconds / 1000U;
            if (Latency.MaximumObservedMicroseconds)
                Result.RecognitionAdmission.MaximumMilliseconds =
                    *Latency.MaximumObservedMicroseconds / 1000U;
        }
        PopulateMemorySnapshot(*State, Result.Memory);
        Result.Protocols = MakeProtocolSnapshots(*State, *Generation);
        if (Generation->Accounts.Store)
        {
            Generation->Accounts.Store->ForEach(
                [&Result](const auto& Binding)
                {
                    if (Binding->Runtime()->ActiveConnections() != 0U)
                    {
                        ++Result.ActiveAccounts;
                    }
                });
        }
        return QueryRes{Correlation, Prism::Operations::QueryStatus::Ok,
            Prism::Operations::ManagementPayload{std::move(Result)}, {}};
    }

    auto PopulateMemorySnapshot(const RuntimeState& State, Prism::Operations::MemorySnapshot& Result)
        -> void
    {
        if (const auto ProcessMemory = Prism::Memory::ReadProcessMemoryUsage())
        {
            Result.ProcessAvailable = true;
            Result.ResidentBytes = ProcessMemory->CurrentResidentBytes;
            Result.PeakResidentBytes = ProcessMemory->PeakResidentBytes;
        }
        if (!State.Process)
            return;
        const auto ProcessSnapshot = State.Process->Resources().MemorySnapshot();
        const auto& Pmr = ProcessSnapshot.Pmr;
        Result.ProcessAllocations = {true, Pmr.CurrentBytes, Pmr.PeakBytes, Pmr.AllocationCount,
            Pmr.DeallocationCount,
            "仅计通过 Prism ProcessResources TrackingResource 的 PMR 请求；不含全局堆或第三方分配"};
        if (const auto& Pool = State.Process->Resources().Bytes)
        {
            const auto PoolMetrics = ProcessSnapshot.BytePool;
            Result.ProcessPool = {true, PoolMetrics.UsedBytes, PoolMetrics.CapacityBytes,
                Pool->AvailableBlocks(), Pool->BlockSize(), PoolMetrics.PeakUsedBytes,
                PoolMetrics.AllocationCount, PoolMetrics.ReleaseCount};
        }
        Result.WorkerAllocations.reserve(State.Process->Workers().Size());
        for (std::size_t Index = 0; Index < State.Process->Workers().Size(); ++Index)
        {
            const auto Id = Prism::WorkerId{static_cast<std::uint64_t>(Index + 1U)};
            const auto* Worker = State.Process->Workers().Find(Id);
            if (!Worker)
                continue;
            const auto Snapshot = Worker->Resources().MemorySnapshot();
            const auto& Allocation = Snapshot.Pmr;
            Result.WorkerAllocations.push_back({Id,
                {true, Allocation.CurrentBytes, Allocation.PeakBytes, Allocation.AllocationCount,
                    Allocation.DeallocationCount,
                    "仅计通过 WorkerResources TrackingResource 的 PMR 请求；不含全局堆或第三方分配"}});
        }
    }

    namespace
    {
        [[nodiscard]] auto LatencyFor(const Prism::Statistics::LatencyHistogram& Histogram)
            -> Prism::Operations::LatencySummary
        {
            Prism::Operations::LatencySummary Result;
            Result.Name = "recognition_admission";
            Result.SampleCount = Histogram.Count();
            Result.Available = Result.SampleCount != 0U;
            if (const auto P50 = Histogram.Percentile(50))
            {
                Result.P50Milliseconds = *P50 / 1'000U;
            }
            if (const auto P95 = Histogram.Percentile(95))
            {
                Result.P95Milliseconds = *P95 / 1'000U;
            }
            if (const auto P99 = Histogram.Percentile(99))
            {
                Result.P99Milliseconds = *P99 / 1'000U;
            }
            Result.MaximumMilliseconds = Histogram.Maximum / 1'000U;
            return Result;
        }
    } // namespace

    [[nodiscard]] auto MakeProtocolSnapshots(const RuntimeState& State,
        const Prism::Application::RunGenSnap& Generation)
        -> std::vector<Prism::Operations::ProtocolSnapshot>
    {
        const auto& Configuration = Generation.Generation->Configuration();
        std::vector<Prism::Operations::ProtocolSnapshot> Result;
        std::array<std::uint64_t, 256> Counts{};
        if (!State.Listeners.empty())
        {
            State.Listeners.front()->Registry().CountActive({}, Counts);
        }
        std::unordered_map<std::string_view, std::uint64_t> BindingCounts;
        BindingCounts.reserve(Configuration.Protocols.size());
        for (const auto& Binding : Configuration.ProtocolBindings)
        {
            if (Binding.TcpEnabled || Binding.UdpEnabled)
            {
                ++BindingCounts[Binding.ProtocolId];
            }
        }
        Result.reserve(Configuration.Protocols.size());
        for (const auto& Protocol : Configuration.Protocols)
        {
            Prism::Operations::ProtocolSnapshot Item;
            Item.Id = Protocol.Id;
            Item.Name = Protocol.Name;
            if (Protocol.Quic)
            {
                if (State.QuicConnectionRegistry)
                {
                    Item.ActiveSessions =
                        State.QuicConnectionRegistry->ActiveConnectionCountByBinding(Protocol.Id);
                }
                else
                {
                    Item.ActiveSessions = 0U;
                }
                Item.Coverage = "按协议绑定统计 QUIC 活跃连接与有效载荷";
            }
            else
            {
                Item.ActiveSessions = 0U;
                Item.Coverage = "活动数仅统计 TCP Session；流量按已接受 Session 的协议身份聚合";
            }
            if (const auto CountIt = BindingCounts.find(Protocol.Id); CountIt != BindingCounts.end())
            {
                Item.ConfiguredBindings = CountIt->second;
            }
            const auto Type = ProtocolTypeForBuiltin(Protocol.Builtin);
            if (Type)
            {
                Item.Name = Prism::Contract::ToStringView(static_cast<Prism::Contract::ProtocolType>(*Type));
                if (!Protocol.Quic)
                {
                    Item.ActiveSessions = Counts.at(*Type);
                }
                if (State.Traffic)
                {
                    Item.Traffic = State.Traffic->Value(Prism::Statistics::Scope::Protocol, *Type);
                    if (const auto* Histogram = State.Traffic->Analysis().ProtocolLatency(*Type))
                    {
                        Item.Latency = LatencyFor(*Histogram);
                    }
                }
            }
            Result.push_back(std::move(Item));
        }
        return Result;
    }

    [[nodiscard]] auto ProtocolTypeForBuiltin(const std::string_view Builtin)
        -> std::optional<std::uint64_t>
    {
        namespace Catalog = Prism::Composition::Protocol;
        const auto Descriptor = Catalog::ProtocolCatalog::Find(Builtin);
        if (!Descriptor || Descriptor->Kind != Catalog::DescriptorKind::Protocol)
        {
            return std::nullopt;
        }
        return static_cast<std::uint64_t>(Descriptor->Id);
    }

    [[nodiscard]] auto UnixMilliseconds()
        -> std::uint64_t
    {
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch())
                .count());
    }

} // namespace Prism::Application::OperationsManagementQueries
