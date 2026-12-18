/**
 * @file AuditProp.cpp
 * @brief 生产审查修复项的回归属性测试与热点前后对比微基准。
 */
#include <Prism/Account/Auth/Credential.hpp>
#include <Prism/Account/Material.hpp>
#include <Prism/Account/RuntimeRegistry.hpp>
#include <Prism/Account/Usage/Store.hpp>
#include <Prism/Application/Admin/Http/JsonWriter.hpp>
#include <Prism/Application/Admin/Routes/Json/Admin.hpp>
#include <Prism/Application/Configuration/Parser.hpp>
#include <Prism/Application/Reload/PublishTransaction.hpp>
#include <Prism/Application/Startup/Plan/Config.hpp>
#include <Prism/Infra/Support/FlowSink.hpp>
#include <Prism/Infra/Support/Lifetime.hpp>
#include <Prism/Protocols/Quic/Session/State.hpp>
#include <Prism/Runtime/Control/GenerationPublish.hpp>
#include <Prism/Runtime/Network/TrafficCounter.hpp>
#include <Prism/Runtime/Session/HistoryGather.hpp>
#include <Prism/Telemetry/Statistics/Analysis/HistogramSeries.hpp>
#include <Prism/Telemetry/Statistics/SparseCounter.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_future.hpp>
#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <random>
#include <string>
#include <utility>
#include <vector>

namespace
{
    namespace Net = boost::asio;

    /** @brief 测试用最小代次生命周期实现。 */
    class AuditStubGeneration final : public Prism::Foundation::GenerationLifetime
    {
    public:
        explicit AuditStubGeneration(const std::uint64_t Value) noexcept : Id_{Value} {}

        [[nodiscard]] auto Id() const noexcept
            -> Prism::GenerationId override
        {
            return Id_;
        }

    private:
        Prism::GenerationId Id_;
    };

    [[nodiscard]] auto FullBenchEnabled() noexcept
        -> bool
    {
        const char* Value = std::getenv("PRISM_AUDIT_BENCH");
        return Value != nullptr && Value[0] == '1' && Value[1] == '\0';
    }

    [[nodiscard]] auto MakeAccountDefinitions(const std::size_t Count, const Prism::Account::CredentialScope Scope)
        -> std::vector<Prism::Account::AccountDefinition>
    {
        std::vector<Prism::Account::AccountDefinition> Result;
        Result.reserve(Count);
        for (std::size_t Index = 1U; Index <= Count; ++Index)
        {
            const std::string Identity = "acct-" + std::to_string(Index);
            const std::string Secret = "pw-" + std::to_string(Index) + "-audit";
            std::vector<Prism::Account::CredentialMaterial> Credentials;
            Credentials.push_back(Prism::Account::CredentialMaterial{
                Scope, Identity, Prism::Account::Credential::Password(Secret)});
            auto Material = std::make_shared<Prism::Account::AccountMaterial>(
                Prism::Account::AccountMaterial::CreateRequest{
                    Prism::AccountId{Index}, Identity, std::move(Credentials)});
            Result.push_back(Prism::Account::AccountDefinition{std::move(Material), {}});
        }
        return Result;
    }

    [[nodiscard]] auto MakePublishedGeneration()
        -> std::shared_ptr<Prism::Runtime::GenPublish>
    {
        auto Publication = std::make_shared<Prism::Runtime::GenPublish>();
        auto Token = Publication->Prepare({}, std::make_shared<AuditStubGeneration>(1U), {});
        EXPECT_TRUE(Token.has_value());
        if (Token)
        {
            EXPECT_TRUE(Publication->Publish(*Token).has_value());
        }
        return Publication;
    }

    [[nodiscard]] auto FindDefaultConfigPath()
        -> std::filesystem::path
    {
        auto Current = std::filesystem::current_path();
        for (int Depth = 0; Depth < 6; ++Depth)
        {
            const auto Candidate = Current / "Include/Prism/Application/Configuration/Prism.json";
            std::error_code Error;
            if (std::filesystem::is_regular_file(Candidate, Error))
                return Candidate;
            if (!Current.has_parent_path() || Current.parent_path() == Current)
                break;
            Current = Current.parent_path();
        }
        return "Include/Prism/Application/Configuration/Prism.json";
    }

    /** @brief 在指定 worker 数量上依次上报并退休会话流量。 */
    [[nodiscard]] auto RunF09RetireLoop(Prism::Runtime::TrafficCnt& Counter, const std::size_t WorkerCount,
        const std::size_t RetireCount)
        -> Net::awaitable<void>
    {
        for (std::size_t Index = 1U; Index <= RetireCount; ++Index)
        {
            const auto Worker = Prism::WorkerId{((Index - 1U) % WorkerCount) + 1U};
            Prism::Foundation::TrafficEvent Event{};
            Event.Generation = Prism::GenerationId{1U};
            Event.Worker = Worker;
            Event.Session = Prism::SessionId{Index};
            Event.Kind = Prism::Foundation::TrafficEventKind::Bytes;
            Event.Up = 64U;
            Counter.Report(Event);
            const auto Retired = co_await Counter.Retire(Prism::Foundation::SessionTrafficOwner{
                .Worker = Worker,
                .Session = Prism::SessionId{Index},
            });
            EXPECT_TRUE(Retired.has_value());
        }
    }

    /** @brief 将单条历史结果序列化为管理端 JSON 文本。 */
    [[nodiscard]] auto SerializeSingleHistory(const Prism::Statistics::HistoryResult& Value)
        -> std::string
    {
        Prism::Operations::HistoryWindows Windows{
            std::make_shared<std::vector<Prism::Statistics::HistoryResult>>(1U, Value),
        };
        Prism::Operations::HttpDetail::JsonWriter Writer;
        EXPECT_TRUE(Prism::Operations::HttpDetail::AppendHistoryWindows(Writer, Windows));
        return std::move(Writer).Take();
    }

    /** @brief 生成带指定编号和凭据的单个账户定义。 */
    [[nodiscard]] auto MakeSingleAccount(const std::uint64_t Id, const std::string& Identity,
        const std::string& Secret)
        -> Prism::Account::AccountDefinition
    {
        std::vector<Prism::Account::CredentialMaterial> Credentials;
        Credentials.push_back(Prism::Account::CredentialMaterial{
            .Scope = Prism::Account::CredentialScope{1U},
            .Identity = Identity,
            .Credential = Prism::Account::Credential::Password(Secret),
        });
        auto Material = std::make_shared<Prism::Account::AccountMaterial>(
            Prism::Account::AccountMaterial::CreateRequest{
                .AccountId = Prism::AccountId{Id},
                .DisplayIdentity = Identity,
                .Credentials = std::move(Credentials),
            });
        return Prism::Account::AccountDefinition{
            .Materials = std::move(Material),
            .Policy = Prism::Account::PolicySettings{},
        };
    }

    /** @brief 在异步循环中执行 F09 局部退休验证。 */
    [[nodiscard]] auto RetireSessionOneOnWorkerOne(Prism::Runtime::TrafficCnt& Counter)
        -> Net::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_return co_await Counter.Retire(Prism::Foundation::SessionTrafficOwner{
            .Worker = Prism::WorkerId{1U},
            .Session = Prism::SessionId{101U},
        });
    }

    /** @brief 单次 QUIC 发送确认差分检查的参考段。 */
    struct RefSentSegment final
    {
        std::uint64_t Begin{0U};
        std::uint64_t End{0U};
        bool Complete{true};
        std::uint64_t Acked{0U};
        std::shared_ptr<Prism::Quic::Detail::SentStreamData> Live;
    };

    /** @brief 在一次随机调度上把生产实现与字节位图模型逐段对齐。 */
    auto VerifySingleQuicAckTrial(std::mt19937_64& Rng, Net::io_context& Io)
        -> void
    {
        Prism::Quic::Detail::StreamState State{Io.get_executor(), 4};
        std::uniform_int_distribution<std::size_t> SegmentCountDist(1U, 24U);
        std::uniform_int_distribution<std::uint64_t> LengthDist(1U, 128U);
        const std::size_t Count = SegmentCountDist(Rng);
        std::vector<RefSentSegment> Ref;
        Ref.reserve(Count);
        std::uint64_t Cursor = 0U;
        for (std::size_t Index = 0U; Index < Count; ++Index)
        {
            const std::uint64_t Length = LengthDist(Rng);
            auto Entry = std::make_shared<Prism::Quic::Detail::SentStreamData>();
            Entry->BeginOffset = Cursor;
            Entry->EndOffset = Cursor + Length;
            Entry->SubmissionComplete = (Index + 1U < Count) || ((Rng() & 1U) != 0U);
            State.SentBuffers.push_back(Entry);
            Ref.push_back(RefSentSegment{Cursor, Cursor + Length, Entry->SubmissionComplete, 0U, Entry});
            Cursor += Length;
        }
        std::vector<std::uint8_t> AckedBytes(static_cast<std::size_t>(Cursor), 0U);
        std::uniform_int_distribution<std::uint64_t> OffsetDist(0U, Cursor + 32U);
        std::uniform_int_distribution<std::uint64_t> AckLenDist(0U, 192U);
        for (std::size_t Step = 0U; Step < 40U; ++Step)
        {
            const std::uint64_t Offset = OffsetDist(Rng);
            const std::uint64_t Length = AckLenDist(Rng);
            State.AcknowledgeSentData(Offset, Length);
            const std::uint64_t End = Offset + Length;
            if (Length != 0U)
            {
                for (auto It = Ref.begin(); It != Ref.end();)
                {
                    if (End > It->Begin && Offset < It->End)
                    {
                        const auto Lo = (std::max)(Offset, It->Begin);
                        const auto Hi = (std::min)(End, It->End);
                        It->Acked += (Hi - Lo);
                        for (std::uint64_t Byte = Lo; Byte < Hi; ++Byte)
                        {
                            AckedBytes[static_cast<std::size_t>(Byte)] = 1U;
                        }
                    }
                    if (It->Complete && It->Acked >= (It->End - It->Begin))
                    {
                        It = Ref.erase(It);
                    }
                    else
                    {
                        ++It;
                    }
                }
            }
            ASSERT_EQ(State.SentBuffers.size(), Ref.size());
            for (std::size_t Pos = 0U; Pos < Ref.size(); ++Pos)
            {
                ASSERT_EQ(State.SentBuffers[Pos].get(), Ref[Pos].Live.get());
                ASSERT_EQ(State.SentBuffers[Pos]->AcknowledgedBytes, Ref[Pos].Acked);
            }
        }
    }

    TEST(AuditPropertyTest, F01CapacityConsistencyAndMaxConnectionsLimit)
    {
        EXPECT_EQ(Prism::Account::ComputeRootLeaseSlots(0U), 16384U);
        EXPECT_EQ(Prism::Account::ComputeRootLeaseSlots(4096U), 16384U);
        EXPECT_EQ(Prism::Account::ComputeRootLeaseSlots(8192U), 16384U);
        EXPECT_EQ(Prism::Account::ComputeRootLeaseSlots(8193U), 16386U);
        EXPECT_EQ(Prism::Account::ComputeRootLeaseSlots(32768U), 65536U);
        EXPECT_EQ(Prism::Account::ComputeRootLeaseSlots(32769U), 65536U);

        Prism::Account::StoreOptions MaxOptions;
        MaxOptions.MaxAccounts = 16U;
        MaxOptions.RootLeaseSlots = Prism::Account::ComputeRootLeaseSlots(32768U);
        MaxOptions.WorkerCount = 4U;
        EXPECT_NO_THROW((void)Prism::Account::AccountStore{MaxOptions});
        MaxOptions.RootLeaseSlots = 65537U;
        EXPECT_THROW((void)Prism::Account::AccountStore{MaxOptions}, std::exception);

        namespace Cfg = Prism::Application::Configuration;
        auto Loaded = Cfg::ConfigParser::PrepareFile({.Path = FindDefaultConfigPath()});
        ASSERT_TRUE(Loaded.has_value()) << Loaded.error().Message;
        auto Config = Loaded->Configuration();
        Config.Runtime.MaxConnections = 32768U;
        const auto AcceptedJson = Cfg::ConfigParser::SerializeJson(Config);
        ASSERT_TRUE(AcceptedJson.has_value());
        EXPECT_TRUE(Cfg::ConfigParser::Parse({*AcceptedJson, {}}).has_value());

        Config.Runtime.MaxConnections = 32769U;
        const auto RejectedJson = Cfg::ConfigParser::SerializeJson(Config);
        ASSERT_TRUE(RejectedJson.has_value());
        const auto Rejected = Cfg::ConfigParser::Parse({*RejectedJson, {}});
        ASSERT_FALSE(Rejected.has_value());
        EXPECT_EQ(Rejected.error().Path, "Runtime.MaxConnections");
    }

    TEST(AuditPropertyTest, F02LatencySampleCountMatchesHistogram)
    {
        Prism::Runtime::Detail::HistGather Gather;
        Prism::Statistics::HistogramCatalog Catalog;
        Catalog.InstanceKey = "inst-f02";
        Catalog.Incarnation = "inc-f02";
        Catalog.Generation = 3U;
        Catalog.Workers = 1U;
        Catalog.Interval = 1'000U;
        Gather.Configure(std::move(Catalog), 1'000U);

        Prism::Foundation::TrafficEvent Event{};
        Event.Generation = Prism::GenerationId{3U};
        Event.Worker = Prism::WorkerId{1U};
        Event.Kind = Prism::Foundation::TrafficEventKind::RecognitionLatency;
        Event.DurationMicroseconds = 8U;
        ASSERT_TRUE(Gather.Record(Event));
        Gather.Sample(2'000U, {});

        Prism::Statistics::HistoryQuery Query;
        Query.Scope = Prism::Statistics::HistoryScope::Process;
        Query.Key = "process";
        Query.From = 1'000U;
        Query.To = 2'000U;
        Query.Metric = Prism::Statistics::HistoryMetric::RecognitionAdmission;
        const auto Result = Gather.Query(Query, 2'000U);
        ASSERT_EQ(Result.Items.size(), 1U);
        EXPECT_EQ(Result.Items[0].Latency.Percentile(95), std::optional<std::uint64_t>{8U});
        EXPECT_EQ(Result.Items[0].Latency.Count(), 1U);
        EXPECT_EQ(Result.Items[0].Events, 1U);
        const auto Json = SerializeSingleHistory(Result);
        EXPECT_NE(Json.find("\"p95_us\":\"8\""), std::string::npos);
        EXPECT_NE(Json.find("\"sample_count\":\"1\""), std::string::npos);

        auto Synthetic = Result;
        Synthetic.Items[0].Events = 0U;
        const auto SyntheticJson = SerializeSingleHistory(Synthetic);
        EXPECT_NE(SyntheticJson.find("\"p95_us\":\"8\""), std::string::npos);
        EXPECT_NE(SyntheticJson.find("\"sample_count\":\"1\""), std::string::npos);
    }

    TEST(AuditPropertyTest, F03ReloadPublishStagePreCommitGuard)
    {
        namespace Pub = Prism::Application::Reload::PublicationTransaction;
        Prism::Application::App::AppState::Options StateOptions{};
        StateOptions.WorkerCount = 1U;
        StateOptions.Generation = Prism::GenerationId{1U};
        auto State = std::make_shared<Prism::Application::App::AppState>(std::move(StateOptions));
        auto Token = State->GenerationPublisher->Prepare({}, std::make_shared<AuditStubGeneration>(2U), {});
        ASSERT_TRUE(Token.has_value());
        Prism::Application::Reload::PreparedGenerationReload EmptyPrepared{
            {}, {}, std::move(*Token), {}, {}, {}};
        EXPECT_FALSE(Pub::CanCommitReloadLocally(State, EmptyPrepared));

        Net::io_context Io;
        auto Future = Net::co_spawn(
            Io,
            [State, Prepared = std::move(EmptyPrepared)]() mutable -> Net::awaitable<Pub::PublishReport>
            { co_return co_await Pub::PublishPreparedReloadWithStage(State, std::move(Prepared)); },
            Net::use_future);
        Io.run();
        const auto Report = Future.get();
        EXPECT_FALSE(Report.Result.has_value());
        EXPECT_EQ(Report.Stage, Pub::PublishStage::BeforeCommit);
    }

    TEST(AuditPropertyTest, F04AndF06NonAlignedHistoryAndIdentityFields)
    {
        Prism::Runtime::Detail::HistGather Gather;
        Prism::Statistics::HistogramCatalog Catalog;
        Catalog.InstanceKey = "inst-f04";
        Catalog.Incarnation = "inc-f04";
        Catalog.Generation = 7U;
        Catalog.Workers = 1U;
        Catalog.Interval = 1'000U;
        Gather.Configure(std::move(Catalog), 100U);

        Prism::Foundation::TrafficEvent Event{};
        Event.Generation = Prism::GenerationId{7U};
        Event.Worker = Prism::WorkerId{1U};
        Event.Kind = Prism::Foundation::TrafficEventKind::Completed;
        Event.Up = 1'234U;
        Event.Down = 5'678U;
        ASSERT_TRUE(Gather.Record(Event));
        Gather.Sample(1'100U, {});

        Prism::Statistics::HistoryQuery Query;
        Query.Scope = Prism::Statistics::HistoryScope::Process;
        Query.Key = "process";
        Query.From = 100U;
        Query.To = 1'100U;
        Query.Metric = Prism::Statistics::HistoryMetric::Traffic;
        const auto Result = Gather.Query(Query, 1'100U);
        EXPECT_EQ(Result.Generation, 7U);
        EXPECT_EQ(Result.Key, "process");
        ASSERT_EQ(Result.Items.size(), 1U);
        EXPECT_EQ(Result.Items[0].Timestamp, 100U);
        EXPECT_EQ(Result.Items[0].UpBytes, 1'234U);
        EXPECT_EQ(Result.Items[0].DownBytes, 5'678U);
        EXPECT_EQ(Result.Items[0].ObservedMilliseconds, 1'000U);
        EXPECT_TRUE(Result.Gaps.empty());

        const auto Json = SerializeSingleHistory(Result);
        EXPECT_NE(Json.find("\"generation\":\"7\""), std::string::npos);
        EXPECT_NE(Json.find("\"key\":\"process\""), std::string::npos);
    }

    TEST(AuditPropertyTest, F05MergeHistoryObservedMillisecondsAndOverflow)
    {
        Prism::Statistics::HistoryRecord Target;
        Target.Timestamp = 1'000U;
        Target.ObservedMilliseconds = 1'000U;
        Target.UpBytes = 100U;

        Prism::Statistics::HistoryRecord Added;
        Added.Timestamp = 2'000U;
        Added.ObservedMilliseconds = 2'500U;
        Added.UpBytes = 200U;
        EXPECT_TRUE(Prism::Statistics::MergeHistoryRecord(Target, Added));
        EXPECT_EQ(Target.ObservedMilliseconds, 3'500U);
        EXPECT_EQ(Target.UpBytes, 300U);
        EXPECT_FALSE(Target.Quality.Incomplete);

        Prism::Statistics::HistoryRecord Overflowed;
        Overflowed.ObservedMilliseconds = (std::numeric_limits<std::uint64_t>::max)() - 10U;
        Prism::Statistics::HistoryRecord Extra;
        Extra.ObservedMilliseconds = 20U;
        EXPECT_FALSE(Prism::Statistics::MergeHistoryRecord(Overflowed, Extra));
        EXPECT_TRUE(Overflowed.Quality.Incomplete);

        const auto Merged = Prism::Statistics::AggregateHistory(
            std::vector<Prism::Statistics::HistoryRecord>{Target, Added}, 10'000U);
        ASSERT_EQ(Merged.size(), 1U);
        EXPECT_EQ(Merged[0].ObservedMilliseconds, 6'000U);
    }

    TEST(AuditPropertyTest, F08AccountAssemblyDuplicatesAndReloadParity)
    {
        Prism::Account::StoreOptions Options;
        Options.MaxAccounts = 256U;
        Options.RootLeaseSlots = 16384U;
        Options.WorkerCount = 4U;
        Prism::Account::AccountStore Store{Options};
        ASSERT_TRUE(Store.CompileScope(Prism::Account::CredentialScope{1U}).has_value());

        std::vector<Prism::Account::AccountDefinition> DupLow{
            MakeSingleAccount(42U, "a-42", "pw-1"),
            MakeSingleAccount(42U, "b-42", "pw-2"),
        };
        const auto LowErr = Store.PrepareReplacement(DupLow);
        ASSERT_FALSE(LowErr.has_value());
        EXPECT_EQ(LowErr.error().Code, Prism::Fault::Code::InvalidArgument);

        std::vector<Prism::Account::AccountDefinition> DupHigh{
            MakeSingleAccount(50000U, "a-50k", "pw-1"),
            MakeSingleAccount(50000U, "b-50k", "pw-2"),
        };
        const auto HighErr = Store.PrepareReplacement(DupHigh);
        ASSERT_FALSE(HighErr.has_value());
        EXPECT_EQ(HighErr.error().Code, Prism::Fault::Code::InvalidArgument);

        std::vector<Prism::Account::AccountDefinition> DupCred{
            MakeSingleAccount(10U, "same-id", "same-secret"),
            MakeSingleAccount(11U, "same-id", "same-secret"),
        };
        const auto CredErr = Store.PrepareReplacement(DupCred);
        ASSERT_FALSE(CredErr.has_value());
        EXPECT_EQ(CredErr.error().Code, Prism::Fault::Code::InvalidArgument);

        auto Initial = MakeAccountDefinitions(128U, Prism::Account::CredentialScope{1U});
        auto FirstUpdate = Store.PrepareReplacement(Initial);
        ASSERT_TRUE(FirstUpdate.has_value());
        ASSERT_TRUE(Store.Commit(*FirstUpdate).has_value());

        auto Second = MakeAccountDefinitions(256U, Prism::Account::CredentialScope{1U});
        auto ReloadUpdate = Store.PrepareReplacement(Second);
        ASSERT_TRUE(ReloadUpdate.has_value());
        ASSERT_TRUE(Store.Commit(*ReloadUpdate).has_value());
        EXPECT_EQ(Store.Size(), 256U);
    }

    TEST(AuditPropertyTest, F09RetireFlushesTargetWorkerAndGlobalQueueOnly)
    {
        Net::io_context Io;
        auto Publication = MakePublishedGeneration();
        Prism::Runtime::TrafficCnt Counter{
            Prism::Runtime::TrafficCnt::Options{
                .Process = Prism::ProcessId{1U},
                .Generation = Prism::GenerationId{1U},
                .Publication = Publication,
                .Workers = 8U,
                .MaxCounterEntries = 65536U,
            },
            Io.get_executor(),
        };

        Prism::Foundation::TrafficEvent WorkerOne{};
        WorkerOne.Generation = Prism::GenerationId{1U};
        WorkerOne.Worker = Prism::WorkerId{1U};
        WorkerOne.Session = Prism::SessionId{101U};
        WorkerOne.Kind = Prism::Foundation::TrafficEventKind::Bytes;
        WorkerOne.Up = 111U;
        Counter.Report(WorkerOne);

        Prism::Foundation::TrafficEvent GlobalQueue{};
        GlobalQueue.Generation = Prism::GenerationId{1U};
        GlobalQueue.Session = Prism::SessionId{101U};
        GlobalQueue.Kind = Prism::Foundation::TrafficEventKind::Bytes;
        GlobalQueue.Up = 222U;
        Counter.Report(GlobalQueue);

        Prism::Foundation::TrafficEvent OtherWorker{};
        OtherWorker.Generation = Prism::GenerationId{1U};
        OtherWorker.Worker = Prism::WorkerId{5U};
        OtherWorker.Session = Prism::SessionId{505U};
        OtherWorker.Kind = Prism::Foundation::TrafficEventKind::Bytes;
        OtherWorker.Up = 555U;
        Counter.Report(OtherWorker);

        auto Future = Net::co_spawn(Io, RetireSessionOneOnWorkerOne(Counter), Net::use_future);
        Io.run();
        ASSERT_TRUE(Future.get().has_value());
        EXPECT_EQ(Counter.Value(Prism::Statistics::Scope::Process, 1U).UpBytes, 333U);
        Counter.Flush();
        EXPECT_EQ(Counter.Value(Prism::Statistics::Scope::Process, 1U).UpBytes, 888U);
        Counter.Finish();
    }

    TEST(AuditPropertyTest, F10SparseCounterFlushBatchAtomicityAndDifferential)
    {
        Prism::Statistics::SparseCnt Counter{Prism::Statistics::SparseCnt::Options{.MaxEntries = 64U}};
        std::map<std::uint64_t, std::uint64_t> Model;
        std::mt19937_64 Rng{0x505249534D10ULL};
        std::uniform_int_distribution<std::uint64_t> IdDist(1U, 72U);
        std::uniform_int_distribution<std::uint64_t> DeltaDist(1U, 500U);

        for (std::size_t Round = 0U; Round < 250U; ++Round)
        {
            std::vector<Prism::Statistics::CounterKey> Keys;
            std::vector<std::uint64_t> Deltas;
            const std::size_t Count = (Rng() % 8U) + 1U;
            for (std::size_t Pos = 0U; Pos < Count; ++Pos)
            {
                const std::uint64_t Id = IdDist(Rng);
                const bool Seen = std::ranges::any_of(Keys,
                    [Id](const Prism::Statistics::CounterKey& Item) { return Item.Id == Id; });
                if (!Seen)
                {
                    Keys.push_back(Prism::Statistics::CounterKey{
                        Prism::Statistics::Scope::Session, Id, Prism::Statistics::Metric::UpBytes});
                    Deltas.push_back(DeltaDist(Rng));
                }
            }
            std::size_t NewKeys = 0U;
            for (const auto& Key : Keys)
            {
                if (!Model.contains(Key.Id))
                {
                    ++NewKeys;
                }
            }
            const bool ShouldFit = Model.size() + NewKeys <= 64U;
            const bool Applied = Counter.FlushBatch(Keys, Deltas);
            ASSERT_EQ(Applied, ShouldFit);
            if (Applied)
            {
                for (std::size_t Pos = 0U; Pos < Keys.size(); ++Pos)
                {
                    Model[Keys[Pos].Id] += Deltas[Pos];
                }
            }
            for (const auto& [Id, Expected] : Model)
            {
                const Prism::Statistics::CounterKey Key{
                    Prism::Statistics::Scope::Session, Id, Prism::Statistics::Metric::UpBytes};
                ASSERT_EQ(Counter.Get(Key), Expected);
            }
        }

        const Prism::Statistics::CounterKey FirstKey{
            Prism::Statistics::Scope::Session, 1U, Prism::Statistics::Metric::UpBytes};
        const Prism::Statistics::CounterKey SecondKey{
            Prism::Statistics::Scope::Session, 2U, Prism::Statistics::Metric::UpBytes};
        const auto BeforeFirst = Counter.Get(FirstKey);
        const auto BeforeSecond = Counter.Get(SecondKey);
        ASSERT_TRUE(Counter.Set(SecondKey, (std::numeric_limits<std::uint64_t>::max)() - 5U));
        const std::array<Prism::Statistics::CounterKey, 2U> OverflowKeys{FirstKey, SecondKey};
        const std::array<std::uint64_t, 2U> OverflowDeltas{10U, 10U};
        EXPECT_FALSE(Counter.FlushBatch(OverflowKeys, OverflowDeltas));
        EXPECT_EQ(Counter.Get(FirstKey), BeforeFirst);
        EXPECT_EQ(Counter.Get(SecondKey), (std::numeric_limits<std::uint64_t>::max)() - 5U);
        (void)BeforeSecond;
    }

    TEST(AuditPropertyTest, F17QuicAcknowledgeSentDataDifferential)
    {
        Net::io_context Io;
        std::mt19937_64 Rng{0x505249534D17ULL};
        for (std::size_t Trial = 0U; Trial < 200U; ++Trial)
        {
            VerifySingleQuicAckTrial(Rng, Io);
        }
    }

    TEST(AuditPropertyTest, F23ProtocolNameMustMatchBuiltinAndUniqueType)
    {
        namespace Cfg = Prism::Application::Configuration;
        auto Loaded = Cfg::ConfigParser::PrepareFile({.Path = FindDefaultConfigPath()});
        ASSERT_TRUE(Loaded.has_value()) << Loaded.error().Message;
        const auto& Config = Loaded->Configuration();
        ASSERT_FALSE(Config.Protocols.empty());

        auto BadName = Config;
        BadName.Protocols[0].Name = "mismatched-alias";
        const auto BadJson = Cfg::ConfigParser::SerializeJson(BadName);
        ASSERT_TRUE(BadJson.has_value());
        const auto Rejected = Cfg::ConfigParser::Parse({*BadJson, {}});
        ASSERT_FALSE(Rejected.has_value());
        EXPECT_EQ(Rejected.error().Path, "Protocols[0].Name");

        auto DupType = Config;
        auto Extra = DupType.Protocols[0];
        Extra.Id = "duplicate-protocol-id";
        DupType.Protocols.push_back(std::move(Extra));
        const auto Supported = Prism::Application::ConfigurationStartup::ValidateSupportedServices(DupType, {});
        ASSERT_FALSE(Supported.has_value());
    }

    TEST(AuditPropertyTest, BenchF08AccountAssembly)
    {
        std::size_t AccountCount = 128U;
        if (FullBenchEnabled())
        {
            AccountCount = 4096U;
        }
        const Prism::Account::CredentialScope Scope{1U};
        auto Definitions = MakeAccountDefinitions(AccountCount, Scope);
        auto ReloadDefinitions = MakeAccountDefinitions(AccountCount, Scope);

        Prism::Account::StoreOptions Options;
        Options.MaxAccounts = AccountCount;
        Options.RootLeaseSlots = 16384U;
        Options.WorkerCount = 4U;
        Prism::Account::AccountStore Store{Options};
        ASSERT_TRUE(Store.CompileScope(Scope).has_value());

        const auto T0 = std::chrono::steady_clock::now();
        auto ColdUpdate = Store.PrepareReplacement(Definitions);
        ASSERT_TRUE(ColdUpdate.has_value());
        auto ColdTxn = Store.PrepareRuntimeTransaction(*ColdUpdate);
        ASSERT_TRUE(ColdTxn.has_value());
        const auto T1 = std::chrono::steady_clock::now();
        ASSERT_TRUE(Store.Commit(*ColdUpdate).has_value());

        const auto T2 = std::chrono::steady_clock::now();
        auto ReloadUpdate = Store.PrepareReplacement(ReloadDefinitions);
        ASSERT_TRUE(ReloadUpdate.has_value());
        auto ReloadTxn = Store.PrepareRuntimeTransaction(*ReloadUpdate);
        ASSERT_TRUE(ReloadTxn.has_value());
        const auto T3 = std::chrono::steady_clock::now();
        ASSERT_TRUE(Store.Commit(*ReloadUpdate).has_value());

        const auto ColdUs = std::chrono::duration_cast<std::chrono::microseconds>(T1 - T0).count();
        const auto ReloadUs = std::chrono::duration_cast<std::chrono::microseconds>(T3 - T2).count();
        std::cout << "[BENCH F08] accounts=" << AccountCount << " cold_prepare_us=" << ColdUs
                  << " reload_prepare_us=" << ReloadUs << " total_us=" << (ColdUs + ReloadUs) << '\n';
        EXPECT_EQ(Store.Size(), AccountCount);
    }

    TEST(AuditPropertyTest, BenchF10TrafficAccumulate32Keys)
    {
        std::size_t EventCount = 2000U;
        if (FullBenchEnabled())
        {
            EventCount = 40000U;
        }
        Net::io_context Io;
        auto Publication = MakePublishedGeneration();
        Prism::Runtime::TrafficCnt Counter{
            Prism::Runtime::TrafficCnt::Options{
                .Process = Prism::ProcessId{1U},
                .Generation = Prism::GenerationId{1U},
                .Publication = Publication,
                .Workers = 4U,
                .MaxCounterEntries = 262144U,
            },
            Io.get_executor(),
        };

        const std::size_t ChunkSize = 2000U;
        std::int64_t TotalFlushUs = 0;
        for (std::size_t Offset = 0U; Offset < EventCount; Offset += ChunkSize)
        {
            const std::size_t BatchEnd = (std::min)(EventCount, Offset + ChunkSize);
            for (std::size_t Index = Offset; Index < BatchEnd; ++Index)
            {
                const std::uint64_t Slot = (Index % 64U) + 1U;
                Prism::Foundation::TrafficEvent Event{};
                Event.Generation = Prism::GenerationId{1U};
                Event.Worker = Prism::WorkerId{(Index % 4U) + 1U};
                Event.Session = Prism::SessionId{Slot};
                Event.Stream = Prism::StreamId{Slot};
                Event.Task = Prism::TaskId{Slot};
                Event.Account = Prism::AccountId{Slot};
                Event.Protocol = 2U;
                Event.ProtocolInstance = 1U;
                Event.Ingress = 1U;
                Event.Transport = Prism::Foundation::TrafficTransport::Tcp;
                Event.PayloadLayer = Prism::Foundation::TrafficPayloadLayer::LogicalStream;
                Event.Kind = Prism::Foundation::TrafficEventKind::Completed;
                Event.Up = 512U;
                Event.Down = 1024U;
                Counter.Report(Event);
            }
            const auto Start = std::chrono::steady_clock::now();
            Counter.Flush();
            const auto End = std::chrono::steady_clock::now();
            TotalFlushUs += std::chrono::duration_cast<std::chrono::microseconds>(End - Start).count();
        }
        Counter.Finish();
        const auto TotalValue = Counter.Value(Prism::Statistics::Scope::Process, 1U);
        std::cout << "[BENCH F10] events=" << EventCount << " flush_us=" << TotalFlushUs
                  << " ns_per_event=" << (TotalFlushUs * 1000.0 / static_cast<double>(EventCount)) << '\n';
        EXPECT_EQ(TotalValue.UpBytes, EventCount * 512U);
        EXPECT_EQ(TotalValue.DownBytes, EventCount * 1024U);
    }

    TEST(AuditPropertyTest, BenchF09TrafficRetirement32Workers)
    {
        std::size_t WorkerCount = 8U;
        std::size_t RetireCount = 100U;
        if (FullBenchEnabled())
        {
            WorkerCount = 32U;
            RetireCount = 2000U;
        }
        Net::io_context Io;
        auto Publication = MakePublishedGeneration();
        Prism::Runtime::TrafficCnt Counter{
            Prism::Runtime::TrafficCnt::Options{
                .Process = Prism::ProcessId{1U},
                .Generation = Prism::GenerationId{1U},
                .Publication = Publication,
                .Workers = WorkerCount,
                .MaxCounterEntries = 262144U,
            },
            Io.get_executor(),
        };

        auto Start = std::chrono::steady_clock::now();
        auto Task = Net::co_spawn(Io, RunF09RetireLoop(Counter, WorkerCount, RetireCount), Net::use_future);
        Io.run();
        Task.get();
        const auto End = std::chrono::steady_clock::now();
        Counter.Finish();
        const auto TotalUs = std::chrono::duration_cast<std::chrono::microseconds>(End - Start).count();
        std::cout << "[BENCH F09] workers=" << WorkerCount << " retires=" << RetireCount
                  << " total_us=" << TotalUs
                  << " us_per_retire=" << (static_cast<double>(TotalUs) / static_cast<double>(RetireCount))
                  << '\n';
        EXPECT_EQ(Counter.Value(Prism::Statistics::Scope::Process, 1U).UpBytes, RetireCount * 64U);
    }

    TEST(AuditPropertyTest, BenchF17QuicAckDepth256)
    {
        std::size_t Depth = 64U;
        std::size_t Rounds = 20U;
        if (FullBenchEnabled())
        {
            Depth = 256U;
            Rounds = 2000U;
        }
        Net::io_context Io;
        Prism::Quic::Detail::StreamState State{Io.get_executor(), 4};
        std::vector<std::shared_ptr<Prism::Quic::Detail::SentStreamData>> Template;
        Template.reserve(Depth);
        for (std::size_t Index = 0U; Index < Depth; ++Index)
        {
            auto Entry = std::make_shared<Prism::Quic::Detail::SentStreamData>();
            Entry->BeginOffset = Index * 1024U;
            Entry->EndOffset = (Index + 1U) * 1024U;
            Entry->SubmissionComplete = true;
            Template.push_back(std::move(Entry));
        }
        std::int64_t TotalUs = 0;
        for (std::size_t Round = 0U; Round < Rounds; ++Round)
        {
            State.SentBuffers.clear();
            for (const auto& Entry : Template)
            {
                Entry->AcknowledgedBytes = 0U;
                State.SentBuffers.push_back(Entry);
            }
            const auto Start = std::chrono::steady_clock::now();
            for (std::size_t Index = 0U; Index < Depth; ++Index)
                State.AcknowledgeSentData(Index * 1024U, 1024U);
            const auto End = std::chrono::steady_clock::now();
            TotalUs += std::chrono::duration_cast<std::chrono::microseconds>(End - Start).count();
            ASSERT_TRUE(State.SentBuffers.empty());
        }
        const double TotalAcks = static_cast<double>(Depth * Rounds);
        std::cout << "[BENCH F17] depth=" << Depth << " rounds=" << Rounds << " total_us=" << TotalUs
                  << " ns_per_ack=" << (static_cast<double>(TotalUs) * 1000.0 / TotalAcks) << '\n';
    }
} // namespace
