/**
 * @file Readings.cpp
 * @brief 管理面历史、计量和查询边界的确定性回归。
 */
#include <Prism/Application/Admin/Routes/Dispatch.hpp>
#include <Prism/Application/Admin/Routes/Json/Admin.hpp>
#include <Prism/Application/Admin/Routes/Json/Boot.hpp>
#include <Prism/Application/Admin/Routes/Reload.hpp>
#include <Prism/Application/Admin/Routes/RequestParser.hpp>
#include <Prism/Contracts/Services/PayloadBudget.hpp>
#include <Prism/Runtime/Network/TrafficCounter.hpp>
#include <Prism/Runtime/Session/HistoryGather.hpp>
#include <Prism/Runtime/WorkGroup.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_future.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <expected>
#include <cstdint>
#include <limits>
#include <memory>
#include <string>
#include <utility>
#include <variant>

namespace
{
    namespace Ops = Prism::Operations;
    namespace Stats = Prism::Statistics;
    using Event = Prism::Foundation::TrafficEvent;
    using Kind = Prism::Foundation::TrafficEventKind;
    using Transport = Prism::Foundation::TrafficTransport;
    using Scope = Stats::HistoryScope;
    using Metric = Stats::HistoryMetric;
    using History = Prism::Runtime::Detail::HistGather;

    [[nodiscard]] auto Directory(const std::uint64_t Generation)
        -> Stats::HistogramCatalog
    {
        Stats::HistogramCatalog Index;
        Index.InstanceKey = "fixture";
        Index.Incarnation = "run";
        Index.Generation = Generation;
        Index.Workers = 2;
        Index.Accounts.push_back({12, "test", "group"});
        Index.Ingresses.push_back({1, "tcp", static_cast<std::uint8_t>(Transport::Tcp)});
        Index.Ingresses.push_back({1, "udp", static_cast<std::uint8_t>(Transport::Udp)});
        Index.Ingresses.push_back({1, "quic", static_cast<std::uint8_t>(Transport::Quic)});
        Index.Protocols.push_back({1, "one", 2});
        Index.Protocols.push_back({2, "two", 2});
        return Index;
    }

    [[nodiscard]] auto Traffic(const Transport Ingress, const std::uint64_t Up)
        -> Event
    {
        Event Value;
        Value.Generation = Prism::GenerationId{1};
        Value.Account = Prism::AccountId{12};
        Value.Worker = Prism::WorkerId{2};
        Value.Kind = Kind::Bytes;
        Value.Protocol = 2;
        Value.Ingress = 1;
        Value.Transport = Ingress;
        Value.Up = Up;
        Value.Down = Up / 2U;
        return Value;
    }

    TEST(OperationsReadings, ListenersShareAdmissionRotationAndSkipDrainedWorkers)
    {
        Prism::Runtime::WorkGroup::Options Options;
        Options.WorkerCount = 4U;
        Options.Process = Prism::ProcessId{1};
        Options.Generation = Prism::GenerationId{1};
        Prism::Runtime::WorkGroup Workers{Options};
        ASSERT_EQ(Workers.Size(), 4U);
        std::array<std::array<std::size_t, 4>, 4> Positions{};
        for (std::size_t Port = 0; Port < 7U; ++Port)
        {
            Prism::Runtime::WorkGroup::ListenerCursor Listener{&Workers};
            // Windows 为同一端口同时投递四个接收，完成顺序由系统决定。
            for (auto& Counts : Positions)
            {
                const auto* Worker = Listener.Select();
                ASSERT_NE(Worker, nullptr);
                ++Counts.at(Worker->Id().Value() - 1U);
            }
        }
        for (const auto& Counts : Positions)
        {
            EXPECT_EQ(*std::ranges::max_element(Counts), 2U);
            EXPECT_EQ(*std::ranges::min_element(Counts), 1U);
        }
        Prism::Runtime::WorkGroup::ListenerCursor Remaining{&Workers};
        Workers.Find(Prism::WorkerId{4})->CloseAdmission();
        Workers.Find(Prism::WorkerId{1})->CloseAdmission();
        Workers.Find(Prism::WorkerId{2})->CloseAdmission();
        EXPECT_EQ(Remaining.Select(), Workers.Find(Prism::WorkerId{3}));
        Workers.Find(Prism::WorkerId{3})->CloseAdmission();
        EXPECT_EQ(Remaining.Select(), nullptr);
    }

    TEST(OperationsReadings, TwoWorkersAvoidClosedTargetsAndOneWorkerStaysLocal)
    {
        Prism::Runtime::WorkGroup::Options Options;
        Options.WorkerCount = 2U;
        Options.Process = Prism::ProcessId{1};
        Options.Generation = Prism::GenerationId{1};
        Prism::Runtime::WorkGroup Pair{Options};
        Prism::Runtime::WorkGroup::ListenerCursor Left{&Pair};
        Prism::Runtime::WorkGroup::ListenerCursor Right{&Pair};
        for (std::size_t Slot = 0; Slot < 4U; ++Slot)
        {
            EXPECT_NE(Left.Select(), Right.Select());
        }
        const auto* Second = Pair.Find(Prism::WorkerId{2});
        ASSERT_NE(Second, nullptr);
        Pair.Find(Prism::WorkerId{1})->CloseAdmission();
        EXPECT_EQ(Left.Select(), Second);
        EXPECT_EQ(Right.Select(), Second);
        Options.WorkerCount = 1U;
        Prism::Runtime::WorkGroup Single{Options};
        Prism::Runtime::WorkGroup::ListenerCursor Only{&Single};
        EXPECT_EQ(Only.Select(), Single.Find(Prism::WorkerId{1}));
        Single.Find(Prism::WorkerId{1})->CloseAdmission();
        EXPECT_EQ(Only.Select(), nullptr);
    }

    TEST(OperationsReadings, AFullQueueRetainsBothDirectionsUntilOneSuccessfulFlush)
    {
        using Counter = Prism::Runtime::TrafficCnt;
        boost::asio::io_context Control;
        Counter::Options Settings;
        Settings.Generation = Prism::GenerationId{1};
        Settings.Process = Prism::ProcessId{1};
        Settings.Workers = 2;
        auto Sink = std::make_shared<Counter>(Settings, Control.get_executor());
        Sink->ConfigureHistory(Directory(1), 10'000U);
        auto Associated = Traffic(Transport::Tcp, 0U);
        Associated.Kind = Kind::ProtocolAssociated;
        Associated.Session = Prism::SessionId{55};
        Sink->Report(Associated);

        Event Owner;
        Owner.Generation = Settings.Generation;
        Owner.Worker = Associated.Worker;
        Owner.Session = Associated.Session;
        Owner.Kind = Kind::Bytes;
        std::size_t Sent{0};
        while (Sent < 32'768U && Sink->TryProgress(Owner))
        {
            ++Sent;
        }
        ASSERT_GT(Sent, 0U);
        ASSERT_LT(Sent, 32'768U);
        Prism::Foundation::TrafficObservation Flow{Sink, Owner};
        std::array<std::size_t, 2> Pending{4096U, 8192U};
        Flow.PublishProgress(Pending);
        EXPECT_EQ(Pending[0], 4096U);
        EXPECT_EQ(Pending[1], 8192U);
        EXPECT_EQ(Sink->Dropped(), 0U);

        Sink->Flush();
        Flow.PublishProgress(Pending);
        EXPECT_EQ(Pending[0], 0U);
        EXPECT_EQ(Pending[1], 0U);
        Flow.PublishProgress(Pending);
        Flow.Complete();
        Sink->Flush();
        Sink->Sample(11'000U);
        const auto FlowValue = Sink->Value(Stats::Scope::Account, 12U);
        EXPECT_EQ(FlowValue.UpBytes, 4096U);
        EXPECT_EQ(FlowValue.DownBytes, 8192U);
        EXPECT_EQ(FlowValue.Events, 1U);
        EXPECT_EQ(Sink->Value(Stats::Scope::Protocol, 2U).UpBytes, 4096U);
        const auto Result = Sink->Analysis().Query({Scope::Ingress, "tcp", 10'000U, 11'000U}, 11'000U);
        ASSERT_EQ(Result.Items.size(), 1U);
        EXPECT_EQ(Result.Items[0].UpBytes, 4096U);
        EXPECT_EQ(Result.Items[0].DownBytes, 8192U);
        EXPECT_EQ(Result.Items[0].Events, 1U);
        EXPECT_TRUE(Result.Gaps.empty());
        Sink->Finish();
    }

    class PacketSettlement final : public Prism::Contract::PayloadSettlement
    {
    public:
        auto Complete(const std::uint64_t Granted, const std::uint64_t Transferred) noexcept
            -> void override
        {
            Reserved += Granted;
            Sent += Transferred;
        }

        std::uint64_t Reserved{0};
        std::uint64_t Sent{0};
    };

    class PacketBudget final : public Prism::Contract::PayloadBudget
    {
    public:
        auto Acquire(const Prism::Contract::PayloadRequest Request)
            -> boost::asio::awaitable<std::expected<Prism::Contract::PayPermit, Prism::Fault::Failure>> override
        {
            EXPECT_TRUE(Request.Datagram);
            EXPECT_EQ(Request.Direction, Prism::Contract::PayloadDirection::Download);
            co_return Prism::Contract::PayPermit{(std::min)(Request.Bytes, std::uint64_t{64}), Settlement};
        }

        std::shared_ptr<PacketSettlement> Settlement{std::make_shared<PacketSettlement>()};
    };

    TEST(OperationsReadings, ShortPacketPermitIsReleasedAndSuccessSettlesExactlyOnce)
    {
        namespace Contract = Prism::Contract;
        boost::asio::io_context Control;
        auto Budget = std::make_shared<PacketBudget>();
        const Contract::PayloadAccess Access{Budget};
        const auto Receive = [&Control, &Access](const std::uint64_t Bytes)
        {
            auto Result = boost::asio::co_spawn(Control,
                Contract::ReservePacket(Access, Contract::PayloadDirection::Download, Bytes),
                boost::asio::use_future);
            Control.run();
            Control.restart();
            return Result.get();
        };
        const auto TooLarge = Receive(65U);
        ASSERT_FALSE(TooLarge);
        EXPECT_EQ(TooLarge.error().Code, Prism::Fault::Code::Blocked);
        EXPECT_EQ(Budget->Settlement->Reserved, 64U);
        EXPECT_EQ(Budget->Settlement->Sent, 0U);
        auto Exact = Receive(64U);
        ASSERT_TRUE(Exact);
        auto Moved = std::move(*Exact);
        Moved.Finish(64U);
        Moved.Finish(64U);
        EXPECT_EQ(Budget->Settlement->Reserved, 128U);
        EXPECT_EQ(Budget->Settlement->Sent, 64U);
    }

    TEST(OperationsReadings, IdenticalSlotNumbersAreIsolatedAndProtocolIsCountedOnce)
    {
        History Owner;
        Owner.Configure(Directory(1), 10'000);
        ASSERT_FALSE(Owner.Rate(Prism::AccountId{12}));
        ASSERT_TRUE(Owner.Record(Traffic(Transport::Tcp, 300)));
        ASSERT_TRUE(Owner.Record(Traffic(Transport::Udp, 100)));
        ASSERT_TRUE(Owner.Record(Traffic(Transport::Quic, 600)));
        auto End = Traffic(Transport::Tcp, 0);
        End.Kind = Kind::Completed;
        ASSERT_TRUE(Owner.Record(End));
        Owner.Sample(11'000, {});
        const auto Rate = Owner.Rate(Prism::AccountId{12});
        ASSERT_TRUE(Rate);
        EXPECT_EQ(Rate->Up, 1000U);
        EXPECT_EQ(Rate->Down, 500U);
        const auto Check = [&Owner](const Scope Type, const char* Key, const std::uint64_t Bytes)
        {
            const auto Result = Owner.Query({Type, Key, 10'000, 11'000}, 11'000);
            ASSERT_EQ(Result.Items.size(), 1U);
            EXPECT_EQ(Result.Items.front().UpBytes, Bytes);
            EXPECT_EQ(Result.Items.front().DownBytes, Bytes / 2U);
            EXPECT_TRUE(Result.Gaps.empty());
        };
        Check(Scope::Ingress, "tcp", 300);
        Check(Scope::Ingress, "udp", 100);
        Check(Scope::Ingress, "quic", 600);
        Check(Scope::ProtocolType, "2", 1000);
        Check(Scope::Process, "process", 1000);
        Check(Scope::Worker, "1", 0);
        Check(Scope::Worker, "2", 1000);
        Check(Scope::Account, "test", 1000);
        Check(Scope::Group, "group", 1000);
        const auto Tcp = Owner.Query({Scope::Ingress, "tcp", 10'000, 11'000}, 11'000);
        ASSERT_EQ(Tcp.Items.size(), 1U);
        EXPECT_EQ(Tcp.Items.front().Events, 1U);
        EXPECT_FALSE(Owner.Query({Scope::ProtocolInstance, "one", 10'000, 11'000}, 11'000).Available);
        EXPECT_FALSE(Owner.Query({Scope::Ingress, "other", 10'000, 11'000}, 11'000).Available);
    }

    TEST(OperationsReadings, MissingLossAndGenerationChangesStayDistinctFromZero)
    {
        History Owner;
        Owner.Configure(Directory(1), 2'000);
        ASSERT_TRUE(Owner.Record(Traffic(Transport::Tcp, 120)));
        Owner.Sample(3'500, {});
        const auto Rate = Owner.Rate(Prism::AccountId{12});
        ASSERT_TRUE(Rate);
        EXPECT_EQ(Rate->Up, 80U);
        Owner.Sample(4'500, {1, 0, false});
        EXPECT_FALSE(Owner.Rate(Prism::AccountId{12}));
        const auto Lost = Owner.Query({Scope::Worker, "2", 2'000, 5'000}, 5'000);
        ASSERT_EQ(Lost.Items.size(), 2U);
        EXPECT_EQ(Lost.Items.front().ObservedMilliseconds, 1500U);
        EXPECT_TRUE(Lost.Items.back().Quality.Incomplete);
        ASSERT_FALSE(Lost.Gaps.empty());
        EXPECT_EQ(Lost.Gaps.front().Reason, "observation_incomplete");
        Owner.Configure(Directory(2), 5'000);
        ASSERT_TRUE(Owner.Record(Traffic(Transport::Tcp, 1024)));
        Owner.Sample(6'000, {});
        const auto Next = Owner.Query({Scope::Worker, "2", 2'000, 6'000}, 6'000);
        ASSERT_EQ(Next.Items.size(), 1U);
        EXPECT_EQ(Next.Items.front().Generation, 2U);
        EXPECT_EQ(Next.Items.front().UpBytes, 0U);
        ASSERT_EQ(Next.Gaps.size(), 1U);
        EXPECT_EQ(Next.Gaps.front().To, 5'000U);
    }

    TEST(OperationsReadings, IdleWorkersShareCoverageWithoutEvictingActiveHistory)
    {
        History Owner;
        auto Catalog = Directory(1);
        Catalog.Workers = 64U;
        Owner.Configure(std::move(Catalog), 10'000U);
        for (std::uint64_t Tick = 1U; Tick <= 900U; ++Tick)
        {
            if (Tick == 1U || Tick == 450U || Tick == 900U)
                ASSERT_TRUE(Owner.Record(Traffic(Transport::Tcp, Tick * 2U)));
            Owner.Sample(10'000U + Tick * 1'000U, {});
        }
        const auto Active = Owner.Query({Scope::Worker, "2", 10'000U, 910'000U}, 910'000U);
        ASSERT_EQ(Active.Items.size(), 900U);
        EXPECT_TRUE(Active.Gaps.empty());
        EXPECT_EQ(Active.Items.front().UpBytes, 2U);
        EXPECT_EQ(Active.Items[448].UpBytes, 0U);
        EXPECT_EQ(Active.Items[449].UpBytes, 900U);
        EXPECT_EQ(Active.Items.back().UpBytes, 1'800U);
        const auto Idle = Owner.Query({Scope::Worker, "64", 10'000U, 910'000U, 15U}, 910'000U);
        ASSERT_EQ(Idle.Items.size(), 15U);
        for (const auto& Point : Idle.Items)
        {
            EXPECT_EQ(Point.ObservedMilliseconds, 60'000U);
            EXPECT_FALSE(Point.Quality.Incomplete);
            EXPECT_EQ(Point.UpBytes, 0U);
            EXPECT_EQ(Point.Events, 0U);
        }
        EXPECT_FALSE(Owner.Query({Scope::Worker, "65", 10'000U, 910'000U}, 910'000U).Available);
        EXPECT_FALSE(Owner.Query({Scope::ProtocolType, "5", 10'000U, 910'000U}, 910'000U).Available);
    }

    TEST(OperationsReadings, SharedWindowPreservesMissingLatencySparseAccountsAndLoss)
    {
        History Owner;
        Owner.Configure(Directory(1), 10'000U);
        Owner.Sample(11'300U, {});
        ASSERT_TRUE(Owner.Record(Traffic(Transport::Tcp, 11U)));
        Owner.Sample(12'000U, {});
        Owner.Sample(13'000U, {1, 0, false});
        auto Terminal = Traffic(Transport::Tcp, 0U);
        Terminal.Kind = Kind::Completed;
        Terminal.Failure = {Prism::Fault::Code::IoError};
        ASSERT_TRUE(Owner.Record(Terminal));
        Owner.Sample(14'000U, {});
        const auto TrafficRange = Owner.Query({Scope::Ingress, "tcp", 10'000U, 15'000U, 1U}, 15'000U);
        ASSERT_EQ(TrafficRange.Items.size(), 1U);
        EXPECT_EQ(TrafficRange.Items.front().ObservedMilliseconds, 4'000U);
        EXPECT_TRUE(TrafficRange.Items.front().Quality.Incomplete);
        EXPECT_EQ(TrafficRange.Items.front().UpBytes, 11U);
        EXPECT_EQ(TrafficRange.Items.front().Errors, 1U);
        const auto Account = Owner.Query({Scope::Account, "test", 10'000U, 15'000U}, 15'000U);
        ASSERT_EQ(Account.Items.size(), 2U);
        EXPECT_EQ(Account.Items.front().ObservedMilliseconds, 700U);
        EXPECT_EQ(Account.Items.back().ObservedMilliseconds, 1'000U);
        const auto Idle = Owner.Query({Scope::Worker, "1", 10'000U, 15'000U}, 15'000U);
        ASSERT_EQ(Idle.Items.size(), 4U);
        EXPECT_TRUE(Idle.Items[2].Quality.Incomplete);
        EXPECT_FALSE(Idle.Items[3].Quality.Incomplete);
        ASSERT_FALSE(Idle.Gaps.empty());
        EXPECT_EQ(Idle.Gaps.back().Reason, "not_sampled");
        const auto Latency = Owner.Query({Scope::Worker, "1", 10'000U, 15'000U,
            180U, Metric::RecognitionAdmission}, 15'000U);
        EXPECT_FALSE(Latency.Available);
        EXPECT_TRUE(Latency.Items.empty());
    }

    TEST(OperationsReadings, CoarseHistoryCountsTheWholeIntervalOnce)
    {
        History Owner;
        Owner.Configure(Directory(1), 100'000U);
        for (std::uint64_t Tick = 1U; Tick <= 1'000U; ++Tick)
        {
            if (Tick % 10U == 3U)
                ASSERT_TRUE(Owner.Record(Traffic(Transport::Tcp, 55U)));
            Owner.Sample(100'000U + Tick * 1'000U, {});
        }
        const auto Series = Owner.Query({Scope::Worker, "2", 100'000U, 1'100'000U}, 1'100'000U);
        ASSERT_EQ(Series.Items.size(), 100U);
        for (const auto& Point : Series.Items)
        {
            EXPECT_EQ(Point.ObservedMilliseconds, 10'000U);
            EXPECT_EQ(Point.UpBytes, 55U);
            EXPECT_EQ(Point.DownBytes, 27U);
        }
        const auto Group = Owner.Query({Scope::Group, "group", 100'000U, 1'100'000U}, 1'100'000U);
        ASSERT_EQ(Group.Items.size(), 100U);
        EXPECT_EQ(Group.Items.front().ObservedMilliseconds, 1'000U);
    }

    TEST(OperationsReadings, StoredLatencyPreservesEveryBinAndExactMaximumAcrossRollups)
    {
        History Owner;
        Owner.Configure(Directory(1), 100'000U);
        auto Value = Traffic(Transport::Tcp, 0U);
        Value.Kind = Kind::RecognitionLatency;
        Stats::LatencyHistogram Expected;
        constexpr std::array<std::uint64_t, 12> Samples{
            5U, 5U, 0U, 1U, 7U, 20U, 511U, 512U, 300'000'001U, 14U, 1U,
            (std::numeric_limits<std::uint64_t>::max)()};
        auto Now = std::uint64_t{100'000U};
        for (const auto Duration : Samples)
        {
            Value.DurationMicroseconds = Duration;
            ASSERT_TRUE(Owner.Record(Value));
            Expected.Record(Duration);
            Now += 1'000U;
            Owner.Sample(Now, {});
        }
        for (const auto End : {Now, std::uint64_t{1'100'000U}})
        {
            const auto Values = Owner.Query({Scope::Worker, "2", 100'000U, End, 1U,
                Metric::RecognitionAdmission}, End);
            ASSERT_EQ(Values.Items.size(), 1U);
            const auto& Histogram = Values.Items.front().Latency;
            EXPECT_EQ(Histogram.Buckets, Expected.Buckets);
            EXPECT_EQ(Histogram.Count(), Samples.size());
            EXPECT_EQ(Histogram.Maximum, Expected.Maximum);
            EXPECT_EQ(Histogram.RangeExceeded, Expected.RangeExceeded);
            for (const auto Percent : {50U, 95U, 99U, 100U})
                EXPECT_EQ(Histogram.Percentile(Percent), Expected.Percentile(Percent));
        }
    }

    TEST(OperationsReadings, EvictingBusyWindowsNeverReplacesLostTrafficWithZeros)
    {
        History Owner;
        auto Catalog = Directory(1);
        Catalog.Workers = 64U;
        Owner.Configure(std::move(Catalog), 10'000U);
        for (std::uint64_t Tick = 1U; Tick <= 600U; ++Tick)
        {
            for (std::uint64_t Worker = 1U; Worker <= 64U; ++Worker)
            {
                auto Value = Traffic(Transport::Tcp, Worker);
                Value.Worker = Prism::WorkerId{Worker};
                ASSERT_TRUE(Owner.Record(Value));
            }
            Owner.Sample(10'000U + Tick * 1'000U, {});
        }
        const auto First = Owner.Query({Scope::Worker, "1", 10'000U, 610'000U}, 610'000U);
        const auto Last = Owner.Query({Scope::Worker, "64", 10'000U, 610'000U}, 610'000U);
        ASSERT_FALSE(First.Items.empty());
        EXPECT_LT(First.Items.size(), 600U);
        ASSERT_EQ(First.Items.size(), Last.Items.size());
        ASSERT_FALSE(First.Gaps.empty());
        EXPECT_EQ(First.Gaps.front().Reason, "not_sampled");
        EXPECT_EQ(First.Items.front().Timestamp, Last.Items.front().Timestamp);
        for (std::size_t Index = 0U; Index < First.Items.size(); ++Index)
        {
            EXPECT_EQ(First.Items[Index].UpBytes, 1U);
            EXPECT_EQ(Last.Items[Index].UpBytes, 64U);
        }
    }

    TEST(OperationsReadings, BoundedRollupsUseHistogramSamplesAndNeverRepeatTraffic)
    {
        History Owner;
        Owner.Configure(Directory(1), 100'000);
        auto Recognition = Traffic(Transport::Tcp, 0U);
        Recognition.Kind = Kind::RecognitionLatency;
        Recognition.DurationMicroseconds = 512;
        ASSERT_TRUE(Owner.Record(Recognition));
        ASSERT_NE(Owner.ProtocolLatency(2), nullptr);
        EXPECT_EQ(Owner.ProtocolLatency(2)->Count(), 1U);
        EXPECT_EQ(Owner.ProtocolLatency(3), nullptr);
        for (std::uint64_t Index = 1; Index <= 1'000U; ++Index)
        {
            ASSERT_TRUE(Owner.Record(Traffic(Transport::Tcp, 3)));
            Owner.Sample(100'000U + Index * 1'000U, {});
        }
        const auto Delay = Owner.Query({Scope::Ingress, "tcp", 100'000, 1'100'000, 3,
            Metric::RecognitionAdmission}, 1'100'000);
        ASSERT_EQ(Delay.Items.size(), 1U);
        EXPECT_EQ(Delay.Items.front().Latency.Count(), 1U);
        EXPECT_EQ(Delay.Items.front().Latency.Percentile(95), 512U);
        EXPECT_EQ(Delay.Items.front().UpBytes, 0U);
        const auto Total = Owner.Query({Scope::Ingress, "tcp", 100'000, 1'100'000, 3}, 1'100'000);
        ASSERT_LE(Total.Items.size(), 3U);
        std::uint64_t Sum{0};
        for (const auto& Item : Total.Items)
        {
            Sum += Item.UpBytes;
        }
        EXPECT_EQ(Sum, 3'000U);
        const auto Range = Owner.Query({Scope::Ingress, "tcp", 200'000, 1'100'000, 180}, 1'100'007);
        EXPECT_EQ(Range.ResolutionMilliseconds, 5000U);
        EXPECT_LE(Range.Items.size(), 180U);
        EXPECT_FALSE(Owner.Query({Scope::Worker, "2", 1, 1}, 2).Failure.empty());
    }

    [[nodiscard]] auto Route(const std::string_view Target)
    {
        std::atomic<std::uint64_t> Sequence{1U};
        return Ops::RouteDispatch::BuildRoute(Ops::HttpReq{.Method = "GET", .Target = Target}, Sequence);
    }

    TEST(OperationsReadings, HistoryRouteOwnsDecodedKeysAndRejectsUnboundedQueries)
    {
        const std::string Range = "scope=ingress&from=2026-12-01T00%3A00%3A00.000Z&to=2026-12-01T00%3A15%3A00.000Z";
        const auto Value = Route("/Operations/HistoryBatch?" + Range + "&key0=t%2B1&key1=u+2&max_points=180");
        ASSERT_TRUE(Value);
        const auto& Query = std::get<Ops::ManagementQuery>(std::get<Ops::Query>(*Value).Value);
        const auto& Read = std::get<Ops::HistoryRead>(Query.Value);
        ASSERT_EQ(Read.Queries.size(), 4U);
        EXPECT_EQ(Read.Queries[0].Key, "t+1");
        EXPECT_EQ(Read.Queries[3].Key, "u 2");
        EXPECT_EQ(Read.Queries[1].Metric, Metric::RecognitionAdmission);
        EXPECT_FALSE(Route("/Operations/HistoryBatch?" + Range + "&key1=t&max_points=180"));
        EXPECT_FALSE(Route("/Operations/HistoryBatch?" + Range + "&key0=t&max_points=181"));
        EXPECT_FALSE(Route("/Operations/History?" + Range + "&key=x&max_points=1201"));
        EXPECT_FALSE(Route("/Operations/History?" + Range + "&key=%00"));
        EXPECT_FALSE(Route("/Operations/History?" + Range + "&key=x&metric=cpu"));
        EXPECT_FALSE(Route("/Operations/History?" + Range + "&key=x&key=y"));
        EXPECT_FALSE(Route("/Operations/History?" + Range + "&key=x&extra=1"));
        EXPECT_FALSE(Route("/Operations/History?scope=worker&key=1&from=2026-02-29T00:00:00.000Z"
            "&to=2026-03-01T00:00:00.000Z"));
        EXPECT_FALSE(Route("/Operations/Search?q=x&limit=21"));
        EXPECT_FALSE(Route("/Operations/AccountUsage?account_key=x&cycle=previous"));
    }

    TEST(OperationsReadings, CapabilityListReflectsSamplingAndNeverLeaksCommandToken)
    {
        Ops::BootstrapIdentity::Options Options;
        Options.InstanceKey = "fixture";
        Options.Process = Prism::ProcessId{1};
        const auto Disabled = Ops::HttpDetail::SerializeMetadata(Ops::BootstrapIdentity{Options});
        ASSERT_TRUE(Disabled);
        EXPECT_EQ(Disabled->find("history.read"), std::string::npos);
        EXPECT_EQ(Disabled->find("history.batch"), std::string::npos);
        EXPECT_NE(Disabled->find("accounts.usage.read"), std::string::npos);
        EXPECT_NE(Disabled->find("accounts.usage.adjust"), std::string::npos);
        EXPECT_NE(Disabled->find("process.drain"), std::string::npos);
        EXPECT_NE(Disabled->find("configuration.reload."), std::string::npos);
        EXPECT_EQ(Disabled->find("command_token"), std::string::npos);
        Options.HistoryEnabled = true;
        const auto Enabled = Ops::HttpDetail::SerializeMetadata(Ops::BootstrapIdentity{Options});
        ASSERT_TRUE(Enabled);
        EXPECT_NE(Enabled->find("history.read"), std::string::npos);
        EXPECT_NE(Enabled->find("history.batch"), std::string::npos);
        EXPECT_NE(Enabled->find("accounts.usage.adjust"), std::string::npos);
        EXPECT_NE(Enabled->find("process.drain"), std::string::npos);
        EXPECT_EQ(Enabled->find("command_token"), std::string::npos);
    }

    TEST(OperationsReadings, AdjustmentRequiresExplicitRevisionCycleAndIdempotencyKey)
    {
        constexpr std::string_view Body =
            R"({"account_key":"test","generation":"2","cycle_start":"0","revision":"0",)"
            R"("kind":"add_allowance","bytes":"1234","reason":"test change"})";
        constexpr std::string_view Key = "00000000-1111-2222-3333-444444444444";
        const auto Parsed = Ops::ParseAdjustment(Body, Key);
        ASSERT_TRUE(Parsed);
        EXPECT_EQ(Parsed->Bytes, 1234U);
        EXPECT_EQ(Parsed->Generation.Value(), 2U);
        EXPECT_FALSE(Ops::ParseAdjustment(Body, ""));
        EXPECT_FALSE(Ops::ParseAdjustment(std::string(Body) + "{}", Key));
        auto Duplicate = std::string(Body);
        Duplicate.replace(Duplicate.find("cycle_start"), 11U, "revision");
        EXPECT_FALSE(Ops::ParseAdjustment(Duplicate, Key));
        auto Overflow = std::string(Body);
        Overflow.replace(Overflow.find("1234"), 4U, "18446744073709551616");
        EXPECT_FALSE(Ops::ParseAdjustment(Overflow, Key));
    }
} // namespace
