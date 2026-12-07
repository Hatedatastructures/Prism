/**
 * @file Runtime.cpp
 * @brief Task 10 稀疏统计、流量增量和详细事件环测试。
 */

#include <Prism/Telemetry/Statistics/Analysis/Snapshots.hpp>
#include <Prism/Telemetry/Statistics/EventRing.hpp>
#include <Prism/Telemetry/Statistics/FlowDelta.hpp>
#include <Prism/Telemetry/Statistics/FlowHistogram.hpp>
#include <Prism/Telemetry/Statistics/SparseCounter.hpp>
#include <Prism/Telemetry/Statistics/Types.hpp>

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <random>
#include <vector>

namespace
{

    TEST(Task10SparseCounters, WorkerTrafficFlushIsExactlyOnce)
    {
        Prism::Statistics::SparseCnt Counters;
        Prism::Statistics::FlowDelta Delta(Prism::WorkerId{7});
        (void)Delta.Add({Prism::Statistics::Scope::Account, 11, 100, 40});
        (void)Delta.Add({Prism::Statistics::Scope::Session, 22, 5, 8});

        EXPECT_TRUE(Delta.Flush(Counters));
        EXPECT_FALSE(Delta.Flush(Counters));
        EXPECT_EQ(Counters.Get({Prism::Statistics::Scope::Account, 11, Prism::Statistics::Metric::UpBytes}),
            100U);
        EXPECT_EQ(Counters.Get({Prism::Statistics::Scope::Account, 11, Prism::Statistics::Metric::DownBytes}),
            40U);
        EXPECT_EQ(Counters.Get({Prism::Statistics::Scope::Session, 22, Prism::Statistics::Metric::UpBytes}),
            5U);
        EXPECT_EQ(Counters.Get({Prism::Statistics::Scope::Session, 22, Prism::Statistics::Metric::DownBytes}),
            8U);
        EXPECT_EQ(Counters.Size(), 4U);
    }

    TEST(Task10SparseCounters, NumericSnapshotIsAValueCopy)
    {
        Prism::Statistics::SparseCnt Counters;
        (void)Counters.Add({Prism::Statistics::Scope::Worker, 3, Prism::Statistics::Metric::Events}, 9);

        const auto First = Counters.Snapshot();
        (void)Counters.Add({Prism::Statistics::Scope::Worker, 3, Prism::Statistics::Metric::Events}, 1);

        ASSERT_EQ(First.size(), 1U);
        EXPECT_EQ(First.front().Value, 9U);
        EXPECT_EQ(Counters.Get({Prism::Statistics::Scope::Worker, 3, Prism::Statistics::Metric::Events}),
            10U);
    }

    TEST(Task10SparseCounters, GrowthRetirementAndIdleTrimPreserveLiveCounters)
    {
        using Prism::Statistics::Metric;
        using Prism::Statistics::Scope;
        Prism::Statistics::SparseCnt Counters({.MaxEntries = 2048});
        for (std::uint64_t Id = 1; Id <= 2000; ++Id)
        {
            ASSERT_TRUE(Counters.Add({Scope::Session, Id, Metric::UpBytes}, Id));
        }
        for (std::uint64_t Id = 1; Id <= 1990; ++Id)
        {
            Counters.Retire({Scope::Session, Id});
        }
        ASSERT_EQ(Counters.Size(), 10U);
        Counters.TrimIdle();
        Counters.TrimIdle();
        for (std::uint64_t Id = 1991; Id <= 2000; ++Id)
        {
            EXPECT_EQ(Counters.Get({Scope::Session, Id, Metric::UpBytes}), Id);
        }
        for (std::uint64_t Id = 2001; Id <= 3500; ++Id)
        {
            ASSERT_TRUE(Counters.Set({Scope::Session, Id, Metric::UpBytes}, Id));
        }
        for (std::uint64_t Id = 1991; Id <= 3500; ++Id)
        {
            EXPECT_EQ(Counters.Get({Scope::Session, Id, Metric::UpBytes}), Id);
        }
        EXPECT_EQ(Counters.Size(), 1510U);
        EXPECT_EQ(Counters.Dropped(), 0U);
        EXPECT_EQ(Counters.Overflow(), 0U);
    }

    TEST(Task10TrafficHistory, SnapshotCopiesBoundedSamplesInChronologicalOrder)
    {
        Prism::Statistics::FlowHist History;
        const auto Empty = History.Snapshot();
        EXPECT_TRUE(Empty.empty());
        EXPECT_EQ(History.Size(), 0U);

        for (std::size_t Index = 0; Index < Prism::Statistics::FlowHist::Capacity + 2U; ++Index)
        {
            const auto Timestamp = static_cast<std::uint64_t>(Index + 1U);
            History.Append({Timestamp, {Timestamp, Timestamp * 10U, 0U, 0U}});
        }
        History.Append({Prism::Statistics::FlowHist::Capacity + 1U, {77U, 0U, 0U, 0U}});
        History.Append({Prism::Statistics::FlowHist::Capacity + 2U, {9999U, 0U, 0U, 0U}});

        const auto Samples = History.Snapshot();
        ASSERT_EQ(Samples.size(), Prism::Statistics::FlowHist::Capacity);
        for (std::size_t Index = 0; Index < Samples.size(); ++Index)
        {
            const auto ExpectedTimestamp = static_cast<std::uint64_t>(Index + 3U);
            EXPECT_EQ(Samples[Index].Timestamp, ExpectedTimestamp);
            auto ExpectedUpBytes = ExpectedTimestamp;
            if (Index + 1U == Samples.size())
            {
                ExpectedUpBytes = 9999U;
            }
            EXPECT_EQ(Samples[Index].Value.UpBytes, ExpectedUpBytes);
        }
        EXPECT_EQ(Samples.front().Timestamp, 3U);
        EXPECT_EQ(Samples.back().Timestamp, Prism::Statistics::FlowHist::Capacity + 2U);

        History.Append({Prism::Statistics::FlowHist::Capacity + 2U, {1U, 0U, 0U, 0U}});
        EXPECT_EQ(Samples.back().Value.UpBytes, 9999U);
    }

    TEST(Task10SparseCounters, CapacityFailureLeavesNoPartialTrafficAndCannotReplay)
    {
        Prism::Statistics::SparseCnt Counters({.MaxEntries = 1});
        Prism::Statistics::FlowDelta Delta(Prism::WorkerId{7});
        (void)Delta.Add({Prism::Statistics::Scope::Account, 11, 100, 40});
        EXPECT_FALSE(Delta.Flush(Counters));
        EXPECT_TRUE(Delta.IsFlushed());
        EXPECT_EQ(Counters.Size(), 0U);
        EXPECT_EQ(Counters.Dropped(), 1U);
        EXPECT_FALSE(Delta.Flush(Counters));
        EXPECT_EQ(Counters.Size(), 0U);
        EXPECT_EQ(Counters.Dropped(), 1U);
    }

    TEST(Task10SparseCounters, OverflowFailureLeavesNoPartialTraffic)
    {
        using Prism::Statistics::Metric;
        using Prism::Statistics::Scope;
        Prism::Statistics::SparseCnt Counters;
        ASSERT_TRUE(Counters.Set({Scope::Account, 1, Metric::UpBytes},
            (std::numeric_limits<std::uint64_t>::max)() - 10U));

        Prism::Statistics::FlowDelta Delta(Prism::WorkerId{1});
        ASSERT_TRUE(Delta.Add({Scope::Account, 1, 20, 30}));
        ASSERT_TRUE(Delta.Add({Scope::Account, 2, 50, 60}));

        EXPECT_FALSE(Delta.Flush(Counters));
        EXPECT_EQ(Counters.Overflow(), 1U);
        EXPECT_EQ(Counters.Size(), 1U);
        EXPECT_EQ(Counters.Get({Scope::Account, 1, Metric::UpBytes}),
            (std::numeric_limits<std::uint64_t>::max)() - 10U);
        EXPECT_EQ(Counters.Get({Scope::Account, 1, Metric::DownBytes}), 0U);
        EXPECT_EQ(Counters.Get({Scope::Account, 2, Metric::UpBytes}), 0U);
    }

    TEST(Task10EventRing, TerminalReservationAndDropCountsAreBounded)
    {
        Prism::Statistics::EventRing Ring({.Capacity = 3, .TerminalReservation = 1});

        Prism::Statistics::DetailedEvent Ordinary;
        Ordinary.ScopeValue = Prism::Statistics::Scope::Session;
        Ordinary.Session = Prism::SessionId{4};
        Ordinary.Kind = Prism::Statistics::EventKind::Data;
        EXPECT_EQ(Ring.Append(Ordinary).Status, Prism::Statistics::EventAppendStatus::Accepted);
        EXPECT_EQ(Ring.Append(Ordinary).Status, Prism::Statistics::EventAppendStatus::Accepted);
        EXPECT_EQ(Ring.Append(Ordinary).Status, Prism::Statistics::EventAppendStatus::Accepted);

        Prism::Statistics::DetailedEvent Terminal = Ordinary;
        Terminal.Kind = Prism::Statistics::EventKind::SessionClosed;
        Terminal.Terminal = true;
        const auto TerminalResult = Ring.Append(Terminal);
        EXPECT_EQ(TerminalResult.Status, Prism::Statistics::EventAppendStatus::Accepted);
        EXPECT_TRUE(TerminalResult.UsedReservation);
        EXPECT_EQ(Ring.Append(Terminal).Status, Prism::Statistics::EventAppendStatus::Accepted);

        const auto Counts = Ring.Counts();
        EXPECT_EQ(Counts.Size, 3U);
        EXPECT_EQ(Counts.Dropped, 0U);
        EXPECT_EQ(Counts.TerminalReserved, 1U);
        EXPECT_EQ(Counts.TerminalDropped, 0U);
    }

    TEST(Task10EventRing, EventsPageByNumericCursor)
    {
        Prism::Statistics::EventRing Ring({.Capacity = 8, .TerminalReservation = 1});
        for (std::uint64_t Index = 1; Index <= 3; ++Index)
        {
            Prism::Statistics::DetailedEvent Event;
            Event.Correlation = Prism::RequestId{Index};
            Event.Kind = Prism::Statistics::EventKind::Data;
            Event.ScopeValue = Prism::Statistics::Scope::Stream;
            Event.Stream = Prism::StreamId{Index};
            ASSERT_EQ(Ring.Append(Event).Status, Prism::Statistics::EventAppendStatus::Accepted);
        }

        const auto First = Ring.Page(0, 2);
        ASSERT_EQ(First.Items.size(), 2U);
        EXPECT_TRUE(First.HasMore);
        EXPECT_EQ(First.Items[0].Sequence, 1U);
        EXPECT_EQ(First.Items[1].Sequence, 2U);

        const auto Second = Ring.Page(First.NextCursor, 2);
        ASSERT_EQ(Second.Items.size(), 1U);
        EXPECT_FALSE(Second.HasMore);
        EXPECT_EQ(Second.Items[0].Sequence, 3U);
        EXPECT_EQ(Second.Items[0].Stream, Prism::StreamId{3});
    }

    TEST(Task10SparseCounters, RetiredTombstonesTriggerRebuildAndMatchModel)
    {
        using Prism::Statistics::CounterKey;
        using Prism::Statistics::Metric;
        using Prism::Statistics::Scope;

        // 反例回归：Capacity=128，插入 64 个键并全部退休后，再插入 64 个新键不得让空闲槽降为零。
        Prism::Statistics::SparseCnt Counters({.MaxEntries = 256});
        for (std::uint64_t Id = 1; Id <= 64; ++Id)
        {
            ASSERT_TRUE(Counters.Add({Scope::Session, Id, Metric::UpBytes}, Id));
        }
        for (std::uint64_t Id = 1; Id <= 64; ++Id)
        {
            Counters.Retire({Scope::Session, Id});
        }
        for (std::uint64_t Id = 1001; Id <= 1064; ++Id)
        {
            ASSERT_TRUE(Counters.Add({Scope::Session, Id, Metric::UpBytes}, Id));
            EXPECT_EQ(Counters.Get({Scope::Session, Id, Metric::UpBytes}), Id);
        }

        // 随机操作序列（Add / Set / Retire / FlushBatch / TrimIdle）与有序模型保持完全一致。
        for (const auto Seed : {17U, 89U})
        {
            SCOPED_TRACE(Seed);
            std::mt19937 Random(Seed);
            Prism::Statistics::SparseCnt Table({.MaxEntries = 64});

            struct KeyLess final
            {
                [[nodiscard]] auto operator()(const CounterKey& Left, const CounterKey& Right) const noexcept
                    -> bool
                {
                    if (Left.ScopeValue != Right.ScopeValue)
                        return Left.ScopeValue < Right.ScopeValue;
                    if (Left.Id != Right.Id)
                        return Left.Id < Right.Id;
                    if (Left.MetricValue != Right.MetricValue)
                        return Left.MetricValue < Right.MetricValue;
                    return Left.ParentSession.Value() < Right.ParentSession.Value();
                }
            };

            std::map<CounterKey, std::uint64_t, KeyLess> Oracle;

            for (std::size_t Step = 0; Step < 500; ++Step)
            {
                const auto Id = static_cast<std::uint64_t>((Random() % 48U) + 1U);
                const CounterKey Key{Scope::Session, Id, Metric::UpBytes};
                const auto Op = Random() % 5U;
                if (Op == 0U || Op == 1U)
                {
                    const auto Delta = static_cast<std::uint64_t>((Random() % 100U) + 1U);
                    if (Table.Add(Key, Delta))
                        Oracle[Key] += Delta;
                }
                else if (Op == 2U)
                {
                    const auto Value = static_cast<std::uint64_t>(Random() % 1000U);
                    if (Table.Set(Key, Value))
                        Oracle[Key] = Value;
                }
                else if (Op == 3U)
                {
                    Table.Retire({Scope::Session, Id});
                    for (const auto MetricItem :
                        {Metric::UpBytes, Metric::DownBytes, Metric::Events, Metric::Errors, Metric::Active,
                            Metric::Started, Metric::Completed, Metric::Canceled})
                    {
                        Oracle.erase({Scope::Session, Id, MetricItem});
                    }
                }
                else
                {
                    Prism::Statistics::FlowDelta Batch;
                    const auto SecondId = static_cast<std::uint64_t>((Random() % 48U) + 1U);
                    const auto Up = static_cast<std::uint64_t>((Random() % 50U) + 1U);
                    const auto Down = static_cast<std::uint64_t>((Random() % 50U) + 1U);
                    ASSERT_TRUE(Batch.Add({Scope::Session, SecondId, Up, Down}));
                    if (Batch.Flush(Table))
                    {
                        Oracle[{Scope::Session, SecondId, Metric::UpBytes}] += Up;
                        Oracle[{Scope::Session, SecondId, Metric::DownBytes}] += Down;
                    }
                }
                if (Step % 37U == 0U)
                {
                    Table.TrimIdle();
                }
                ASSERT_EQ(Table.Size(), Oracle.size());
                std::uint64_t ExpectedValue = 0ULL;
                if (const auto Found = Oracle.find(Key); Found != Oracle.end())
                {
                    ExpectedValue = Found->second;
                }
                EXPECT_EQ(Table.Get(Key), ExpectedValue);
            }
        }
    }

} // namespace
