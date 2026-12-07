/** @file RingProp.cpp @brief 以两类独立 FIFO 检验驱逐、清空、配额和分页缺口。 */
#include <Prism/Telemetry/Statistics/EventRing.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <limits>
#include <utility>
#include <vector>

namespace
{
    namespace Stats = Prism::Statistics;

    struct Record final
    {
        std::uint64_t Sequence;
        std::uint64_t Timestamp;
        bool Terminal;
        auto operator==(const Record&) const -> bool = default;
    };

    struct Model final
    {
        std::size_t Capacity;
        std::size_t Reserved;
        std::deque<Record> Ordinary;
        std::deque<Record> Terminal;
        std::uint64_t Last{};
        std::uint64_t Dropped{};
        std::uint64_t Overwritten{};

        auto Append(const Stats::DetailedEvent& Event)
            -> Stats::EventAppendResult
        {
            if (!Event.Terminal && Reserved == Capacity)
            {
                ++Dropped;
                return {Stats::EventAppendStatus::Dropped, 0, false};
            }
            const bool Full = Ordinary.size() + Terminal.size() == Capacity;
            const bool OrdinaryFull = Ordinary.size() == Capacity - Reserved;
            if (Full || (!Event.Terminal && OrdinaryFull))
            {
                if (Ordinary.empty())
                {
                    Terminal.pop_front();
                }
                else
                {
                    Ordinary.pop_front();
                }
                ++Overwritten;
            }
            const bool Used = Event.Terminal && Terminal.size() < Reserved;
            const Record Value{++Last, Event.Timestamp, Event.Terminal};
            if (Event.Terminal)
            {
                Terminal.push_back(Value);
            }
            else
            {
                Ordinary.push_back(Value);
            }
            return {Stats::EventAppendStatus::Accepted, Last, Used};
        }

        auto Clear()
            -> void
        {
            Terminal.clear();
            Ordinary.clear();
            Dropped = Overwritten = 0;
        }

        [[nodiscard]] auto Records() const
            -> std::vector<Record>
        {
            std::vector<Record> Values(Terminal.begin(), Terminal.end());
            Values.insert(Values.end(), Ordinary.begin(), Ordinary.end());
            std::ranges::sort(Values, {}, &Record::Sequence);
            return Values;
        }

        [[nodiscard]] auto OperationCount() const
            -> std::size_t
        {
            std::size_t Count = 0;
            for (const auto& Item : Terminal)
            {
                Count += static_cast<std::size_t>((Item.Timestamp & 1U) != 0U);
            }
            for (const auto& Item : Ordinary)
            {
                Count += static_cast<std::size_t>((Item.Timestamp & 1U) != 0U);
            }
            return Count;
        }
    };

    [[nodiscard]] auto Records(const std::vector<Stats::DetailedEvent>& Events)
        -> std::vector<Record>
    {
        std::vector<Record> Result;
        for (const auto& Event : Events)
        {
            Result.push_back({Event.Sequence, Event.Timestamp, Event.Terminal});
        }
        return Result;
    }

    using Interval = std::pair<std::uint64_t, std::uint64_t>;

    [[nodiscard]] auto Gaps(const std::vector<Record>& Live, std::uint64_t Cursor, std::uint64_t End)
        -> std::vector<Interval>
    {
        std::vector<Interval> Result;
        while (Cursor < End)
        {
            ++Cursor;
            if (std::ranges::find(Live, Cursor, &Record::Sequence) != Live.end())
            {
                continue;
            }
            if (!Result.empty() && Result.back().second == Cursor - 1)
            {
                Result.back().second = Cursor;
            }
            else
            {
                Result.emplace_back(Cursor, Cursor);
            }
        }
        return Result;
    }

    auto CheckPages(const Stats::EventRing& Ring, const Model& Expected, const std::uint64_t Query)
        -> void
    {
        const auto Live = Expected.Records();
        const auto Cursor = (std::min)(Query, Expected.Last);
        auto Earliest = Expected.Last + 1;
        if (!Live.empty())
        {
            Earliest = Live.front().Sequence;
        }
        auto After = Live;
        std::erase_if(After, [Cursor](const Record& Item) { return Item.Sequence <= Cursor; });
        for (std::size_t Limit = 0; Limit <= Expected.Capacity + 1; ++Limit)
        {
            const auto Page = Ring.Page(Query, Limit);
            auto Items = After;
            Items.resize((std::min)(Limit, After.size()));
            ASSERT_EQ(Records(Page.Items), Items);
            auto Next = Cursor;
            if (!Items.empty())
            {
                Next = Items.back().Sequence;
            }
            ASSERT_EQ(Page.NextCursor, Next);
            ASSERT_EQ(Page.EarliestCursor, Earliest);
            ASSERT_EQ(Page.HasMore, After.size() > Limit);
            const auto Lost = Gaps(Live, Cursor, (std::max)(Earliest - 1, Next));
            std::vector<Interval> Reported;
            for (const auto& Range : Page.LostRanges)
            {
                Reported.emplace_back(Range.First, Range.Last);
            }
            ASSERT_EQ(Reported, Lost);
            ASSERT_EQ(Page.Lost, !Lost.empty());
            ASSERT_EQ(Page.Overwritten, Expected.Overwritten);
            ASSERT_EQ(Page.Dropped, Expected.Dropped);
            ASSERT_EQ(Page.TerminalDropped, 0U);
        }
    }

    auto CheckTrace(Stats::EventRing::Options Options, std::size_t Trace)
        -> void
    {
        const auto Capacity = (std::max)(std::size_t{1}, Options.Capacity);
        Model Expected{.Capacity = Capacity, .Reserved = (std::min)(Capacity, Options.TerminalReservation)};
        Stats::EventRing Ring(Options);
        for (std::size_t Step = 1; Step <= 6; ++Step)
        {
            const auto Op = Trace % 3;
            Trace /= 3;
            if (Op == 2)
            {
                Expected.Clear();
                Ring.Clear();
                continue;
            }
            const Stats::DetailedEvent Event{.Timestamp = Step,
                .Terminal = Op == 1,
                .Operation = (Step & 1U) != 0U ? Step : 0U};
            const auto Want = Expected.Append(Event);
            const auto Got = Ring.Append(Event);
            ASSERT_EQ(Got.Status, Want.Status);
            ASSERT_EQ(Got.Sequence, Want.Sequence);
            ASSERT_EQ(Got.UsedReservation, Want.UsedReservation);
        }
        const auto Counts = Ring.Counts();
        ASSERT_EQ(Counts.Capacity, Capacity);
        ASSERT_EQ(Counts.TerminalReservation, Expected.Reserved);
        ASSERT_EQ(Counts.TerminalReserved, (std::min)(Expected.Reserved, Expected.Terminal.size()));
        ASSERT_EQ(Counts.Size, Expected.Terminal.size() + Expected.Ordinary.size());
        ASSERT_EQ(Counts.Dropped, Expected.Dropped);
        ASSERT_EQ(Counts.TerminalDropped, 0U);
        ASSERT_EQ(Counts.Overwritten, Expected.Overwritten);
        ASSERT_EQ(Ring.OperationCount(), Expected.OperationCount());
        ASSERT_EQ(Records(Ring.Snapshot()), Expected.Records());
        for (std::uint64_t Cursor = 0; Cursor <= Expected.Last; ++Cursor)
        {
            ASSERT_NO_FATAL_FAILURE(CheckPages(Ring, Expected, Cursor)) << Cursor;
        }
        ASSERT_NO_FATAL_FAILURE(CheckPages(Ring, Expected, std::numeric_limits<std::uint64_t>::max()));
    }

    TEST(Task10EventRing, DeltaPagesAcrossBothEndsMatchQueueModel)
    {
        for (const auto Reserved : {0U, 3U, 12U, 16U})
        {
            Stats::EventRing Ring({16, Reserved});
            Model Expected{16, Reserved};
            for (std::uint64_t Step = 0; Step < 80; ++Step)
            {
                if (Step == 45)
                {
                    Ring.Clear();
                    Expected.Clear();
                }
                const Stats::DetailedEvent Event{.Timestamp = Step, .Terminal = Step % 5 < 2};
                ASSERT_EQ(Ring.Append(Event).Status, Expected.Append(Event).Status);
                for (std::uint64_t Cursor = 0; Cursor <= Expected.Last + 1; ++Cursor)
                {
                    SCOPED_TRACE(::testing::Message() << Reserved << '/' << Step << '/' << Cursor);
                    ASSERT_NO_FATAL_FAILURE(CheckPages(Ring, Expected, Cursor));
                }
            }
        }
    }

    TEST(Task10EventRing, AllSixStepHistoriesMatchQueueModel)
    {
        constexpr std::size_t Histories = 3 * 3 * 3 * 3 * 3 * 3;
        for (std::size_t Capacity = 0; Capacity <= 4; ++Capacity)
        {
            for (std::size_t Reserved = 0; Reserved <= Capacity + 1; ++Reserved)
            {
                for (std::size_t Trace = 0; Trace < Histories; ++Trace)
                {
                    SCOPED_TRACE(::testing::Message() << Capacity << '/' << Reserved << " trace=" << Trace);
                    ASSERT_NO_FATAL_FAILURE(CheckTrace({Capacity, Reserved}, Trace));
                }
            }
        }
    }
} // namespace
