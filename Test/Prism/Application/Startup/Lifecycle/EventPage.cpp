/** @file EventPage.cpp @brief 用筛选后的序号序列核对事件查询的分页与缺口。 */
#include <Prism/Application/Commands/Query/Admin.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace
{
    namespace Queries = Prism::Application::OperationsManagementQueries;
    namespace Ops = Prism::Operations;
    namespace Stats = Prism::Statistics;

    TEST(ApplicationEventPage, ProjectionPreservesMetadataAcrossRingClear)
    {
        auto State = std::make_shared<Queries::RuntimeState>(Queries::RuntimeState::Options{});
        State->Events = std::make_shared<Stats::EventRing>();
        Stats::DetailedEvent Event{.Timestamp = 514,
            .Correlation = Prism::RequestId{2},
            .Generation = Prism::GenerationId{3},
            .Process = Prism::ProcessId{4},
            .Worker = Prism::WorkerId{5},
            .Account = Prism::AccountId{6},
            .Session = Prism::SessionId{7},
            .Stream = Prism::StreamId{8},
            .Task = Prism::TaskId{9},
            .ScopeValue = Stats::Scope::Stream,
            .Kind = Stats::EventKind::Failed,
            .Severity = Stats::EventSeverity::Error,
            .Terminal = true,
            .Truncated = true,
            .Detail = std::string(120, 'x'),
            .ParentTask = Prism::TaskId{10},
            .Operation = 11};
        ASSERT_EQ(State->Events->Append(Event).Sequence, 1U);
        Ops::EventsRead Read{.IncludeDetails = false,
            .Process = Event.Process,
            .Worker = Event.Worker,
            .Account = Event.Account,
            .Session = Event.Session,
            .Severity = Event.Severity};
        const auto Summary = Queries::MakeEvents(State, Read, {});
        Read.IncludeDetails = true;
        const auto Detailed = Queries::MakeEvents(State, Read, {});
        for (unsigned Mask = 1; Mask < 32; ++Mask)
        {
            SCOPED_TRACE(Mask);
            auto Missing = Read;
            if ((Mask & 1U) != 0)
            {
                Missing.Process = Prism::ProcessId{};
            }
            if ((Mask & 2U) != 0)
            {
                Missing.Worker = Prism::WorkerId{};
            }
            if ((Mask & 4U) != 0)
            {
                Missing.Account = Prism::AccountId{};
            }
            if ((Mask & 8U) != 0)
            {
                Missing.Session = Prism::SessionId{};
            }
            if ((Mask & 16U) != 0)
            {
                Missing.Severity = Stats::EventSeverity::Warning;
            }
            const auto Reply = Queries::MakeEvents(State, Missing, {});
            const auto& Page = std::get<Stats::EventPage>(Reply.Value);
            EXPECT_TRUE(Page.Items.empty());
            EXPECT_FALSE(Page.HasMore);
            EXPECT_EQ(Page.NextCursor, 1U);
        }
        State->Events->Clear();
        for (const auto* Reply : {&Summary, &Detailed})
        {
            const auto& Page = std::get<Stats::EventPage>(Reply->Value);
            ASSERT_EQ(Page.Items.size(), 1U);
            const auto& Item = Page.Items.front();
            EXPECT_EQ(Item.Sequence, 1U);
            EXPECT_EQ(Item.Timestamp, Event.Timestamp);
            EXPECT_EQ(Item.Correlation, Event.Correlation);
            EXPECT_EQ(Item.Generation, Event.Generation);
            EXPECT_EQ(Item.Process, Event.Process);
            EXPECT_EQ(Item.Worker, Event.Worker);
            EXPECT_EQ(Item.Account, Event.Account);
            EXPECT_EQ(Item.Session, Event.Session);
            EXPECT_EQ(Item.Stream, Event.Stream);
            EXPECT_EQ(Item.Task, Event.Task);
            EXPECT_EQ(Item.ScopeValue, Event.ScopeValue);
            EXPECT_EQ(Item.Kind, Event.Kind);
            EXPECT_EQ(Item.Severity, Event.Severity);
            EXPECT_EQ(Item.Terminal, Event.Terminal);
            EXPECT_EQ(Item.Truncated, Event.Truncated);
            EXPECT_EQ(Item.ParentTask, Event.ParentTask);
            EXPECT_EQ(Item.Operation, Event.Operation);
        }
        EXPECT_TRUE(std::get<Stats::EventPage>(Summary.Value).Items.front().Detail.empty());
        EXPECT_EQ(std::get<Stats::EventPage>(Detailed.Value).Items.front().Detail, Event.Detail);
    }

    TEST(ApplicationEventPage, ReportsEvictionsBeyondFirstExtraMatch)
    {
        auto State = std::make_shared<Queries::RuntimeState>(Queries::RuntimeState::Options{});
        State->Events = std::make_shared<Stats::EventRing>(Stats::EventRing::Options{4, 0});
        for (std::uint64_t Id = 1; Id <= 6; ++Id)
        {
            ASSERT_EQ(State->Events->Append({.Terminal = Id == 1 || Id == 2 || Id == 4}).Sequence, Id);
        }
        // Live 1,2,4,6. Both holes follow the first unreturned match.
        for (std::size_t Limit = 0; Limit <= 4; ++Limit)
        {
            SCOPED_TRACE(Limit);
            const Ops::EventsRead Read{.Page = {0, Limit}};
            const auto Reply = Queries::MakeEvents(State, Read, {});
            const auto& Page = std::get<Stats::EventPage>(Reply.Value);
            constexpr std::array<std::uint64_t, 5> Next{0, 1, 2, 4, 6};
            EXPECT_EQ(Page.NextCursor, Next[Limit]);
            EXPECT_EQ(Page.Items.size(), Limit);
            EXPECT_EQ(Page.HasMore, Limit < 4);
            ASSERT_EQ(Page.LostRanges.size(), 2U);
            EXPECT_EQ(Page.LostRanges[0].First, 3U);
            EXPECT_EQ(Page.LostRanges[0].Last, 3U);
            EXPECT_EQ(Page.LostRanges[1].First, 5U);
            EXPECT_EQ(Page.LostRanges[1].Last, 5U);
        }
    }

    TEST(ApplicationEventPage, FilteringAndLimitsPreserveCursorLossesAndOwnedDetails)
    {
        auto State = std::make_shared<Queries::RuntimeState>(Queries::RuntimeState::Options{});
        State->Events = std::make_shared<Stats::EventRing>(Stats::EventRing::Options{5, 1});
        for (std::uint64_t Id = 1; Id <= 12; ++Id)
        {
            Stats::DetailedEvent Event{.Account = Prism::AccountId{Id % 3},
                .Terminal = Id % 4 == 1,
                .Detail = std::string(80, 'x') + std::to_string(Id)};
            ASSERT_EQ(State->Events->Append(std::move(Event)).Sequence, Id);
        }
        const auto Live = State->Events->Snapshot();
        ASSERT_EQ(Live.size(), 5U);
        const std::array<std::uint64_t, 6> Cursors{0, 1, 4, 9, 12, std::numeric_limits<std::uint64_t>::max()};
        for (const auto Cursor : Cursors)
        {
            const auto Raw = State->Events->Page(Cursor, Live.size());
            for (std::uint64_t Account = 0; Account <= 4; ++Account)
            {
                std::vector<std::uint64_t> Matches;
                for (const auto& Event : Live)
                {
                    if (Event.Sequence > Cursor && (Account == 4 || Event.Sequence % 3 == Account))
                    {
                        Matches.push_back(Event.Sequence);
                    }
                }
                for (const auto Limit : {0U, 1U, 2U, 5U, 1024U})
                {
                    for (const bool Details : {false, true})
                    {
                        SCOPED_TRACE(::testing::Message()
                            << Cursor << '/' << Account << '/' << Limit << '/' << Details);
                        Ops::EventsRead Read{.Page = {Cursor, Limit}, .IncludeDetails = Details};
                        if (Account < 4)
                        {
                            Read.Account = Prism::AccountId{Account};
                        }
                        const auto Reply = Queries::MakeEvents(State, Read, Prism::RequestId{7});
                        ASSERT_EQ(Reply.Status, Ops::QueryStatus::Ok);
                        const auto* Page = std::get_if<Stats::EventPage>(&Reply.Value);
                        ASSERT_NE(Page, nullptr);
                        const auto Count = (std::min)(Matches.size(), Read.Page.BoundedLimit());
                        ASSERT_EQ(Page->Items.size(), Count);
                        for (std::size_t Index = 0; Index < Count; ++Index)
                        {
                            ASSERT_EQ(Page->Items[Index].Sequence, Matches[Index]);
                            std::string Detail;
                            if (Details)
                            {
                                Detail = std::string(80, 'x') + std::to_string(Matches[Index]);
                            }
                            ASSERT_EQ(Page->Items[Index].Detail, Detail);
                        }
                        const bool More = Matches.size() > Count;
                        auto Next = Raw.NextCursor;
                        if (More)
                        {
                            Next = Cursor;
                            if (Count != 0)
                            {
                                Next = Matches[Count - 1];
                            }
                        }
                        ASSERT_EQ(Page->HasMore, More);
                        ASSERT_EQ(Page->NextCursor, Next);
                        ASSERT_EQ(Page->EarliestCursor, Raw.EarliestCursor);
                        ASSERT_EQ(Page->Overwritten, Raw.Overwritten);
                        ASSERT_EQ(Page->Dropped, Raw.Dropped);
                        ASSERT_EQ(Page->TerminalDropped, Raw.TerminalDropped);
                        ASSERT_EQ(Page->Lost, Raw.Lost);
                        ASSERT_EQ(Page->LostRanges.size(), Raw.LostRanges.size());
                        for (std::size_t Index = 0; Index < Raw.LostRanges.size(); ++Index)
                        {
                            ASSERT_EQ(Page->LostRanges[Index].First, Raw.LostRanges[Index].First);
                            ASSERT_EQ(Page->LostRanges[Index].Last, Raw.LostRanges[Index].Last);
                        }
                    }
                }
            }
        }
    }
} // namespace
