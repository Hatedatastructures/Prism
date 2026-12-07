/** @file OpProp.cpp @brief 以保留历史的逆向查找核对管理操作分页。 */
#include <Prism/Application/Commands/Query/Admin.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <string_view>
#include <variant>
#include <vector>

namespace
{
    namespace Queries = Prism::Application::OperationsManagementQueries;
    namespace Ops = Prism::Operations;
    namespace Stats = Prism::Statistics;

    struct ScopeCase final
    {
        Stats::Scope Scope;
        std::string_view Command;
    };

    constexpr std::array Scopes{ScopeCase{Stats::Scope::Account, "account_revoke"},
        ScopeCase{Stats::Scope::Stream, "stream_reset"},
        ScopeCase{Stats::Scope::Process, "process_operation"},
        ScopeCase{Stats::Scope::Protocol, "process_operation"}, ScopeCase{Stats::Scope::Task, "task_cancel"},
        ScopeCase{Stats::Scope::Worker, "worker_drain"},
        ScopeCase{Stats::Scope::ProtocolInstance, "process_operation"},
        ScopeCase{Stats::Scope::Session, "session_cancel"}};

    struct Action final
    {
        std::uint64_t Id;
        Stats::EventKind Kind;
    };

    constexpr auto MaxId = std::numeric_limits<std::uint64_t>::max();
    constexpr std::array Actions{Action{0, Stats::EventKind::OperationAccepted},
        Action{3, Stats::EventKind::OperationAccepted}, Action{3, Stats::EventKind::OperationCompleted},
        Action{3, Stats::EventKind::OperationFailed}, Action{3, Stats::EventKind::Data},
        Action{MaxId, Stats::EventKind::OperationAccepted}};

    [[nodiscard]] auto MakeEvent(Action Input, std::uint64_t Tick)
        -> Stats::DetailedEvent
    {
        return {.Timestamp = 7 - Tick % 8,
            .Correlation = Prism::RequestId{Tick + 1},
            .Generation = Prism::GenerationId{Tick + 2},
            .Process = Prism::ProcessId{Tick + 3},
            .Worker = Prism::WorkerId{Tick + 4},
            .Account = Prism::AccountId{Tick + 5},
            .Session = Prism::SessionId{Tick + 6},
            .Stream = Prism::StreamId{Tick + 7},
            .Task = Prism::TaskId{Tick + 8},
            .ScopeValue = Scopes[Tick % Scopes.size()].Scope,
            .Kind = Input.Kind,
            .Detail = "not an operation message",
            .Operation = Input.Id};
    }

    auto CheckItem(const Ops::OperationSnapshot& Item, const std::vector<Stats::DetailedEvent>& Live)
        -> void
    {
        const auto Last = std::find_if(Live.rbegin(), Live.rend(),
            [&Item](const auto& Event) { return Event.Operation == Item.Id; });
        ASSERT_NE(Last, Live.rend());
        const auto Accepted = std::find_if(Live.rbegin(), Live.rend(), [&Item](const auto& Event)
            { return Event.Operation == Item.Id && Event.Kind == Stats::EventKind::OperationAccepted; });
        std::optional<std::uint64_t> AcceptedAt;
        if (Accepted != Live.rend())
        {
            AcceptedAt = Accepted->Timestamp;
        }
        const auto Scope = std::ranges::find(Scopes, Last->ScopeValue, &ScopeCase::Scope);
        ASSERT_NE(Scope, Scopes.end());
        EXPECT_EQ(Item.Command, Scope->Command);
        EXPECT_EQ(Item.AcceptedAt, AcceptedAt);
        EXPECT_EQ(Item.UpdatedAt, Last->Timestamp);
        EXPECT_EQ(Item.Correlation, Last->Correlation);
        EXPECT_EQ(Item.Generation, Last->Generation);
        EXPECT_EQ(Item.Process, Last->Process);
        EXPECT_EQ(Item.Worker, Last->Worker);
        EXPECT_EQ(Item.Account, Last->Account);
        EXPECT_EQ(Item.Session, Last->Session);
        EXPECT_EQ(Item.Stream, Last->Stream);
        EXPECT_EQ(Item.Task, Last->Task);
        EXPECT_TRUE(Item.Message.empty());
        if (Last->Kind == Stats::EventKind::OperationAccepted)
        {
            EXPECT_EQ(Item.Status, "accepted");
        }
        else if (Last->Kind == Stats::EventKind::OperationCompleted)
        {
            EXPECT_EQ(Item.Status, "completed");
        }
        else
        {
            EXPECT_EQ(Item.Status, "failed");
        }
    }

    auto CheckPage(const std::shared_ptr<Queries::RuntimeState>& State,
        const std::vector<Stats::DetailedEvent>& Live, Ops::PageRequest Request)
        -> void
    {
        std::vector<std::uint64_t> Ids;
        for (const auto& Event : Live)
        {
            if (Event.Operation != 0U)
            {
                Ids.push_back(Event.Operation);
            }
        }
        std::ranges::sort(Ids, std::greater<>{});
        Ids.erase(std::unique(Ids.begin(), Ids.end()), Ids.end());
        const auto Reply = Queries::MakeOperations(State, {Request}, Prism::RequestId{19});
        ASSERT_EQ(Reply.Status, Ops::QueryStatus::Ok);
        EXPECT_EQ(Reply.Correlation, Prism::RequestId{19});
        const auto& Page =
            std::get<Ops::Page<Ops::OperationSnapshot>>(std::get<Ops::ManagementPayload>(Reply.Value));
        const auto First = (std::min<std::uint64_t>)(Ids.size(), Request.Cursor);
        const auto Count =
            (std::min<std::size_t>)({Request.Limit, Ops::PageRequest::MaxLimit, Ids.size() - First});
        EXPECT_EQ(Page.NextCursor, First + Count);
        EXPECT_EQ(Page.HasMore, First + Count < Ids.size());
        ASSERT_EQ(Page.Items.size(), Count);
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            ASSERT_EQ(Page.Items[Index].Id, Ids[First + Index]);
            CheckItem(Page.Items[Index], Live);
        }
    }

    TEST(ApplicationOperations, HistoriesMatchReverseLookupAfterEviction)
    {
        auto State = std::make_shared<Queries::RuntimeState>(Queries::RuntimeState::Options{});
        constexpr std::array Pages{Ops::PageRequest{0, 2}, Ops::PageRequest{0, 0}, Ops::PageRequest{0, 1},
            Ops::PageRequest{1, 1}, Ops::PageRequest{MaxId, 2}};
        for (const auto Capacity : {2U, 3U})
        {
            State->Events = std::make_shared<Stats::EventRing>(Stats::EventRing::Options{Capacity, 0});
            for (std::size_t History = 0; History < Actions.size() * Actions.size() * Actions.size();
                ++History)
            {
                SCOPED_TRACE(::testing::Message() << Capacity << '/' << History);
                State->Events->Clear();
                std::vector<Stats::DetailedEvent> Live;
                auto Code = History;
                for (std::size_t Step = 0; Step < 3; ++Step)
                {
                    Live.push_back(MakeEvent(Actions[Code % Actions.size()], History + Step));
                    Code /= Actions.size();
                    ASSERT_TRUE(State->Events->Append(Live.back()));
                    if (Live.size() > Capacity)
                    {
                        Live.erase(Live.begin());
                    }
                }
                for (const auto Request : Pages)
                {
                    CheckPage(State, Live, Request);
                }
            }
        }
    }

    TEST(ApplicationOperations, PermutedIdsMatchEveryPageAfterRepeatedAcceptance)
    {
        auto State = std::make_shared<Queries::RuntimeState>(Queries::RuntimeState::Options{});
        std::array Ids{std::uint64_t{1}, std::uint64_t{7}, std::uint64_t{83}, MaxId};
        do
        {
            SCOPED_TRACE(::testing::Message() << ::testing::PrintToString(Ids));
            State->Events = std::make_shared<Stats::EventRing>(Stats::EventRing::Options{10, 0});
            std::vector<Stats::DetailedEvent> Live;
            const std::array History{Action{Ids[3], Stats::EventKind::OperationAccepted},
                Action{Ids[0], Stats::EventKind::OperationAccepted},
                Action{Ids[1], Stats::EventKind::OperationFailed},
                Action{Ids[2], Stats::EventKind::OperationCompleted},
                Action{Ids[0], Stats::EventKind::OperationFailed},
                Action{Ids[3], Stats::EventKind::OperationCompleted},
                Action{Ids[0], Stats::EventKind::OperationAccepted},
                Action{0, Stats::EventKind::OperationCompleted},
                Action{Ids[2], Stats::EventKind::OperationAccepted},
                Action{Ids[0], Stats::EventKind::OperationCompleted}, Action{Ids[1], Stats::EventKind::Data}};
            for (std::size_t Step = 0; Step < History.size(); ++Step)
            {
                Live.push_back(MakeEvent(History[Step], Step));
                ASSERT_TRUE(State->Events->Append(Live.back()));
            }
            Live.erase(Live.begin());
            for (std::uint64_t Cursor = 0; Cursor <= Ids.size() + 1; ++Cursor)
            {
                for (std::size_t Limit = 0; Limit <= Ids.size() + 1; ++Limit)
                {
                    SCOPED_TRACE(::testing::Message() << Cursor << '/' << Limit);
                    CheckPage(State, Live, {Cursor, Limit});
                }
            }
        }
        while (std::next_permutation(Ids.begin(), Ids.end()));
    }

    TEST(ApplicationOperations, EmptyUnavailableAndCappedPages)
    {
        auto State = std::make_shared<Queries::RuntimeState>(Queries::RuntimeState::Options{});
        EXPECT_EQ(Queries::MakeOperations({}, {}, {}).Status, Ops::QueryStatus::Unavailable);
        State->Events.reset();
        EXPECT_EQ(Queries::MakeOperations(State, {}, {}).Status, Ops::QueryStatus::Unavailable);
        State->Events = std::make_shared<Stats::EventRing>();
        CheckPage(State, {}, {MaxId, 0});
        std::vector<Stats::DetailedEvent> Live;
        for (std::uint64_t Id = 1; Id <= 300; ++Id)
        {
            Live.push_back(MakeEvent({Id, Stats::EventKind::OperationCompleted}, Id));
            ASSERT_TRUE(State->Events->Append(Live.back()));
        }
        CheckPage(State, Live, {0, std::numeric_limits<std::size_t>::max()});
        CheckPage(State, Live, {Ops::PageRequest::MaxLimit, Ops::PageRequest::MaxLimit});
    }
} // namespace
