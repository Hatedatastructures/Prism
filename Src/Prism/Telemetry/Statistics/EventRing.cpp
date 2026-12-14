/** @file EventRing.cpp @brief 有界事件环的保存、驱逐与查询实现。 */
#include <Prism/Infra/Text/Redaction.hpp>
#include <Prism/Infra/Text/View.hpp>
#include <Prism/Telemetry/Statistics/EventRing.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace Prism::Statistics
{
    namespace
    {
        [[nodiscard]] auto CopyMetadata(const DetailedEvent& Event)
            -> DetailedEvent
        {
            const auto& [Sequence, Timestamp, Correlation, Generation, Process, Worker, Account, Session,
                Stream, Task, ScopeValue, Kind, Severity, Terminal, Truncated, Action, Detail,
                ParentTask, Operation] = Event;
            return {Sequence, Timestamp, Correlation, Generation, Process, Worker, Account, Session, Stream,
                Task, ScopeValue, Kind, Severity, Terminal, Truncated, Action, {}, ParentTask, Operation};
        }
    } // namespace

    EventRing::EventRing() : EventRing(Options{})
    {
    }

    EventRing::EventRing(Options Value)
        : Capacity_((std::max)(Value.Capacity, std::size_t{1})),
          Reservation_((std::min)(Value.TerminalReservation, Capacity_)),
          Entries_(std::make_unique<Slot[]>(Capacity_))
    {
        for (std::size_t Index = 0; Index < Capacity_; ++Index)
        {
            Entries_[Index].Next = Index + 1;
        }
        Entries_[Capacity_ - 1].Next = None;
        Free_ = 0;
    }

    auto EventRing::Append(DetailedEvent Event)
        -> EventAppendResult
    {
        if (NextSequence_ == std::numeric_limits<std::uint64_t>::max() ||
            (!Event.Terminal && Capacity_ == Reservation_))
        {
            return Drop(Event.Terminal);
        }
        LimitDetail(Event);
        const bool AtOrdinaryLimit = !Event.Terminal && Size_ - Terminal_ == Capacity_ - Reservation_;
        if (AtOrdinaryLimit || Size_ == Capacity_)
        {
            auto Index = OldestOrdinary_;
            if (Index == None)
            {
                Index = Oldest_;
            }
            Evict(Index);
        }
        const auto Index = Free_;
        Free_ = Entries_[Index].Next;
        Event.Sequence = ++NextSequence_;
        if (Event.Operation != 0U)
        {
            ++OperationCount_;
        }
        const auto Used = Event.Terminal && Terminal_ < Reservation_;
        if (Event.Terminal)
        {
            ++Terminal_;
        }
        else
        {
            Entries_[Index].NextOrdinary = None;
            if (NewestOrdinary_ == None)
            {
                OldestOrdinary_ = Index;
            }
            else
            {
                Entries_[NewestOrdinary_].NextOrdinary = Index;
            }
            NewestOrdinary_ = Index;
        }
        Entries_[Index].Event = std::move(Event);
        LinkNewest(Index);
        ++Size_;
        return {EventAppendStatus::Accepted, NextSequence_, Used};
    }

    auto EventRing::Counts() const noexcept
        -> EventCounts
    {
        return {Size_, Capacity_, Reservation_, (std::min)(Terminal_, Reservation_), Dropped_,
            TerminalDropped_, Overwritten_};
    }

    auto EventRing::Page(std::uint64_t Cursor, std::size_t Limit) const
        -> EventPage
    {
        return ReadPage(Cursor, Limit, nullptr);
    }

    auto EventRing::Select(std::uint64_t Cursor, std::size_t Limit, Selector Choose) const
        -> EventPage
    {
        return ReadPage(Cursor, Limit, &Choose);
    }

    auto EventRing::ReadPage(std::uint64_t Cursor, std::size_t Limit, const Selector* Choose) const
        -> EventPage
    {
        EventPage Result;
        const auto PageCursor = (std::min)(Cursor, NextSequence_);
        Result.NextCursor = PageCursor;
        Result.Dropped = Dropped_;
        Result.TerminalDropped = TerminalDropped_;
        Result.Overwritten = Overwritten_;
        Result.EarliestCursor = NextSequence_;
        if (Oldest_ != None)
        {
            Result.EarliestCursor = Entries_[Oldest_].Event.Sequence;
        }
        else if (NextSequence_ != std::numeric_limits<std::uint64_t>::max())
        {
            ++Result.EarliestCursor;
        }
        if (PageCursor < Result.EarliestCursor && Result.EarliestCursor - PageCursor > 1)
        {
            AddLoss(Result, {PageCursor + 1, Result.EarliestCursor - 1});
        }
        if (PageCursor == NextSequence_ || Size_ == 0)
        {
            return Result;
        }
        auto First = Oldest_;
        if (NextSequence_ - PageCursor < Size_ / 2)
        {
            First = Newest_;
            auto Prior = Entries_[First].Previous;
            while (Prior != None && Entries_[Prior].Event.Sequence > PageCursor)
            {
                First = Prior;
                Prior = Entries_[First].Previous;
            }
        }
        const bool HasInternalGaps = NextSequence_ - Result.EarliestCursor != Size_ - 1;
        auto Previous = PageCursor;
        for (auto Index = First; Index != None; Index = Entries_[Index].Next)
        {
            const auto& Event = Entries_[Index].Event;
            if (Event.Sequence <= PageCursor)
            {
                continue;
            }
            auto Pick = Projection::Full;
            if (Result.HasMore)
            {
                Pick = Projection::Skip;
            }
            else if (Choose)
            {
                Pick = (*Choose)(Event);
            }
            if (Pick != Projection::Skip && Result.Items.size() == Limit)
            {
                Result.HasMore = true;
                if (!Choose || !HasInternalGaps)
                {
                    break;
                }
                Pick = Projection::Skip;
            }
            if (Previous >= Result.EarliestCursor && Event.Sequence - Previous > 1)
            {
                AddLoss(Result, {Previous + 1, Event.Sequence - 1});
            }
            Previous = Event.Sequence;
            if (Pick == Projection::Skip)
            {
                continue;
            }
            if (Pick == Projection::Metadata)
            {
                Result.Items.push_back(CopyMetadata(Event));
            }
            else
            {
                Result.Items.push_back(Event);
            }
            Result.NextCursor = Event.Sequence;
        }
        if (!Result.HasMore)
        {
            Result.NextCursor = Previous;
        }
        return Result;
    }

    auto EventRing::Snapshot() const
        -> std::vector<DetailedEvent>
    {
        std::vector<DetailedEvent> Result;
        Result.reserve(Size_);
        ForEach([&Result](const DetailedEvent& Event) { Result.push_back(Event); });
        return Result;
    }

    auto EventRing::Clear() noexcept
        -> void
    {
        while (Oldest_ != None)
        {
            Evict(Oldest_);
        }
        Dropped_ = 0;
        TerminalDropped_ = 0;
        Overwritten_ = 0;
    }

    auto EventRing::Drop(bool Terminal) noexcept
        -> EventAppendResult
    {
        if (Terminal)
        {
            ++TerminalDropped_;
            return {EventAppendStatus::TerminalDropped, 0, false};
        }
        ++Dropped_;
        return {};
    }

    auto EventRing::AddLoss(EventPage& Page, EventLoss Range)
        -> void
    {
        Page.Lost = true;
        Page.LostRanges.push_back(Range);
    }

    auto EventRing::LimitDetail(DetailedEvent& Event)
        -> void
    {
        if (Event.Detail.empty())
        {
            return;
        }
        constexpr std::size_t Limit = 8 * 1024;
        if (Event.Detail.size() > Limit)
        {
            const auto Size = Prism::Text::FinishTruncatedUtf8(std::span<char>(Event.Detail.data(), Limit));
            Event.Detail.resize(Size);
            Event.Truncated = true;
        }
        if (Event.Detail.find_first_of("=:") == std::string_view::npos)
        {
            return;
        }
        Event.Detail = Prism::Text::RedactSensitiveText(Event.Detail);
        if (Event.Detail.size() > Limit)
        {
            const auto Size = Prism::Text::FinishTruncatedUtf8(std::span<char>(Event.Detail.data(), Limit));
            Event.Detail.resize(Size);
            Event.Truncated = true;
        }
    }

    auto EventRing::LinkNewest(std::size_t Index) noexcept
        -> void
    {
        auto& Slot = Entries_[Index];
        Slot.Previous = Newest_;
        Slot.Next = None;
        if (Newest_ == None)
        {
            Oldest_ = Index;
        }
        else
        {
            Entries_[Newest_].Next = Index;
        }
        Newest_ = Index;
    }

    auto EventRing::Evict(std::size_t Index) noexcept
        -> void
    {
        auto& Slot = Entries_[Index];
        if (Slot.Previous == None)
        {
            Oldest_ = Slot.Next;
        }
        else
        {
            Entries_[Slot.Previous].Next = Slot.Next;
        }
        if (Slot.Next == None)
        {
            Newest_ = Slot.Previous;
        }
        else
        {
            Entries_[Slot.Next].Previous = Slot.Previous;
        }
        if (Slot.Event.Operation != 0U)
        {
            --OperationCount_;
        }
        if (Slot.Event.Terminal)
        {
            --Terminal_;
        }
        else
        {
            OldestOrdinary_ = Slot.NextOrdinary;
            Slot.NextOrdinary = None;
            if (OldestOrdinary_ == None)
            {
                NewestOrdinary_ = None;
            }
        }
        Slot.Event = {};
        Slot.Next = Free_;
        Free_ = Index;
        --Size_;
        ++Overwritten_;
    }
} // namespace Prism::Statistics
