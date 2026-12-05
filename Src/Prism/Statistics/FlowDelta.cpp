/** @file FlowDelta.cpp @brief 工作线程流量增量的收集与刷新实现。 */
#include <Prism/Statistics/FlowDelta.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <vector>

namespace Prism::Statistics
{
    auto FlowDelta::Add(FlowDeltaEntry Entry) noexcept
        -> bool
    {
        if (Flushed_)
        {
            return false;
        }
        auto It = Find(Entry.ScopeValue, Entry.Id);
        if (It == Entries_.begin() + Size_)
        {
            if (Size_ == Entries_.size())
            {
                return false;
            }
            Entries_[Size_++] = Entry;
            return true;
        }
        if (Entry.UpBytes > std::numeric_limits<std::uint64_t>::max() - It->UpBytes ||
            Entry.DownBytes > std::numeric_limits<std::uint64_t>::max() - It->DownBytes)
        {
            return false;
        }
        It->UpBytes += Entry.UpBytes;
        It->DownBytes += Entry.DownBytes;
        return true;
    }

    auto FlowDelta::Flush(SparseCnt& Counters) noexcept
        -> bool
    {
        if (Flushed_)
        {
            return false;
        }
        Flushed_ = true;
        std::array<CounterKey, 128> Keys;
        std::array<std::uint64_t, 128> Deltas;
        std::size_t Count = 0;
        for (std::size_t Index = 0; Index < Size_; ++Index)
        {
            const auto& Entry = Entries_[Index];
            if (Entry.UpBytes != 0U)
            {
                Keys[Count] = {Entry.ScopeValue, Entry.Id, Metric::UpBytes};
                Deltas[Count++] = Entry.UpBytes;
            }
            if (Entry.DownBytes != 0U)
            {
                Keys[Count] = {Entry.ScopeValue, Entry.Id, Metric::DownBytes};
                Deltas[Count++] = Entry.DownBytes;
            }
        }
        if (!Counters.Prepare(std::span(Keys).first(Count)))
        {
            return false;
        }
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            if (!Counters.CanAdd(Keys[Index], Deltas[Index]))
            {
                return false;
            }
        }
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            if (!Counters.Add(Keys[Index], Deltas[Index]))
            {
                return false;
            }
        }
        return true;
    }

    auto FlowDelta::Entries() const
        -> std::vector<FlowDeltaEntry>
    {
        return {Entries_.begin(), Entries_.begin() + Size_};
    }

    auto FlowDelta::Find(const Scope ScopeValue, const NumericId IdValue)
        -> std::array<FlowDeltaEntry, 64>::iterator
    {
        return std::find_if(Entries_.begin(), Entries_.begin() + Size_,
                            [ScopeValue, IdValue](const FlowDeltaEntry& Entry)
                            { return Entry.ScopeValue == ScopeValue && Entry.Id == IdValue; });
    }
} // namespace Prism::Statistics
