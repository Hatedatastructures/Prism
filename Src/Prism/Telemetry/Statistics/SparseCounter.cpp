/** @file SparseCounter.cpp @brief 稀疏计数表容量、探测与退休实现。 */
#include <Prism/Infra/Deviant.hpp>
#include <Prism/Infra/Fault/Code.hpp>
#include <Prism/Telemetry/Statistics/SparseCounter.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Statistics
{
    namespace Detail
    {
        /** @brief 只在冷构造抛出的统计容量错误。 */
        class CounterCapacityError final : public Prism::Exception::Deviant
        {
        public:
            /** @brief 创建统计表容量异常。 */
            CounterCapacityError()
                : Deviant(Fault::MakeErrorCode(Fault::Code::OversizedMsg), "统计表容量溢出")
            {
            }

            /**
             * @brief 查询异常所属类型。
             * @return 固定的统计类型名称。
             */
            [[nodiscard]] auto TypeName() const noexcept
                -> std::string_view override
            {
                return "Statistics";
            }
        };
    } // namespace Detail

    SparseCnt::SparseCnt() : SparseCnt(Options{})
    {
    }

    SparseCnt::SparseCnt(Options Value) : MaxEntries_(Value.MaxEntries)
    {
        if (MaxEntries_ == 0)
        {
            MaxEntries_ = 65536;
        }
        if (MaxEntries_ > std::numeric_limits<std::size_t>::max() / 2)
        {
            throw Detail::CounterCapacityError();
        }
        const auto Needed = (std::min)(MaxEntries_, std::size_t{64}) * 2;
        while (Capacity_ < Needed)
        {
            if (Capacity_ > std::numeric_limits<std::size_t>::max() / 2)
            {
                throw Detail::CounterCapacityError();
            }
            Capacity_ *= 2;
        }
        Values_ = std::make_unique<Entry[]>(Capacity_);
    }

    auto SparseCnt::Prepare(std::span<const CounterKey> Keys) noexcept
        -> bool
    {
        std::size_t Missing = 0;
        for (std::size_t Index = 0; Index < Keys.size(); ++Index)
        {
            if (Find(Keys[Index]) != Capacity_)
            {
                continue;
            }
            bool Duplicate = false;
            for (std::size_t Previous = 0; Previous < Index; ++Previous)
            {
                if (Keys[Previous] == Keys[Index])
                {
                    Duplicate = true;
                    break;
                }
            }
            if (!Duplicate)
            {
                ++Missing;
            }
            if (Missing > MaxEntries_ - Size_)
            {
                ++Dropped_;
                return false;
            }
        }
        if (Missing != 0 && !EnsureCapacity(Size_ + Missing))
        {
            ++Dropped_;
            return false;
        }
        for (const auto Key : Keys)
        {
            if (Find(Key) == Capacity_)
            {
                (void)Insert(Key);
            }
        }
        return true;
    }

    auto SparseCnt::FlushBatch(const std::span<const CounterKey> Keys,
        const std::span<const std::uint64_t> Deltas) noexcept
        -> bool
    {
        if (Keys.empty())
        {
            return true;
        }
        std::array<std::size_t, 128> Slots{};
        if (Keys.size() > Slots.size() || Keys.size() != Deltas.size())
        {
            ++Dropped_;
            return false;
        }
        std::size_t Missing = 0;
        for (std::size_t Index = 0; Index < Keys.size(); ++Index)
        {
            Slots[Index] = Find(Keys[Index]);
            if (Slots[Index] == Capacity_)
            {
                ++Missing;
            }
        }
        if (Missing != 0U)
        {
            if (Missing > MaxEntries_ - Size_)
            {
                ++Dropped_;
                return false;
            }
            const auto OldCapacity = Capacity_;
            const auto OldRetired = Retired_;
            if (!EnsureCapacity(Size_ + Missing))
            {
                ++Dropped_;
                return false;
            }
            if (Capacity_ != OldCapacity || Retired_ != OldRetired)
            {
                for (std::size_t Index = 0; Index < Keys.size(); ++Index)
                {
                    Slots[Index] = Find(Keys[Index]);
                }
            }
        }
        for (std::size_t Index = 0; Index < Keys.size(); ++Index)
        {
            if (Slots[Index] != Capacity_ &&
                Deltas[Index] > std::numeric_limits<std::uint64_t>::max() - Values_[Slots[Index]].Value)
            {
                ++Overflow_;
                return false;
            }
        }
        for (std::size_t Index = 0; Index < Keys.size(); ++Index)
        {
            auto SlotIndex = Slots[Index];
            if (SlotIndex == Capacity_)
            {
                SlotIndex = Insert(Keys[Index]);
            }
            Values_[SlotIndex].Value += Deltas[Index];
        }
        return true;
    }

    auto SparseCnt::Add(CounterKey Key, std::uint64_t Delta) noexcept
        -> bool
    {
        auto Index = Find(Key);
        if (Index == Capacity_)
        {
            if (!EnsureCapacity(Size_ + 1))
            {
                ++Dropped_;
                return false;
            }
            Index = Insert(Key);
        }
        if (Index == Capacity_)
        {
            ++Dropped_;
            return false;
        }
        auto& Value = Values_[Index].Value;
        if (Delta > std::numeric_limits<std::uint64_t>::max() - Value)
        {
            ++Overflow_;
            return false;
        }
        Value += Delta;
        return true;
    }

    auto SparseCnt::Set(CounterKey Key, std::uint64_t Value) noexcept
        -> bool
    {
        auto Index = Find(Key);
        if (Index == Capacity_)
        {
            if (!EnsureCapacity(Size_ + 1))
            {
                ++Dropped_;
                return false;
            }
            Index = Insert(Key);
        }
        if (Index == Capacity_)
        {
            ++Dropped_;
            return false;
        }
        Values_[Index].Value = Value;
        return true;
    }

    auto SparseCnt::Get(CounterKey Key) const noexcept
        -> std::uint64_t
    {
        const auto Index = Find(Key);
        if (Index == Capacity_)
        {
            return 0;
        }
        return Values_[Index].Value;
    }

    auto SparseCnt::CanAdd(CounterKey Key, std::uint64_t Delta) const noexcept
        -> bool
    {
        return Delta <= std::numeric_limits<std::uint64_t>::max() - Get(Key);
    }

    auto SparseCnt::Snapshot() const
        -> std::vector<CounterEntry>
    {
        std::vector<CounterEntry> Result;
        Result.reserve(Size_);
        for (std::size_t Index = 0; Index < Capacity_; ++Index)
        {
            if (Values_[Index].State == SlotState::Live)
            {
                Result.push_back({Values_[Index].Key, Values_[Index].Value});
            }
        }
        return Result;
    }

    auto SparseCnt::Retire(CounterScope Owner) noexcept
        -> void
    {
        constexpr std::array Metrics{Metric::UpBytes, Metric::DownBytes, Metric::Events, Metric::Errors,
            Metric::Active, Metric::Started, Metric::Completed, Metric::Canceled};
        for (const auto MetricValue : Metrics)
        {
            const auto Index = Find({Owner.ScopeValue, Owner.Id, MetricValue, Owner.ParentSession});
            if (Index == Capacity_)
            {
                continue;
            }
            auto& Value = Values_[Index];
            Value.State = SlotState::Retired;
            Value.Value = 0;
            --Size_;
            ++Retired_;
        }
    }

    auto SparseCnt::Clear() noexcept
        -> void
    {
        for (std::size_t Index = 0; Index < Capacity_; ++Index)
        {
            Values_[Index] = {};
        }
        Size_ = 0;
        Retired_ = 0;
        IdleSamples_ = 0;
        Dropped_ = 0;
        Overflow_ = 0;
    }

    auto SparseCnt::EnsureCapacity(const std::size_t Required) noexcept
        -> bool
    {
        if (Required > MaxEntries_)
        {
            return false;
        }
        auto NewCapacity = Capacity_;
        while (Required > NewCapacity / 2)
        {
            if (NewCapacity > (std::numeric_limits<std::size_t>::max)() / 2)
            {
                return false;
            }
            NewCapacity *= 2;
        }
        if (NewCapacity == Capacity_ && Required + Retired_ <= Capacity_ / 2)
        {
            return true;
        }
        return Rebuild(NewCapacity);
    }

    auto SparseCnt::Rebuild(const std::size_t Capacity) noexcept
        -> bool
    {
        std::unique_ptr<Entry[]> Next;
        try
        {
            Next = std::make_unique<Entry[]>(Capacity);
        }
        catch (...)
        {
            return false;
        }
        auto Previous = std::move(Values_);
        const auto PreviousCapacity = Capacity_;
        Values_ = std::move(Next);
        Capacity_ = Capacity;
        Size_ = 0;
        Retired_ = 0;
        for (std::size_t Index = 0; Index < PreviousCapacity; ++Index)
        {
            if (Previous[Index].State != SlotState::Live)
            {
                continue;
            }
            const auto Destination = Insert(Previous[Index].Key);
            Values_[Destination].Value = Previous[Index].Value;
        }
        return true;
    }

    auto SparseCnt::TrimIdle() noexcept
        -> void
    {
        if (Size_ > Capacity_ / 8)
        {
            IdleSamples_ = 0;
            return;
        }
        if (++IdleSamples_ < 2)
        {
            return;
        }
        IdleSamples_ = 0;
        auto NewCapacity = Capacity_;
        while (NewCapacity > 128 && Size_ <= NewCapacity / 8)
        {
            NewCapacity /= 2;
        }
        if (NewCapacity != Capacity_ || Retired_ > Capacity_ / 2)
        {
            (void)Rebuild(NewCapacity);
        }
    }

    auto SparseCnt::Hash(CounterKey Key) const noexcept
        -> std::size_t
    {
        auto Value = Key.Id ^ (Key.ParentSession.Value() * 0x9e3779b97f4a7c15ULL);
        Value ^= Key.Generation.Value() * 0x94d049bb133111ebULL;
        Value ^= static_cast<std::uint64_t>(Key.ScopeValue) << 48;
        Value ^= static_cast<std::uint64_t>(Key.MetricValue) * 0xbf58476d1ce4e5b9ULL;
        Value ^= Value >> 30;
        Value *= 0xbf58476d1ce4e5b9ULL;
        Value ^= Value >> 27;
        Value *= 0x94d049bb133111ebULL;
        Value ^= Value >> 31;
        return static_cast<std::size_t>(Value) & (Capacity_ - 1);
    }

    auto SparseCnt::Find(CounterKey Key) const noexcept
        -> std::size_t
    {
        auto Index = Hash(Key);
        for (std::size_t Count = 0; Count < Capacity_; ++Count)
        {
            const auto& Value = Values_[Index];
            if (Value.State == SlotState::Empty)
            {
                return Capacity_;
            }
            if (Value.State == SlotState::Live && Value.Key == Key)
            {
                return Index;
            }
            Index = (Index + 1) & (Capacity_ - 1);
        }
        return Capacity_;
    }

    auto SparseCnt::Insert(CounterKey Key) noexcept
        -> std::size_t
    {
        if (Size_ == MaxEntries_)
        {
            return Capacity_;
        }
        auto Index = Hash(Key);
        for (std::size_t Count = 0; Count < Capacity_; ++Count)
        {
            auto& Value = Values_[Index];
            if (Value.State != SlotState::Live)
            {
                if (Value.State == SlotState::Retired)
                {
                    --Retired_;
                }
                Value = {Key, 0, SlotState::Live};
                ++Size_;
                return Index;
            }
            Index = (Index + 1) & (Capacity_ - 1);
        }
        return Capacity_;
    }
} // namespace Prism::Statistics
