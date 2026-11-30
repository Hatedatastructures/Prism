/**
 * @file BytePoolState.cpp
 * @brief 字节池分段增长、位图与租约指标实现。
 */
#include <Prism/Foundation/Memory/BytePool/State.hpp>

#include <algorithm>
#include <bit>

namespace Prism::Memory::Detail
{
    BytePoolError::BytePoolError(const Fault::Code Reason, const std::source_location Location)
        : Deviant(Fault::make_error_code(Reason), "字节池冷配置无效或容量溢出", Location)
    {
    }

    auto BytePoolError::TypeName() const noexcept -> std::string_view
    {
        return "BYTE_POOL";
    }

    BytePoolState::BytePoolState(const BytePoolOptions Options)
        : Options_(ColdValidate(Options)), WordCount_(CountWords(Options_.BlockCount)), ChunkCount_(
              GrowthChunkCount(Options_.BlockCount, Options_.InitialBlockCount, Options_.GrowthBlockCount)),
          Chunks_(std::make_unique<std::atomic<std::byte*>[]>(ChunkCount_)),
          Blocks_(std::make_unique<std::atomic<std::uint64_t>[]>(Options_.BlockCount)),
          WholeClaims_(std::make_unique<std::atomic<std::uint64_t>[]>(WordCount_)),
          LastUseTicks_(std::make_unique<std::atomic<std::uint64_t>[]>(ChunkCount_))
    {
        for (std::size_t Chunk = 0; Chunk < ChunkCount_; ++Chunk)
        {
            Chunks_[Chunk].store(nullptr, std::memory_order_relaxed);
            LastUseTicks_[Chunk].store(0, std::memory_order_relaxed);
        }
        for (std::size_t Index = 0; Index < Options_.BlockCount; ++Index)
            Blocks_[Index].store(Unavailable, std::memory_order_relaxed);
        for (std::size_t Word = 0; Word < WordCount_; ++Word)
            WholeClaims_[Word].store(0, std::memory_order_relaxed);
    }

    BytePoolState::~BytePoolState() noexcept
    {
        for (std::size_t Chunk = 0; Chunk < ChunkCount_; ++Chunk)
        {
            delete[] Chunks_[Chunk].load(std::memory_order_relaxed);
        }
    }

    auto BytePoolState::NextBlockState(const std::uint64_t Observed, const std::uint64_t State) noexcept
        -> std::uint64_t
    {
        return ((Observed & ~StateMask) + GenerationStep) | State;
    }

    auto BytePoolState::TryReserve() noexcept -> std::optional<std::size_t>
    {
        const auto Epoch = MutationEpoch_.load(std::memory_order_acquire);
        if (const auto Index = TryReserveCommitted())
        {
            return Index;
        }
        const auto Allocated = AllocatedBlocks_.load(std::memory_order_acquire);
        const auto CurrentEpoch = MutationEpoch_.load(std::memory_order_acquire);
        const auto IsStableExhaustion =
            Allocated >= Options_.BlockCount && Epoch == CurrentEpoch && (Epoch & 1U) == 0;
        if (IsStableExhaustion)
        {
            return std::nullopt;
        }
        return GrowAndReserve();
    }

    auto BytePoolState::TryReserveCompact(const std::size_t Size) noexcept
        -> std::optional<CompactReservation>
    {
        const bool SupportsCompact = Options_.BlockSize >= CompactSlots &&
            Options_.BlockSize % CompactSlots == 0 && Size != 0 && Size <= Options_.BlockSize / 2;
        if (!SupportsCompact)
        {
            const auto Index = TryReserve();
            if (!Index) return std::nullopt;
            return CompactReservation{*Index, 0, Options_.BlockSize, 0};
        }
        const auto SlotSize = Options_.BlockSize / CompactSlots;
        const auto Slots = 1 + (Size - 1) / SlotSize;
        const auto Epoch = MutationEpoch_.load(std::memory_order_acquire);
        if (const auto Existing = TryReserveCompactCommitted(Slots)) return Existing;
        const auto Allocated = AllocatedBlocks_.load(std::memory_order_acquire);
        const auto CurrentEpoch = MutationEpoch_.load(std::memory_order_acquire);
        if (Allocated >= Options_.BlockCount && Epoch == CurrentEpoch && (Epoch & 1U) == 0)
            return TryReserveCompactCommitted(Slots);
        return GrowAndReserveCompact(Slots);
    }

    auto BytePoolState::TryReserveCompactCommitted(const std::size_t Slots) noexcept
        -> std::optional<CompactReservation>
    {
        const auto Committed = CommittedBlocks_.load(std::memory_order_acquire);
        if (Committed == 0) return std::nullopt;
        const auto Start = CompactHint_.load(std::memory_order_relaxed) % Committed;
        const auto Pattern = (std::uint64_t{1} << Slots) - 1;
        const auto SlotSize = Options_.BlockSize / CompactSlots;
        for (std::size_t Pass = 0; Pass < 2; ++Pass)
        {
            auto Index = Start;
            for (std::size_t Visited = 0; Visited < Committed; ++Visited)
            {
                auto Observed = Blocks_[Index].load(std::memory_order_acquire);
                while ((Observed & KindMask) == (Pass == 0 ? Compact : Free))
                {
                    const auto Used = Observed & SlotMask;
                    auto Candidates = ~Used & SlotMask;
                    for (std::size_t Required = 1; Required < Slots && Candidates != 0; ++Required)
                    {
                        Candidates &= Candidates >> 1U;
                    }
                    if (Candidates == 0) break;
                    const auto Offset = static_cast<std::size_t>(std::countr_zero(Candidates));
                    const auto Mask = Pattern << Offset;
                    const auto Desired = NextBlockState(Observed, Compact | Used | Mask);
                    if (Blocks_[Index].compare_exchange_strong(Observed, Desired,
                            std::memory_order_acq_rel, std::memory_order_acquire))
                    {
                        if (Pass != 0) RecordAdmission(Index);
                        CompactHint_.store(Index, std::memory_order_relaxed);
                        return CompactReservation{Index, Offset * SlotSize, Slots * SlotSize, Mask};
                    }
                }
                if (++Index == Committed) Index = 0;
            }
        }
        return std::nullopt;
    }

    auto BytePoolState::TryReserveCommitted() noexcept -> std::optional<std::size_t>
    {
        const auto Committed = CommittedBlocks_.load(std::memory_order_acquire);
        const auto CommittedWords = CountWords(Committed);
        if (CommittedWords == 0)
        {
            return std::nullopt;
        }
        auto Word = static_cast<std::size_t>(Hint_.fetch_add(1, std::memory_order_relaxed) % CommittedWords);
        for (std::size_t Visited = 0; Visited < CommittedWords; ++Visited)
        {
            if (const auto Index = TryReserveWord(Word, Committed))
            {
                RecordAdmission(*Index);
                return Index;
            }
            Word = (Word + 1) % CommittedWords;
        }
        return std::nullopt;
    }

    auto BytePoolState::TryReserveWord(const std::size_t Word, const std::size_t Committed) noexcept
        -> std::optional<std::size_t>
    {
        auto Candidates = CommittedMask(Word, Committed);
        while (Candidates != 0)
        {
            const auto Claims = WholeClaims_[Word].load(std::memory_order_acquire);
            const auto Available = Candidates & ~Claims;
            if (Available == 0) return std::nullopt;
            const auto Bit = static_cast<std::size_t>(std::countr_zero(Available));
            const auto Mask = std::uint64_t{1} << Bit;
            Candidates &= ~Mask;
            if ((WholeClaims_[Word].fetch_or(Mask, std::memory_order_acq_rel) & Mask) != 0)
                continue;
            const auto Index = Word * WordBits + Bit;
            auto Observed = Blocks_[Index].load(std::memory_order_acquire);
            while ((Observed & KindMask) == Free)
            {
                if (Blocks_[Index].compare_exchange_strong(Observed, NextBlockState(Observed, Whole),
                        std::memory_order_acq_rel, std::memory_order_acquire))
                    return Index;
            }
            WholeClaims_[Word].fetch_and(~Mask, std::memory_order_release);
        }
        return std::nullopt;
    }

    auto BytePoolState::RecordAdmission(const std::size_t Index) noexcept -> void
    {
        LastUseTicks_[ChunkIndexForBlock(Index)].store(
            MaintenanceTick_.load(std::memory_order_relaxed), std::memory_order_relaxed);
        const auto Current = ActiveBlocks_.fetch_add(1, std::memory_order_relaxed) + 1;
        AllocationCount_.fetch_add(1, std::memory_order_relaxed);
        RecordPeak(Current);
    }

    auto BytePoolState::GrowAndReserve() noexcept -> std::optional<std::size_t>
    {
        try
        {
            const std::lock_guard Lock(Growth_);
            if (const auto Index = TryReserveCommitted())
            {
                return Index;
            }
            MutationEpoch_.fetch_add(1, std::memory_order_acq_rel);
            struct MutationGuard final
            {
                std::atomic<std::uint64_t>& Epoch;
                ~MutationGuard()
                {
                    Epoch.fetch_add(1, std::memory_order_release);
                }
            } Guard{MutationEpoch_};
            while (CommitNextChunk())
            {
                if (const auto Index = TryReserveCommitted())
                {
                    return Index;
                }
            }
            return std::nullopt;
        }
        catch (...)
        {
            return std::nullopt;
        }
    }

    auto BytePoolState::GrowAndReserveCompact(const std::size_t Slots) noexcept
        -> std::optional<CompactReservation>
    {
        try
        {
            const std::lock_guard Lock(Growth_);
            if (const auto Existing = TryReserveCompactCommitted(Slots)) return Existing;
            MutationEpoch_.fetch_add(1, std::memory_order_acq_rel);
            struct MutationGuard final
            {
                std::atomic<std::uint64_t>& Epoch;
                ~MutationGuard() { Epoch.fetch_add(1, std::memory_order_release); }
            } Guard{MutationEpoch_};
            while (CommitNextChunk())
            {
                if (const auto Existing = TryReserveCompactCommitted(Slots)) return Existing;
            }
            return TryReserveCompactCommitted(Slots);
        }
        catch (...)
        {
            return std::nullopt;
        }
    }

    auto BytePoolState::CommitNextChunk() -> bool
    {
        for (std::size_t Chunk = 0; Chunk < ChunkCount_; ++Chunk)
        {
            if (Chunks_[Chunk].load(std::memory_order_acquire)) continue;
            const auto Range = RangeForChunk(Chunk);
            const auto BlocksToAdd = Range.End - Range.Begin;
            auto Storage = std::make_unique_for_overwrite<std::byte[]>(BlocksToAdd * Options_.BlockSize);
            Chunks_[Chunk].store(Storage.get(), std::memory_order_release);
            (void)Storage.release();
            ClearRange(Range);
            const auto Committed = CommittedBlocks_.load(std::memory_order_acquire);
            CommittedBlocks_.store((std::max)(Committed, Range.End), std::memory_order_release);
            const auto Allocated = AllocatedBlocks_.fetch_add(BlocksToAdd, std::memory_order_acq_rel) +
                BlocksToAdd;
            GrowthCount_.fetch_add(1, std::memory_order_relaxed);
            RecordPeakCapacity(Allocated);
            return true;
        }
        return false;
    }

    auto BytePoolState::Release(const std::size_t Index) noexcept -> void
    {
        LastUseTicks_[ChunkIndexForBlock(Index)].store(MaintenanceTick_.load(std::memory_order_relaxed),
            std::memory_order_relaxed);
        ActiveBlocks_.fetch_sub(1, std::memory_order_relaxed);
        ReleaseCount_.fetch_add(1, std::memory_order_relaxed);
        const auto Observed = Blocks_[Index].load(std::memory_order_relaxed);
        Blocks_[Index].store(NextBlockState(Observed, Free), std::memory_order_release);
        const auto Mask = std::uint64_t{1} << (Index % WordBits);
        WholeClaims_[Index / WordBits].fetch_and(~Mask, std::memory_order_release);
    }

    auto BytePoolState::ReleaseCompact(const std::size_t Index, const std::uint64_t Mask) noexcept -> void
    {
        auto Observed = Blocks_[Index].load(std::memory_order_acquire);
        for (;;)
        {
            const auto Remaining = (Observed & SlotMask) & ~Mask;
            if (Remaining == 0)
                LastUseTicks_[ChunkIndexForBlock(Index)].store(
                    MaintenanceTick_.load(std::memory_order_relaxed), std::memory_order_relaxed);
            const auto Desired = NextBlockState(Observed, Remaining == 0 ? Free : Compact | Remaining);
            if (Blocks_[Index].compare_exchange_weak(Observed, Desired,
                    std::memory_order_acq_rel, std::memory_order_acquire))
            {
                if (Remaining == 0)
                {
                    ActiveBlocks_.fetch_sub(1, std::memory_order_relaxed);
                    ReleaseCount_.fetch_add(1, std::memory_order_relaxed);
                }
                return;
            }
        }
    }

    auto BytePoolState::ReclaimIdle() noexcept -> void
    {
        try
        {
            std::unique_lock Lock(Growth_, std::try_to_lock);
            if (!Lock.owns_lock())
                return;
            MutationEpoch_.fetch_add(1, std::memory_order_acq_rel);
            struct ReclaimGuard final
            {
                std::atomic<std::uint64_t>& Epoch;
                ~ReclaimGuard()
                {
                    Epoch.fetch_add(1, std::memory_order_release);
                }
            } Guard{MutationEpoch_};
            const auto Tick = MaintenanceTick_.fetch_add(1, std::memory_order_relaxed) + 1;
            const auto Allocated = AllocatedBlocks_.load(std::memory_order_acquire);
            const auto Active = ActiveBlocks_.load(std::memory_order_acquire);
            const bool HasExcessIdle = Allocated > Active && Active <= Allocated / 4 &&
                (Allocated - Active) * Options_.BlockSize >= 8U * 1024U * 1024U;
            const std::size_t MaxChunks = HasExcessIdle ? 128U : 32U;
            const std::size_t MaxBytes = (HasExcessIdle ? 8U : 2U) * 1024U * 1024U;
            const auto Committed = CommittedBlocks_.load(std::memory_order_acquire);
            const auto ScannedChunks = Committed == 0 ? 0 : ChunkIndexForBlock(Committed - 1) + 1;
            std::size_t ReleasedBytes = 0;
            std::size_t ReleasedChunks = 0;
            for (auto Remaining = ScannedChunks; Remaining > 0; --Remaining)
            {
                const auto Chunk = Remaining - 1;
                if (!Chunks_[Chunk].load(std::memory_order_acquire))
                    continue;
                const auto Range = RangeForChunk(Chunk);
                const auto Bytes = (Range.End - Range.Begin) * Options_.BlockSize;
                const auto IsOverBudget =
                    ReleasedBytes != 0 && Bytes > MaxBytes - (std::min)(ReleasedBytes, MaxBytes);
                if (IsOverBudget)
                    break;
                if (Tick - LastUseTicks_[Chunk].load(std::memory_order_relaxed) < 2)
                    continue;
                if (!ClaimRange(Range))
                    continue;
                if (Tick - LastUseTicks_[Chunk].load(std::memory_order_relaxed) < 2)
                {
                    ClearRange(Range);
                    continue;
                }
                // 保留回收状态，阻止持有旧容量快照的线程预约已释放的块。
                delete[] Chunks_[Chunk].exchange(nullptr, std::memory_order_acq_rel);
                AllocatedBlocks_.fetch_sub(Range.End - Range.Begin, std::memory_order_acq_rel);
                ReleasedBytes += Bytes;
                if (++ReleasedChunks == MaxChunks)
                    break;
            }
            auto Remaining = ScannedChunks;
            for (; Remaining > 0; --Remaining)
            {
                if (Chunks_[Remaining - 1].load(std::memory_order_acquire))
                    break;
            }
            const auto End = Remaining == 0 ? 0 : RangeForChunk(Remaining - 1).End;
            CommittedBlocks_.store(End, std::memory_order_release);
        }
        catch (...)
        {
        }
    }

    auto BytePoolState::ClaimRange(const ChunkRange Range) noexcept -> bool
    {
        for (auto Index = Range.Begin; Index < Range.End; ++Index)
        {
            auto Observed = Blocks_[Index].load(std::memory_order_acquire);
            for (;;)
            {
                if ((Observed & KindMask) != Free)
                {
                    ClearRange({Range.Begin, Index});
                    return false;
                }
                if (Blocks_[Index].compare_exchange_weak(Observed, NextBlockState(Observed, Reclaiming),
                        std::memory_order_acq_rel, std::memory_order_acquire))
                    break;
            }
        }
        return true;
    }

    auto BytePoolState::ClearRange(const ChunkRange Range) noexcept -> void
    {
        for (auto Index = Range.Begin; Index < Range.End; ++Index)
        {
            const auto Observed = Blocks_[Index].load(std::memory_order_relaxed);
            Blocks_[Index].store(NextBlockState(Observed, Free), std::memory_order_release);
        }
    }

    auto BytePoolState::RangeForChunk(const std::size_t Chunk) const noexcept -> ChunkRange
    {
        const auto Begin =
            Chunk == 0 ? 0 : Options_.InitialBlockCount + (Chunk - 1) * Options_.GrowthBlockCount;
        const auto Preferred = Chunk == 0 ? Options_.InitialBlockCount : Options_.GrowthBlockCount;
        return {Begin, Begin + (std::min)(Preferred, Options_.BlockCount - Begin)};
    }

    auto BytePoolState::UsedBlocks() const noexcept -> std::size_t
    {
        return ActiveBlocks_.load(std::memory_order_relaxed);
    }

    auto BytePoolState::Metrics() const noexcept -> BytePoolMetrics
    {
        const auto Used = UsedBlocks();
        const auto Peak = PeakUsedBlocks_.load(std::memory_order_relaxed);
        const auto PeakAtLeastUsed = Peak > Used ? Peak : Used;
        const auto BlockSizeValue = BlockSize();
        const auto Committed = AllocatedBlocks_.load(std::memory_order_acquire);
        const auto Capacity = Committed * BlockSizeValue;
        const auto UsedBytesValue = Used * BlockSizeValue;
        const auto AvailableBytesValue = Capacity > UsedBytesValue ? Capacity - UsedBytesValue : 0;
        const auto PeakCommitted = PeakCommittedBlocks_.load(std::memory_order_relaxed);
        return BytePoolMetrics{Capacity, UsedBytesValue, AvailableBytesValue,
            AllocationCount_.load(std::memory_order_relaxed), ReleaseCount_.load(std::memory_order_relaxed),
            PeakAtLeastUsed * BlockSizeValue, Options_.BlockSize * Options_.BlockCount,
            PeakCommitted * BlockSizeValue, GrowthCount_.load(std::memory_order_relaxed)};
    }

    auto BytePoolState::RecordPeak(const std::size_t Current) noexcept -> void
    {
        auto Peak = PeakUsedBlocks_.load(std::memory_order_relaxed);
        if (Current > Peak)
        {
            (void)PeakUsedBlocks_.compare_exchange_strong(Peak, Current, std::memory_order_relaxed,
                std::memory_order_relaxed);
        }
    }

    auto BytePoolState::RecordPeakCapacity(const std::size_t Current) noexcept -> void
    {
        auto Peak = PeakCommittedBlocks_.load(std::memory_order_relaxed);
        if (Current > Peak)
        {
            (void)PeakCommittedBlocks_.compare_exchange_strong(Peak, Current, std::memory_order_relaxed,
                std::memory_order_relaxed);
        }
    }

    auto BytePoolState::CountWords(const std::size_t Blocks) noexcept -> std::size_t
    {
        return Blocks / WordBits + (Blocks % WordBits != 0 ? 1 : 0);
    }

    auto BytePoolState::CommittedMask(const std::size_t Word, const std::size_t Committed) const noexcept
        -> std::uint64_t
    {
        const auto Start = Word * WordBits;
        if (Start >= Committed) return 0;
        const auto Bits = (std::min)(Committed - Start, WordBits);
        if (Bits == WordBits) return (std::numeric_limits<std::uint64_t>::max)();
        return (std::uint64_t{1} << Bits) - 1;
    }

    auto BytePoolState::GrowthChunkCount(const std::size_t BlockCount, const std::size_t InitialBlockCount,
        const std::size_t GrowthBlockCount) noexcept -> std::size_t
    {
        if (BlockCount <= InitialBlockCount)
        {
            return 1;
        }
        const auto Remaining = BlockCount - InitialBlockCount;
        return 1 + Remaining / GrowthBlockCount + (Remaining % GrowthBlockCount != 0 ? 1 : 0);
    }

    auto BytePoolState::ChunkForBlock(const std::size_t Index) noexcept -> std::byte*
    {
        return Chunks_[ChunkIndexForBlock(Index)].load(std::memory_order_acquire);
    }

    auto BytePoolState::ChunkIndexForBlock(const std::size_t Index) const noexcept -> std::size_t
    {
        if (Index < Options_.InitialBlockCount)
        {
            return 0;
        }
        return 1 + (Index - Options_.InitialBlockCount) / Options_.GrowthBlockCount;
    }

    auto BytePoolState::BlockOffset(const std::size_t Index) const noexcept -> std::size_t
    {
        if (Index < Options_.InitialBlockCount)
        {
            return Index;
        }
        return (Index - Options_.InitialBlockCount) % Options_.GrowthBlockCount;
    }

    auto BytePoolState::ColdValidate(const BytePoolOptions Options) -> BytePoolOptions
    {
        if (Options.BlockSize == 0 || Options.BlockCount == 0 || Options.InitialBlockCount == 0 ||
            Options.GrowthBlockCount == 0)
        {
            throw BytePoolError(Fault::Code::InvalidArgument);
        }
        auto Normalized = Options;
        Normalized.InitialBlockCount = (std::min)(Options.InitialBlockCount, Options.BlockCount);
        Normalized.GrowthBlockCount = (std::min)(Options.GrowthBlockCount, Options.BlockCount);
        constexpr auto Limit = std::numeric_limits<std::size_t>::max();
        const auto ChunkCount = GrowthChunkCount(Normalized.BlockCount, Normalized.InitialBlockCount,
            Normalized.GrowthBlockCount);
        const auto WordCount = CountWords(Normalized.BlockCount);
        if (Normalized.BlockCount > Limit / Normalized.BlockSize ||
            Normalized.BlockCount > Limit / sizeof(std::atomic<std::uint64_t>) ||
            WordCount > Limit / sizeof(std::atomic<std::uint64_t>) ||
            ChunkCount > Limit / sizeof(std::atomic<std::byte*>) ||
            ChunkCount > Limit / sizeof(std::atomic<std::uint64_t>))
        {
            throw BytePoolError(Fault::Code::OversizedMsg);
        }
        const auto StorageBytes = Normalized.BlockCount * Normalized.BlockSize;
        const auto StateBytes = Normalized.BlockCount * sizeof(std::atomic<std::uint64_t>);
        const auto MarkerBytes = WordCount * sizeof(std::atomic<std::uint64_t>);
        const auto ChunkBytes = ChunkCount * sizeof(std::atomic<std::byte*>);
        const auto LastUseBytes = ChunkCount * sizeof(std::atomic<std::uint64_t>);
        if (StateBytes > Limit - ChunkBytes || MarkerBytes > Limit - StateBytes - ChunkBytes ||
            LastUseBytes > Limit - StateBytes - ChunkBytes - MarkerBytes ||
            StorageBytes > Limit - StateBytes - ChunkBytes - MarkerBytes - LastUseBytes)
        {
            throw BytePoolError(Fault::Code::OversizedMsg);
        }
        return Normalized;
    }
} // namespace Prism::Memory::Detail
