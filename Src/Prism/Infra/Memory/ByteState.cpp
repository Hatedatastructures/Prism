/**
 * @file ByteState.cpp
 * @brief 字节池分段增长、位图与租约指标实现。
 */
#include <Prism/Infra/Memory/Pool/ByteState.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>

namespace Prism::Memory::Detail
{
    namespace
    {
        [[nodiscard]] auto ThreadSlotSeed() noexcept
            -> std::size_t
        {
            static std::atomic<std::size_t> NextSeed{0};
            thread_local const std::size_t Seed = NextSeed.fetch_add(1U, std::memory_order_relaxed);
            return Seed;
        }
    } // namespace
    BytePoolError::BytePoolError(const Fault::Code Reason, const std::source_location Location)
        : Deviant(Fault::MakeErrorCode(Reason), "字节池冷配置无效或容量溢出", Location)
    {
    }

    auto BytePoolError::TypeName() const noexcept
        -> std::string_view
    {
        return "BYTE_POOL";
    }

    ByteState::ByteState(const BytePoolOptions Options)
        : Options_(ColdValidate(Options)), WordCount_(CountWords(Options_.BlockCount)),
          ChunkCount_(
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
            WholeClaims_[Word].store(~std::uint64_t{0}, std::memory_order_relaxed);
    }

    ByteState::~ByteState() noexcept
    {
        for (std::size_t Chunk = 0; Chunk < ChunkCount_; ++Chunk)
        {
            delete[] Chunks_[Chunk].load(std::memory_order_relaxed);
        }
    }

    auto ByteState::NextBlockState(const std::uint64_t Observed, const std::uint64_t State) noexcept
        -> std::uint64_t
    {
        return ((Observed & ~StateMask) + GenerationStep) | State;
    }

    auto ByteState::TryReserve() noexcept
        -> std::optional<std::size_t>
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

    auto ByteState::TryReserveCompact(const std::size_t Size) noexcept
        -> std::optional<CompactReservation>
    {
        const bool SupportsCompact = Options_.BlockSize >= CompactSlots &&
            Options_.BlockSize % CompactSlots == 0 && Size != 0 && Size <= Options_.BlockSize / 2;
        if (!SupportsCompact)
        {
            const auto Index = TryReserve();
            if (!Index)
                return std::nullopt;
            return CompactReservation{*Index, 0, Options_.BlockSize, 0};
        }
        const auto SlotSize = Options_.BlockSize / CompactSlots;
        const auto Slots = 1 + (Size - 1) / SlotSize;
        const auto Epoch = MutationEpoch_.load(std::memory_order_acquire);
        if (const auto Existing = TryReserveCompactCommitted(Slots))
            return Existing;
        const auto Allocated = AllocatedBlocks_.load(std::memory_order_acquire);
        const auto CurrentEpoch = MutationEpoch_.load(std::memory_order_acquire);
        if (Allocated >= Options_.BlockCount && Epoch == CurrentEpoch && (Epoch & 1U) == 0)
            return TryReserveCompactCommitted(Slots);
        return GrowAndReserveCompact(Slots);
    }

    auto ByteState::TryReserveCompactCommitted(const std::size_t Slots) noexcept
        -> std::optional<CompactReservation>
    {
        const auto Committed = CommittedBlocks_.load(std::memory_order_acquire);
        const auto CommittedWords = CountWords(Committed);
        if (CommittedWords == 0)
            return std::nullopt;
        thread_local std::size_t LocalCompactCursor = ThreadSlotSeed() * 8U;
        const auto Pattern = (std::uint64_t{1} << Slots) - 1;
        const auto SlotSize = Options_.BlockSize / CompactSlots;
        if (ActiveBlocks_.load(std::memory_order_relaxed) != 0)
        {
            auto Word = (LocalCompactCursor / WordBits) % CommittedWords;
            for (std::size_t Visited = 0; Visited < CommittedWords; ++Visited)
            {
                auto Occupied = WholeClaims_[Word].load(std::memory_order_acquire) &
                    CommittedMask(Word, Committed);
                while (Occupied != 0)
                {
                    const auto Bit = static_cast<std::size_t>(std::countr_zero(Occupied));
                    Occupied &= Occupied - 1U;
                    const auto Index = Word * WordBits + Bit;
                    auto Observed = Blocks_[Index].load(std::memory_order_acquire);
                    while ((Observed & KindMask) == Compact)
                    {
                        const auto Used = Observed & SlotMask;
                        auto Candidates = ~Used & SlotMask;
                        for (std::size_t Required = 1; Required < Slots && Candidates != 0; ++Required)
                        {
                            Candidates &= Candidates >> 1U;
                        }
                        if (Candidates == 0)
                            break;
                        const auto Offset = static_cast<std::size_t>(std::countr_zero(Candidates));
                        const auto Mask = Pattern << Offset;
                        const auto Desired = NextBlockState(Observed, Compact | Used | Mask);
                        if (Blocks_[Index].compare_exchange_strong(Observed, Desired,
                                std::memory_order_acq_rel, std::memory_order_acquire))
                        {
                            LocalCompactCursor = Index;
                            return CompactReservation{Index, Offset * SlotSize, Slots * SlotSize, Mask};
                        }
                    }
                }
                if (++Word == CommittedWords)
                    Word = 0;
            }
        }
        auto Word = (LocalCompactCursor / WordBits) % CommittedWords;
        for (std::size_t Visited = 0; Visited < CommittedWords; ++Visited)
        {
            auto Candidates = CommittedMask(Word, Committed);
            while (Candidates != 0)
            {
                const auto Claims = WholeClaims_[Word].load(std::memory_order_acquire);
                const auto Available = Candidates & ~Claims;
                if (Available == 0)
                    break;
                const auto Bit = static_cast<std::size_t>(std::countr_zero(Available));
                const auto BitMask = std::uint64_t{1} << Bit;
                Candidates &= ~BitMask;
                if ((WholeClaims_[Word].fetch_or(BitMask, std::memory_order_acq_rel) & BitMask) != 0)
                    continue;
                const auto Index = Word * WordBits + Bit;
                auto Observed = Blocks_[Index].load(std::memory_order_acquire);
                while ((Observed & KindMask) == Free)
                {
                    const auto Desired = NextBlockState(Observed, Compact | Pattern);
                    if (Blocks_[Index].compare_exchange_strong(Observed, Desired,
                            std::memory_order_acq_rel, std::memory_order_acquire))
                    {
                        RecordAdmission(Index);
                        LocalCompactCursor = Index;
                        return CompactReservation{Index, 0, Slots * SlotSize, Pattern};
                    }
                }
                WholeClaims_[Word].fetch_and(~BitMask, std::memory_order_release);
            }
            if (++Word == CommittedWords)
                Word = 0;
        }
        return std::nullopt;
    }

    auto ByteState::TryReserveCommitted() noexcept
        -> std::optional<std::size_t>
    {
        const auto Committed = CommittedBlocks_.load(std::memory_order_acquire);
        const auto CommittedWords = CountWords(Committed);
        if (CommittedWords == 0)
        {
            return std::nullopt;
        }
        thread_local std::size_t LocalWordCursor = ThreadSlotSeed() * 3U;
        auto Word = LocalWordCursor % CommittedWords;
        for (std::size_t Visited = 0; Visited < CommittedWords; ++Visited)
        {
            if (const auto Index = TryReserveWord(Word, Committed))
            {
                LocalWordCursor = Word;
                RecordAdmission(*Index);
                return Index;
            }
            if (++Word == CommittedWords)
                Word = 0;
        }
        return std::nullopt;
    }

    auto ByteState::TryReserveWord(const std::size_t Word, const std::size_t Committed) noexcept
        -> std::optional<std::size_t>
    {
        auto Candidates = CommittedMask(Word, Committed);
        while (Candidates != 0)
        {
            const auto Claims = WholeClaims_[Word].load(std::memory_order_acquire);
            const auto Available = Candidates & ~Claims;
            if (Available == 0)
                return std::nullopt;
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

    auto ByteState::RecordAdmission(const std::size_t Index) noexcept
        -> void
    {
        const auto Tick = MaintenanceTick_.load(std::memory_order_relaxed);
        auto& ChunkTick = LastUseTicks_[ChunkIndexForBlock(Index)];
        if (ChunkTick.load(std::memory_order_relaxed) != Tick)
            ChunkTick.store(Tick, std::memory_order_relaxed);
        const auto Current = ActiveBlocks_.fetch_add(1, std::memory_order_relaxed) + 1;
        AllocationCount_.fetch_add(1, std::memory_order_relaxed);
        RecordPeak(Current);
    }

    auto ByteState::GrowAndReserve() noexcept
        -> std::optional<std::size_t>
    {
        try
        {
            const std::lock_guard Lock(Growth_);
            if (const auto Index = TryReserveCommitted())
            {
                return Index;
            }
            MutationEpoch_.fetch_add(1, std::memory_order_acq_rel);

            /** @brief 扩容退出时递增变更代次并发布完成状态。 */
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

    auto ByteState::GrowAndReserveCompact(const std::size_t Slots) noexcept
        -> std::optional<CompactReservation>
    {
        try
        {
            const std::lock_guard Lock(Growth_);
            if (const auto Existing = TryReserveCompactCommitted(Slots))
                return Existing;
            MutationEpoch_.fetch_add(1, std::memory_order_acq_rel);

            /** @brief 紧凑槽扩容退出时递增变更代次并发布完成状态。 */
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
                if (const auto Existing = TryReserveCompactCommitted(Slots))
                    return Existing;
            }
            return TryReserveCompactCommitted(Slots);
        }
        catch (...)
        {
            return std::nullopt;
        }
    }

    auto ByteState::CommitNextChunk()
        -> bool
    {
        for (std::size_t Chunk = 0; Chunk < ChunkCount_; ++Chunk)
        {
            if (Chunks_[Chunk].load(std::memory_order_acquire))
                continue;
            const auto Range = RangeForChunk(Chunk);
            const auto BlocksToAdd = Range.End - Range.Begin;
            auto Storage = std::make_unique_for_overwrite<std::byte[]>(BlocksToAdd * Options_.BlockSize);
            Chunks_[Chunk].store(Storage.get(), std::memory_order_release);
            (void)Storage.release();
            ClearRange(Range);
            const auto Committed = CommittedBlocks_.load(std::memory_order_acquire);
            CommittedBlocks_.store((std::max)(Committed, Range.End), std::memory_order_release);
            const auto Allocated =
                AllocatedBlocks_.fetch_add(BlocksToAdd, std::memory_order_acq_rel) + BlocksToAdd;
            GrowthCount_.fetch_add(1, std::memory_order_relaxed);
            RecordPeakCapacity(Allocated);
            return true;
        }
        return false;
    }

    auto ByteState::Release(const std::size_t Index) noexcept
        -> void
    {
        const auto Tick = MaintenanceTick_.load(std::memory_order_relaxed);
        auto& ChunkTick = LastUseTicks_[ChunkIndexForBlock(Index)];
        if (ChunkTick.load(std::memory_order_relaxed) != Tick)
            ChunkTick.store(Tick, std::memory_order_relaxed);
        ActiveBlocks_.fetch_sub(1, std::memory_order_relaxed);
        ReleaseCount_.fetch_add(1, std::memory_order_relaxed);
        const auto Observed = Blocks_[Index].load(std::memory_order_relaxed);
        Blocks_[Index].store(NextBlockState(Observed, Free), std::memory_order_release);
        const auto Mask = std::uint64_t{1} << (Index % WordBits);
        WholeClaims_[Index / WordBits].fetch_and(~Mask, std::memory_order_release);
    }

    auto ByteState::ReleaseCompact(const std::size_t Index, const std::uint64_t Mask) noexcept
        -> void
    {
        auto Observed = Blocks_[Index].load(std::memory_order_acquire);
        for (;;)
        {
            const auto Remaining = (Observed & SlotMask) & ~Mask;
            if (Remaining == 0)
            {
                const auto Tick = MaintenanceTick_.load(std::memory_order_relaxed);
                auto& ChunkTick = LastUseTicks_[ChunkIndexForBlock(Index)];
                if (ChunkTick.load(std::memory_order_relaxed) != Tick)
                    ChunkTick.store(Tick, std::memory_order_relaxed);
            }
            auto Payload = Compact | Remaining;
            if (Remaining == 0)
            {
                Payload = Free;
            }
            const auto Desired = NextBlockState(Observed, Payload);
            if (Blocks_[Index].compare_exchange_weak(Observed, Desired, std::memory_order_acq_rel,
                    std::memory_order_acquire))
            {
                if (Remaining == 0)
                {
                    const auto BitMask = std::uint64_t{1} << (Index % WordBits);
                    WholeClaims_[Index / WordBits].fetch_and(~BitMask, std::memory_order_release);
                    ActiveBlocks_.fetch_sub(1, std::memory_order_relaxed);
                    ReleaseCount_.fetch_add(1, std::memory_order_relaxed);
                }
                return;
            }
        }
    }

    namespace
    {
        /** @brief 单轮空闲回收的释放块数、扫描步数、字节和最小年龄预算。 */
        struct ReclaimBudget final
        {
            std::size_t MaxChunks{32U};
            std::size_t MaxScanChunks{128U};
            std::size_t MaxBytes{2U * 1024U * 1024U};
            std::uint64_t MinimumAge{2U};
        };

        /**
         * @brief 按当前活跃块与空闲余量计算单轮空闲回收预算。
         * @param Allocated 当前已分配物理块数。
         * @param Active 当前活跃物理块数。
         * @param BlockSize 单块字节大小。
         * @return 带有释放量与扫描步数双上限的回收预算。
         */
        [[nodiscard]] auto ComputeReclaimBudget(const std::size_t Allocated, const std::size_t Active,
            const std::size_t BlockSize) noexcept
            -> ReclaimBudget
        {
            ReclaimBudget Budget{};
            if (Active == 0U)
            {
                Budget.MinimumAge = 1U;
                Budget.MaxChunks = 512U;
                Budget.MaxScanChunks = 512U;
                Budget.MaxBytes = 32U * 1024U * 1024U;
                return Budget;
            }
            const bool HasExcessIdle = Allocated > Active && Active <= Allocated / 4U &&
                (Allocated - Active) * BlockSize >= 8U * 1024U * 1024U;
            if (HasExcessIdle)
            {
                Budget.MaxChunks = 128U;
                Budget.MaxScanChunks = 256U;
                Budget.MaxBytes = 8U * 1024U * 1024U;
            }
            return Budget;
        }
    } // namespace

    auto ByteState::ReclaimIdle() noexcept
        -> void
    {
        std::array<std::byte*, 512U> DeferredDelete{};
        std::size_t DeferredCount = 0;
        try
        {
            std::unique_lock Lock(Growth_, std::try_to_lock);
            if (!Lock.owns_lock())
                return;
            MutationEpoch_.fetch_add(1, std::memory_order_acq_rel);

            /** @brief 回收退出时递增变更代次并发布完成状态。 */
            struct ReclaimGuard final
            {
                std::atomic<std::uint64_t>& Epoch;

                ~ReclaimGuard()
                {
                    Epoch.fetch_add(1, std::memory_order_release);
                }
            } Guard{MutationEpoch_};

            const auto Tick = MaintenanceTick_.fetch_add(1, std::memory_order_relaxed) + 1;
            const auto Budget = ComputeReclaimBudget(AllocatedBlocks_.load(std::memory_order_acquire),
                ActiveBlocks_.load(std::memory_order_acquire), Options_.BlockSize);
            const auto Committed = CommittedBlocks_.load(std::memory_order_acquire);
            std::size_t ScannedChunks = 0;
            if (Committed != 0)
            {
                ScannedChunks = ChunkIndexForBlock(Committed - 1) + 1;
            }
            if (ReclaimCursor_ == 0U || ReclaimCursor_ > ScannedChunks)
            {
                ReclaimCursor_ = ScannedChunks;
            }
            const auto ScanLimit = (std::min)(Budget.MaxScanChunks, ScannedChunks);
            std::size_t ReleasedBytes = 0;
            std::size_t ReleasedChunks = 0;
            for (std::size_t Steps = 0U; Steps < ScanLimit; ++Steps)
            {
                if (ReclaimCursor_ == 0U)
                {
                    ReclaimCursor_ = ScannedChunks;
                }
                const auto Chunk = --ReclaimCursor_;
                if (!Chunks_[Chunk].load(std::memory_order_acquire))
                    continue;
                const auto Range = RangeForChunk(Chunk);
                const auto Bytes = (Range.End - Range.Begin) * Options_.BlockSize;
                const auto IsOverBudget =
                    ReleasedBytes != 0 && Bytes > Budget.MaxBytes - (std::min)(ReleasedBytes, Budget.MaxBytes);
                if (IsOverBudget)
                {
                    // 保留当前段供下一轮维护优先检查，同时维持首个超预算大块的最终可回收进度。
                    ReclaimCursor_ = Chunk + 1U;
                    break;
                }
                if (Tick - LastUseTicks_[Chunk].load(std::memory_order_relaxed) < Budget.MinimumAge)
                    continue;
                if (!ClaimRange(Range))
                    continue;
                if (Tick - LastUseTicks_[Chunk].load(std::memory_order_relaxed) < Budget.MinimumAge)
                {
                    ClearRange(Range);
                    continue;
                }
                // 保留回收状态，将内存归还延迟至释放增长锁之后。
                if (auto* Storage = Chunks_[Chunk].exchange(nullptr, std::memory_order_acq_rel))
                {
                    DeferredDelete[DeferredCount++] = Storage;
                }
                AllocatedBlocks_.fetch_sub(Range.End - Range.Begin, std::memory_order_acq_rel);
                ReleasedBytes += Bytes;
                if (++ReleasedChunks == Budget.MaxChunks)
                    break;
            }
            auto Remaining = ScannedChunks;
            for (; Remaining > 0; --Remaining)
            {
                if (Chunks_[Remaining - 1].load(std::memory_order_acquire))
                    break;
            }
            std::size_t End = 0;
            if (Remaining != 0)
            {
                End = RangeForChunk(Remaining - 1).End;
            }
            if (ReclaimCursor_ > Remaining)
            {
                ReclaimCursor_ = Remaining;
            }
            CommittedBlocks_.store(End, std::memory_order_release);
        }
        catch (...)
        {
        }
        for (std::size_t Index = 0; Index < DeferredCount; ++Index)
        {
            delete[] DeferredDelete[Index];
        }
    }

    auto ByteState::ClaimRange(const ChunkRange Range) noexcept
        -> bool
    {
        for (auto Index = Range.Begin; Index < Range.End; ++Index)
        {
            const auto Word = Index / WordBits;
            const auto BitMask = std::uint64_t{1} << (Index % WordBits);
            if ((WholeClaims_[Word].fetch_or(BitMask, std::memory_order_acq_rel) & BitMask) != 0)
            {
                ClearRange({Range.Begin, Index});
                return false;
            }
            auto Observed = Blocks_[Index].load(std::memory_order_acquire);
            for (;;)
            {
                if ((Observed & KindMask) != Free)
                {
                    WholeClaims_[Word].fetch_and(~BitMask, std::memory_order_release);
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

    auto ByteState::ClearRange(const ChunkRange Range) noexcept
        -> void
    {
        for (auto Index = Range.Begin; Index < Range.End; ++Index)
        {
            const auto Observed = Blocks_[Index].load(std::memory_order_relaxed);
            Blocks_[Index].store(NextBlockState(Observed, Free), std::memory_order_release);
            const auto BitMask = std::uint64_t{1} << (Index % WordBits);
            WholeClaims_[Index / WordBits].fetch_and(~BitMask, std::memory_order_release);
        }
    }

    auto ByteState::RangeForChunk(const std::size_t Chunk) const noexcept
        -> ChunkRange
    {
        std::size_t Begin = 0;
        std::size_t Preferred;
        if (Chunk == 0)
        {
            Preferred = Options_.InitialBlockCount;
        }
        else
        {
            Begin = Options_.InitialBlockCount + (Chunk - 1) * Options_.GrowthBlockCount;
            Preferred = Options_.GrowthBlockCount;
        }
        return {Begin, Begin + (std::min)(Preferred, Options_.BlockCount - Begin)};
    }

    auto ByteState::UsedBlocks() const noexcept
        -> std::size_t
    {
        return ActiveBlocks_.load(std::memory_order_relaxed);
    }

    auto ByteState::Metrics() const noexcept
        -> BytePoolMetrics
    {
        const auto Used = UsedBlocks();
        const auto Peak = PeakUsedBlocks_.load(std::memory_order_relaxed);
        const auto PeakAtLeastUsed = (std::max)(Peak, Used);
        const auto BlockSizeValue = BlockSize();
        const auto Committed = AllocatedBlocks_.load(std::memory_order_acquire);
        const auto Capacity = Committed * BlockSizeValue;
        const auto UsedBytesValue = Used * BlockSizeValue;
        std::size_t AvailableBytesValue = 0;
        if (Capacity > UsedBytesValue)
        {
            AvailableBytesValue = Capacity - UsedBytesValue;
        }
        const auto PeakCommitted = PeakCommittedBlocks_.load(std::memory_order_relaxed);
        return BytePoolMetrics{Capacity, UsedBytesValue, AvailableBytesValue,
            AllocationCount_.load(std::memory_order_relaxed), ReleaseCount_.load(std::memory_order_relaxed),
            PeakAtLeastUsed * BlockSizeValue, Options_.BlockSize * Options_.BlockCount,
            PeakCommitted * BlockSizeValue, GrowthCount_.load(std::memory_order_relaxed)};
    }

    auto ByteState::RecordPeak(const std::size_t Current) noexcept
        -> void
    {
        auto Peak = PeakUsedBlocks_.load(std::memory_order_relaxed);
        if (Current > Peak)
        {
            (void)PeakUsedBlocks_.compare_exchange_strong(Peak, Current, std::memory_order_relaxed,
                std::memory_order_relaxed);
        }
    }

    auto ByteState::RecordPeakCapacity(const std::size_t Current) noexcept
        -> void
    {
        auto Peak = PeakCommittedBlocks_.load(std::memory_order_relaxed);
        if (Current > Peak)
        {
            (void)PeakCommittedBlocks_.compare_exchange_strong(Peak, Current, std::memory_order_relaxed,
                std::memory_order_relaxed);
        }
    }

    auto ByteState::CountWords(const std::size_t Blocks) noexcept
        -> std::size_t
    {
        auto Words = Blocks / WordBits;
        if (Blocks % WordBits != 0)
        {
            ++Words;
        }
        return Words;
    }

    auto ByteState::CommittedMask(const std::size_t Word, const std::size_t Committed) const noexcept
        -> std::uint64_t
    {
        const auto Start = Word * WordBits;
        if (Start >= Committed)
            return 0;
        const auto Bits = (std::min)(Committed - Start, WordBits);
        if (Bits == WordBits)
            return (std::numeric_limits<std::uint64_t>::max)();
        return (std::uint64_t{1} << Bits) - 1;
    }

    auto ByteState::GrowthChunkCount(const std::size_t BlockCount, const std::size_t InitialBlockCount,
        const std::size_t GrowthBlockCount) noexcept
        -> std::size_t
    {
        if (BlockCount <= InitialBlockCount)
        {
            return 1;
        }
        const auto Remaining = BlockCount - InitialBlockCount;
        auto Chunks = 1 + Remaining / GrowthBlockCount;
        if (Remaining % GrowthBlockCount != 0)
        {
            ++Chunks;
        }
        return Chunks;
    }

    auto ByteState::ChunkForBlock(const std::size_t Index) noexcept
        -> std::byte*
    {
        return Chunks_[ChunkIndexForBlock(Index)].load(std::memory_order_acquire);
    }

    auto ByteState::ChunkIndexForBlock(const std::size_t Index) const noexcept
        -> std::size_t
    {
        if (Index < Options_.InitialBlockCount)
        {
            return 0;
        }
        return 1 + (Index - Options_.InitialBlockCount) / Options_.GrowthBlockCount;
    }

    auto ByteState::BlockOffset(const std::size_t Index) const noexcept
        -> std::size_t
    {
        if (Index < Options_.InitialBlockCount)
        {
            return Index;
        }
        return (Index - Options_.InitialBlockCount) % Options_.GrowthBlockCount;
    }

    auto ByteState::ColdValidate(const BytePoolOptions Options)
        -> BytePoolOptions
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
