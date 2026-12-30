/**
 * @file FastAllocator.cpp
 * @brief Windows 生产可执行程序专用的每线程无锁 32 KiB VirtualAlloc Slab 分配器。
 * @details 为小对象提供无锁 Slab 分配，大对象回退系统堆。
 */
#if defined(_WIN32) && !defined(__SANITIZE_ADDRESS__)

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <Prism/Infra/Memory/ThreadCache.hpp>

#include <array>
#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cwchar>
#include <malloc.h>
#include <new>

extern "C"
{
#if defined(PRISM_MINGW_DEFINE_WCTOB_IMPORT)
    decltype(&std::wctob) __imp_wctob = &std::wctob;
#endif
#if defined(PRISM_MINGW_DEFINE_BTOWC_IMPORT)
    decltype(&std::btowc) __imp_btowc = &std::btowc;
#endif
}

namespace
{
    inline constexpr std::size_t SlabShift = 15U;
    inline constexpr std::size_t SlabSize = std::size_t{1U} << SlabShift; // 32 KiB
    inline constexpr std::uintptr_t SlabMask = ~(static_cast<std::uintptr_t>(SlabSize) - 1U);
    inline constexpr std::size_t MaxSlabs = (std::size_t{2U} << 30U) / SlabSize;
    inline constexpr std::size_t ArenaBytes = MaxSlabs * SlabSize;
    inline constexpr std::size_t BitmapWords = MaxSlabs / 64U;
    inline constexpr std::size_t NumClasses = 16U;
    inline constexpr std::size_t MaxSmallSize = 4096U;
    inline constexpr std::size_t MaxThreadHeaps = 256U;
    inline constexpr std::size_t MaxIdleSlabsPerClass = 8U;

    inline constexpr std::array<std::uint16_t, NumClasses> ClassSizes{
        16U, 32U, 48U, 64U, 96U, 128U, 192U, 256U, 384U, 512U, 768U, 1024U, 1536U, 2048U, 3072U, 4096U};

    /** @brief 将小对象字节数映射到 16 档 16 字节对齐尺寸档位。 */
    [[nodiscard]] constexpr auto SizeToClass(const std::size_t Size) noexcept -> std::uint8_t
    {
        if (Size <= 64U)
        {
            if (Size <= 16U)
                return 0U;
            if (Size <= 32U)
                return 1U;
            if (Size <= 48U)
                return 2U;
            return 3U;
        }
        if (Size <= 256U)
        {
            if (Size <= 96U)
                return 4U;
            if (Size <= 128U)
                return 5U;
            if (Size <= 192U)
                return 6U;
            return 7U;
        }
        if (Size <= 1024U)
        {
            if (Size <= 384U)
                return 8U;
            if (Size <= 512U)
                return 9U;
            if (Size <= 768U)
                return 10U;
            return 11U;
        }
        if (Size <= 2048U)
        {
            if (Size <= 1536U)
                return 12U;
            return 13U;
        }
        if (Size <= 3072U)
            return 14U;
        return 15U;
    }

    struct ThreadHeap;

    /** @brief 位于每个 32 KiB 对齐 Slab 首页的 64 字节元数据头。 */
    struct alignas(64) SlabHeader final
    {
        ThreadHeap* Owner{nullptr};
        void* LocalFree{nullptr};
        std::atomic<void*> RemoteFree{nullptr};
        SlabHeader* Next{nullptr};
        SlabHeader* Prev{nullptr};
        std::uint32_t SlotIndex{0U};
        std::uint16_t TotalBlocks{0U};
        std::uint16_t UsedBlocks{0U};
        std::uint8_t SizeClass{0U};
        std::uint8_t InIdleCount{0U};
        std::uint8_t InFullList{0U};
    };
    static_assert(sizeof(SlabHeader) == 64U);
    static_assert(SlabSize >= sizeof(SlabHeader) + MaxSmallSize);
    static_assert(std::has_single_bit(BitmapWords));

    /** @brief 每线程独占的小对象分配器状态，驻留静态存储区避免 TLS 析构期悬垂。 */
    struct alignas(64) ThreadHeap final
    {
        std::atomic<bool> InUse{false};
        std::array<SlabHeader*, NumClasses> Head{};
        std::array<SlabHeader*, NumClasses> FullHead{};
        std::array<SlabHeader*, NumClasses> FullScanCursor{};
        std::array<std::uint16_t, NumClasses> IdleCount{};
    };

    /** @brief 进程级 2 GiB 虚拟地址保留区与无锁 32 KiB 页槽位图。 */
    struct VirtualArena final
    {
        std::atomic<std::uint32_t> InitState{0U}; // 0=未初始化 1=初始化中 2=就绪 3=失败
        std::uintptr_t Base{0U};
        alignas(64) std::atomic<std::size_t> Cursor{0U};
        std::atomic<std::size_t> CommittedSlabs{0U};
        alignas(64) std::array<std::atomic<std::uint64_t>, BitmapWords> FreeBits{};

        [[nodiscard]] auto EnsureReady() noexcept -> bool
        {
            const auto State = InitState.load(std::memory_order_acquire);
            if (State == 2U) [[likely]]
                return true;
            if (State == 3U)
                return false;
            std::uint32_t Expected = 0U;
            if (InitState.compare_exchange_strong(Expected, 1U, std::memory_order_acq_rel))
            {
                // 预留 2 GiB 连续虚拟地址空间（0 物理内存、0 OS 句柄）
                void* Raw = ::VirtualAlloc(nullptr, ArenaBytes, MEM_RESERVE, PAGE_NOACCESS);
                if (!Raw)
                {
                    InitState.store(3U, std::memory_order_release);
                    return false;
                }
                // VirtualAlloc 以 64 KiB 粒度对齐；断言并验证对齐满足位掩码反查要求
                const auto Addr = reinterpret_cast<std::uintptr_t>(Raw);
                if ((Addr & (SlabSize - 1U)) != 0U)
                {
                    (void)::VirtualFree(Raw, 0U, MEM_RELEASE);
                    InitState.store(3U, std::memory_order_release);
                    return false;
                }
                for (auto& Word : FreeBits)
                    Word.store(~std::uint64_t{0U}, std::memory_order_relaxed);
                Base = Addr;
                InitState.store(2U, std::memory_order_release);
                return true;
            }
            while (InitState.load(std::memory_order_acquire) == 1U)
                ::SwitchToThread();
            return InitState.load(std::memory_order_acquire) == 2U;
        }

        [[nodiscard]] auto Contains(const void* Ptr) const noexcept -> bool
        {
            if (InitState.load(std::memory_order_acquire) != 2U)
                return false;
            const auto Addr = reinterpret_cast<std::uintptr_t>(Ptr);
            return (Addr - Base) < ArenaBytes;
        }

        [[nodiscard]] auto CommitSlab(std::uint32_t& OutSlot) noexcept -> SlabHeader*
        {
            if (!EnsureReady() || CommittedSlabs.load(std::memory_order_relaxed) >= MaxSlabs)
                return nullptr;
            const auto StartWord = Cursor.fetch_add(1U, std::memory_order_relaxed) & (BitmapWords - 1U);
            for (std::size_t Pass = 0U; Pass < BitmapWords; ++Pass)
            {
                const auto WordIdx = (StartWord + Pass) & (BitmapWords - 1U);
                auto& Word = FreeBits[WordIdx];
                auto Mask = Word.load(std::memory_order_relaxed);
                while (Mask != 0U)
                {
                    const auto Bit = static_cast<std::size_t>(std::countr_zero(Mask));
                    const auto Clear = std::uint64_t{1U} << Bit;
                    if (Word.compare_exchange_weak(Mask, Mask & ~Clear, std::memory_order_acquire,
                            std::memory_order_relaxed))
                    {
                        const auto Slot = static_cast<std::uint32_t>(WordIdx * 64U + Bit);
                        void* Addr = reinterpret_cast<void*>(Base + static_cast<std::uintptr_t>(Slot) * SlabSize);
                        void* Committed = ::VirtualAlloc(Addr, SlabSize, MEM_COMMIT, PAGE_READWRITE);
                        if (!Committed)
                        {
                            Word.fetch_or(Clear, std::memory_order_release);
                            return nullptr;
                        }
                        CommittedSlabs.fetch_add(1U, std::memory_order_relaxed);
                        OutSlot = Slot;
                        return static_cast<SlabHeader*>(Committed);
                    }
                }
            }
            return nullptr;
        }

        auto DecommitSlab(SlabHeader* Slab) noexcept -> void
        {
            const auto Slot = Slab->SlotIndex;
            const auto WordIdx = Slot / 64U;
            const auto Bit = std::uint64_t{1U} << (Slot & 63U);
            (void)::VirtualFree(Slab, SlabSize, MEM_DECOMMIT);
            FreeBits[WordIdx].fetch_or(Bit, std::memory_order_release);
            CommittedSlabs.fetch_sub(1U, std::memory_order_relaxed);
        }
    };

    constinit VirtualArena GlobalArena{};
    constinit std::array<ThreadHeap, MaxThreadHeaps> HeapPool{};

    /** @brief 在分配线程收取跨线程归还的块并释放空页，未归还的块继续由原页持有。 */
    auto TrimCurrentHeap() noexcept
        -> void;

    /** @brief 独占接管无人持有的堆槽，排空其退出后的远端释放链并释放已空页。 */
    auto TrimOrphanedHeaps() noexcept
        -> void;

    /** @brief 线程本地句柄，线程退出时先清本地指针再归还槽位，保证零竞态零泄漏。 */
    struct TlsHeapHolder final
    {
        ThreadHeap* Heap{nullptr};
        bool Dead{false};

        ~TlsHeapHolder() noexcept
        {
            Dead = true;
            if (auto* Owned = Heap)
            {
                TrimCurrentHeap();
                Prism::Memory::TrimThreadCache = nullptr;
                Heap = nullptr;
                Owned->InUse.store(false, std::memory_order_release);
            }
        }
    };

    thread_local TlsHeapHolder CurrentThreadHeap{};

    [[nodiscard]] auto GetThreadHeap() noexcept -> ThreadHeap*
    {
        if (auto* Existing = CurrentThreadHeap.Heap) [[likely]]
            return Existing;
        if (CurrentThreadHeap.Dead)
            return nullptr;
        for (auto& Slot : HeapPool)
        {
            if (!Slot.InUse.load(std::memory_order_relaxed) &&
                !Slot.InUse.exchange(true, std::memory_order_acquire))
            {
                CurrentThreadHeap.Heap = &Slot;
                Prism::Memory::TrimThreadCache = &TrimCurrentHeap;
                Prism::Memory::TrimOrphanedCaches.store(&TrimOrphanedHeaps, std::memory_order_release);
                return &Slot;
            }
        }
        return nullptr;
    }

    auto LinkSlabToList(SlabHeader*& ListHead, SlabHeader* Slab) noexcept -> void
    {
        Slab->Prev = nullptr;
        Slab->Next = ListHead;
        if (ListHead)
            ListHead->Prev = Slab;
        ListHead = Slab;
    }

    auto UnlinkSlabFromList(SlabHeader*& ListHead, SlabHeader* Slab) noexcept -> void
    {
        if (Slab->Prev)
            Slab->Prev->Next = Slab->Next;
        else
            ListHead = Slab->Next;
        if (Slab->Next)
            Slab->Next->Prev = Slab->Prev;
        Slab->Prev = nullptr;
        Slab->Next = nullptr;
    }

    auto LinkSlabFront(ThreadHeap* Heap, const std::uint8_t Class, SlabHeader* Slab) noexcept -> void
    {
        Slab->InFullList = 0U;
        LinkSlabToList(Heap->Head[Class], Slab);
    }

    auto LinkSlabFull(ThreadHeap* Heap, const std::uint8_t Class, SlabHeader* Slab) noexcept -> void
    {
        Slab->InFullList = 1U;
        LinkSlabToList(Heap->FullHead[Class], Slab);
    }

    auto UnlinkSlab(ThreadHeap* Heap, const std::uint8_t Class, SlabHeader* Slab) noexcept -> void
    {
        if (Slab->InFullList != 0U)
        {
            if (Heap->FullScanCursor[Class] == Slab)
            {
                Heap->FullScanCursor[Class] = Slab->Next;
            }
            UnlinkSlabFromList(Heap->FullHead[Class], Slab);
            Slab->InFullList = 0U;
        }
        else
        {
            UnlinkSlabFromList(Heap->Head[Class], Slab);
        }
    }

    auto DrainRemote(SlabHeader* Slab) noexcept -> void
    {
        void* List = Slab->RemoteFree.exchange(nullptr, std::memory_order_acquire);
        while (List)
        {
            void* Next = *static_cast<void**>(List);
            *static_cast<void**>(List) = Slab->LocalFree;
            Slab->LocalFree = List;
            --Slab->UsedBlocks;
            List = Next;
        }
    }

    auto TrimHeap(ThreadHeap* Heap) noexcept
        -> void
    {
        if (!Heap)
        {
            return;
        }
        for (std::uint8_t Class = 0U; Class < NumClasses; ++Class)
        {
            auto* Current = Heap->Head[Class];
            while (Current)
            {
                auto* Next = Current->Next;
                if (Current->RemoteFree.load(std::memory_order_relaxed))
                {
                    DrainRemote(Current);
                }
                // 其他线程只发布归还链。只有当前独占者扣减计数，因此零计数已覆盖所有远端使用者。
                if (Current->UsedBlocks == 0U)
                {
                    if (Current->InIdleCount != 0U)
                    {
                        --Heap->IdleCount[Class];
                    }
                    UnlinkSlab(Heap, Class, Current);
                    GlobalArena.DecommitSlab(Current);
                }
                Current = Next;
            }
            Current = Heap->FullHead[Class];
            while (Current)
            {
                auto* Next = Current->Next;
                if (Current->RemoteFree.load(std::memory_order_relaxed))
                {
                    DrainRemote(Current);
                    if (Current->UsedBlocks == 0U)
                    {
                        UnlinkSlab(Heap, Class, Current);
                        GlobalArena.DecommitSlab(Current);
                    }
                    else if (Current->LocalFree)
                    {
                        UnlinkSlab(Heap, Class, Current);
                        LinkSlabFront(Heap, Class, Current);
                    }
                }
                Current = Next;
            }
        }
    }

    auto TrimCurrentHeap() noexcept
        -> void
    {
        TrimHeap(CurrentThreadHeap.Heap);
    }

    auto TrimOrphanedHeaps() noexcept
        -> void
    {
        auto* const Local = CurrentThreadHeap.Heap;
        for (auto& Slot : HeapPool)
        {
            if (&Slot == Local || Slot.InUse.load(std::memory_order_relaxed))
            {
                continue;
            }
            if (Slot.InUse.exchange(true, std::memory_order_acquire))
            {
                continue;
            }
            TrimHeap(&Slot);
            Slot.InUse.store(false, std::memory_order_release);
        }
    }

    [[nodiscard]] auto AllocateNewSlab(ThreadHeap* Heap, const std::uint8_t Class) noexcept -> SlabHeader*
    {
        std::uint32_t Slot = 0U;
        auto* Slab = GlobalArena.CommitSlab(Slot);
        if (!Slab)
            return nullptr;
        const auto BlockSize = ClassSizes[Class];
        const auto BlockCount = static_cast<std::uint16_t>((SlabSize - sizeof(SlabHeader)) / BlockSize);
        Slab->Owner = Heap;
        Slab->SlotIndex = Slot;
        Slab->TotalBlocks = BlockCount;
        Slab->UsedBlocks = 0U;
        Slab->SizeClass = Class;
        Slab->InIdleCount = 0U;
        Slab->InFullList = 0U;
        Slab->RemoteFree.store(nullptr, std::memory_order_relaxed);
        auto* Base = reinterpret_cast<std::byte*>(Slab) + sizeof(SlabHeader);
        void* Head = nullptr;
        for (std::size_t Index = BlockCount; Index > 0U; --Index)
        {
            auto* Block = Base + (Index - 1U) * BlockSize;
            *reinterpret_cast<void**>(Block) = Head;
            Head = Block;
        }
        Slab->LocalFree = Head;
        LinkSlabFront(Heap, Class, Slab);
        return Slab;
    }

    /** @brief 按游标轮转扫描满链，回收已有远端归还块的满页。 */
    [[nodiscard]] auto ReclaimFromFullList(ThreadHeap* Heap, const std::size_t Class) noexcept
        -> SlabHeader*
    {
        constexpr std::size_t MaxFullScan = 16U;
        auto* FullCur = Heap->FullScanCursor[Class];
        if (!FullCur)
        {
            FullCur = Heap->FullHead[Class];
        }
        auto* const Start = FullCur;
        for (std::size_t Scanned = 0U; FullCur && Scanned < MaxFullScan; ++Scanned)
        {
            auto* Next = FullCur->Next;
            if (!Next)
            {
                Next = Heap->FullHead[Class];
            }
            if (FullCur->RemoteFree.load(std::memory_order_relaxed) != nullptr)
            {
                DrainRemote(FullCur);
                if (FullCur->LocalFree)
                {
                    UnlinkSlab(Heap, Class, FullCur);
                    LinkSlabFront(Heap, Class, FullCur);
                    return FullCur;
                }
            }
            Heap->FullScanCursor[Class] = Next;
            if (Next == Start)
            {
                break;
            }
            FullCur = Next;
        }
        return nullptr;
    }

    /** @brief 从线程本地 Slab 分配小块；不可用或虚拟空间耗尽时返回 nullptr（不回退 malloc，避免对齐释放错配）。 */
    [[nodiscard]] auto SlabAllocRaw(const std::size_t Size) noexcept -> void*
    {
        auto* Heap = GetThreadHeap();
        if (!Heap)
            return nullptr;
        const auto Class = SizeToClass(Size);
        auto* Slab = Heap->Head[Class];
        if (Slab && Slab->LocalFree) [[likely]]
        {
            void* Ptr = Slab->LocalFree;
            Slab->LocalFree = *static_cast<void**>(Ptr);
            if (Slab->UsedBlocks == 0U && Slab->InIdleCount != 0U)
            {
                Slab->InIdleCount = 0U;
                --Heap->IdleCount[Class];
            }
            ++Slab->UsedBlocks;
            if (!Slab->LocalFree && Slab->RemoteFree.load(std::memory_order_relaxed) == nullptr)
            {
                UnlinkSlab(Heap, Class, Slab);
                LinkSlabFull(Heap, Class, Slab);
            }
            return Ptr;
        }
        // 慢路径 1：优先就地排空头 Slab 的跨线程释放链，命中即免去遍历
        if (Slab && Slab->RemoteFree.load(std::memory_order_relaxed) != nullptr)
        {
            DrainRemote(Slab);
            if (Slab->LocalFree) [[likely]]
            {
                void* Ptr = Slab->LocalFree;
                Slab->LocalFree = *static_cast<void**>(Ptr);
                if (Slab->UsedBlocks == 0U && Slab->InIdleCount != 0U)
                {
                    Slab->InIdleCount = 0U;
                    --Heap->IdleCount[Class];
                }
                ++Slab->UsedBlocks;
                if (!Slab->LocalFree && Slab->RemoteFree.load(std::memory_order_relaxed) == nullptr)
                {
                    UnlinkSlab(Heap, Class, Slab);
                    LinkSlabFull(Heap, Class, Slab);
                }
                return Ptr;
            }
        }
        // 慢路径 2：扫描部分可用链，找到首个可用 Slab 立即停止；空页仅超滞回上限时释放
        auto* Cur = Slab;
        SlabHeader* Chosen = nullptr;
        while (Cur)
        {
            auto* Next = Cur->Next;
            if (!Cur->LocalFree && Cur->RemoteFree.load(std::memory_order_relaxed) != nullptr)
                DrainRemote(Cur);
            if (Cur->LocalFree)
            {
                Chosen = Cur;
                break;
            }
            UnlinkSlab(Heap, Class, Cur);
            LinkSlabFull(Heap, Class, Cur);
            Cur = Next;
        }
        if (!Chosen && Heap->FullHead[Class] != nullptr)
        {
            Chosen = ReclaimFromFullList(Heap, Class);
        }
        if (!Chosen)
        {
            Chosen = AllocateNewSlab(Heap, Class);
            if (!Chosen)
                return nullptr;
        }
        else if (Chosen != Heap->Head[Class])
        {
            UnlinkSlab(Heap, Class, Chosen);
            LinkSlabFront(Heap, Class, Chosen);
        }
        void* Ptr = Chosen->LocalFree;
        Chosen->LocalFree = *static_cast<void**>(Ptr);
        if (Chosen->UsedBlocks == 0U && Chosen->InIdleCount != 0U)
        {
            Chosen->InIdleCount = 0U;
            --Heap->IdleCount[Class];
        }
        ++Chosen->UsedBlocks;
        if (!Chosen->LocalFree && Chosen->RemoteFree.load(std::memory_order_relaxed) == nullptr)
        {
            UnlinkSlab(Heap, Class, Chosen);
            LinkSlabFull(Heap, Class, Chosen);
        }
        return Ptr;
    }

    auto SlabFree(void* Ptr) noexcept -> void
    {
        auto* Slab = reinterpret_cast<SlabHeader*>(reinterpret_cast<std::uintptr_t>(Ptr) & SlabMask);
        auto* ThisHeap = CurrentThreadHeap.Heap;
        if (Slab->Owner == ThisHeap && ThisHeap != nullptr) [[likely]]
        {
            *static_cast<void**>(Ptr) = Slab->LocalFree;
            Slab->LocalFree = Ptr;
            --Slab->UsedBlocks;
            const auto Class = Slab->SizeClass;
            if (Slab->InFullList != 0U)
            {
                UnlinkSlab(ThisHeap, Class, Slab);
                LinkSlabFront(ThisHeap, Class, Slab);
            }
            if (Slab->UsedBlocks == 0U)
            {
                if (Slab->RemoteFree.load(std::memory_order_acquire) == nullptr)
                {
                    if (ThisHeap->IdleCount[Class] >= MaxIdleSlabsPerClass)
                    {
                        if (Slab->InIdleCount != 0U)
                        {
                            Slab->InIdleCount = 0U;
                            --ThisHeap->IdleCount[Class];
                        }
                        UnlinkSlab(ThisHeap, Class, Slab);
                        GlobalArena.DecommitSlab(Slab);
                    }
                    else if (Slab->InIdleCount == 0U)
                    {
                        Slab->InIdleCount = 1U;
                        ++ThisHeap->IdleCount[Class];
                    }
                }
            }
            return;
        }
        void* Head = Slab->RemoteFree.load(std::memory_order_relaxed);
        do
        {
            *static_cast<void**>(Ptr) = Head;
        } while (!Slab->RemoteFree.compare_exchange_weak(Head, Ptr, std::memory_order_release,
            std::memory_order_relaxed));
    }

    [[nodiscard]] auto AllocImpl(const std::size_t Size) noexcept -> void*
    {
        if (Size <= MaxSmallSize) [[likely]]
        {
            if (void* Ptr = SlabAllocRaw(Size)) [[likely]]
                return Ptr;
        }
        std::size_t SafeSize = Size;
        if (SafeSize == 0U)
        {
            SafeSize = 1U;
        }
        return std::malloc(SafeSize);
    }

    auto FreeImpl(void* Ptr) noexcept -> void
    {
        if (!Ptr) [[unlikely]]
            return;
        if (GlobalArena.Contains(Ptr)) [[likely]]
        {
            SlabFree(Ptr);
            return;
        }
        std::free(Ptr);
    }
} // namespace

auto operator new(const std::size_t Size) -> void*
{
    if (void* Ptr = AllocImpl(Size)) [[likely]]
        return Ptr;
    throw std::bad_alloc{};
}

auto operator new[](const std::size_t Size) -> void*
{
    return ::operator new(Size);
}

auto operator new(const std::size_t Size, const std::nothrow_t&) noexcept -> void*
{
    return AllocImpl(Size);
}

auto operator new[](const std::size_t Size, const std::nothrow_t&) noexcept -> void*
{
    return AllocImpl(Size);
}

auto operator delete(void* Ptr) noexcept -> void
{
    FreeImpl(Ptr);
}

auto operator delete[](void* Ptr) noexcept -> void
{
    FreeImpl(Ptr);
}

auto operator delete(void* Ptr, std::size_t) noexcept -> void
{
    FreeImpl(Ptr);
}

auto operator delete[](void* Ptr, std::size_t) noexcept -> void
{
    FreeImpl(Ptr);
}

auto operator delete(void* Ptr, const std::nothrow_t&) noexcept -> void
{
    FreeImpl(Ptr);
}

auto operator delete[](void* Ptr, const std::nothrow_t&) noexcept -> void
{
    FreeImpl(Ptr);
}

auto operator new(const std::size_t Size, const std::align_val_t Align) -> void*
{
    const auto Alignment = static_cast<std::size_t>(Align);
    if (Alignment <= 16U && Size <= MaxSmallSize)
    {
        if (void* Ptr = SlabAllocRaw(Size)) [[likely]]
            return Ptr;
    }
    std::size_t SafeSize = Size;
    if (SafeSize == 0U)
    {
        SafeSize = Alignment;
    }
    if (void* Ptr = ::_aligned_malloc(SafeSize, Alignment))
        return Ptr;
    throw std::bad_alloc{};
}

auto operator new[](const std::size_t Size, const std::align_val_t Align) -> void*
{
    return ::operator new(Size, Align);
}

auto operator new(const std::size_t Size, const std::align_val_t Align, const std::nothrow_t&) noexcept
    -> void*
{
    const auto Alignment = static_cast<std::size_t>(Align);
    if (Alignment <= 16U && Size <= MaxSmallSize)
    {
        if (void* Ptr = SlabAllocRaw(Size)) [[likely]]
            return Ptr;
    }
    std::size_t SafeSize = Size;
    if (SafeSize == 0U)
    {
        SafeSize = Alignment;
    }
    return ::_aligned_malloc(SafeSize, Alignment);
}

auto operator new[](const std::size_t Size, const std::align_val_t Align, const std::nothrow_t&) noexcept
    -> void*
{
    return ::operator new(Size, Align, std::nothrow);
}

auto operator delete(void* Ptr, std::align_val_t) noexcept -> void
{
    if (!Ptr)
        return;
    if (GlobalArena.Contains(Ptr))
    {
        SlabFree(Ptr);
        return;
    }
    ::_aligned_free(Ptr);
}

auto operator delete[](void* Ptr, std::align_val_t Align) noexcept -> void
{
    ::operator delete(Ptr, Align);
}

auto operator delete(void* Ptr, std::size_t, std::align_val_t Align) noexcept -> void
{
    ::operator delete(Ptr, Align);
}

auto operator delete[](void* Ptr, std::size_t, std::align_val_t Align) noexcept -> void
{
    ::operator delete(Ptr, Align);
}

auto operator delete(void* Ptr, std::align_val_t Align, const std::nothrow_t&) noexcept -> void
{
    ::operator delete(Ptr, Align);
}

auto operator delete[](void* Ptr, std::align_val_t Align, const std::nothrow_t&) noexcept -> void
{
    ::operator delete(Ptr, Align);
}

#endif
