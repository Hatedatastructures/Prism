/**
 * @file BulkAlloc.cpp
 * @brief WebSocket bulk benchmark 的测量窗口 allocation hook。
 */

#include "BulkAlloc.hpp"

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <iomanip>
#include <limits>
#include <new>
#include <ostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
// Windows SDK DbgHelp declarations require the base Win32 types first.
// clang-format off
#include <windows.h>
#include <dbghelp.h>
// clang-format on
#endif

#if defined(_MSC_VER)
#include <intrin.h>
#define PRISM_WS_ALLOCATION_SITE reinterpret_cast<const void*>(_ReturnAddress())
#else
#define PRISM_WS_ALLOCATION_SITE __builtin_return_address(0)
#endif

namespace Prism::Tests::WsBulkPerf
{
    namespace
    {
        inline constexpr std::size_t SiteSlotCapacity = 512;
        inline constexpr std::size_t CallerSlotCapacity = 512;

        /** @brief 原子累计单个分配位置的调用次数和字节数。 */
        struct SiteSlot final
        {
            std::atomic<std::uintptr_t> Address{0};
            std::atomic_size_t Calls{0};
            std::atomic_size_t Bytes{0};
        };

        /** @brief 保存从分配位置槽读取的地址和计数快照。 */
        struct RawSite final
        {
            std::uintptr_t Address{0};
            std::size_t Calls{0};
            std::size_t Bytes{0};
        };

        /** @brief 保存一组调用栈样本的地址、次数和字节数。 */
        struct CallerSlot final
        {
            std::uintptr_t PrimaryAddress{0};
            std::size_t Calls{0};
            std::size_t Bytes{0};
            std::uint8_t FrameCount{0};
            std::array<std::uintptr_t, AllocationCallerFrameCapacity> Addresses{};
        };

        std::atomic_bool TrackAllocations{false};
        std::atomic_size_t AllocationCalls{0};
        std::atomic_size_t AllocationBytes{0};
        std::atomic_size_t UnsitedCalls{0};
        std::atomic_size_t UnsitedBytes{0};
        std::atomic_size_t AllocationSequence{0};
        std::atomic_size_t CallerSampledCalls{0};
        std::atomic_size_t CallerSampledBytes{0};
        std::atomic_size_t CallerUnsitedCalls{0};
        std::atomic_size_t CallerUnsitedBytes{0};
        std::array<SiteSlot, SiteSlotCapacity> SiteSlots;
        std::array<CallerSlot, CallerSlotCapacity> CallerSlots;
        std::atomic_flag CallerLock = ATOMIC_FLAG_INIT;
        thread_local bool RecordingAllocation{false};

        auto AllocateRaw(const std::size_t Bytes, const std::size_t Alignment)
            -> void*
        {
            std::size_t Size = Bytes;
            if (Size == 0U)
            {
                Size = 1U;
            }
            if (Alignment <= alignof(std::max_align_t))
            {
                return std::malloc(Size);
            }
#ifdef _WIN32
            return _aligned_malloc(Size, Alignment);
#else
            if (Size > (std::numeric_limits<std::size_t>::max)() - (Alignment - 1U))
            {
                return nullptr;
            }
            const auto Rounded = (Size + Alignment - 1U) / Alignment * Alignment;
            return std::aligned_alloc(Alignment, Rounded);
#endif
        }

        auto FreeRaw(void* Pointer, const std::size_t Alignment) noexcept
            -> void
        {
#ifdef _WIN32
            if (Alignment > alignof(std::max_align_t))
            {
                _aligned_free(Pointer);
                return;
            }
#endif
            std::free(Pointer);
        }

        auto HashAddress(const std::uintptr_t Address) noexcept
            -> std::size_t
        {
            return static_cast<std::size_t>(Address ^ (Address >> 17U)) & (SiteSlotCapacity - 1U);
        }

        auto HashCaller(const std::uintptr_t PrimaryAddress,
            const std::span<const std::uintptr_t> Addresses) noexcept
            -> std::size_t
        {
            auto Hash = std::uint64_t{1469598103934665603ULL} ^ PrimaryAddress;
            for (const auto Address : Addresses)
            {
                Hash ^= Address;
                Hash *= 1099511628211ULL;
            }
            return static_cast<std::size_t>(Hash ^ (Hash >> 29U)) & (CallerSlotCapacity - 1U);
        }

        auto ShouldSampleCaller(const std::size_t Sequence) noexcept
            -> bool
        {
            auto Value = static_cast<std::uint64_t>(Sequence) + 0x9E3779B97F4A7C15ULL;
            Value = (Value ^ (Value >> 30U)) * 0xBF58476D1CE4E5B9ULL;
            Value = (Value ^ (Value >> 27U)) * 0x94D049BB133111EBULL;
            Value ^= Value >> 31U;
            return (Value & (AllocationCallerSampleStride - 1U)) == 0;
        }

        auto MatchesCaller(const CallerSlot& Slot, const std::uintptr_t PrimaryAddress,
            const std::span<const std::uintptr_t> Addresses) noexcept
            -> bool
        {
            if (Slot.PrimaryAddress != PrimaryAddress || Slot.FrameCount != Addresses.size())
            {
                return false;
            }
            return std::equal(Addresses.begin(), Addresses.end(), Slot.Addresses.begin());
        }

        auto CaptureCallerAddresses() noexcept
            -> std::array<std::uintptr_t, AllocationCallerFrameCapacity>
        {
            std::array<std::uintptr_t, AllocationCallerFrameCapacity> Addresses{};
#if defined(_WIN32)
            std::array<void*, AllocationCallerFrameCapacity> Frames{};
            DWORD Hash = 0;
            const auto Count = static_cast<std::size_t>(
                ::RtlCaptureStackBackTrace(0U, static_cast<DWORD>(Frames.size()), Frames.data(), &Hash));
            for (std::size_t Index = 0; Index < Count; ++Index)
            {
                Addresses[Index] = reinterpret_cast<std::uintptr_t>(Frames[Index]);
            }
            if (Count < Addresses.size())
            {
                Addresses[Count] = 0;
            }
#endif
            return Addresses;
        }

        auto RecordCaller(const std::size_t Bytes, const std::uintptr_t PrimaryAddress) noexcept
            -> void
        {
            CallerSampledCalls.fetch_add(1, std::memory_order_relaxed);
            CallerSampledBytes.fetch_add(Bytes, std::memory_order_relaxed);
            if (CallerLock.test_and_set(std::memory_order_acquire))
            {
                CallerUnsitedCalls.fetch_add(1, std::memory_order_relaxed);
                CallerUnsitedBytes.fetch_add(Bytes, std::memory_order_relaxed);
                return;
            }

            const auto Captured = CaptureCallerAddresses();
            auto FrameCount = Captured.size();
            while (FrameCount != 0 && Captured[FrameCount - 1U] == 0)
            {
                --FrameCount;
            }
            const auto Addresses = std::span<const std::uintptr_t>(Captured.data(), FrameCount);
            auto Slot = HashCaller(PrimaryAddress, Addresses);
            auto Stored = false;
            for (std::size_t Attempt = 0; Attempt < CallerSlotCapacity; ++Attempt)
            {
                auto& Candidate = CallerSlots[Slot];
                if (Candidate.PrimaryAddress == 0)
                {
                    Candidate.PrimaryAddress = PrimaryAddress;
                    Candidate.FrameCount = static_cast<std::uint8_t>(FrameCount);
                    std::copy(Addresses.begin(), Addresses.end(), Candidate.Addresses.begin());
                    Stored = true;
                }
                if (MatchesCaller(Candidate, PrimaryAddress, Addresses))
                {
                    Candidate.Calls += 1U;
                    Candidate.Bytes += Bytes;
                    Stored = true;
                    break;
                }
                Slot = (Slot + 1U) & (CallerSlotCapacity - 1U);
            }
            if (!Stored)
            {
                CallerUnsitedCalls.fetch_add(1, std::memory_order_relaxed);
                CallerUnsitedBytes.fetch_add(Bytes, std::memory_order_relaxed);
            }
            CallerLock.clear(std::memory_order_release);
        }

        auto Record(const std::size_t Bytes, const void* Site) noexcept
            -> void
        {
            if (RecordingAllocation || !TrackAllocations.load(std::memory_order_relaxed))
            {
                return;
            }
            RecordingAllocation = true;
            AllocationCalls.fetch_add(1, std::memory_order_relaxed);
            AllocationBytes.fetch_add(Bytes, std::memory_order_relaxed);
            const auto Address = reinterpret_cast<std::uintptr_t>(Site);
            auto Slot = HashAddress(Address);
            auto Stored = false;
            for (std::size_t Attempt = 0; Attempt < SiteSlotCapacity; ++Attempt)
            {
                auto Current = SiteSlots[Slot].Address.load(std::memory_order_relaxed);
                if (Current == Address)
                {
                    Stored = true;
                    break;
                }
                if (Current == 0 &&
                    SiteSlots[Slot].Address.compare_exchange_strong(Current, Address,
                        std::memory_order_relaxed))
                {
                    Stored = true;
                    break;
                }
                Slot = (Slot + 1U) & (SiteSlotCapacity - 1U);
            }
            if (Stored)
            {
                SiteSlots[Slot].Calls.fetch_add(1, std::memory_order_relaxed);
                SiteSlots[Slot].Bytes.fetch_add(Bytes, std::memory_order_relaxed);
            }
            else
            {
                UnsitedCalls.fetch_add(1, std::memory_order_relaxed);
                UnsitedBytes.fetch_add(Bytes, std::memory_order_relaxed);
            }
            const auto Sequence = AllocationSequence.fetch_add(1, std::memory_order_relaxed);
            if (ShouldSampleCaller(Sequence))
            {
                RecordCaller(Bytes, Address);
            }
            RecordingAllocation = false;
        }

        auto Allocate(const std::size_t Bytes, const std::size_t Alignment, const void* Site)
            -> void*
        {
            auto* Pointer = AllocateRaw(Bytes, Alignment);
            if (Pointer)
            {
                Record(Bytes, Site);
            }
            return Pointer;
        }

        auto CopyText(const std::string_view Text, std::span<char> Destination) noexcept
            -> void
        {
            if (Destination.empty())
            {
                return;
            }
            const auto Count = (std::min)(Text.size(), Destination.size() - 1U);
            std::copy_n(Text.data(), Count, Destination.data());
            Destination[Count] = '\0';
        }

        inline auto CaptureSites(AllocationSnapshot& Snapshot)
            -> void
        {
            std::array<RawSite, SiteSlotCapacity> Sites{};
            std::size_t Count = 0;
            for (const auto& Slot : SiteSlots)
            {
                const auto Address = Slot.Address.load(std::memory_order_relaxed);
                if (Address == 0)
                {
                    continue;
                }
                Sites[Count++] = RawSite{Address, Slot.Calls.load(std::memory_order_relaxed),
                    Slot.Bytes.load(std::memory_order_relaxed)};
            }
            std::sort(Sites.begin(), Sites.begin() + static_cast<std::ptrdiff_t>(Count),
                [](const RawSite& Left, const RawSite& Right) { return Left.Calls > Right.Calls; });
            Snapshot.SiteCount = (std::min)(Count, AllocationSiteCapacity);
            for (std::size_t Index = 0; Index < Snapshot.SiteCount; ++Index)
            {
                auto& Destination = Snapshot.Sites[Index];
                Destination.Address = Sites[Index].Address;
                Destination.Calls = Sites[Index].Calls;
                Destination.Bytes = Sites[Index].Bytes;
#if defined(_WIN32)
                auto Module = HMODULE{};
                if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                        reinterpret_cast<LPCWSTR>(Sites[Index].Address), &Module))
                {
                    Destination.ModuleOffset =
                        Sites[Index].Address - reinterpret_cast<std::uintptr_t>(Module);
                }

                auto SymbolStorage = std::vector<std::byte>(sizeof(SYMBOL_INFO) + MAX_SYM_NAME);
                auto* Symbol = reinterpret_cast<SYMBOL_INFO*>(SymbolStorage.data());
                Symbol->SizeOfStruct = sizeof(SYMBOL_INFO);
                Symbol->MaxNameLen = MAX_SYM_NAME;
                DWORD64 Displacement = 0;
                if (SymFromAddr(GetCurrentProcess(), Sites[Index].Address, &Displacement, Symbol))
                {
                    CopyText(std::string_view(Symbol->Name, Symbol->NameLen), Destination.Symbol);
                }
                IMAGEHLP_LINE64 Line{};
                Line.SizeOfStruct = sizeof(IMAGEHLP_LINE64);
                DWORD LineDisplacement = 0;
                if (SymGetLineFromAddr64(GetCurrentProcess(), Sites[Index].Address, &LineDisplacement, &Line))
                {
                    Destination.Line = Line.LineNumber;
                    std::string_view FileName;
                    if (Line.FileName == nullptr)
                    {
                        FileName = {};
                    }
                    else
                    {
                        FileName = Line.FileName;
                    }
                    CopyText(FileName, Destination.File);
                }
#endif
            }
        }

        inline auto CaptureCallers(AllocationSnapshot& Snapshot)
            -> void
        {
            std::array<CallerSlot, CallerSlotCapacity> Callers{};
            std::size_t CallerCount = 0;
            while (CallerLock.test_and_set(std::memory_order_acquire))
            {
            }
            for (const auto& Slot : CallerSlots)
            {
                if (Slot.PrimaryAddress == 0)
                {
                    continue;
                }
                Callers[CallerCount++] = Slot;
            }
            CallerLock.clear(std::memory_order_release);
            std::sort(Callers.begin(), Callers.begin() + static_cast<std::ptrdiff_t>(CallerCount),
                [](const CallerSlot& Left, const CallerSlot& Right) { return Left.Calls > Right.Calls; });
            Snapshot.CallerDistinctSites = CallerCount;
            Snapshot.CallerSiteCount = (std::min)(CallerCount, AllocationCallerCapacity);
            for (std::size_t Index = 0; Index < Snapshot.CallerSiteCount; ++Index)
            {
                auto& Destination = Snapshot.CallerSites[Index];
                Destination.PrimaryAddress = Callers[Index].PrimaryAddress;
                Destination.Calls = Callers[Index].Calls;
                Destination.Bytes = Callers[Index].Bytes;
                Destination.FrameCount = Callers[Index].FrameCount;
#if defined(_WIN32)
                auto Module = HMODULE{};
                if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                        reinterpret_cast<LPCWSTR>(Callers[Index].PrimaryAddress), &Module))
                {
                    Destination.PrimaryModuleOffset =
                        Callers[Index].PrimaryAddress - reinterpret_cast<std::uintptr_t>(Module);
                }
#endif
                for (std::size_t Frame = 0; Frame < Destination.FrameCount; ++Frame)
                {
                    Destination.Addresses[Frame] = Callers[Index].Addresses[Frame];
#if defined(_WIN32)
                    Module = nullptr;
                    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCWSTR>(Callers[Index].Addresses[Frame]), &Module))
                    {
                        Destination.ModuleOffsets[Frame] =
                            Callers[Index].Addresses[Frame] - reinterpret_cast<std::uintptr_t>(Module);
                    }
#endif
                }
            }
        }
    } // namespace

    auto BeginAllocationWindow() noexcept
        -> void
    {
        TrackAllocations.store(false, std::memory_order_release);
        for (auto& Slot : SiteSlots)
        {
            Slot.Address.store(0, std::memory_order_relaxed);
            Slot.Calls.store(0, std::memory_order_relaxed);
            Slot.Bytes.store(0, std::memory_order_relaxed);
        }
        AllocationCalls.store(0, std::memory_order_relaxed);
        AllocationBytes.store(0, std::memory_order_relaxed);
        UnsitedCalls.store(0, std::memory_order_relaxed);
        UnsitedBytes.store(0, std::memory_order_relaxed);
        AllocationSequence.store(0, std::memory_order_relaxed);
        CallerSampledCalls.store(0, std::memory_order_relaxed);
        CallerSampledBytes.store(0, std::memory_order_relaxed);
        CallerUnsitedCalls.store(0, std::memory_order_relaxed);
        CallerUnsitedBytes.store(0, std::memory_order_relaxed);
        CallerSlots.fill({});
#if defined(_WIN32)
        static std::atomic_bool SymbolsInitialized{false};
        if (!SymbolsInitialized.exchange(true, std::memory_order_acq_rel))
        {
            SymSetOptions(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS);
            (void)SymInitialize(GetCurrentProcess(), nullptr, TRUE);
        }
#endif
        TrackAllocations.store(true, std::memory_order_release);
    }

    auto EndAllocationWindow() noexcept
        -> AllocationSnapshot
    {
        TrackAllocations.store(false, std::memory_order_release);
        AllocationSnapshot Snapshot;
        Snapshot.Calls = AllocationCalls.load(std::memory_order_relaxed);
        Snapshot.Bytes = AllocationBytes.load(std::memory_order_relaxed);
        Snapshot.UnsitedCalls = UnsitedCalls.load(std::memory_order_relaxed);
        Snapshot.UnsitedBytes = UnsitedBytes.load(std::memory_order_relaxed);
        Snapshot.CallerSampledCalls = CallerSampledCalls.load(std::memory_order_relaxed);
        Snapshot.CallerSampledBytes = CallerSampledBytes.load(std::memory_order_relaxed);
        Snapshot.CallerUnsitedCalls = CallerUnsitedCalls.load(std::memory_order_relaxed);
        Snapshot.CallerUnsitedBytes = CallerUnsitedBytes.load(std::memory_order_relaxed);
        CaptureSites(Snapshot);
        CaptureCallers(Snapshot);
        return Snapshot;
    }

    auto WriteAllocationSites(std::ostream& Output, const AllocationSnapshot& Snapshot)
        -> void
    {
        for (std::size_t Index = 0; Index < Snapshot.SiteCount; ++Index)
        {
            const auto& Site = Snapshot.Sites[Index];
            if (Index != 0)
            {
                Output << ",";
            }
            Output << "\n    {\"module_offset\": " << Site.ModuleOffset << ", \"address\": " << Site.Address
                   << ", \"calls\": " << Site.Calls << ", \"bytes\": " << Site.Bytes
                   << ", \"symbol\": " << std::quoted(std::string_view(Site.Symbol.data()))
                   << ", \"file\": " << std::quoted(std::string_view(Site.File.data()))
                   << ", \"line\": " << Site.Line << "}";
        }
    }

    auto WriteAllocationCallers(std::ostream& Output, const AllocationSnapshot& Snapshot)
        -> void
    {
        Output << "{\"sample_stride\":" << AllocationCallerSampleStride
               << ",\"sampled_calls\":" << Snapshot.CallerSampledCalls
               << ",\"sampled_bytes\":" << Snapshot.CallerSampledBytes
               << ",\"unsited_calls\":" << Snapshot.CallerUnsitedCalls
               << ",\"unsited_bytes\":" << Snapshot.CallerUnsitedBytes
               << ",\"distinct_sites\":" << Snapshot.CallerDistinctSites << ",\"sites\":[";
        for (std::size_t Index = 0; Index < Snapshot.CallerSiteCount; ++Index)
        {
            const auto& Site = Snapshot.CallerSites[Index];
            if (Index != 0)
            {
                Output << ",";
            }
            Output << "\n{\"primary_address\":" << Site.PrimaryAddress
                   << ",\"primary_module_offset\":" << Site.PrimaryModuleOffset << ",\"calls\":" << Site.Calls
                   << ",\"bytes\":" << Site.Bytes << ",\"frames\":[";
            for (std::size_t Frame = 0; Frame < Site.FrameCount; ++Frame)
            {
                if (Frame != 0)
                {
                    Output << ",";
                }
                Output << "{\"address\":" << Site.Addresses[Frame]
                       << ",\"module_offset\":" << Site.ModuleOffsets[Frame] << "}";
            }
            Output << "]}";
        }
        Output << "\n]}";
    }
} // namespace Prism::Tests::WsBulkPerf

auto operator new(const std::size_t Bytes)
    -> void*
{
    if (auto* Pointer =
            Prism::Tests::WsBulkPerf::Allocate(Bytes, alignof(std::max_align_t), PRISM_WS_ALLOCATION_SITE))
    {
        return Pointer;
    }
    throw std::bad_alloc{};
}

auto operator new[](const std::size_t Bytes)
    -> void*
{
    if (auto* Pointer =
            Prism::Tests::WsBulkPerf::Allocate(Bytes, alignof(std::max_align_t), PRISM_WS_ALLOCATION_SITE))
    {
        return Pointer;
    }
    throw std::bad_alloc{};
}

auto operator new(const std::size_t Bytes, const std::align_val_t Alignment)
    -> void*
{
    if (auto* Pointer = Prism::Tests::WsBulkPerf::Allocate(Bytes, static_cast<std::size_t>(Alignment),
            PRISM_WS_ALLOCATION_SITE))
    {
        return Pointer;
    }
    throw std::bad_alloc{};
}

auto operator new[](const std::size_t Bytes, const std::align_val_t Alignment)
    -> void*
{
    if (auto* Pointer = Prism::Tests::WsBulkPerf::Allocate(Bytes, static_cast<std::size_t>(Alignment),
            PRISM_WS_ALLOCATION_SITE))
    {
        return Pointer;
    }
    throw std::bad_alloc{};
}

auto operator new(const std::size_t Bytes, const std::nothrow_t&) noexcept
    -> void*
{
    if (auto* Pointer =
            Prism::Tests::WsBulkPerf::Allocate(Bytes, alignof(std::max_align_t), PRISM_WS_ALLOCATION_SITE))
    {
        return Pointer;
    }
    return nullptr;
}

auto operator new[](const std::size_t Bytes, const std::nothrow_t& Tag) noexcept
    -> void*
{
    (void)Tag;
    return Prism::Tests::WsBulkPerf::Allocate(Bytes, alignof(std::max_align_t), PRISM_WS_ALLOCATION_SITE);
}

auto operator new(const std::size_t Bytes, const std::align_val_t Alignment, const std::nothrow_t&) noexcept
    -> void*
{
    if (auto* Pointer = Prism::Tests::WsBulkPerf::Allocate(Bytes, static_cast<std::size_t>(Alignment),
            PRISM_WS_ALLOCATION_SITE))
    {
        return Pointer;
    }
    return nullptr;
}

auto operator new[](const std::size_t Bytes, const std::align_val_t Alignment,
    const std::nothrow_t& Tag) noexcept
    -> void*
{
    (void)Tag;
    return Prism::Tests::WsBulkPerf::Allocate(Bytes, static_cast<std::size_t>(Alignment),
        PRISM_WS_ALLOCATION_SITE);
}

auto operator delete(void* Pointer) noexcept
    -> void
{
    Prism::Tests::WsBulkPerf::FreeRaw(Pointer, alignof(std::max_align_t));
}

auto operator delete[](void* Pointer) noexcept
    -> void
{
    ::operator delete(Pointer);
}

auto operator delete(void* Pointer, const std::size_t) noexcept
    -> void
{
    ::operator delete(Pointer);
}

auto operator delete[](void* Pointer, const std::size_t) noexcept
    -> void
{
    ::operator delete(Pointer);
}

auto operator delete(void* Pointer, const std::align_val_t Alignment) noexcept
    -> void
{
    Prism::Tests::WsBulkPerf::FreeRaw(Pointer, static_cast<std::size_t>(Alignment));
}

auto operator delete[](void* Pointer, const std::align_val_t Alignment) noexcept
    -> void
{
    ::operator delete(Pointer, Alignment);
}

auto operator delete(void* Pointer, const std::size_t, const std::align_val_t Alignment) noexcept
    -> void
{
    ::operator delete(Pointer, Alignment);
}

auto operator delete[](void* Pointer, const std::size_t, const std::align_val_t Alignment) noexcept
    -> void
{
    ::operator delete(Pointer, Alignment);
}

auto operator delete(void* Pointer, const std::nothrow_t&) noexcept
    -> void
{
    ::operator delete(Pointer);
}

auto operator delete[](void* Pointer, const std::nothrow_t&) noexcept
    -> void
{
    ::operator delete(Pointer);
}

auto operator delete(void* Pointer, const std::align_val_t Alignment, const std::nothrow_t&) noexcept
    -> void
{
    ::operator delete(Pointer, Alignment);
}

auto operator delete[](void* Pointer, const std::align_val_t Alignment, const std::nothrow_t&) noexcept
    -> void
{
    ::operator delete(Pointer, Alignment);
}
