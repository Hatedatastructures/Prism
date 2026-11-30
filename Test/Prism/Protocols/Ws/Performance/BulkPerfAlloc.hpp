/**
 * @file BulkPerfAlloc.hpp
 * @brief WebSocket bulk benchmark 的 allocation 测量接口。
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <iosfwd>

namespace Prism::Tests::WsBulkPerf
{
    inline constexpr std::size_t AllocationSiteCapacity = 32;
    inline constexpr std::size_t AllocationCallerCapacity = 512;
    inline constexpr std::size_t AllocationCallerFrameCapacity = 8;
    inline constexpr std::size_t AllocationCallerSampleStride = 256;

    struct AllocationSiteSnapshot final
    {
        std::uintptr_t Address{0};
        std::uintptr_t ModuleOffset{0};
        std::size_t Calls{0};
        std::size_t Bytes{0};
        std::uint32_t Line{0};
        std::array<char, 192> Symbol{};
        std::array<char, 160> File{};
    };

    struct AllocationSnapshot final
    {
        std::size_t Calls{0};
        std::size_t Bytes{0};
        std::size_t UnsitedCalls{0};
        std::size_t UnsitedBytes{0};
        std::size_t CallerSampledCalls{0};
        std::size_t CallerSampledBytes{0};
        std::size_t CallerUnsitedCalls{0};
        std::size_t CallerUnsitedBytes{0};
        std::size_t CallerDistinctSites{0};
        std::array<AllocationSiteSnapshot, AllocationSiteCapacity> Sites{};
        std::size_t SiteCount{0};
        struct CallerSite final
        {
            std::uintptr_t PrimaryAddress{0};
            std::uintptr_t PrimaryModuleOffset{0};
            std::size_t Calls{0};
            std::size_t Bytes{0};
            std::uint8_t FrameCount{0};
            std::array<std::uintptr_t, AllocationCallerFrameCapacity> Addresses{};
            std::array<std::uintptr_t, AllocationCallerFrameCapacity> ModuleOffsets{};
        };
        std::array<CallerSite, AllocationCallerCapacity> CallerSites{};
        std::size_t CallerSiteCount{0};
    };

    auto BeginAllocationWindow() noexcept -> void;
    [[nodiscard]] auto EndAllocationWindow() noexcept -> AllocationSnapshot;
    auto WriteAllocationSites(std::ostream& Output, const AllocationSnapshot& Snapshot) -> void;
    auto WriteAllocationCallers(std::ostream& Output, const AllocationSnapshot& Snapshot) -> void;
} // namespace Prism::Tests::WsBulkPerf
