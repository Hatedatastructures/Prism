#pragma once

/**
 * @file PerfAllocation.hpp
 * @brief Mux 性能测试窗口内的进程分配统计覆盖。
 * @details 这些定义由普通 Mux 基准和真实 Root 矩阵共同消费；统计状态与窗口封装
 *          为 inline；全局分配替换由每个可执行文件唯一的 CPP 定义。
 */

#include <atomic>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <new>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <malloc.h>
#endif

namespace PrismMuxPerfAllocation
{
    inline constexpr std::size_t StackSampleCapacity{2048U};
    inline constexpr std::size_t StackFrameCapacity{16U};
    inline constexpr std::size_t StackSampleStride{4096U};
    inline std::atomic<bool> Active{false};
    inline std::atomic<bool> StackSampling{false};
    inline std::atomic<std::size_t> AllocationSequence{0};
    inline std::atomic<std::size_t> StackSamples{0};
    inline std::atomic<std::size_t> OrdinaryCalls{0};
    inline std::atomic<std::size_t> OrdinaryBytes{0};
    inline std::atomic<std::size_t> AlignedCalls{0};
    inline std::atomic<std::size_t> AlignedBytes{0};
    inline std::array<std::array<void *, StackFrameCapacity>, StackSampleCapacity> StackFrames{};
    inline std::array<std::size_t, StackSampleCapacity> StackSizes{};
    inline std::array<std::uint16_t, StackSampleCapacity> StackDepths{};

    inline auto Record(const std::size_t Size, const bool Aligned) noexcept -> void
    {
        if (!Active.load(std::memory_order_relaxed))
        {
            return;
        }
        if (Aligned)
        {
            AlignedCalls.fetch_add(1U, std::memory_order_relaxed);
            AlignedBytes.fetch_add(Size, std::memory_order_relaxed);
        }
        else
        {
            OrdinaryCalls.fetch_add(1U, std::memory_order_relaxed);
            OrdinaryBytes.fetch_add(Size, std::memory_order_relaxed);
        }
        const auto Sequence = AllocationSequence.fetch_add(1U, std::memory_order_relaxed) + 1U;
        if (!StackSampling.load(std::memory_order_relaxed) || Sequence % StackSampleStride != 0U)
        {
            return;
        }
        const auto Index = StackSamples.fetch_add(1U, std::memory_order_relaxed);
        if (Index >= StackSampleCapacity)
        {
            return;
        }
#ifdef _WIN32
        const auto Depth = CaptureStackBackTrace(
            2U, static_cast<DWORD>(StackFrameCapacity), StackFrames[Index].data(), nullptr);
        StackSizes[Index] = Size;
        StackDepths[Index] = static_cast<std::uint16_t>(Depth);
#endif
    }

    inline auto Allocate(const std::size_t Size, const std::size_t Alignment) -> void *
    {
        const auto ActualSize = Size == 0U ? 1U : Size;
        if (Alignment == 0U)
        {
            return std::malloc(ActualSize);
        }
        const auto Remainder = ActualSize % Alignment;
        if (ActualSize > (std::numeric_limits<std::size_t>::max)() -
                             (Remainder == 0U ? 0U : Alignment - Remainder))
        {
            return nullptr;
        }
#ifdef _WIN32
        return ::_aligned_malloc(ActualSize, Alignment);
#else
        return std::aligned_alloc(Alignment, ActualSize +
                                                 (Remainder == 0U ? 0U : Alignment - Remainder));
#endif
    }

    inline auto FreeAligned(void *Value) noexcept -> void
    {
#ifdef _WIN32
        ::_aligned_free(Value);
#else
        std::free(Value);
#endif
    }

    struct Scope final
    {
        Scope() noexcept
        {
            AllocationSequence.store(0U, std::memory_order_relaxed);
            StackSamples.store(0U, std::memory_order_relaxed);
            OrdinaryCalls.store(0U, std::memory_order_relaxed);
            OrdinaryBytes.store(0U, std::memory_order_relaxed);
            AlignedCalls.store(0U, std::memory_order_relaxed);
            AlignedBytes.store(0U, std::memory_order_relaxed);
            StackSampling.store(std::getenv("PRISM_MUX_ALLOCATION_STACKS") != nullptr,
                std::memory_order_relaxed);
            Active.store(true, std::memory_order_release);
        }

        ~Scope()
        {
            Active.store(false, std::memory_order_release);
            StackSampling.store(false, std::memory_order_relaxed);
        }
    };

    inline auto DumpStackSamples() noexcept -> void
    {
        Active.store(false, std::memory_order_release);
        StackSampling.store(false, std::memory_order_relaxed);
        const auto Count = (std::min)(StackSamples.load(std::memory_order_relaxed), StackSampleCapacity);
        if (Count == 0U)
        {
            return;
        }
#ifdef _WIN32
        const auto Module = reinterpret_cast<std::uintptr_t>(GetModuleHandleW(nullptr));
        const auto* RequestedPath = std::getenv("PRISM_MUX_ALLOCATION_STACKS");
        auto* Output = RequestedPath && *RequestedPath != '\0'
            ? std::fopen(RequestedPath, "wb")
            : stdout;
        if (Output == nullptr)
        {
            return;
        }
        std::fprintf(Output, "mux-alloc-stack module=0x%llx samples=%zu stride=%zu capacity=%zu\n",
            static_cast<unsigned long long>(Module), Count, StackSampleStride, StackSampleCapacity);
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            std::fprintf(Output, "mux-alloc-stack sample=%zu size=%zu depth=%u frames=",
                Index, StackSizes[Index], static_cast<unsigned int>(StackDepths[Index]));
            for (std::size_t Frame = 0; Frame < StackDepths[Index]; ++Frame)
            {
                std::fprintf(Output, "%s0x%llx", Frame == 0U ? "" : ";",
                    static_cast<unsigned long long>(
                        reinterpret_cast<std::uintptr_t>(StackFrames[Index][Frame])));
            }
            std::fprintf(Output, "\n");
        }
        std::fflush(Output);
        if (Output != stdout)
        {
            std::fclose(Output);
        }
#endif
    }
}

