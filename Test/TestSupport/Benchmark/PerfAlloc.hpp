/**
 * @file PerfAlloc.hpp
 * @brief 汇总 Mux 基准采样窗口内的分配。
 * @details 普通基准和真实根连接基准均可使用。
 * @note PerfAlloc.cpp 提供全局分配函数。
 */

#pragma once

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
    /** @brief 可保存的调用栈样本数量上限。 */
    inline constexpr std::size_t StackSampleCapacity{2048U};
    /** @brief 每个调用栈样本保存的帧数上限。 */
    inline constexpr std::size_t StackFrameCapacity{16U};
    /** @brief 每多少个分配尝试采集一个调用栈样本。 */
    inline constexpr std::size_t StackSampleStride{4096U};
    /** @brief 是否正在记录进程分配。 */
    inline std::atomic<bool> Active{false};
    /** @brief 是否同时采集调用栈样本。 */
    inline std::atomic<bool> StackSampling{false};
    /** @brief 活动窗口内成功记录分配的顺序号。 */
    inline std::atomic<std::size_t> AllocationSequence{0};
    /** @brief 已尝试预约的调用栈样本序号。 */
    inline std::atomic<std::size_t> StackSamples{0};
    /** @brief 已记录普通分配的次数。 */
    inline std::atomic<std::size_t> OrdinaryCalls{0};
    /** @brief 已记录普通分配的请求字节总数。 */
    inline std::atomic<std::size_t> OrdinaryBytes{0};
    /** @brief 已记录对齐分配的次数。 */
    inline std::atomic<std::size_t> AlignedCalls{0};
    /** @brief 已记录对齐分配的请求字节总数。 */
    inline std::atomic<std::size_t> AlignedBytes{0};
    /** @brief 每个调用栈样本的返回地址数组。 */
    inline std::array<std::array<void*, StackFrameCapacity>, StackSampleCapacity> StackFrames{};
    /** @brief 每个调用栈样本对应的分配字节数。 */
    inline std::array<std::size_t, StackSampleCapacity> StackSizes{};
    /** @brief 每个调用栈样本实际捕获的帧数。 */
    inline std::array<std::uint16_t, StackSampleCapacity> StackDepths{};

    /**
     * @brief 记录一次成功的普通或对齐分配。
     * @param Size 分配请求的字节数。
     * @param Aligned 是否计入对齐分配；false 时计入普通分配。
     */
    inline auto Record(const std::size_t Size, const bool Aligned) noexcept
        -> void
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
        const auto Depth = CaptureStackBackTrace(2U, static_cast<DWORD>(StackFrameCapacity),
                                                 StackFrames[Index].data(), nullptr);
        StackSizes[Index] = Size;
        StackDepths[Index] = static_cast<std::uint16_t>(Depth);
#endif
    }

    /**
     * @brief 按普通或对齐接口分配指定大小。
     * @param Size 请求字节数；零按一分配。
     * @param Alignment 对齐字节；零表示普通堆分配。
     * @return 分配地址；底层分配失败或大小溢出时返回空指针。
     */
    inline auto Allocate(const std::size_t Size, const std::size_t Alignment)
        -> void*
    {
        auto ActualSize = Size;
        if (ActualSize == 0U)
        {
            ActualSize = 1U;
        }
        if (Alignment == 0U)
        {
            return std::malloc(ActualSize);
        }
        const auto Remainder = ActualSize % Alignment;
        std::size_t Padding = 0U;
        if (Remainder != 0U)
        {
            Padding = Alignment - Remainder;
        }
        if (ActualSize > (std::numeric_limits<std::size_t>::max)() - Padding)
        {
            return nullptr;
        }
#ifdef _WIN32
        return ::_aligned_malloc(ActualSize, Alignment);
#else
        return std::aligned_alloc(Alignment, ActualSize + Padding);
#endif
    }

    /**
     * @brief 释放对齐分配接口返回的地址。
     * @param Value 要释放的地址，可为空。
     */
    inline auto FreeAligned(void* Value) noexcept
        -> void
    {
#ifdef _WIN32
        ::_aligned_free(Value);
#else
        std::free(Value);
#endif
    }

    /**
     * @brief 开启进程内分配采样，析构时停止采样。
     * @note 计数为全局状态，多个采样窗口不能独立统计。
     */
    struct Scope final
    {
        /** @brief 清零计数并开启当前进程分配采样。 */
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

        /** @brief 停止分配与调用栈采样。 */
        ~Scope()
        {
            Active.store(false, std::memory_order_release);
            StackSampling.store(false, std::memory_order_relaxed);
        }
    };

    /** @brief 停止采样并在 Windows 输出已捕获的调用栈样本。 */
    inline auto DumpStackSamples() noexcept
        -> void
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
        auto* Output = stdout;
        if (RequestedPath && *RequestedPath != '\0')
        {
            Output = std::fopen(RequestedPath, "wb");
        }
        if (Output == nullptr)
        {
            return;
        }
        std::fprintf(Output, "mux-alloc-stack module=0x%llx samples=%zu stride=%zu capacity=%zu\n",
                     static_cast<unsigned long long>(Module), Count, StackSampleStride, StackSampleCapacity);
        for (std::size_t Index = 0; Index < Count; ++Index)
        {
            std::fprintf(Output, "mux-alloc-stack sample=%zu size=%zu depth=%u frames=", Index,
                         StackSizes[Index], static_cast<unsigned int>(StackDepths[Index]));
            for (std::size_t Frame = 0; Frame < StackDepths[Index]; ++Frame)
            {
                const char* Separator = "";
                if (Frame != 0U)
                {
                    Separator = ";";
                }
                std::fprintf(Output, "%s0x%llx", Separator,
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
