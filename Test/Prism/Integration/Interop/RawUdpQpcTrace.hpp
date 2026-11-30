/**
 * @file RawUdpQpcTrace.hpp
 * @brief Raw UDP client 与 echo target 共享的跨进程 QPC trace 头。
 */

#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#endif

namespace Prism::Testing::RawUdpQpcTrace
{
    inline constexpr std::size_t HeaderBytes = 40;
    inline constexpr std::size_t SequenceOffset = 8;
    inline constexpr std::size_t ClientSendStartOffset = 16;
    inline constexpr std::size_t TargetReceiveOffset = 24;
    inline constexpr std::size_t TargetSendStartOffset = 32;
    inline constexpr std::array<std::uint8_t, 8> Magic{'R', 'A', 'W', 'Q', 'P', 'C', '0', '1'};

    struct TargetClock final
    {
        std::uint64_t Sequence{0};
        std::uint64_t ClientSendStart{0};
        std::uint64_t TargetReceive{0};
        std::uint64_t TargetSendStart{0};
    };

    [[nodiscard]] inline auto Now() -> std::uint64_t
    {
#if defined(_WIN32)
        LARGE_INTEGER Value{};
        if (::QueryPerformanceCounter(&Value) == 0)
            throw std::runtime_error("QueryPerformanceCounter failed");
        return static_cast<std::uint64_t>(Value.QuadPart);
#else
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
                .count());
#endif
    }

    [[nodiscard]] inline auto Frequency() -> std::uint64_t
    {
#if defined(_WIN32)
        static const auto Value = []() -> std::uint64_t
        {
            LARGE_INTEGER Frequency{};
            if (::QueryPerformanceFrequency(&Frequency) == 0 || Frequency.QuadPart <= 0)
                throw std::runtime_error("QueryPerformanceFrequency failed");
            return static_cast<std::uint64_t>(Frequency.QuadPart);
        }();
        return Value;
#else
        return 1'000'000'000;
#endif
    }

    inline void StoreU64(const std::span<std::uint8_t> Buffer, const std::size_t Offset,
        const std::uint64_t Value)
    {
        for (std::size_t Index = 0; Index < sizeof(Value); ++Index)
            Buffer[Offset + Index] = static_cast<std::uint8_t>(Value >> (Index * 8U));
    }

    [[nodiscard]] inline auto LoadU64(const std::span<const std::uint8_t> Buffer, const std::size_t Offset)
        -> std::uint64_t
    {
        std::uint64_t Value = 0;
        for (std::size_t Index = 0; Index < sizeof(Value); ++Index)
            Value |= static_cast<std::uint64_t>(Buffer[Offset + Index]) << (Index * 8U);
        return Value;
    }

    [[nodiscard]] inline auto HasHeader(const std::span<const std::uint8_t> Buffer) -> bool
    {
        if (Buffer.size() < HeaderBytes)
            return false;
        for (std::size_t Index = 0; Index < Magic.size(); ++Index)
        {
            if (Buffer[Index] != Magic[Index])
                return false;
        }
        return true;
    }

    inline void WriteClientHeader(const std::span<std::uint8_t> Buffer, const std::uint64_t Sequence,
        const std::uint64_t ClientSendStart)
    {
        if (Buffer.size() < HeaderBytes)
            throw std::invalid_argument("raw UDP trace payload is smaller than its header");
        std::copy(Magic.begin(), Magic.end(), Buffer.begin());
        StoreU64(Buffer, SequenceOffset, Sequence);
        StoreU64(Buffer, ClientSendStartOffset, ClientSendStart);
        StoreU64(Buffer, TargetReceiveOffset, 0);
        StoreU64(Buffer, TargetSendStartOffset, 0);
    }

    inline void WriteTargetHeader(const std::span<std::uint8_t> Buffer, const std::uint64_t TargetReceive,
        const std::uint64_t TargetSendStart)
    {
        if (!HasHeader(Buffer))
            return;
        StoreU64(Buffer, TargetReceiveOffset, TargetReceive);
        StoreU64(Buffer, TargetSendStartOffset, TargetSendStart);
    }

    [[nodiscard]] inline auto ReadTargetClock(const std::span<const std::uint8_t> Buffer)
        -> std::optional<TargetClock>
    {
        if (!HasHeader(Buffer))
            return std::nullopt;
        return TargetClock{
            .Sequence = LoadU64(Buffer, SequenceOffset),
            .ClientSendStart = LoadU64(Buffer, ClientSendStartOffset),
            .TargetReceive = LoadU64(Buffer, TargetReceiveOffset),
            .TargetSendStart = LoadU64(Buffer, TargetSendStartOffset),
        };
    }

    [[nodiscard]] inline auto ScaleTicks(const std::uint64_t Ticks) -> std::uint64_t
    {
        return static_cast<std::uint64_t>(std::llround(
            static_cast<long double>(Ticks) * 1'000'000'000.0L / static_cast<long double>(Frequency())));
    }

    [[nodiscard]] inline auto DeltaNanoseconds(const std::uint64_t Earlier, const std::uint64_t Later)
        -> std::int64_t
    {
        if (Later >= Earlier)
            return static_cast<std::int64_t>(ScaleTicks(Later - Earlier));
        return -static_cast<std::int64_t>(ScaleTicks(Earlier - Later));
    }
} // namespace Prism::Testing::RawUdpQpcTrace
