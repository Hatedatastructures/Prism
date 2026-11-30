/**
 * @file Ss2022UdpBenchSupport.hpp
 * @brief SS2022 UDP benchmark payload identity and offered-rate helpers.
 */

#pragma once

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "RawUdpQpcTrace.hpp"

namespace Prism::Testing::Ss2022UdpBenchDetail
{
    [[nodiscard]] inline auto HasUniquePayloadIdentity(const std::size_t PayloadBytes,
        const std::size_t WarmupPackets, const std::size_t MeasuredPackets) noexcept -> bool
    {
        if (PayloadBytes >= sizeof(std::uint64_t))
        {
            return true;
        }
        const auto Capacity = std::uint64_t{1} << (PayloadBytes * 8U);
        return static_cast<std::uint64_t>(std::max(WarmupPackets, MeasuredPackets)) < Capacity;
    }

    [[nodiscard]] inline auto MakePayload(const std::size_t PacketIndex, const std::size_t Size)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> Payload(Size);
        for (std::size_t Offset = 0; Offset < Payload.size(); ++Offset)
        {
            Payload[Offset] =
                static_cast<std::uint8_t>((PacketIndex * 131U + Offset * 17U + (PacketIndex >> 7U)) & 0xFFU);
        }
        const auto IdentityOffset = Size >= RawUdpQpcTrace::HeaderBytes + sizeof(PacketIndex)
            ? RawUdpQpcTrace::HeaderBytes
            : std::size_t{0U};
        const auto IdentityBytes = std::min(Size, sizeof(PacketIndex));
        for (std::size_t Offset = 0U; Offset < IdentityBytes; ++Offset)
        {
            Payload[IdentityOffset + Offset] =
                static_cast<std::uint8_t>(static_cast<std::uint64_t>(PacketIndex) >> (Offset * 8U));
        }
        return Payload;
    }

    [[nodiscard]] inline auto Fingerprint(const std::span<const std::uint8_t> Payload,
        const std::size_t Offset = 0) -> std::uint64_t
    {
        std::uint64_t Value = 14695981039346656037ULL;
        for (const auto Byte : Payload.subspan(Offset))
        {
            Value ^= Byte;
            Value *= 1099511628211ULL;
        }
        return Value;
    }

    [[nodiscard]] inline auto ScheduleOffset(const std::size_t Index, const std::uint64_t OfferedPps)
        -> std::chrono::nanoseconds
    {
        if (OfferedPps == 0U)
        {
            return {};
        }
        const auto WholeSeconds = static_cast<std::uint64_t>(Index) / OfferedPps;
        const auto Remainder = static_cast<std::uint64_t>(Index) % OfferedPps;
        const auto Fraction = (Remainder * 1'000'000'000ULL) / OfferedPps;
        return std::chrono::seconds(WholeSeconds) + std::chrono::nanoseconds(Fraction);
    }
} // namespace Prism::Testing::Ss2022UdpBenchDetail
