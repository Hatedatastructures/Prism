/**
 * @file UdpTrace.hpp
 * @brief Raw UDP 客户端与回显目标共享的时钟跟踪头。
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
    /** @brief 跟踪头的固定字节数。 */
    inline constexpr std::size_t HeaderBytes = 40;
    /** @brief 序号字段的字节偏移。 */
    inline constexpr std::size_t SequenceOffset = 8;
    /** @brief 客户端发送时钟字段的字节偏移。 */
    inline constexpr std::size_t ClientSendStartOffset = 16;
    /** @brief 目标接收时钟字段的字节偏移。 */
    inline constexpr std::size_t TargetReceiveOffset = 24;
    /** @brief 目标发送时钟字段的字节偏移。 */
    inline constexpr std::size_t TargetSendStartOffset = 32;
    /** @brief 标记原始 UDP 跟踪头的固定字节序列。 */
    inline constexpr std::array<std::uint8_t, 8> Magic{'R', 'A', 'W', 'Q', 'P', 'C', '0', '1'};

    /** @brief 从跟踪头读出的序号和各阶段时钟计数。 */
    struct TargetClock final
    {
        /** @brief 数据报序号。 */
        std::uint64_t Sequence{0};
        /** @brief 客户端发送前读取的时钟计数。 */
        std::uint64_t ClientSendStart{0};
        /** @brief 目标端接收时读取的时钟计数。 */
        std::uint64_t TargetReceive{0};
        /** @brief 目标端发送前读取的时钟计数。 */
        std::uint64_t TargetSendStart{0};
    };

    /**
     * @brief 读取当前平台的单调时钟计数。
     * @return Windows 返回 QPC 计数，其他平台返回 steady_clock 纳秒计数；读取失败时抛出异常。
     */
    [[nodiscard]] inline auto Now()
        -> std::uint64_t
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

    /**
     * @brief 获取 Now 使用的每秒计数。
     * @return Windows 返回 QPC 频率，其他平台返回十亿；读取失败时抛出异常。
     */
    [[nodiscard]] inline auto Frequency()
        -> std::uint64_t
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

    /**
     * @brief 按小端序写入 64 位数值。
     * @param[out] Buffer 目标缓冲，须容纳从 Offset 开始的八个字节。
     * @param Offset 从零开始的字节偏移。
     * @param Value 待写入的数值。
     */
    inline auto StoreU64(const std::span<std::uint8_t> Buffer, const std::size_t Offset,
        const std::uint64_t Value)
        -> void
    {
        for (std::size_t Index = 0; Index < sizeof(Value); ++Index)
            Buffer[Offset + Index] = static_cast<std::uint8_t>(Value >> (Index * 8U));
    }

    /**
     * @brief 按小端序读取 64 位数值。
     * @param Buffer 源缓冲，须包含从 Offset 开始的八个字节。
     * @param Offset 从零开始的字节偏移。
     * @return 读取的数值。
     */
    [[nodiscard]] inline auto LoadU64(const std::span<const std::uint8_t> Buffer, const std::size_t Offset)
        -> std::uint64_t
    {
        std::uint64_t Value = 0;
        for (std::size_t Index = 0; Index < sizeof(Value); ++Index)
            Value |= static_cast<std::uint64_t>(Buffer[Offset + Index]) << (Index * 8U);
        return Value;
    }

    /**
     * @brief 检查缓冲长度和跟踪头标记。
     * @param Buffer 待检查的数据报载荷。
     * @return 长度足够且标记匹配时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto HasHeader(const std::span<const std::uint8_t> Buffer)
        -> bool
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

    /**
     * @brief 写入客户端序号、发送计数和空的目标时间字段。
     * @param[out] Buffer 待写入的载荷；长度不足时抛出 invalid_argument。
     * @param Sequence 本次数据报序号。
     * @param ClientSendStart 客户端发送前读取的时钟计数。
     */
    inline auto WriteClientHeader(const std::span<std::uint8_t> Buffer, const std::uint64_t Sequence,
        const std::uint64_t ClientSendStart)
        -> void
    {
        if (Buffer.size() < HeaderBytes)
            throw std::invalid_argument("raw UDP trace payload is smaller than its header");
        std::copy(Magic.begin(), Magic.end(), Buffer.begin());
        StoreU64(Buffer, SequenceOffset, Sequence);
        StoreU64(Buffer, ClientSendStartOffset, ClientSendStart);
        StoreU64(Buffer, TargetReceiveOffset, 0);
        StoreU64(Buffer, TargetSendStartOffset, 0);
    }

    /**
     * @brief 为已有跟踪头写入目标端的接收和发送计数。
     * @param[in,out] Buffer 待更新的载荷；没有有效跟踪头时保持不变。
     * @param TargetReceive 目标端接收时的时钟计数。
     * @param TargetSendStart 目标端发送前的时钟计数。
     */
    inline auto WriteTargetHeader(const std::span<std::uint8_t> Buffer, const std::uint64_t TargetReceive,
        const std::uint64_t TargetSendStart)
        -> void
    {
        if (!HasHeader(Buffer))
            return;
        StoreU64(Buffer, TargetReceiveOffset, TargetReceive);
        StoreU64(Buffer, TargetSendStartOffset, TargetSendStart);
    }

    /**
     * @brief 读取跟踪头中的序号和时钟字段。
     * @param Buffer 待检查的数据报载荷。
     * @return 标记及长度有效时返回字段，否则返回空值。
     */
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

    /**
     * @brief 将时钟计数差按频率换算并四舍五入为纳秒。
     * @param Ticks 待换算的计数差；换算结果须可由 llround 表示。
     * @return 换算后的纳秒数；频率读取失败时抛出异常。
     */
    [[nodiscard]] inline auto ScaleTicks(const std::uint64_t Ticks)
        -> std::uint64_t
    {
        return static_cast<std::uint64_t>(std::llround(
            static_cast<long double>(Ticks) * 1'000'000'000.0L / static_cast<long double>(Frequency())));
    }

    /**
     * @brief 计算两个时钟计数的有符号纳秒差。
     * @param Earlier 起始计数。
     * @param Later 结束计数。
     * @return 结束减起始的纳秒差；换算与频率读取限制同 ScaleTicks。
     */
    [[nodiscard]] inline auto DeltaNanoseconds(const std::uint64_t Earlier, const std::uint64_t Later)
        -> std::int64_t
    {
        if (Later >= Earlier)
            return static_cast<std::int64_t>(ScaleTicks(Later - Earlier));
        return -static_cast<std::int64_t>(ScaleTicks(Earlier - Later));
    }
} // namespace Prism::Testing::RawUdpQpcTrace
