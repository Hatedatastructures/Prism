/**
 * @file Valid.hpp
 * @brief WebSocket 文本及关闭帧载荷校验。
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace Prism::Ws::Detail
{
    /**
     * @brief 校验文本消息及关闭原因使用的完整 UTF-8。
     * @param Data 待校验的字节。
     * @return 为完整有效 UTF-8 时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto IsValidUtf8(std::span<const std::byte> Data) noexcept
        -> bool
    {
        std::size_t Index = 0;
        while (Index < Data.size())
        {
            const auto First = std::to_integer<std::uint8_t>(Data[Index]);
            if (First <= 0x7FU)
            {
                ++Index;
                continue;
            }
            std::size_t Width = 0;
            std::uint8_t SecondMin = 0x80U;
            std::uint8_t SecondMax = 0xBFU;
            if (First >= 0xC2U && First <= 0xDFU)
            {
                Width = 2;
            }
            else if (First >= 0xE0U && First <= 0xEFU)
            {
                Width = 3;
                if (First == 0xE0U)
                {
                    SecondMin = 0xA0U;
                }
                else if (First == 0xEDU)
                {
                    SecondMax = 0x9FU;
                }
            }
            else if (First >= 0xF0U && First <= 0xF4U)
            {
                Width = 4;
                if (First == 0xF0U)
                {
                    SecondMin = 0x90U;
                }
                else if (First == 0xF4U)
                {
                    SecondMax = 0x8FU;
                }
            }
            else
            {
                return false;
            }
            if (Data.size() - Index < Width)
            {
                return false;
            }
            const auto Second = std::to_integer<std::uint8_t>(Data[Index + 1]);
            if (Second < SecondMin || Second > SecondMax)
            {
                return false;
            }
            for (std::size_t Offset = 2; Offset < Width; ++Offset)
            {
                const auto Byte = std::to_integer<std::uint8_t>(Data[Index + Offset]);
                if (Byte < 0x80U || Byte > 0xBFU)
                {
                    return false;
                }
            }
            Index += Width;
        }
        return true;
    }

    /**
     * @brief 校验 WebSocket 关闭码及可选关闭原因。
     * @param Data 关闭帧载荷；空载荷允许不带关闭码。
     * @return 载荷为空或关闭码和 UTF-8 原因均有效时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto IsValidClosePayload(std::span<const std::byte> Data) noexcept
        -> bool
    {
        if (Data.empty())
        {
            return true;
        }
        if (Data.size() == 1)
        {
            return false;
        }
        const auto Code = static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(Data[0])) << 8 |
            std::to_integer<std::uint8_t>(Data[1]);
        const bool StandardCode = Code >= 1000U && Code <= 1003U;
        const bool ProtocolCode = Code >= 1007U && Code <= 1011U;
        const bool ApplicationCode = Code >= 3000U && Code <= 4999U;
        if (!StandardCode && !ProtocolCode && !ApplicationCode)
        {
            return false;
        }
        return IsValidUtf8(Data.subspan(2));
    }
} // namespace Prism::Ws::Detail
