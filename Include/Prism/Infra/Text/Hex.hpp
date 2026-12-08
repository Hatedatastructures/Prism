/**
 * @file Hex.hpp
 * @brief 大小写十六进制字符查找与构建辅助。
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

namespace Prism::Text
{
    /** @brief 小写十六进制字符表。 */
    inline constexpr char HexLowerDigits[] = "0123456789abcdef";

    /** @brief 大写十六进制字符表。 */
    inline constexpr char HexUpperDigits[] = "0123456789ABCDEF";

    /**
     * @brief 解析单个十六进制字符为四位数值。
     * @param Character 待解析的 ASCII 字符。
     * @return 合法字符返回 0 到 15；非法字符返回 -1。
     */
    [[nodiscard]] constexpr auto HexNibble(const char Character) noexcept
        -> int
    {
        if (Character >= '0' && Character <= '9')
        {
            return Character - '0';
        }
        if (Character >= 'a' && Character <= 'f')
        {
            return Character - 'a' + 10;
        }
        if (Character >= 'A' && Character <= 'F')
        {
            return Character - 'A' + 10;
        }
        return -1;
    }

    /**
     * @brief 将字节序列构建为定长小写十六进制字符数组。
     * @tparam Size 输入字节数。
     * @param Bytes 待构建的定长字节数组。
     * @return 包含 Size * 2 个小写十六进制字符的数组。
     */
    template <std::size_t Size>
    [[nodiscard]] inline auto EncodeHexLowerArray(const std::array<std::uint8_t, Size>& Bytes) noexcept
        -> std::array<char, Size * 2U>
    {
        std::array<char, Size * 2U> Result{};
        for (std::size_t Index = 0; Index < Size; ++Index)
        {
            const auto Byte = Bytes[Index];
            Result[Index * 2U] = HexLowerDigits[(Byte >> 4U) & 0x0FU];
            Result[Index * 2U + 1U] = HexLowerDigits[Byte & 0x0FU];
        }
        return Result;
    }

    /**
     * @brief 将字节视图构建为小写十六进制字符串。
     * @param Bytes 待构建字节序列。
     * @return 拥有小写十六进制文本的字符串。
     */
    [[nodiscard]] inline auto EncodeHexLower(const std::span<const std::uint8_t> Bytes)
        -> std::string
    {
        std::string Output;
        Output.resize(Bytes.size() * 2U);
        for (std::size_t Index = 0; Index < Bytes.size(); ++Index)
        {
            const auto Byte = Bytes[Index];
            Output[Index * 2U] = HexLowerDigits[(Byte >> 4U) & 0x0FU];
            Output[Index * 2U + 1U] = HexLowerDigits[Byte & 0x0FU];
        }
        return Output;
    }
} // namespace Prism::Text
