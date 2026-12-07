/** @file FieldText.hpp
 * @brief HTTP/1.1 字段共用的 ASCII 字节规则。
 */
#pragma once

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <optional>
#include <string_view>
#include <system_error>

namespace Prism::Http11::FieldText
{
    namespace Detail
    {
        inline constexpr std::uint8_t DigitBit{1U << 0U};
        inline constexpr std::uint8_t TokenBit{1U << 1U};
        inline constexpr std::uint8_t FieldValueBit{1U << 2U};

        /** @brief 构造 256 个 ASCII 字节的分类掩码表。 */
        [[nodiscard]] constexpr auto BuildByteFlags() noexcept
            -> std::array<std::uint8_t, 256>
        {
            std::array<std::uint8_t, 256> Table{};
            for (std::size_t Byte = 0; Byte < 256U; ++Byte)
            {
                std::uint8_t Flags = 0U;
                if (Byte >= '0' && Byte <= '9')
                {
                    Flags |= DigitBit | TokenBit;
                }
                else if ((Byte >= 'A' && Byte <= 'Z') || (Byte >= 'a' && Byte <= 'z'))
                {
                    Flags |= TokenBit;
                }
                if (Byte == '\t' || (Byte >= 0x20U && Byte != 0x7fU))
                {
                    Flags |= FieldValueBit;
                }
                Table[Byte] = Flags;
            }
            for (const char Punct : std::string_view{"!#$%&'*+-.^_`|~"})
            {
                Table[static_cast<unsigned char>(Punct)] |= TokenBit;
            }
            return Table;
        }

        /** @brief 构造 256 个字节的 ASCII 小写折叠查找表。 */
        [[nodiscard]] constexpr auto BuildLowerTable() noexcept
            -> std::array<char, 256>
        {
            std::array<char, 256> Table{};
            for (std::size_t Byte = 0; Byte < 256U; ++Byte)
            {
                if (Byte >= 'A' && Byte <= 'Z')
                {
                    Table[Byte] = static_cast<char>(Byte + ('a' - 'A'));
                }
                else
                {
                    Table[Byte] = static_cast<char>(Byte);
                }
            }
            return Table;
        }

        inline constexpr auto ByteFlags = BuildByteFlags();
        inline constexpr auto LowerTable = BuildLowerTable();
    } // namespace Detail

    /** @brief 判断字节是否是 ASCII 十进制数字。
     * @param Value 待检查字节。
     * @return 是十进制数字时返回 true。
     */
    [[nodiscard]] constexpr auto IsDigit(const char Value) noexcept
        -> bool
    {
        return (Detail::ByteFlags[static_cast<unsigned char>(Value)] & Detail::DigitBit) != 0U;
    }

    /** @brief 判断字节能否出现在字段名或构建名中。
     * @param Value 待检查字节。
     * @return 是 HTTP token 字符时返回 true。
     */
    [[nodiscard]] constexpr auto IsTokenChar(const char Value) noexcept
        -> bool
    {
        return (Detail::ByteFlags[static_cast<unsigned char>(Value)] & Detail::TokenBit) != 0U;
    }

    /** @brief 判断原始字段值是否允许这个字节。
     * @param Value 待检查字节。
     * @return 允许制表符、可打印字符和高位字节。
     */
    [[nodiscard]] constexpr auto IsFieldValueChar(const char Value) noexcept
        -> bool
    {
        return (Detail::ByteFlags[static_cast<unsigned char>(Value)] & Detail::FieldValueBit) != 0U;
    }

    /** @brief 检查完整的 HTTP token。
     * @param Value 待检查文本。
     * @return 非空且每个字节均为 token 字符时返回 true。
     */
    [[nodiscard]] constexpr auto IsToken(const std::string_view Value) noexcept
        -> bool
    {
        return !Value.empty() && std::all_of(Value.begin(), Value.end(), IsTokenChar);
    }

    /** @brief 校验字段行并借出字段名和原始值。
     * @param Line 不含行结束符的字段行，使用视图期间须保持有效。
     * @param[out] Name 成功时接收冒号前的字段名。
     * @param[out] RawValue 成功时接收冒号后的原始字节。
     * @return 名称与值均合法时返回 true，否则返回 false。
     */
    [[nodiscard]] constexpr auto SplitField(const std::string_view Line, std::string_view& Name,
        std::string_view& RawValue) noexcept
        -> bool
    {
        const auto Colon = Line.find(':');
        if (Colon == std::string_view::npos || !IsToken(Line.substr(0, Colon)))
        {
            return false;
        }
        const auto Value = Line.substr(Colon + 1U);
        if (!std::all_of(Value.begin(), Value.end(), IsFieldValueChar))
        {
            return false;
        }
        Name = Line.substr(0, Colon);
        RawValue = Value;
        return true;
    }

    /** @brief 解析无符号十进制正文长度。
     * @param Value 已裁剪两端空白的字段值。
     * @return 成功时返回字节数，空串、非十进制或溢出时返回空值。
     */
    [[nodiscard]] inline auto ParseLength(const std::string_view Value) noexcept
        -> std::optional<std::uint64_t>
    {
        if (Value.empty())
        {
            return std::nullopt;
        }
        std::uint64_t Length = 0;
        const auto End = Value.data() + Value.size();
        const auto [Next, ErrorCode] = std::from_chars(Value.data(), End, Length);
        if (ErrorCode != std::errc{} || Next != End)
        {
            return std::nullopt;
        }
        return Length;
    }

    /** @brief 从两端裁掉空格和制表符。
     * @param Value 原始字段视图。
     * @return 借用原始存储的子串，全空白时视图位于原文末端。
     */
    [[nodiscard]] constexpr auto TrimOws(std::string_view Value) noexcept
        -> std::string_view
    {
        constexpr std::string_view Ows{" \t"};
        const auto Start = Value.find_first_not_of(Ows);
        if (Start == std::string_view::npos)
        {
            return Value.substr(Value.size());
        }
        return Value.substr(Start, Value.find_last_not_of(Ows) - Start + 1U);
    }

    /** @brief 将 ASCII 大写字母折叠成对应的小写字母。
     * @param Value 待比较字节。
     * @return 小写字母或原字节。
     */
    [[nodiscard]] constexpr auto FoldAscii(const char Value) noexcept
        -> char
    {
        return Detail::LowerTable[static_cast<unsigned char>(Value)];
    }

    /** @brief 按 ASCII 大小写折叠比较两个等长字段。
     * @param Left 左侧文本。
     * @param Right 右侧文本。
     * @return 长度和折叠后的每个字节都相等时返回 true。
     */
    [[nodiscard]] constexpr auto EqualAscii(const std::string_view Left,
        const std::string_view Right) noexcept
        -> bool
    {
        return std::equal(Left.begin(), Left.end(), Right.begin(), Right.end(),
            [](const char A, const char B) { return FoldAscii(A) == FoldAscii(B); });
    }

    /** @brief 比较 Content-Type 的媒体类型部分。
     * @param Value 当前 Content-Type 字段值。
     * @param Expected 待匹配的媒体类型，不含参数。
     * @return 字段非空且裁剪后的媒体类型按 ASCII 忽略大小写相等时返回 true。
     */
    [[nodiscard]] constexpr auto MatchesMediaType(const std::string_view Value,
        const std::string_view Expected) noexcept
        -> bool
    {
        return !Value.empty() && EqualAscii(TrimOws(Value.substr(0, Value.find(';'))), Expected);
    }
} // namespace Prism::Http11::FieldText
