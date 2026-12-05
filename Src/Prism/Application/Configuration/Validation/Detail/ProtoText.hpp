/** @file ProtoText.hpp @brief 协议模式、标识和服务端名称的文本检查。 */
#pragma once

#include <cstddef>
#include <string_view>

namespace Prism::Application::Configuration::Validation
{
    /**
     * @brief 判断文本是否为支持的多路复用模式。
     * @param Mode 待比较的模式文本。
     * @return 严格等于 Auto、Smux、Yamux 或 H2Mux 时为 true，否则为 false。
     */
    [[nodiscard]] inline auto IsMuxMode(const std::string_view Mode) noexcept
        -> bool
    {
        return Mode == "Auto" || Mode == "Smux" || Mode == "Yamux" || Mode == "H2Mux";
    }

    /**
     * @brief 判断文本是否为支持的 XHTTP 模式。
     * @param Mode 待比较的模式文本。
     * @return 严格等于 StreamOne、StreamUp 或 PacketUp 时为 true，否则为 false。
     */
    [[nodiscard]] inline auto IsXhttpMode(const std::string_view Mode) noexcept
        -> bool
    {
        return Mode == "StreamOne" || Mode == "StreamUp" || Mode == "PacketUp";
    }

    /**
     * @brief 检查宽松 UUID 文本是否表示 16 字节值。
     * @param Value 可任意穿插连字符的待检查文本。
     * @return 忽略全部连字符后恰有 32 个十六进制数字时为 true，否则为 false。
     */
    [[nodiscard]] inline auto IsValidUuidText(const std::string_view Value) noexcept
        -> bool
    {
        std::size_t Bytes = 0;
        int High = -1;
        for (const char Character : Value)
        {
            if (Character == '-')
            {
                continue;
            }
            const auto Digit = [](const char Value) noexcept -> int
            {
                if (Value >= '0' && Value <= '9')
                    return Value - '0';
                if (Value >= 'a' && Value <= 'f')
                    return Value - 'a' + 10;
                if (Value >= 'A' && Value <= 'F')
                    return Value - 'A' + 10;
                return -1;
            }(Character);
            if (Digit < 0)
            {
                return false;
            }
            if (High < 0)
            {
                High = Digit;
            }
            else
            {
                ++Bytes;
                High = -1;
            }
        }
        return Bytes == 16U && High < 0;
    }

    /**
     * @brief 判断字符是否为 ASCII 字母或数字。
     * @param Character 待检查字符。
     * @return 位于 A-Z、a-z 或 0-9 范围内时为 true，否则为 false。
     */
    [[nodiscard]] inline auto IsAsciiAlphaNumeric(const char Character) noexcept
        -> bool
    {
        return (Character >= 'a' && Character <= 'z') || (Character >= 'A' && Character <= 'Z') ||
            (Character >= '0' && Character <= '9');
    }

    /**
     * @brief 判断字符是否为 ASCII 十六进制数字。
     * @param Character 待检查字符。
     * @return 位于 0-9、A-F 或 a-f 范围内时为 true，否则为 false。
     */
    [[nodiscard]] inline auto IsAsciiHex(const char Character) noexcept
        -> bool
    {
        return (Character >= '0' && Character <= '9') || (Character >= 'a' && Character <= 'f') ||
            (Character >= 'A' && Character <= 'F');
    }

    /**
     * @brief 将 ASCII 大写字母转换为小写。
     * @param Character 待转换字符。
     * @return 大写 ASCII 字母的小写形式；其余字符原样返回。
     */
    [[nodiscard]] inline auto ToAsciiLower(const char Character) noexcept
        -> char
    {
        if (Character >= 'A' && Character <= 'Z')
        {
            return static_cast<char>(Character + ('a' - 'A'));
        }
        return Character;
    }

    /**
     * @brief 按 ASCII 规则比较两个文本且忽略字母大小写。
     * @param Left 左侧待比较文本。
     * @param Right 右侧待比较文本。
     * @return 长度相同且每个 ASCII 大写字母归一后均相等时为 true，否则为 false。
     */
    [[nodiscard]] inline auto EqualAsciiInsensitive(const std::string_view Left,
                                                    const std::string_view Right) noexcept
        -> bool
    {
        if (Left.size() != Right.size())
        {
            return false;
        }
        for (std::size_t Index = 0; Index < Left.size(); ++Index)
        {
            if (ToAsciiLower(Left[Index]) != ToAsciiLower(Right[Index]))
            {
                return false;
            }
        }
        return true;
    }

    /**
     * @brief 检查服务端名称模式是否符合当前配置规则。
     * @param Name 待检查的服务端名称模式。
     * @param AllowWildcard 是否允许单个前导星号点号通配符。
     * @return 原文本不超过 253 字节，且各标签非空、不超过 63 字节、首尾不是连字符、
     *         仅含 ASCII 字母数字或连字符时为 true；允许通配符时以 *. 开头也可通过。
     */
    [[nodiscard]] inline auto IsValidServerNamePattern(std::string_view Name,
                                                       const bool AllowWildcard) noexcept
        -> bool
    {
        if (Name.size() > 253U)
        {
            return false;
        }
        if (Name.starts_with("*."))
        {
            if (!AllowWildcard)
            {
                return false;
            }
            Name.remove_prefix(2U);
        }
        else if (Name.find('*') != std::string_view::npos)
        {
            return false;
        }
        if (Name.empty())
        {
            return false;
        }

        std::size_t LabelStart = 0;
        while (LabelStart < Name.size())
        {
            const auto Dot = Name.find('.', LabelStart);
            std::size_t LabelEnd;
            if (Dot == std::string_view::npos)
            {
                LabelEnd = Name.size();
            }
            else
            {
                LabelEnd = Dot;
            }
            const auto Label = Name.substr(LabelStart, LabelEnd - LabelStart);
            if (Label.empty() || Label.size() > 63U || Label.front() == '-' || Label.back() == '-')
            {
                return false;
            }
            for (const auto Character : Label)
            {
                if (!IsAsciiAlphaNumeric(Character) && Character != '-')
                {
                    return false;
                }
            }
            if (Dot == std::string_view::npos)
            {
                return true;
            }
            LabelStart = Dot + 1U;
        }
        return false;
    }

} // namespace Prism::Application::Configuration::Validation
