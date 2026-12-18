/**
 * @file Ascii.hpp
 * @brief 无 locale 依赖的 ASCII 文本比较、裁剪、域名模式与端口解析工具。
 */
#pragma once

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace Prism::Text
{
    /** @brief 解析后的主机视图与数值端口；视图仅在原输入存活期间有效。 */
    struct HostPortView final
    {
        /** @brief 借用的主机文本，不含 IPv6 方括号。 */
        std::string_view Host;
        /** @brief 已校验的非零端口号。 */
        std::uint16_t Port{0};
    };

    /**
     * @brief 将 ASCII 大写字母转换为小写字母，其余字节保持不变。
     * @param Value 待转换的字节。
     * @return 转换后的字节。
     */
    [[nodiscard]] constexpr auto ToLowerAscii(const char Value) noexcept
        -> char
    {
        if (Value >= 'A' && Value <= 'Z')
        {
            return static_cast<char>(Value + ('a' - 'A'));
        }
        return Value;
    }

    /**
     * @brief 按 ASCII 大小写折叠逐字节比较文本。
     * @param Left 调用期间借用的左侧文本。
     * @param Right 调用期间借用的右侧文本。
     * @return 折叠后长度和字节均相等时返回 true，否则返回 false。
     */
    [[nodiscard]] constexpr auto EqualsInsensitive(const std::string_view Left,
        const std::string_view Right) noexcept
        -> bool
    {
        if (Left.size() != Right.size())
        {
            return false;
        }
        for (std::size_t Index = 0U; Index < Left.size(); ++Index)
        {
            if (ToLowerAscii(Left[Index]) != ToLowerAscii(Right[Index]))
            {
                return false;
            }
        }
        return true;
    }

    /**
     * @brief 裁剪文本首尾的 ASCII 水平空白（空格与制表符）。
     * @param Value 调用期间借用的文本。
     * @return 指向原存储的裁剪视图。
     */
    [[nodiscard]] constexpr auto TrimAscii(std::string_view Value) noexcept
        -> std::string_view
    {
        while (!Value.empty() && (Value.front() == ' ' || Value.front() == '\t'))
        {
            Value.remove_prefix(1U);
        }
        while (!Value.empty() && (Value.back() == ' ' || Value.back() == '\t'))
        {
            Value.remove_suffix(1U);
        }
        return Value;
    }

    /**
     * @brief 去除域名视图末尾连续的点号。
     * @param Value 调用期间借用的域名文本。
     * @return 指向原存储的去尾点视图。
     */
    [[nodiscard]] constexpr auto StripTrailingDots(std::string_view Value) noexcept
        -> std::string_view
    {
        while (!Value.empty() && Value.back() == '.')
        {
            Value.remove_suffix(1U);
        }
        return Value;
    }

    /**
     * @brief 检查主机名是否匹配精确域名或单标签通配符模式。
     * @param Pattern 借用的域名或 *.example.com 模式。
     * @param Host 借用的客户端主机名。
     * @return 去除末尾点号并忽略 ASCII 大小写匹配时返回 true，否则返回 false。
     */
    [[nodiscard]] constexpr auto MatchesDomainPattern(const std::string_view Pattern,
        const std::string_view Host) noexcept
        -> bool
    {
        const auto CleanHost = StripTrailingDots(Host);
        const auto CleanPattern = StripTrailingDots(Pattern);
        if (CleanHost.empty() || CleanPattern.empty())
        {
            return false;
        }
        if (EqualsInsensitive(CleanHost, CleanPattern))
        {
            return true;
        }
        if (CleanPattern.size() > 2U && CleanPattern[0] == '*' && CleanPattern[1] == '.')
        {
            const auto Suffix = CleanPattern.substr(1U);
            if (CleanHost.size() > Suffix.size())
            {
                const auto PrefixLen = CleanHost.size() - Suffix.size();
                if (CleanHost.substr(0U, PrefixLen).find('.') == std::string_view::npos &&
                    EqualsInsensitive(CleanHost.substr(PrefixLen), Suffix))
                {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * @brief 严格解析十进制非零 TCP/UDP 端口号。
     * @param Value 调用期间借用的端口文本。
     * @return 数值在 1 到 65535 且无多余字符时返回端口，否则返回空值。
     */
    [[nodiscard]] inline auto ParsePort(const std::string_view Value) noexcept
        -> std::optional<std::uint16_t>
    {
        if (Value.empty())
        {
            return std::nullopt;
        }
        std::uint32_t Port = 0U;
        const auto [End, Error] = std::from_chars(Value.data(), Value.data() + Value.size(), Port);
        if (Error != std::errc{} || End != Value.data() + Value.size() || Port == 0U || Port > 65535U)
        {
            return std::nullopt;
        }
        return static_cast<std::uint16_t>(Port);
    }

    /**
     * @brief 解析 host:port 或带方括号 IPv6 的目标文本。
     * @param Value 调用期间借用的目标文本。
     * @param DefaultPort 未显式提供端口时使用的默认端口；为空时要求必须提供端口。
     * @return 解析成功时返回借用主机视图与端口，否则返回空值。
     */
    [[nodiscard]] inline auto ParseHostPort(const std::string_view Value,
        const std::optional<std::uint16_t> DefaultPort = std::nullopt) noexcept
        -> std::optional<HostPortView>
    {
        if (Value.empty())
        {
            return std::nullopt;
        }
        if (Value.front() == '[')
        {
            const auto Close = Value.find(']');
            if (Close == std::string_view::npos)
            {
                return std::nullopt;
            }
            const auto Host = Value.substr(1U, Close - 1U);
            if (Host.empty())
            {
                return std::nullopt;
            }
            if (Close + 1U == Value.size())
            {
                if (DefaultPort)
                {
                    return HostPortView{Host, *DefaultPort};
                }
                return std::nullopt;
            }
            if (Value[Close + 1U] != ':')
            {
                return std::nullopt;
            }
            const auto Port = ParsePort(Value.substr(Close + 2U));
            if (!Port)
            {
                return std::nullopt;
            }
            return HostPortView{Host, *Port};
        }
        const auto Colon = Value.rfind(':');
        if (Colon == std::string_view::npos)
        {
            if (DefaultPort)
            {
                return HostPortView{Value, *DefaultPort};
            }
            return std::nullopt;
        }
        if (Colon == 0U || Colon + 1U >= Value.size() || Value.find(':') != Colon)
        {
            return std::nullopt;
        }
        const auto Port = ParsePort(Value.substr(Colon + 1U));
        if (!Port)
        {
            return std::nullopt;
        }
        return HostPortView{Value.substr(0U, Colon), *Port};
    }

    /**
     * @brief 校验并小写化仅含 ASCII 字母、数字、连字符和下划线的标识文本。
     * @param Value 调用期间借用的标识文本。
     * @return 非空且字符合法时返回小写副本，否则返回空字符串。
     */
    [[nodiscard]] inline auto NormalizeIdentifier(const std::string_view Value)
        -> std::string
    {
        if (Value.empty())
        {
            return {};
        }
        std::string Result;
        Result.reserve(Value.size());
        for (const auto Character : Value)
        {
            const auto Byte = static_cast<unsigned char>(Character);
            const bool Letter = (Byte >= 'A' && Byte <= 'Z') || (Byte >= 'a' && Byte <= 'z');
            const bool Digit = Byte >= '0' && Byte <= '9';
            if (!Letter && !Digit && Byte != '-' && Byte != '_')
            {
                return {};
            }
            Result.push_back(ToLowerAscii(Character));
        }
        return Result;
    }
} // namespace Prism::Text
