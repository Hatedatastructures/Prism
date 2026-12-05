/**
 * @file Protocol.hpp
 * @brief 与具体 builtin 无关的协议字段和网络文本规则。
 */
#pragma once

#include <Prism/Application/Configuration/Validation/Detail/Common.hpp>
#include <Prism/Application/Configuration/Validation/Detail/ProtoText.hpp>

#include <boost/asio/ip/address.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace Prism::Application::Configuration::Validation
{

    /** @brief 指定服务端名称集合是否必须提供元素。 */
    enum class ServerNameRequirement : std::uint8_t
    {
        /** @brief 允许名称集合为空。 */
        Optional,

        /** @brief 要求名称集合至少提供一个元素。 */
        Required,
    };

    /** @brief 指定服务端名称是否必需及允许的匹配形式。 */
    struct ServerNameValidationPolicy final
    {
        /** @brief 名称集合为空时的要求。 */
        ServerNameRequirement Requirement{ServerNameRequirement::Optional};

        /** @brief 是否允许以 *. 开头的单个前导通配符。 */
        bool AllowWildcard{false};

        /** @brief 是否允许空字符串表示不发送 SNI。 */
        bool AllowNoSni{false};
    };

    /**
     * @brief 按策略校验服务端名称集合。
     * @param Names 待校验的服务端名称或空 SNI 标记。
     * @param Path 名称集合的配置路径。
     * @param Policy 集合必需性、通配符和空 SNI 策略。
     * @return 全部名称符合策略时成功；缺少必需集合或元素无效时返回配置错误。
     */
    [[nodiscard]] inline auto ValidateServerNames(const std::vector<std::string>& Names,
                                                  const std::string& Path,
                                                  const ServerNameValidationPolicy Policy)
        -> Result
    {
        if (Names.empty())
        {
            if (Policy.Requirement == ServerNameRequirement::Required)
            {
                return Failure(ConfigurationErrorCode::MissingField, Path,
                               "at least one ServerName is required");
            }
            return {};
        }
        for (std::size_t Index = 0; Index < Names.size(); ++Index)
        {
            if (Policy.AllowNoSni && Names[Index].empty())
            {
                continue;
            }
            if (!IsValidServerNamePattern(Names[Index], Policy.AllowWildcard))
            {
                return Failure(ConfigurationErrorCode::InvalidValue, Path + "[" + std::to_string(Index) + "]",
                               "ServerName must be a valid DNS name or supported wildcard");
            }
        }
        return {};
    }

    /**
     * @brief 校验 ALPN 标识列表。
     * @param Alpn 待校验的 ALPN 标识列表。
     * @param Path 列表的配置路径。
     * @return 空列表或每个标识均为 1 至 255 字节可见 ASCII 时成功；否则返回配置错误。
     */
    [[nodiscard]] inline auto ValidateAlpnList(const std::vector<std::string>& Alpn, const std::string& Path)
        -> Result
    {
        for (std::size_t Index = 0; Index < Alpn.size(); ++Index)
        {
            const auto& Protocol = Alpn[Index];
            if (Protocol.empty() || Protocol.size() > 255U)
            {
                return Failure(ConfigurationErrorCode::InvalidValue, Path + "[" + std::to_string(Index) + "]",
                               "ALPN identifiers must contain between 1 and 255 bytes");
            }
            for (const auto Byte : Protocol)
            {
                const auto Value = static_cast<unsigned char>(Byte);
                if (Value < 0x21U || Value > 0x7eU)
                {
                    return Failure(ConfigurationErrorCode::InvalidValue,
                                   Path + "[" + std::to_string(Index) + "]",
                                   "ALPN identifiers must use visible ASCII characters");
                }
            }
        }
        return {};
    }

    /**
     * @brief 检查文本是否为 1 至 65535 的完整十进制端口。
     * @param Port 待检查的端口文本。
     * @return 整个文本可解析为 1 至 65535 的十进制数时为 true，否则为 false。
     */
    [[nodiscard]] inline auto IsValidPort(const std::string_view Port) noexcept
        -> bool
    {
        if (Port.empty())
        {
            return false;
        }
        std::uint32_t Value = 0;
        const auto [End, Error] = std::from_chars(Port.data(), Port.data() + Port.size(), Value, 10);
        return Error == std::errc{} && End == Port.data() + Port.size() && Value > 0U &&
            Value <= std::numeric_limits<std::uint16_t>::max();
    }

    /**
     * @brief 检查文本是否为 IP 地址或不含通配符的服务端名称。
     * @param Host 待检查的完整主机文本。
     * @return 可解析为 IP 地址，或符合不允许通配符的名称模式时为 true，否则为 false。
     */
    [[nodiscard]] inline auto IsValidHost(const std::string_view Host)
        -> bool
    {
        if (Host.empty())
        {
            return false;
        }
        boost::system::error_code Error;
        (void)boost::asio::ip::make_address(std::string(Host), Error);
        return !Error || IsValidServerNamePattern(Host, false);
    }

    /**
     * @brief 检查主机与可选或必需的端口组合。
     * @param Value 待检查的 IPv4、IPv6、名称或 host:port 文本。
     * @param RequirePort 是否必须提供端口。
     * @return IPv6 必须使用方括号；非方括号形式至多一个冒号；端口和端口要求
     *         均满足时为 true，否则为 false。
     */
    [[nodiscard]] inline auto IsValidHostPort(const std::string_view Value, const bool RequirePort)
        -> bool
    {
        if (Value.empty())
        {
            return false;
        }
        if (Value.front() == '[')
        {
            const auto Close = Value.find(']');
            if (Close == std::string_view::npos)
            {
                return false;
            }
            boost::system::error_code Error;
            const auto Address =
                boost::asio::ip::make_address(std::string(Value.substr(1U, Close - 1U)), Error);
            if (Error || !Address.is_v6())
            {
                return false;
            }
            const auto Suffix = Value.substr(Close + 1U);
            if (Suffix.empty())
            {
                return !RequirePort;
            }
            return Suffix.front() == ':' && IsValidPort(Suffix.substr(1U));
        }

        const auto Separator = Value.find(':');
        if (Separator == std::string_view::npos)
        {
            return !RequirePort && IsValidHost(Value);
        }
        if (Value.find(':', Separator + 1U) != std::string_view::npos ||
            !IsValidHost(Value.substr(0, Separator)))
        {
            return false;
        }
        return IsValidPort(Value.substr(Separator + 1U));
    }

    /**
     * @brief 校验字段包含有效主机和必需端口。
     * @param Value 待校验的主机和端口文本。
     * @param Path 字段的配置路径。
     * @param Field 用于错误说明的字段名称。
     * @return HostPort 格式有效时成功，否则返回 InvalidValue 配置错误。
     */
    [[nodiscard]] inline auto ValidateHostPort(const std::string& Value, const std::string& Path,
                                               const std::string_view Field)
        -> Result
    {
        if (!IsValidHostPort(Value, true))
        {
            return Failure(ConfigurationErrorCode::InvalidValue, Path,
                           std::string(Field) + " must be a valid host:port target");
        }
        return {};
    }

    /**
     * @brief 校验可省略主机字段及其可选端口。
     * @param Value 待校验的主机文本；空文本表示未配置。
     * @param Path 字段的配置路径。
     * @return 文本为空或包含有效主机及可选端口时成功，否则返回 InvalidValue 配置错误。
     */
    [[nodiscard]] inline auto ValidateOptionalHost(const std::string& Value, const std::string& Path)
        -> Result
    {
        if (!Value.empty() && !IsValidHostPort(Value, false))
        {
            return Failure(ConfigurationErrorCode::InvalidValue, Path,
                           "Host must be a valid host name with an optional port");
        }
        return {};
    }

    /**
     * @brief 校验 HTTP 请求路径文本。
     * @param Value 待校验的 HTTP 路径。
     * @param Path 字段的配置路径。
     * @return 文本以 / 开头，不含 0x00-0x20 或 0x7f 字节、反斜杠、井号，且每个百分号后有两个
     *         十六进制字符时成功；否则返回 InvalidValue 配置错误。
     */
    [[nodiscard]] inline auto ValidateHttpPath(const std::string& Value, const std::string& Path)
        -> Result
    {
        if (Value.empty() || Value.front() != '/')
        {
            return Failure(ConfigurationErrorCode::InvalidValue, Path,
                           "Path must be an absolute HTTP path beginning with /");
        }
        for (std::size_t Index = 0; Index < Value.size(); ++Index)
        {
            const auto Byte = static_cast<unsigned char>(Value[Index]);
            if (Byte <= 0x20U || Byte == 0x7fU || Value[Index] == '\\' || Value[Index] == '#')
            {
                return Failure(ConfigurationErrorCode::InvalidValue, Path,
                               "Path contains an invalid HTTP path character");
            }
            if (Value[Index] == '%')
            {
                if (Index + 2U >= Value.size() || !IsAsciiHex(Value[Index + 1U]) ||
                    !IsAsciiHex(Value[Index + 2U]))
                {
                    return Failure(ConfigurationErrorCode::InvalidValue, Path,
                                   "Path contains an invalid percent escape");
                }
                Index += 2U;
            }
        }
        return {};
    }

    /**
     * @brief 检查文本是否为长度受限的自定义 ASCII 令牌。
     * @param Value 待检查文本。
     * @param MaxLength 允许的最大字节数，边界包含在内。
     * @return 文本非空、长度不超限，且仅含 ASCII 字母数字或 . _ - 时为 true，否则为 false。
     */
    [[nodiscard]] inline auto IsValidToken(const std::string_view Value, const std::size_t MaxLength) noexcept
        -> bool
    {
        if (Value.empty() || Value.size() > MaxLength)
        {
            return false;
        }
        for (const auto Character : Value)
        {
            if (!IsAsciiAlphaNumeric(Character) && Character != '.' && Character != '_' && Character != '-')
            {
                return false;
            }
        }
        return true;
    }

    /**
     * @brief 校验 REALITY ShortId 列表。
     * @param ShortIds 待校验的 ShortId 列表。
     * @param Path 列表的配置路径。
     * @return 列表非空，且每个字符串为空串或不超过 16 个字符的偶数长度十六进制
     *         文本时成功；否则返回配置错误。
     */
    [[nodiscard]] inline auto ValidateShortIds(const std::vector<std::string>& ShortIds,
                                               const std::string& Path)
        -> Result
    {
        if (ShortIds.empty())
        {
            return Failure(ConfigurationErrorCode::MissingField, Path, "at least one ShortId is required");
        }
        for (std::size_t Index = 0; Index < ShortIds.size(); ++Index)
        {
            const auto& ShortId = ShortIds[Index];
            if (ShortId.size() > 16U || ShortId.size() % 2U != 0U ||
                !std::all_of(ShortId.begin(), ShortId.end(), IsAsciiHex))
            {
                return Failure(ConfigurationErrorCode::InvalidValue, Path + "[" + std::to_string(Index) + "]",
                               "ShortId must be an even-length hex string of at most 16 characters");
            }
        }
        return {};
    }

    /** @brief 借用 Restls 规则文本并记录解析位置。 */
    struct RestlsRuleCursor final
    {
        /**
         * @brief 从规则文本起始位置创建游标。
         * @param RuleValue 由游标借用的 Restls 规则文本。
         */
        explicit RestlsRuleCursor(const std::string_view RuleValue) : Rule(RuleValue)
        {
        }

        /**
         * @brief 从当前位置读取不超过上限的十进制无符号数。
         * @param Maximum 允许的最大数值。
         * @return 读取到至少一个数字且数值不超限时返回该数，否则返回空。
         */
        [[nodiscard]] auto ReadUnsigned(const std::uint32_t Maximum) noexcept
            -> std::optional<std::uint32_t>
        {
            const auto Start = Position;
            while (Position < Rule.size() && Rule[Position] >= '0' && Rule[Position] <= '9')
            {
                ++Position;
            }
            if (Start == Position)
            {
                return std::nullopt;
            }
            std::uint32_t Number = 0;
            const auto [End, Error] =
                std::from_chars(Rule.data() + Start, Rule.data() + Position, Number, 10);
            if (Error != std::errc{} || End != Rule.data() + Position || Number > Maximum)
            {
                return std::nullopt;
            }
            return Number;
        }

        /**
         * @brief 尝试消费指定字符。
         * @param Expected 期望位于当前位置的字符。
         * @return 字符匹配并推进位置时为 true，否则不推进并返回 false。
         */
        [[nodiscard]] auto Consume(const char Expected) noexcept
            -> bool
        {
            if (Position >= Rule.size() || Rule[Position] != Expected)
            {
                return false;
            }
            ++Position;
            return true;
        }

        /**
         * @brief 判断游标是否已到达规则末尾。
         * @return 当前位置等于规则长度时为 true，否则为 false。
         */
        [[nodiscard]] auto AtEnd() const noexcept
            -> bool
        {
            return Position == Rule.size();
        }

        /** @brief 由游标借用的 Restls 规则文本。 */
        std::string_view Rule;

        /** @brief 当前解析位置的零基字节偏移。 */
        std::size_t Position{0};
    };

    /**
     * @brief 校验逗号分隔的 Restls 规则语法。
     * @param Script 待校验规则；每条形如“基数[?|~范围][<次数]”。
     * @return 所有规则非空，基数与范围均不超过 32767、基数加范围不超过 32767，
     *         次数不超过 255 且无多余字符时为 true，否则为 false。
     */
    [[nodiscard]] inline auto IsValidRestlsScript(const std::string_view Script) noexcept
        -> bool
    {
        constexpr auto MaxTarget = static_cast<std::uint32_t>(std::numeric_limits<std::int16_t>::max());
        std::size_t RuleStart = 0;
        for (;;)
        {
            const auto Comma = Script.find(',', RuleStart);
            std::size_t RuleLength;
            if (Comma == std::string_view::npos)
            {
                RuleLength = Script.size() - RuleStart;
            }
            else
            {
                RuleLength = Comma - RuleStart;
            }
            const auto Rule = Script.substr(RuleStart, RuleLength);
            RestlsRuleCursor Cursor(Rule);
            const auto Base = Cursor.ReadUnsigned(MaxTarget);
            if (!Base)
            {
                return false;
            }
            if (Cursor.Consume('?') || Cursor.Consume('~'))
            {
                const auto Range = Cursor.ReadUnsigned(MaxTarget);
                if (!Range || *Base + *Range > MaxTarget)
                {
                    return false;
                }
            }
            if (Cursor.Consume('<'))
            {
                if (!Cursor.ReadUnsigned(std::numeric_limits<std::uint8_t>::max()))
                {
                    return false;
                }
            }
            if (!Cursor.AtEnd())
            {
                return false;
            }
            if (Comma == std::string_view::npos)
            {
                return true;
            }
            RuleStart = Comma + 1U;
            if (RuleStart == Script.size())
            {
                return false;
            }
        }
    }

    /**
     * @brief 校验协议识别路由中的可选名称模式。
     * @param Recognition 待校验的协议识别配置。
     * @param Path 配置路径。
     * @return Pattern 为空或为允许前导通配符的有效名称模式时成功，否则返回配置错误。
     */
    [[nodiscard]] inline auto
    ValidateRecognitionRoute(const Prism::Contract::RecognitionRouteConfiguration& Recognition,
                             const std::string& Path)
        -> Result
    {
        if (!Recognition.Pattern.empty() && !IsValidServerNamePattern(Recognition.Pattern, true))
        {
            return Failure(ConfigurationErrorCode::InvalidValue, Path + ".Pattern",
                           "Pattern must be a valid DNS name or supported wildcard");
        }
        return {};
    }

} // namespace Prism::Application::Configuration::Validation
