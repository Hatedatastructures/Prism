/**
 * @file RequestFields.cpp
 * @brief HTTP/1.1 请求头字段解析实现。
 */
#include <Prism/Infra/Http/RequestFields.hpp>

#include <cstddef>
#include <optional>
#include <string_view>
#include <vector>

#include "CodingList.hpp"
#include "FieldText.hpp"

namespace Prism::Http11::HeaderFields
{
    namespace
    {
        [[nodiscard]] auto ParseConnectionOptions(std::string_view Value, Parsed& Headers)
            -> bool
        {
            Value = FieldText::TrimOws(Value);
            if (Value.empty())
            {
                return false;
            }
            while (true)
            {
                const auto Comma = Value.find(',');
                const auto Token = FieldText::TrimOws(Value.substr(0, Comma));
                if (!FieldText::IsToken(Token))
                {
                    return false;
                }
                Headers.ConnectionOptions.push_back(Token);
                if (Comma == std::string_view::npos)
                {
                    return true;
                }
                Value.remove_prefix(Comma + 1U);
            }
        }

        [[nodiscard]] auto IsValidUpgradeValue(std::string_view Value) noexcept
            -> bool
        {
            Value = FieldText::TrimOws(Value);
            if (Value.empty())
            {
                return false;
            }
            while (true)
            {
                const auto Comma = Value.find(',');
                const auto Protocol = FieldText::TrimOws(Value.substr(0, Comma));
                const auto Slash = Protocol.find('/');
                if (Slash == std::string_view::npos)
                {
                    if (!FieldText::IsToken(Protocol))
                    {
                        return false;
                    }
                }
                else if (Protocol.find('/', Slash + 1U) != std::string_view::npos ||
                    !FieldText::IsToken(Protocol.substr(0, Slash)) ||
                    !FieldText::IsToken(Protocol.substr(Slash + 1U)))
                {
                    return false;
                }
                if (Comma == std::string_view::npos)
                {
                    return true;
                }
                Value.remove_prefix(Comma + 1U);
            }
        }

        /** @brief 保存请求头解析状态及唯一性约束。 */
        struct RequestParseState final
        {
            /** @brief 累积的解析结果。 */
            Parsed Result;
            /** @brief 累积的传输构建状态。 */
            CodingList TransferCodings;
            /** @brief 是否已出现 Host 字段。 */
            bool HostSeen{false};
            /** @brief 是否已出现 Proxy-Authorization 字段。 */
            bool AuthorizationSeen{false};
        };

        [[nodiscard]] auto ApplyRequestField(const Field& Current, RequestParseState& State)
            -> bool
        {
            const auto Value = FieldText::TrimOws(Current.RawValue);
            switch (Current.Name.size())
            {
            case 4U:
                if (FieldText::EqualAscii(Current.Name, "host"))
                {
                    if (State.HostSeen)
                    {
                        return false;
                    }
                    State.HostSeen = true;
                    State.Result.Host = Value;
                }
                return true;
            case 7U:
                if (FieldText::EqualAscii(Current.Name, "upgrade"))
                {
                    if (!IsValidUpgradeValue(Value))
                    {
                        return false;
                    }
                    State.Result.HasUpgrade = true;
                }
                return true;
            case 10U:
                if (FieldText::EqualAscii(Current.Name, "connection"))
                {
                    return ParseConnectionOptions(Current.RawValue, State.Result);
                }
                return true;
            case 12U:
                if (FieldText::EqualAscii(Current.Name, "content-type"))
                {
                    if (!State.Result.ContentType.empty())
                    {
                        return false;
                    }
                    State.Result.ContentType = Value;
                }
                return true;
            case 14U:
                if (FieldText::EqualAscii(Current.Name, "content-length"))
                {
                    const auto Length = FieldText::ParseLength(Value);
                    if (State.Result.HasContentLength || !Length)
                    {
                        return false;
                    }
                    State.Result.HasContentLength = true;
                    State.Result.ContentLength = *Length;
                }
                return true;
            case 17U:
                if (FieldText::EqualAscii(Current.Name, "transfer-encoding"))
                {
                    if (!State.TransferCodings.Append(Value))
                    {
                        return false;
                    }
                    State.Result.HasTransferEncoding = true;
                }
                return true;
            case 19U:
                if (FieldText::EqualAscii(Current.Name, "proxy-authorization"))
                {
                    if (State.AuthorizationSeen)
                    {
                        return false;
                    }
                    State.AuthorizationSeen = true;
                    State.Result.ProxyAuthorization = Value;
                }
                return true;
            default:
                return true;
            }
        }

    } // namespace

    auto Parsed::ConnectionContains(std::string_view Name) const noexcept
        -> bool
    {
        for (const auto Option : ConnectionOptions)
        {
            if (FieldText::EqualAscii(Option, Name))
            {
                return true;
            }
        }
        return false;
    }

    auto Parsed::ContentTypeIs(std::string_view Expected) const noexcept
        -> bool
    {
        return FieldText::MatchesMediaType(ContentType, Expected);
    }

    auto Parse(std::string_view HeaderBlock)
        -> std::optional<Parsed>
    {
        if (HeaderBlock.size() > MaxHeaderBlockBytes)
        {
            return std::nullopt;
        }

        RequestParseState State;
        while (!HeaderBlock.empty())
        {
            const auto Next = HeaderBlock.find("\r\n");
            auto Line = HeaderBlock;
            if (Next == std::string_view::npos)
            {
                HeaderBlock = {};
            }
            else
            {
                Line = HeaderBlock.substr(0, Next);
                HeaderBlock = HeaderBlock.substr(Next + 2U);
            }
            Field Current;
            if (!FieldText::SplitField(Line, Current.Name, Current.RawValue))
            {
                return std::nullopt;
            }
            State.Result.Fields.push_back(Current);
            if (!ApplyRequestField(Current, State))
            {
                return std::nullopt;
            }
        }

        State.Result.FinalTransferCodingChunked = State.TransferCodings.FinalChunked;
        if ((State.Result.HasContentLength && State.Result.HasTransferEncoding) ||
            (State.Result.HasContentLength && State.Result.ConnectionContains("content-length")) ||
            (State.Result.HasTransferEncoding && State.Result.ConnectionContains("transfer-encoding")) ||
            State.Result.ConnectionContains("host") ||
            (State.Result.HasTransferEncoding && !State.Result.FinalTransferCodingChunked))
        {
            return std::nullopt;
        }
        return State.Result;
    }

} // namespace Prism::Http11::HeaderFields
