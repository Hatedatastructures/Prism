/** @file Parser.cpp @brief HTTP/1.1 请求解析与 CONNECT 序列化实现。 */
#include <Prism/Protocols/Http/V1/HeaderParse.hpp>
#include <Prism/Protocols/Http/V1/Parser.hpp>

#include <boost/asio/ip/address_v6.hpp>

#include <array>
#include <cctype>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <string>
#include <system_error>
#include <utility>

namespace Prism::Http11
{

    namespace detail
    {
        auto ToLower(const char Character) noexcept
            -> char
        {
            return static_cast<char>(std::tolower(static_cast<unsigned char>(Character)));
        }

        auto Iequals(const std::string_view Left, const std::string_view Right) noexcept
            -> bool
        {
            if (Left.size() != Right.size())
            {
                return false;
            }
            for (std::size_t Index = 0; Index < Left.size(); ++Index)
            {
                if (ToLower(Left[Index]) != ToLower(Right[Index]))
                {
                    return false;
                }
            }
            return true;
        }

        auto IstartsWith(const std::string_view Value, const std::string_view Prefix) noexcept
            -> bool
        {
            return Value.size() >= Prefix.size() && Iequals(Value.substr(0, Prefix.size()), Prefix);
        }

        constexpr auto MakeTokenCharTable() noexcept
            -> std::array<std::uint8_t, 256>
        {
            std::array<std::uint8_t, 256> Table{};
            for (std::size_t Byte = 'A'; Byte <= 'Z'; ++Byte)
            {
                Table[Byte] = 1U;
            }
            for (std::size_t Byte = 'a'; Byte <= 'z'; ++Byte)
            {
                Table[Byte] = 1U;
            }
            for (std::size_t Byte = '0'; Byte <= '9'; ++Byte)
            {
                Table[Byte] = 1U;
            }
            constexpr std::string_view Punctuation{"!#$%&'*+-.^_`|~"};
            for (const auto Character : Punctuation)
            {
                Table[static_cast<unsigned char>(Character)] = 1U;
            }
            return Table;
        }

        inline constexpr auto TokenCharTable = MakeTokenCharTable();

        auto IsTokenChar(const char Character) noexcept
            -> bool
        {
            return TokenCharTable[static_cast<unsigned char>(Character)] != 0U;
        }

        [[nodiscard]] auto IsFieldValueChar(const char Character) noexcept
            -> bool
        {
            const auto Byte = static_cast<unsigned char>(Character);
            return Byte == '\t' || (Byte >= 0x20U && Byte != 0x7fU);
        }

        auto ParsePort(const std::string_view Text) noexcept
            -> std::optional<std::uint16_t>
        {
            if (Text.empty())
            {
                return std::nullopt;
            }
            unsigned Value = 0;
            const auto [Next, Error] = std::from_chars(Text.data(), Text.data() + Text.size(), Value);
            if (Error != std::errc{} || Next != Text.data() + Text.size() || Value == 0 || Value > 65535U)
            {
                return std::nullopt;
            }
            return static_cast<std::uint16_t>(Value);
        }

        auto ParseAuthority(const std::string_view Authority, const std::uint16_t DefaultPort,
            const bool RequirePort)
            -> std::optional<ProxyTarget>
        {
            if (Authority.empty() || Authority.find('@') != std::string_view::npos)
            {
                return std::nullopt;
            }

            std::string_view Host;
            std::string_view PortText;
            if (Authority.front() == '[')
            {
                const auto Close = Authority.find(']');
                if (Close == std::string_view::npos || Close == 1U)
                {
                    return std::nullopt;
                }
                Host = Authority.substr(1, Close - 1);
                boost::system::error_code AddressError;
                (void)boost::asio::ip::make_address_v6(Host, AddressError);
                if (AddressError)
                {
                    return std::nullopt;
                }
                const auto Suffix = Authority.substr(Close + 1);
                if (!Suffix.empty())
                {
                    if (Suffix.front() != ':' || Suffix.size() == 1U)
                    {
                        return std::nullopt;
                    }
                    PortText = Suffix.substr(1);
                }
                else if (RequirePort)
                {
                    return std::nullopt;
                }
            }
            else
            {
                const auto FirstColon = Authority.find(':');
                const auto LastColon = Authority.rfind(':');
                if (FirstColon != std::string_view::npos && FirstColon != LastColon)
                {
                    return std::nullopt;
                }
                if (FirstColon == std::string_view::npos)
                {
                    if (RequirePort)
                    {
                        return std::nullopt;
                    }
                    Host = Authority;
                }
                else
                {
                    Host = Authority.substr(0, FirstColon);
                    PortText = Authority.substr(FirstColon + 1);
                    if (PortText.empty())
                    {
                        return std::nullopt;
                    }
                }
            }

            if (Host.empty())
            {
                return std::nullopt;
            }
            const auto Port = [&PortText, DefaultPort]() -> std::optional<std::uint16_t>
            {
                if (PortText.empty())
                {
                    return std::optional<std::uint16_t>{DefaultPort};
                }
                return ParsePort(PortText);
            }();
            if (!Port)
            {
                return std::nullopt;
            }
            return ProxyTarget{std::string(Host), *Port, RequestForm::Origin};
        }

        auto AbsoluteAuthority(const std::string_view Target) noexcept
            -> std::optional<std::pair<std::string_view, std::uint16_t>>
        {
            std::uint16_t DefaultPort = 0;
            std::size_t PrefixSize = 0;
            if (IstartsWith(Target, "http://"))
            {
                DefaultPort = 80;
                PrefixSize = 7;
            }
            else if (IstartsWith(Target, "https://"))
            {
                DefaultPort = 443;
                PrefixSize = 8;
            }
            else
            {
                return std::nullopt;
            }

            const auto Remainder = Target.substr(PrefixSize);
            const auto End = Remainder.find_first_of("/?#");
            const auto Authority = [&Remainder, End]() -> std::string_view
            {
                if (End == std::string_view::npos)
                {
                    return Remainder;
                }
                return Remainder.substr(0, End);
            }();
            if (Authority.empty())
            {
                return std::nullopt;
            }
            return std::pair{Authority, DefaultPort};
        }

        auto OriginForm(const std::string_view Target)
            -> std::optional<std::string>
        {
            const auto Absolute = AbsoluteAuthority(Target);
            if (!Absolute)
            {
                return std::string(Target);
            }
            const auto SchemeEnd = Target.find("://");
            const auto AuthorityEnd = Target.find_first_of("/?#", SchemeEnd + 3U);
            const auto PathOffset = [&Target, AuthorityEnd]() -> std::string_view::size_type
            {
                if (AuthorityEnd == std::string_view::npos)
                {
                    return Target.size();
                }
                return AuthorityEnd;
            }();
            const auto Remainder = Target.substr(PathOffset);
            if (Remainder.empty())
            {
                return std::string{"/"};
            }
            if (Remainder.front() == '#')
            {
                return std::nullopt;
            }
            if (Remainder.front() == '?')
            {
                return "/" + std::string(Remainder);
            }
            return std::string(Remainder);
        }
    } // namespace detail

    auto IsRequestHead(const std::string_view Raw) noexcept
        -> bool
    {
        if (Raw.empty() || Raw.size() > MaxHdrSize)
        {
            return false;
        }
        const auto LineEnd = Raw.find("\r\n");
        if (LineEnd == std::string_view::npos)
        {
            return false;
        }
        const auto FirstSpace = Raw.find(' ');
        const auto SecondSpace = [&Raw, FirstSpace]() -> std::string_view::size_type
        {
            if (FirstSpace == std::string_view::npos)
            {
                return std::string_view::npos;
            }
            return Raw.find(' ', FirstSpace + 1U);
        }();
        if (FirstSpace == std::string_view::npos || FirstSpace >= LineEnd ||
            SecondSpace == std::string_view::npos || SecondSpace >= LineEnd)
        {
            return false;
        }
        const auto Method = Raw.substr(0, FirstSpace);
        const auto Target = Raw.substr(FirstSpace + 1U, SecondSpace - FirstSpace - 1U);
        if (Method.empty() || Target.empty() ||
            Raw.substr(SecondSpace + 1U, LineEnd - SecondSpace - 1U) != "HTTP/1.1")
        {
            return false;
        }
        for (const auto Character : Method)
        {
            if (!detail::IsTokenChar(Character))
            {
                return false;
            }
        }

        const auto HeadersEnd = Raw.find("\r\n\r\n", LineEnd + 2U);
        if (HeadersEnd == std::string_view::npos)
        {
            return false;
        }
        auto Headers = Raw.substr(LineEnd + 2U, HeadersEnd - LineEnd - 2U);
        while (!Headers.empty())
        {
            const auto Next = Headers.find("\r\n");
            const auto Line = [&Headers, Next]() -> std::string_view
            {
                if (Next == std::string_view::npos)
                {
                    return Headers;
                }
                return Headers.substr(0, Next);
            }();
            if (Next == std::string_view::npos)
            {
                Headers = std::string_view{};
            }
            else
            {
                Headers = Headers.substr(Next + 2U);
            }
            if (Line.empty() || Line.front() == ' ' || Line.front() == '\t')
            {
                return false;
            }
            const auto Colon = Line.find(':');
            if (Colon == std::string_view::npos || Colon == 0U)
            {
                return false;
            }
            for (const auto Character : Line.substr(0, Colon))
            {
                if (!detail::IsTokenChar(Character))
                {
                    return false;
                }
            }
            for (const auto Character : Line.substr(Colon + 1U))
            {
                if (!detail::IsFieldValueChar(Character))
                {
                    return false;
                }
            }
        }
        return true;
    }

    auto ParseRequest(std::string_view Raw, HttpRequest& Request)
        -> Fault::Code
    {
        Request = {};
        if (Raw.size() > MaxHdrSize)
        {
            return Fault::Code::ParseError;
        }
        const auto LineEnd = Raw.find("\r\n");
        if (LineEnd == std::string_view::npos)
        {
            return Fault::Code::ParseError;
        }
        const auto FirstSpace = Raw.find(' ');
        if (FirstSpace == std::string_view::npos || FirstSpace >= LineEnd)
        {
            return Fault::Code::ParseError;
        }
        const auto SecondSpace = Raw.find(' ', FirstSpace + 1U);
        if (SecondSpace == std::string_view::npos || SecondSpace >= LineEnd)
        {
            return Fault::Code::ParseError;
        }
        Request.Method = Raw.substr(0, FirstSpace);
        Request.Target = Raw.substr(FirstSpace + 1U, SecondSpace - FirstSpace - 1U);
        Request.version = Raw.substr(SecondSpace + 1U, LineEnd - SecondSpace - 1U);
        if (Request.Method.empty() || Request.Target.empty() || Request.version != "HTTP/1.1")
        {
            return Fault::Code::ParseError;
        }
        for (const auto Character : Request.Method)
        {
            if (!detail::IsTokenChar(Character))
            {
                return Fault::Code::ParseError;
            }
        }
        Request.LineEnd = LineEnd + 2U;

        const auto HeadersEnd = Raw.find("\r\n\r\n", LineEnd);
        if (HeadersEnd == std::string_view::npos)
        {
            return Fault::Code::ParseError;
        }
        Request.HdrEnd = HeadersEnd + 4U;
        const auto HeaderBlockStart = LineEnd + 2U;
        const auto HeaderBlockSize = [HeadersEnd, HeaderBlockStart]() -> std::size_t
        {
            if (HeadersEnd >= HeaderBlockStart)
            {
                return HeadersEnd - HeaderBlockStart;
            }
            return std::size_t{0};
        }();
        auto ParsedHeaders = HeaderFields::Parse(Raw.substr(HeaderBlockStart, HeaderBlockSize));
        if (!ParsedHeaders)
        {
            return Fault::Code::ParseError;
        }
        Request.host = ParsedHeaders->Host;
        Request.authorization = ParsedHeaders->ProxyAuthorization;
        Request.Headers = std::move(*ParsedHeaders);
        return Fault::Code::Success;
    }

    auto ResolveTarget(const HttpRequest& Request)
        -> std::optional<ProxyTarget>
    {
        if (Request.Target.find('#') != std::string_view::npos ||
            detail::IstartsWith(Request.Target, "https://"))
        {
            return std::nullopt;
        }
        if (Request.Method == "CONNECT")
        {
            auto Result = detail::ParseAuthority(Request.Target, 443, true);
            if (!Result)
            {
                return std::nullopt;
            }
            Result->Form = RequestForm::Connect;
            return Result;
        }
        if (const auto Absolute = detail::AbsoluteAuthority(Request.Target))
        {
            auto Result = detail::ParseAuthority(Absolute->first, Absolute->second, false);
            if (!Result)
            {
                return std::nullopt;
            }
            Result->Form = RequestForm::Absolute;
            return Result;
        }
        if (Request.Target.starts_with('/') || Request.Target == "*")
        {
            auto Result = detail::ParseAuthority(Request.host, 80, false);
            if (!Result)
            {
                return std::nullopt;
            }
            Result->Form = RequestForm::Origin;
            return Result;
        }
        return std::nullopt;
    }

    auto MakeConnectRequest(std::string_view Host, const std::uint16_t Port,
        const std::string_view Authorization)
        -> std::string
    {
        std::string Request;
        Request.reserve(64U + Authorization.size());
        Request.append("CONNECT ").append(Host).push_back(':');
        Request.append(std::to_string(Port));
        Request.append(" HTTP/1.1\r\nHost: ").append(Host).push_back(':');
        Request.append(std::to_string(Port)).append("\r\n");
        if (!Authorization.empty())
        {
            Request.append("Proxy-Authorization: ").append(Authorization).append("\r\n");
        }
        Request.append("\r\n");
        return Request;
    }

    auto ParseStatusCode(std::string_view Raw)
        -> int
    {
        if (!Raw.starts_with("HTTP/"))
        {
            return 0;
        }
        const auto LineEnd = Raw.find("\r\n");
        if (LineEnd == std::string_view::npos)
        {
            return 0;
        }
        const auto FirstSpace = Raw.find(' ');
        if (FirstSpace == std::string_view::npos || FirstSpace + 1U >= LineEnd)
        {
            return 0;
        }
        int Code = 0;
        std::size_t Digits = 0;
        for (std::size_t Index = FirstSpace + 1U;
            Index < LineEnd && std::isdigit(static_cast<unsigned char>(Raw[Index])); ++Index)
        {
            ++Digits;
            if (Digits > 3U)
            {
                return 0;
            }
            Code = Code * 10 + (Raw[Index] - '0');
        }
        if (Digits != 3U || Code < 100 || Code > 999)
        {
            return 0;
        }
        return Code;
    }

} // namespace Prism::Http11
