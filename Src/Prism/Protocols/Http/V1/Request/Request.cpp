/**
 * @file Request.cpp
 * @brief HTTP/1.1 正向代理请求序列化实现。
 */

#include <Prism/Infra/Text/Ascii.hpp>
#include <Prism/Protocols/Http/V1/Forward.hpp>
#include <Prism/Protocols/Http/V1/HeaderParse.hpp>
#include <Prism/Protocols/Http/V1/Parser.hpp>

#include <cstddef>
#include <string_view>

namespace Prism::Http11
{
    namespace
    {
        auto AppendField(std::string& Output, std::string_view Name, std::string_view RawValue)
            -> void
        {
            Output.append(Name);
            Output.push_back(':');
            Output.append(RawValue);
            Output.append("\r\n");
        }

        auto AppendAuthorityHost(std::string& Output, std::string_view Authority)
            -> void
        {
            Output.append("Host: ");
            Output.append(Authority);
            Output.append("\r\n");
        }

        [[nodiscard]] auto IsAlwaysHopByHop(std::string_view Name) noexcept
            -> bool
        {
            return Prism::Text::EqualsInsensitive(Name, "proxy-authorization") ||
                Prism::Text::EqualsInsensitive(Name, "proxy-connection") ||
                Prism::Text::EqualsInsensitive(Name, "keep-alive") ||
                Prism::Text::EqualsInsensitive(Name, "te");
        }
    } // namespace

    auto BuildForwardRequest(std::string_view Raw, const HttpRequest& Request)
        -> std::string
    {
        const auto Resolved = ResolveTarget(Request);
        if (!Resolved || Resolved->Form == RequestForm::Connect || Request.LineEnd > Raw.size() ||
            Request.HdrEnd > Raw.size() || Request.HdrEnd < 4U || Request.HdrEnd - 4U < Request.LineEnd)
        {
            return {};
        }
        const auto HeaderEnd = Request.HdrEnd - 4U;
        if (Raw.substr(HeaderEnd, 4U) != "\r\n\r\n")
        {
            return {};
        }
        if ((Request.Headers.HasContentLength &&
                (Request.Headers.HasTransferEncoding ||
                    Request.Headers.ConnectionContains("content-length"))) ||
            (Request.Headers.HasTransferEncoding &&
                (!Request.Headers.FinalTransferCodingChunked ||
                    Request.Headers.ConnectionContains("transfer-encoding"))))
        {
            return {};
        }

        const auto Target = detail::OriginForm(Request.Target);
        if (!Target || Target->empty())
        {
            return {};
        }
        std::string_view Authority;
        const auto IsAbsolute = Resolved->Form == RequestForm::Absolute;
        if (IsAbsolute)
        {
            const auto Absolute = detail::AbsoluteAuthority(Request.Target);
            if (!Absolute)
            {
                return {};
            }
            Authority = Absolute->first;
        }
        else if (Request.Headers.Host.empty())
        {
            return {};
        }

        const auto UpgradeRequested =
            Request.Headers.HasUpgrade && Request.Headers.ConnectionContains("upgrade");
        std::string Output;
        Output.reserve(Raw.size());
        Output.append(Request.Method);
        Output.push_back(' ');
        Output.append(*Target);
        Output.push_back(' ');
        Output.append(Request.version);
        Output.append("\r\n");

        bool HostWritten = false;
        if (IsAbsolute && Request.Headers.Host.empty())
        {
            AppendAuthorityHost(Output, Authority);
            HostWritten = true;
        }
        bool UpgradeConnectionWritten = false;
        for (const auto& Field : Request.Headers.Fields)
        {
            if (Prism::Text::EqualsInsensitive(Field.Name, "connection"))
            {
                if (UpgradeRequested && !UpgradeConnectionWritten)
                {
                    Output.append("Connection: Upgrade\r\n");
                    UpgradeConnectionWritten = true;
                }
                continue;
            }
            if (Prism::Text::EqualsInsensitive(Field.Name, "host"))
            {
                if (!HostWritten)
                {
                    if (IsAbsolute || Request.Headers.ConnectionContains("host"))
                    {
                        if (IsAbsolute)
                        {
                            AppendAuthorityHost(Output, Authority);
                        }
                        else
                        {
                            AppendAuthorityHost(Output, Request.Headers.Host);
                        }
                    }
                    else
                    {
                        AppendField(Output, Field.Name, Field.RawValue);
                    }
                    HostWritten = true;
                }
                continue;
            }
            if (IsAlwaysHopByHop(Field.Name))
            {
                continue;
            }
            if (Prism::Text::EqualsInsensitive(Field.Name, "upgrade"))
            {
                if (UpgradeRequested)
                {
                    AppendField(Output, Field.Name, Field.RawValue);
                }
                continue;
            }
            if (Request.Headers.ConnectionContains(Field.Name))
            {
                continue;
            }
            AppendField(Output, Field.Name, Field.RawValue);
        }
        Output.append("\r\n");
        Output.append(Raw.substr(Request.HdrEnd));
        return Output;
    }
} // namespace Prism::Http11
