/** @file Model.cpp @brief TLS candidate policy 的规范化与匹配实现。 */

#include <Prism/Application/Composition/Recognition/Transport/TlsModel.hpp>

#include <algorithm>

namespace Prism::Composition::Recognition
{
    namespace detail
    {

        auto Normalize(const std::string_view Value)
            -> std::string
        {
            std::string Result;
            Result.reserve(Value.size());
            for (const auto Character : Value)
            {
                const auto Byte = static_cast<unsigned char>(Character);
                unsigned char Lower = Byte;
                if (Byte >= 'A' && Byte <= 'Z')
                {
                    Lower = static_cast<unsigned char>(Byte + ('a' - 'A'));
                }
                Result.push_back(static_cast<char>(Lower));
            }
            while (!Result.empty() && Result.back() == '.')
            {
                Result.pop_back();
            }
            return Result;
        }

        namespace
        {
            [[nodiscard]] auto FoldAsciiLower(const unsigned char Byte) noexcept
                -> unsigned char
            {
                if (Byte >= 'A' && Byte <= 'Z')
                {
                    return static_cast<unsigned char>(Byte + ('a' - 'A'));
                }
                return Byte;
            }

            [[nodiscard]] auto StripTrailingDots(std::string_view Value) noexcept
                -> std::string_view
            {
                while (!Value.empty() && Value.back() == '.')
                {
                    Value.remove_suffix(1);
                }
                return Value;
            }

            [[nodiscard]] auto EqualsIgnoreAsciiCase(const std::string_view Left,
                const std::string_view Right) noexcept
                -> bool
            {
                if (Left.size() != Right.size())
                {
                    return false;
                }
                for (std::size_t Index = 0; Index < Left.size(); ++Index)
                {
                    if (FoldAsciiLower(static_cast<unsigned char>(Left[Index])) !=
                        FoldAsciiLower(static_cast<unsigned char>(Right[Index])))
                    {
                        return false;
                    }
                }
                return true;
            }

            [[nodiscard]] auto MatchesServerNameFast(const std::string_view ServerName,
                const std::vector<std::string>& Patterns) noexcept
                -> bool
            {
                const auto Host = StripTrailingDots(ServerName);
                if (Host.empty())
                {
                    return false;
                }
                for (const auto& RawPattern : Patterns)
                {
                    const auto Pattern = StripTrailingDots(RawPattern);
                    if (Pattern.empty())
                    {
                        continue;
                    }
                    if (EqualsIgnoreAsciiCase(Pattern, Host))
                    {
                        return true;
                    }
                    if (Pattern.size() > 2U && Pattern[0] == '*' && Pattern[1] == '.')
                    {
                        const auto Suffix = Pattern.substr(1U);
                        if (Host.size() > Suffix.size())
                        {
                            const auto PrefixLen = Host.size() - Suffix.size();
                            const auto Prefix = Host.substr(0, PrefixLen);
                            if (Prefix.find('.') == std::string_view::npos &&
                                EqualsIgnoreAsciiCase(Host.substr(PrefixLen), Suffix))
                            {
                                return true;
                            }
                        }
                    }
                }
                return false;
            }

            [[nodiscard]] auto MatchesAlpnView(const Core::ClientHelloView& View,
                const std::vector<std::string>& Expected) noexcept
                -> bool
            {
                if (Expected.empty())
                {
                    return true;
                }
                for (const auto& Need : Expected)
                {
                    for (std::size_t Index = 0; Index < View.AlpnCount; ++Index)
                    {
                        if (View.AlpnProtocols[Index] == Need)
                        {
                            return true;
                        }
                    }
                }
                return false;
            }
        } // namespace

        auto MatchesServerName(const std::string_view ServerName, const std::vector<std::string>& Patterns)
            -> bool
        {
            return MatchesServerNameFast(ServerName, Patterns);
        }

        auto MatchesAlpn(const std::vector<std::string>& Offered, const std::vector<std::string>& Expected)
            -> bool
        {
            if (Expected.empty())
            {
                return true;
            }
            return std::any_of(Expected.begin(), Expected.end(), [&Offered](const auto& Need)
                { return std::find(Offered.begin(), Offered.end(), Need) != Offered.end(); });
        }

        auto InspectView(const Core::ClientHelloView& View, const TlsMatchPolicy& Policy) noexcept
            -> Core::MatchState
        {
            if (View.HasEch && !Policy.PassesEchExtension)
            {
                return Core::MatchState::Rejected;
            }
            if (View.HasEch && Policy.HasNativeTlsContext)
            {
                return Core::MatchState::Structural;
            }
            if (Policy.Fallback)
            {
                return Core::MatchState::Structural;
            }
            if (!MatchesServerNameFast(View.ServerName, Policy.ServerNames) ||
                !MatchesAlpnView(View, Policy.Alpn))
            {
                return Core::MatchState::Rejected;
            }
            return Core::MatchState::Structural;
        }

        auto InspectFeatures(const Core::ClientHelloFeatures& Features, const TlsMatchPolicy& Policy)
            -> Core::MatchState
        {
            // HasEch 只表示扩展语法，GREASE 与真实 offer 都交给所属 TLS/wire owner。
            if (Features.HasEch && !Policy.PassesEchExtension)
            {
                return Core::MatchState::Rejected;
            }
            if (Features.HasEch && Policy.HasNativeTlsContext)
            {
                // 带扩展的 ClientHello 外层 SNI/ALPN 不足以筛掉同一 SSL_CTX 的候选。
                return Core::MatchState::Structural;
            }
            if (Policy.Fallback)
            {
                return Core::MatchState::Structural;
            }
            if (!MatchesServerName(Features.ServerName, Policy.ServerNames) ||
                !MatchesAlpn(Features.AlpnProtocols, Policy.Alpn))
            {
                return Core::MatchState::Rejected;
            }
            return Core::MatchState::Structural;
        }

    } // namespace detail

    auto TlsCandidateBinding::Inspect(const Core::ClientHelloFeatures& Features) const
        -> Core::MatchState
    {
        if (!MatchPolicy_)
        {
            return Core::MatchState::Rejected;
        }
        return detail::InspectFeatures(Features, *MatchPolicy_);
    }

} // namespace Prism::Composition::Recognition
