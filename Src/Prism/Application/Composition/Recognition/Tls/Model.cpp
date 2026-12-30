/**
 * @file Model.cpp
 * @brief TLS candidate policy 的规范化与匹配实现。
 */

#include <Prism/Application/Composition/Recognition/Transport/TlsModel.hpp>
#include <Prism/Infra/Text/Ascii.hpp>

#include <algorithm>

namespace Prism::Composition::Recognition
{
    namespace detail
    {

        auto Normalize(const std::string_view Value)
            -> std::string
        {
            const auto Clean = Prism::Text::StripTrailingDots(Value);
            std::string Result;
            Result.reserve(Clean.size());
            for (const auto Character : Clean)
            {
                Result.push_back(Prism::Text::ToLowerAscii(Character));
            }
            return Result;
        }

        namespace
        {
            [[nodiscard]] auto MatchesServerNameFast(const std::string_view ServerName,
                const std::vector<std::string>& Patterns) noexcept
                -> bool
            {
                for (const auto& RawPattern : Patterns)
                {
                    if (Prism::Text::MatchesDomainPattern(RawPattern, ServerName))
                    {
                        return true;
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
