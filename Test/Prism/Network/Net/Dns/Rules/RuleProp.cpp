/** @file RuleProp.cpp @brief 对照逐条匹配的规则表验证通配锚点和精确规则。 */
#include <Prism/Network/Dns/Rules.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace
{
    namespace Dns = Prism::Network::Dns;

    [[nodiscard]] auto ExpectedTarget(std::span<const Dns::CnameRule> Rules, std::string_view Name)
        -> std::string_view
    {
        std::string_view Target;
        std::size_t Best = 0;
        for (const auto& Rule : Rules)
        {
            const std::string_view Pattern = Rule.Domain;
            if (Pattern == Name)
            {
                return Rule.Target;
            }
            const bool IsWildcard = Pattern.starts_with("*.") && Name.ends_with(Pattern.substr(1));
            const bool Matches = IsWildcard || Pattern == "*";
            if (Matches && Pattern.size() > Best)
            {
                Target = Rule.Target;
                Best = Pattern.size();
            }
        }
        return Target;
    }

    [[nodiscard]] auto QueryNames()
        -> std::vector<Prism::Network::DomainName>
    {
        std::vector<Prism::Network::DomainName> Names;
        std::vector<std::string> Level{std::string{}};
        for (std::size_t Depth = 1; Depth <= 4; ++Depth)
        {
            std::vector<std::string> Next;
            for (const auto& Suffix : Level)
            {
                for (const std::string Label : {"a", "b", "ab"})
                {
                    auto Name = Label;
                    if (!Suffix.empty())
                    {
                        Name += '.' + Suffix;
                    }
                    Next.push_back(Name);
                    Names.push_back(Prism::Network::DomainName::Parse(Name).value());
                }
            }
            Level.swap(Next);
        }
        return Names;
    }

    auto CheckRules(const Dns::RulesOptions& Options, std::span<const Prism::Network::DomainName> Names)
        -> void
    {
        const Dns::RulesEngine Engine(Options);
        for (const auto& Name : Names)
        {
            const auto Expected = ExpectedTarget(Options.CnameRules, Name.View());
            const auto* Hit = Engine.Match(Name);
            ASSERT_EQ(Hit != nullptr, !Expected.empty()) << Name.View();
            if (Hit)
            {
                ASSERT_TRUE(Hit->CnameTarget.has_value()) << Name.View();
                ASSERT_EQ(Hit->CnameTarget->View(), Expected) << Name.View();
            }
        }
    }

    // 62129a65 将通配值与同一锚点的精确值分开。两种装载顺序都应符合相同的匹配规则。
    TEST(DnsRules, GeneratedRuleSetsMatchLabelSuffixOracle)
    {
        constexpr std::array<std::string_view, 7> Patterns{"*", "*.b", "b", "*.a.b", "a.b", "*.a", "b.a.b"};
        const auto Names = QueryNames();
        for (std::size_t Mask = 0; Mask < (1U << Patterns.size()); ++Mask)
        {
            SCOPED_TRACE(Mask);
            Dns::RulesOptions Options;
            for (std::size_t Index = 0; Index < Patterns.size(); ++Index)
            {
                if ((Mask & (1U << Index)) != 0)
                {
                    Options.CnameRules.push_back(
                        {std::string(Patterns[Index]), "rule" + std::to_string(Index)});
                }
            }
            ASSERT_NO_FATAL_FAILURE(CheckRules(Options, Names));
            std::ranges::reverse(Options.CnameRules);
            ASSERT_NO_FATAL_FAILURE(CheckRules(Options, Names));
        }
    }
} // namespace
