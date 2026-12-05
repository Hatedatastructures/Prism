/**
 * @file Reference.hpp
 * @brief builtin、协议、绑定引用和识别路由的校验。
 */
#pragma once

#include <Prism/Application/Configuration/RefGraph.hpp>
#include <Prism/Application/Configuration/Validation/Detail/Capability.hpp>
#include <Prism/Application/Configuration/Validation/Detail/Protocol.hpp>
#include <Prism/Application/Configuration/Validation/Detail/Secret.hpp>

#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace Prism::Application::Configuration::Validation
{

    /** @brief 冻结内建快照中的单个条目类型。 */
    using BuiltinEntry = Prism::Composition::Builtin::BuiltSnap::Entry;
    /** @brief 借用冻结内建快照条目的只读指针。 */
    using BuiltinEntryPointer = const BuiltinEntry*;

    /**
     * @brief 判断名称是否匹配大小写不敏感的 SNI 模式。
     * @param Pattern 调用期间借用的精确名称或单标签通配模式。
     * @param Name 调用期间借用的待匹配名称。
     * @return 精确名称忽略 ASCII 大小写相等，或通配模式匹配单个前缀标签时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto ServerNamePatternMatches(const std::string_view Pattern,
                                                       const std::string_view Name) noexcept
        -> bool
    {
        if (!Pattern.starts_with("*."))
        {
            return EqualAsciiInsensitive(Pattern, Name);
        }
        const auto Suffix = Pattern.substr(2U);
        if (Name.size() <= Suffix.size() + 1U)
        {
            return false;
        }
        const auto PrefixSize = Name.size() - Suffix.size() - 1U;
        return Name[PrefixSize] == '.' && Name.substr(0, PrefixSize).find('.') == std::string_view::npos &&
            EqualAsciiInsensitive(Name.substr(PrefixSize + 1U), Suffix);
    }

    /**
     * @brief 判断两个 SNI 模式是否可能匹配同一名称。
     * @param Left 调用期间借用的左侧精确或通配模式。
     * @param Right 调用期间借用的右侧精确或通配模式。
     * @return 两模式可能交集时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto ServerNamePatternsOverlap(const std::string_view Left,
                                                        const std::string_view Right) noexcept
        -> bool
    {
        if (Left.empty() || Right.empty())
        {
            return Left.empty() && Right.empty();
        }
        const bool LeftWildcard = Left.starts_with("*.");
        const bool RightWildcard = Right.starts_with("*.");
        if (LeftWildcard && RightWildcard)
        {
            return EqualAsciiInsensitive(Left.substr(2U), Right.substr(2U));
        }
        if (LeftWildcard)
        {
            return ServerNamePatternMatches(Left, Right);
        }
        if (RightWildcard)
        {
            return ServerNamePatternMatches(Right, Left);
        }
        return EqualAsciiInsensitive(Left, Right);
    }

    /**
     * @brief 判断两组 SNI 模式是否存在交集。
     * @param Left 调用期间借用的左侧模式列表。
     * @param Right 调用期间借用的右侧模式列表。
     * @return 任一侧为空或存在一对可匹配模式时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto ServerNameListsOverlap(const std::vector<std::string>& Left,
                                                     const std::vector<std::string>& Right) noexcept
        -> bool
    {
        if (Left.empty() || Right.empty())
        {
            return true;
        }
        for (const auto& LeftName : Left)
        {
            for (const auto& RightName : Right)
            {
                if (ServerNamePatternsOverlap(LeftName, RightName))
                {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * @brief 判断两组 ALPN 名称是否存在交集。
     * @param Left 调用期间借用的左侧 ALPN 列表。
     * @param Right 调用期间借用的右侧 ALPN 列表。
     * @return 任一侧为空或存在完全相同名称时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto AlpnListsOverlap(const std::vector<std::string>& Left,
                                               const std::vector<std::string>& Right) noexcept
        -> bool
    {
        if (Left.empty() || Right.empty())
        {
            return true;
        }
        for (const auto& Protocol : Left)
        {
            if (std::find(Right.begin(), Right.end(), Protocol) != Right.end())
            {
                return true;
            }
        }
        return false;
    }

    /**
     * @brief 将候选优先级限制到无符号十六位范围。
     * @param Priority 待限制的有符号优先级。
     * @return 非正值返回零，正数返回不超过 65535 的值。
     */
    [[nodiscard]] inline auto ClampCandidatePriority(const std::int32_t Priority) noexcept
        -> std::uint16_t
    {
        if (Priority <= 0)
        {
            return 0;
        }
        return static_cast<std::uint16_t>((std::min)(Priority, 65535));
    }

    /**
     * @brief 计算协议绑定与载体匹配中的有效优先级。
     * @param Binding 调用期间借用的协议绑定配置。
     * @param Carrier 调用期间借用的载体配置。
     * @return 两侧限制后优先级中的较大值。
     */
    [[nodiscard]] inline auto
    EffectiveCandidatePriority(const Prism::Contract::ProtocolBindingConfiguration& Binding,
                               const Prism::Contract::CarrConfig& Carrier) noexcept
        -> std::uint16_t
    {
        return (std::max)(ClampCandidatePriority(Binding.Priority),
                          ClampCandidatePriority(Carrier.Match.Priority));
    }

    /**
     * @brief 判断载体是否作为回退候选参与路由。
     * @param Carrier 调用期间借用的载体配置。
     * @return 显式回退，或无 SNI/ALPN 约束的 native 载体返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto
    EffectiveCarrierFallback(const Prism::Contract::CarrConfig& Carrier) noexcept
        -> bool
    {
        return Carrier.Match.Fallback ||
            (Carrier.Builtin == "native" && Carrier.Match.ServerNames.empty() && Carrier.Match.Alpn.empty());
    }

    /**
     * @brief 判断名称是否为受支持的载体内建项。
     * @param Builtin 调用期间借用的内建项名称。
     * @return 属于当前载体内建集合时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto IsCarrierBuiltin(const std::string_view Builtin) noexcept
        -> bool
    {
        return Builtin == "native" || Builtin == "reality" || Builtin == "shadowtls" || Builtin == "restls" ||
            Builtin == "ws" || Builtin == "websocket" || Builtin == "xhttp" || Builtin == "gun";
    }

    /**
     * @brief 将内建项别名转换为规范名称。
     * @param Kind 调用期间借用的内建项类别。
     * @param Name 调用期间借用的原始名称。
     * @return 别名对应的静态规范名称；否则返回 Name，视图有效期不超过 Name。
     */
    [[nodiscard]] inline auto CanonicalBuiltinName(const std::string_view Kind,
                                                   const std::string_view Name) noexcept
        -> std::string_view
    {
        if (Kind == "protocol" && Name == "shadowsocks2022")
        {
            return "ss2022";
        }
        if (Kind == "carrier" && Name == "websocket")
        {
            return "ws";
        }
        return Name;
    }

    /**
     * @brief 在冻结快照中查找指定类别的内建描述符。
     * @param Snapshot 调用期间借用且须覆盖返回指针有效期的冻结快照。
     * @param Kind 调用期间借用的内建项类别。
     * @param Name 调用期间借用的内建项名称。
     * @return 找到时返回快照内的只读描述符指针，否则返回空指针。
     */
    [[nodiscard]] inline auto
    FindBuiltinDescriptor(const Prism::Composition::Builtin::BuiltSnap& Snapshot,
                          const std::string_view Kind, const std::string_view Name)
        -> BuiltinEntryPointer
    {
        const auto EffectiveName = CanonicalBuiltinName(Kind, Name);
        const auto Entries = Snapshot.Entries();
        const auto Entry = std::find_if(Entries.begin(), Entries.end(),
                                        [Kind, EffectiveName](const auto& Value)
                                        {
                                            return Value.Descriptor.Kind.Value() == Kind &&
                                                Value.Descriptor.Name.Value() == EffectiveName;
                                        });
        if (Entry == Entries.end())
        {
            return nullptr;
        }
        return &*Entry;
    }

    /**
     * @brief 判断协议是否使用内建协议叠加层。
     * @param Builtin 调用期间借用的协议内建项名称。
     * @return 为 AnyTLS 或 TrustTunnel 时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto IsStackProtocolBuiltin(const std::string_view Builtin) noexcept
        -> bool
    {
        return Builtin == "anytls" || Builtin == "trusttunnel";
    }

    /**
     * @brief 校验内建项标识、名称、能力和冻结快照引用。
     * @param Builtins 调用期间借用的内建项配置列表。
     * @param Options 调用期间借用的快照及校验开关。
     * @param[in,out] Ids 同步借用的全局标识集合；失败前已登记的标识会保留。
     * @return 全部有效时成功，否则返回首个缺失引用、缺失能力或无效值错误。
     */
    [[nodiscard]] inline auto ValidateBuiltins(const std::vector<BuiltinConfiguration>& Builtins,
                                               const ValidationOptions& Options,
                                               std::unordered_set<std::string>& Ids)
        -> Result
    {
        for (std::size_t Index = 0; Index < Builtins.size(); ++Index)
        {
            const auto& Builtin = Builtins[Index];
            const auto Path = "Builtins[" + std::to_string(Index) + "]";
            if (const auto ResultValue = AddId(Ids, Builtin.Id, Path + ".Id"); !ResultValue)
            {
                return ResultValue;
            }
            if (Builtin.Kind.empty() || Builtin.Name.empty())
            {
                return Failure(ConfigurationErrorCode::InvalidValue, Path,
                               "builtin Kind and Name are required");
            }

            Prism::Composition::Builtin::CapSet ClaimedCapabilities;
            if (const auto ResultValue =
                    AddCapabilities(Builtin.Provides, ClaimedCapabilities, Path + ".Provides");
                !ResultValue)
            {
                return ResultValue;
            }
            if (!Options.Builtins)
            {
                if (Options.RequireBuiltinSnapshot)
                {
                    return Failure(ConfigurationErrorCode::MissingReference, Path,
                                   "configured builtin requires a frozen snapshot");
                }
                continue;
            }

            const auto Entries = Options.Builtins->Entries();
            const auto Entry = std::find_if(Entries.begin(), Entries.end(),
                                            [&Builtin](const auto& Value)
                                            {
                                                return Value.Descriptor.Kind.Value() == Builtin.Kind &&
                                                    Value.Descriptor.Name.Value() == Builtin.Name;
                                            });
            if (Entry == Entries.end())
            {
                return Failure(ConfigurationErrorCode::MissingReference, Path,
                               "builtin Kind and Name do not resolve in the frozen snapshot");
            }
            if (!Entry->Descriptor.Provides.Includes(ClaimedCapabilities))
            {
                return Failure(ConfigurationErrorCode::MissingCapability, Path + ".Provides",
                               "configured capability is not provided by the registered builtin");
            }
        }
        return {};
    }

    /**
     * @brief 检查启用 TCP 的绑定是否产生相同优先级的重叠载体路由。
     * @param Configuration 调用期间借用的完整配置。
     * @param References 调用期间借用的配置引用索引。
     * @return 无歧义时成功，否则在右侧冲突载体的 Match 路径返回 InvalidValue。
     */
    [[nodiscard]] inline auto ValidateCarrierRouteAmbiguity(const PrismCfg& Configuration,
                                                            const RefGraph& References)
        -> Result
    {
        /** @brief 汇集一个载体绑定的候选优先级以供校验。 */
        struct CandidatePriorities final
        {
            /** @brief 当前校验期间借用的载体配置。 */
            const Prism::Contract::CarrConfig* Carrier{nullptr};
            /** @brief 引用该载体的有效候选优先级。 */
            std::vector<std::uint16_t> Values;
        };

        std::vector<CandidatePriorities> Candidates;
        Candidates.reserve(Configuration.Carriers.size());
        for (const auto& Carrier : Configuration.Carriers)
        {
            Candidates.push_back(CandidatePriorities{&Carrier, {}});
        }
        for (const auto& Binding : Configuration.ProtocolBindings)
        {
            if (!Binding.TcpEnabled || !Binding.CarrierId)
            {
                continue;
            }
            const auto CarrierIndex = References.FindCarrierIndex(*Binding.CarrierId);
            if (CarrierIndex)
            {
                Candidates[*CarrierIndex].Values.push_back(
                    EffectiveCandidatePriority(Binding, *Candidates[*CarrierIndex].Carrier));
            }
        }
        for (auto& Candidate : Candidates)
        {
            auto& Values = Candidate.Values;
            std::sort(Values.begin(), Values.end());
            Values.erase(std::unique(Values.begin(), Values.end()), Values.end());
        }
        for (std::size_t LeftIndex = 0; LeftIndex < Candidates.size(); ++LeftIndex)
        {
            const auto& Left = Candidates[LeftIndex];
            if (Left.Values.empty())
            {
                continue;
            }
            for (std::size_t RightIndex = LeftIndex + 1U; RightIndex < Candidates.size(); ++RightIndex)
            {
                const auto& Right = Candidates[RightIndex];
                if (Right.Values.empty() ||
                    EffectiveCarrierFallback(*Left.Carrier) != EffectiveCarrierFallback(*Right.Carrier))
                {
                    continue;
                }
                if (!ServerNameListsOverlap(Left.Carrier->Match.ServerNames,
                                            Right.Carrier->Match.ServerNames) ||
                    !AlpnListsOverlap(Left.Carrier->Match.Alpn, Right.Carrier->Match.Alpn))
                {
                    continue;
                }
                for (const auto Priority : Left.Values)
                {
                    if (std::binary_search(Right.Values.begin(), Right.Values.end(), Priority))
                    {
                        return Failure(ConfigurationErrorCode::InvalidValue,
                                       "Carriers[" + std::to_string(RightIndex) + "].Match",
                                       "carrier SNI/ALPN route is ambiguous at effective TCP priority");
                    }
                }
            }
        }
        return {};
    }

} // namespace Prism::Application::Configuration::Validation
