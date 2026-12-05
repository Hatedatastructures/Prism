/**
 * @file Profile.hpp
 * @brief Prism TCP protocol candidate、认证 acceptor 和 recognition profile 装配。
 */

#pragma once
#include <Prism/Contract/Ingress/StrmFact.hpp>

#include <Prism/Application/App.hpp>
#include <Prism/Application/Configuration/Config.hpp>
#include <Prism/Application/Startup/Detail/Errors.hpp>
#include <Prism/Composition/Protocol/ProtoCat.hpp>
#include <Prism/Composition/Provider/ProvCat.hpp>
#include <Prism/Composition/Recognition/CandFact.hpp>
#include <Prism/Application/AcctCat.hpp>
#include <Prism/Composition/Recognition/ProfBuild.hpp>
#include <Prism/Composition/Recognition/TlsFactory.hpp>
#include <Prism/Runtime/Session.hpp>
#include <Prism/Runtime/Session/Services.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Application::ProtocolProfile
{

    namespace Net = boost::asio;
    namespace Configuration = Prism::Application::Configuration;
    namespace Recognition = Prism::Composition::Recognition;
    namespace Core = Prism::Recognition;
    namespace Provider = Prism::Composition::Provider;

    /**
     * @brief TCP profile 同步装配使用的服务上下文。
     * @details 返回对象不得捕获本结构及其引用。
     * @note 本上下文不执行 I/O、没有 cancellation/half-close；失败由 StartupError 映射，
     *       成功后的 acceptor/root/stream Close/Drain 归 protocol/runtime owner。
     */
    struct ProtocolFactoryContext final
    {
        /** @brief 同步装配期间借用的配置。 */
        const Configuration::PrismCfg& ConfigurationValue;
        /** @brief 同步装配期间借用的代次。 */
        const Configuration::ConfigGen& Generation;
        /** @brief 同步装配期间借用的账户目录。 */
        const AcctCat& Accounts;
        /** @brief 共享 TLS 上下文。 */
        std::shared_ptr<Net::ssl::context> NativeTls;
        /** @brief 按值注入的拨号能力。 */
        Prism::Network::DialStreamFn Dial;
        /** @brief 同步装配期间借用的绑定目录。 */
        Provider::BoundCat* ProviderBindings{nullptr};
        /** @brief 按值注入的数据报服务句柄。 */
        Prism::Contract::DatagramServices Datagrams;
        /** @brief 按值注入的流服务句柄。 */
        Prism::Contract::StreamServices Streams;
    };

    /**
     * @brief 按标识查找配置中的 carrier。
     * @param ConfigurationValue 借用的配置。
     * @param CarrierId 同步借用的 carrier 标识。
     * @return 找到时返回配置内的指针，否则为空；使用期间配置及其 carrier 列表须保持有效。
     */
    [[nodiscard]] inline auto FindCarrier(const Configuration::PrismCfg& ConfigurationValue,
                                          const std::string_view CarrierId) noexcept
        -> const Prism::Contract::CarrConfig*
    {
        const auto It = std::find_if(ConfigurationValue.Carriers.begin(), ConfigurationValue.Carriers.end(),
                                     [CarrierId](const auto& Carrier) { return Carrier.Id == CarrierId; });
        if (It == ConfigurationValue.Carriers.end())
        {
            return nullptr;
        }
        return &*It;
    }

    /**
     * @brief 将候选优先级限制到无符号 16 位范围。
     * @param Priority 原始优先级。
     * @return 小于等于零时为零，超过 65535 时为 65535，否则返回原值。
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
     * @brief 一个 TCP binding 的 recognition 元数据借用视图。
     * @details 字符串和 span 须保活至 Append 返回。
     */
    struct RecognitionCandidateSource final
    {
        /** @brief 借用的 carrier scheme。 */
        std::string_view Scheme{};
        /** @brief 借用的服务端名称匹配列表。 */
        std::span<const std::string> ServerNames{};
        /** @brief 借用的 ALPN 匹配列表。 */
        std::span<const std::string> Alpn{};
        /** @brief 候选的匹配优先级。 */
        std::uint16_t Priority{0};
        /** @brief 候选是否允许作为回落项。 */
        bool Fallback{false};
        /** @brief 借用的 carrier 标识。 */
        std::string_view CarrierId{};
        /** @brief 借用的协议绑定标识。 */
        std::string_view BindingId{};
        /** @brief 对应绑定是否启用 UDP。 */
        bool UdpEnabled{false};
    };

    /**
     * @class RecognitionCandidateAssembler
     * @brief 把配置 binding 转换为 cold candidate definition。
     * @details 不拥有结果，调用者须保持其有效。
     */
    class RecognitionCandidateAssembler final
    {
    public:
        /**
         * @brief 绑定输出候选定义。
         * @param Result 借用的输出对象，须活到 assembler 不再使用它。
         */
        explicit RecognitionCandidateAssembler(Recognition::RecognitionDefinition& Result) : Result_(Result)
        {
        }

        /**
         * @brief 追加一个配置 binding 并返回发布的 candidate id。
         * @param Configured 同步借用的 protocol configuration，不跨调用保存地址。
         * @param Source 同步借用的 scheme/name span；函数复制后立即结束借用。
         * @return 成功返回唯一 id；invalid id 或未知协议返回空值，无 typed 资源发布。
         * @note 纯 cold CPU 操作，无 I/O、取消、executor、stream half-close 或关闭者。
         */
        [[nodiscard]] auto Append(const Prism::Contract::ProtConfig& Configured,
                                  RecognitionCandidateSource Source)
            -> std::optional<Core::CandidateId>
        {
            if (NextId_ == Core::InvalidCandidate)
            {
                return std::nullopt;
            }
            const auto Protocol = Prism::Composition::Protocol::ProtoCat::Find(Configured.Builtin);
            if (!Protocol || Protocol->Kind != Prism::Composition::Protocol::DescriptorKind::Protocol ||
                !Protocol->SupportsTcp)
            {
                return std::nullopt;
            }
            Recognition::CandidateDefinition Candidate;
            Candidate.Id = NextId_;
            Candidate.Name = Configured.Id;
            Candidate.ProtocolId = Configured.Id;
            Candidate.Protocol = std::string(Protocol->Name);
            Candidate.Priority = Source.Priority;
            Candidate.Fallback = Source.Fallback;
            Candidate.Scheme = std::string(Source.Scheme);
            Candidate.ServerNames.assign(Source.ServerNames.begin(), Source.ServerNames.end());
            Candidate.Alpn.assign(Source.Alpn.begin(), Source.Alpn.end());
            Candidate.CarrierId = std::string(Source.CarrierId);
            Candidate.BindingId = std::string(Source.BindingId);
            Candidate.UdpEnabled = Source.UdpEnabled;
            if (!Source.Scheme.empty())
            {
                Candidate.Name += "+";
                Candidate.Name += Source.Scheme;
            }
            if (!Source.BindingId.empty())
            {
                Candidate.Name += "+";
                Candidate.Name += Source.BindingId;
            }
            Result_.Candidates.push_back(std::move(Candidate));
            const auto PublishedId = NextId_++;
            return PublishedId;
        }

    private:
        /** @brief 借用的候选定义输出。 */
        Recognition::RecognitionDefinition& Result_;
        /** @brief 下一个待分配的候选标识。 */
        Core::CandidateId NextId_{1};
    };

    /**
     * @brief 借用识别路由的匹配文本。
     * @param Recognition 提供匹配文本的路由配置。
     * @return 指向配置中 Pattern 的视图；使用期间原字符串须保持有效。
     */
    [[nodiscard]] inline auto
    BindingRecognitionName(const Prism::Contract::RecognitionRouteConfiguration& Recognition) noexcept
        -> std::string_view
    {
        return std::string_view(Recognition.Pattern);
    }

    /**
     * @brief 在匹配文本非空时追加候选路由。
     * @param[in,out] Result 接收路由的识别定义。
     * @param Recognition 同步借用的路由配置。
     * @param Candidate 路由指向的候选标识。
     */
    inline auto
    AppendBindingRecognitionRoute(Recognition::RecognitionDefinition& Result,
                                  const Prism::Contract::RecognitionRouteConfiguration& Recognition,
                                  const Core::CandidateId Candidate)
        -> void
    {
        const auto Name = BindingRecognitionName(Recognition);
        if (!Name.empty())
        {
            Result.Routes.emplace_back(std::string(Name), Candidate);
        }
    }

    /**
     * @brief 从冻结配置构造拥有型 TCP recognition definition。
     * @param ConfigurationValue 同步借用的 immutable configuration；输出不保存其地址。
     * @return 拥有候选、路由和预算值的 definition；无网络 I/O 或部分运行时资源。
     * @note 同步 cold assembly，无 cancellation/executor、stream half-close 或最终关闭者；
     *       后续 acceptor/root/stream 由正式 protocol/runtime owner 管理。
     */
    [[nodiscard]] inline auto
    MakeTcpRecognitionConfig(const Configuration::PrismCfg& ConfigurationValue)
        -> Recognition::RecognitionDefinition
    {
        Recognition::RecognitionDefinition Result;
        Result.Explicit = true;
        Result.Mode = Core::RecognitionMode::MixedTrial;
        Result.Budget.MaxCandidates = static_cast<std::uint16_t>(Core::CandidateBitmap::Capacity);
        // Carrier bindings can add distinct TLS candidates for the same
        // protocol (for example native SS2022 alongside ShadowTLS).
        // Keep trial selection bounded, but leave enough room for the
        // explicit SNI route to reach its authenticated candidate.
        Result.Budget.MaxCryptoTrials = 16;
        auto CandidateCapacity = ConfigurationValue.ProtocolBindings.size();
        if (ConfigurationValue.ProtocolBindings.empty())
        {
            CandidateCapacity = ConfigurationValue.Protocols.size();
        }
        Result.Candidates.reserve(CandidateCapacity);
        RecognitionCandidateAssembler Candidates(Result);
        bool HasDefaultCandidate = false;
        std::uint16_t DefaultPriority = 0;
        const auto SelectDefault =
            [&](const Core::CandidateId Candidate, const std::uint16_t Priority, const bool IsDefault)
        {
            if (IsDefault && (!HasDefaultCandidate || Priority > DefaultPriority))
            {
                Result.DefaultCandidate = Candidate;
                DefaultPriority = Priority;
                HasDefaultCandidate = true;
            }
        };

        for (const auto& Configured : ConfigurationValue.Protocols)
        {
            if (ConfigurationValue.ProtocolBindings.empty())
            {
                (void)Candidates.Append(Configured, RecognitionCandidateSource{});
                continue;
            }

            bool HasTcpBinding = false;
            for (const auto& Binding : ConfigurationValue.ProtocolBindings)
            {
                if (Binding.ProtocolId != Configured.Id || !Binding.TcpEnabled)
                {
                    continue;
                }
                HasTcpBinding = true;
                if (!Binding.CarrierId)
                {
                    const auto Priority = ClampCandidatePriority(Binding.Priority);
                    const auto Candidate =
                        Candidates.Append(Configured,
                                          RecognitionCandidateSource{{},
                                                                     {},
                                                                     {},
                                                                     Priority,
                                                                     Binding.Recognition.Fallback,
                                                                     {},
                                                                     Binding.Id,
                                                                     Binding.UdpEnabled});
                    if (Candidate)
                    {
                        AppendBindingRecognitionRoute(Result, Binding.Recognition, *Candidate);
                        SelectDefault(*Candidate, Priority, Binding.Recognition.Fallback);
                    }
                    continue;
                }
                const auto* Carrier = FindCarrier(ConfigurationValue, *Binding.CarrierId);
                if (Carrier == nullptr)
                {
                    continue;
                }
                const auto BindingRoute = BindingRecognitionName(Binding.Recognition);
                const auto BindingPriority = ClampCandidatePriority(Binding.Priority);
                const auto CarrierPriority = ClampCandidatePriority(Carrier->Match.Priority);
                const auto Priority = (std::max)(BindingPriority, CarrierPriority);
                const auto CarrierDescriptor =
                    Prism::Composition::Protocol::ProtoCat::Find(Carrier->Builtin);
                const bool NativeFallback = CarrierDescriptor &&
                    CarrierDescriptor->Kind == Prism::Composition::Protocol::DescriptorKind::Carrier &&
                    CarrierDescriptor->Carrier == Prism::Composition::Protocol::CarrierKind::Native &&
                    Carrier->Match.ServerNames.empty() && Carrier->Match.Alpn.empty() &&
                    BindingRoute.empty() && !Binding.Recognition.Fallback;
                const auto Candidate = Candidates.Append(
                    Configured,
                    RecognitionCandidateSource{
                        Carrier->Builtin, Carrier->Match.ServerNames, Carrier->Match.Alpn, Priority,
                        Binding.Recognition.Fallback || Carrier->Match.Fallback || NativeFallback,
                        Carrier->Id, Binding.Id, Binding.UdpEnabled});
                if (Candidate)
                {
                    AppendBindingRecognitionRoute(Result, Binding.Recognition, *Candidate);
                    SelectDefault(*Candidate, Priority, Binding.Recognition.Fallback);
                }
            }
            if (!HasTcpBinding)
            {
                continue;
            }
        }
        return Result;
    }

    /**
     * @brief 按 listener 配置设置识别模式和候选。
     * @param[in,out] Definition 待更新的识别定义。
     * @param Endpoint 同步借用的 listener 配置。
     * @param Index listener 在配置中的位置，用于错误路径。
     * @return 模式和候选有效时成功；模式或指定候选无效时返回启动错误。
     * @details 固定候选时保留同载体的握手后路由。
     */
    [[nodiscard]] inline auto ApplyListenerRecognition(Recognition::RecognitionDefinition& Definition,
                                                       const Configuration::ListenerEndpoint& Endpoint,
                                                       const std::size_t Index)
        -> std::expected<void, StartupError>
    {
        const auto& Selection = Endpoint.Recognition;
        if (Selection.Mode == "MixedTrial")
        {
            Definition.Mode = Core::RecognitionMode::MixedTrial;
            return {};
        }
        if (Selection.Mode == "Deterministic")
        {
            Definition.Mode = Core::RecognitionMode::Deterministic;
            return {};
        }
        if (Selection.Mode != "Configured")
        {
            return std::unexpected(Startup::MakeStartupError(
                StartupErrorCode::Generation, "Listeners.Tcp[" + std::to_string(Index) + "].Recognition.Mode",
                "unsupported TCP listener recognition mode"));
        }

        auto Candidate = Definition.Candidates.end();
        if (Selection.ConfiguredCandidate < 0 && Definition.Candidates.size() == 1U)
        {
            Candidate = Definition.Candidates.begin();
        }
        else if (Selection.ConfiguredCandidate >= 0)
        {
            const auto Id = static_cast<Core::CandidateId>(Selection.ConfiguredCandidate);
            Candidate = std::find_if(Definition.Candidates.begin(), Definition.Candidates.end(),
                                     [Id](const auto& Value) { return Value.Id == Id; });
        }
        if (Candidate == Definition.Candidates.end())
        {
            return std::unexpected(Startup::MakeStartupError(
                StartupErrorCode::Generation,
                "Listeners.Tcp[" + std::to_string(Index) + "].Recognition.ConfiguredCandidate",
                "ConfiguredCandidate must identify one configured TCP candidate"));
        }

        const auto SelectedId = Candidate->Id;
        const auto CarrierId = Candidate->CarrierId;
        const auto Scheme = Candidate->Scheme;
        auto Selected = std::move(*Candidate);
        std::vector<Recognition::CandidateDefinition> Candidates;
        Candidates.push_back(std::move(Selected));
        if (!CarrierId.empty())
        {
            for (auto& Other : Definition.Candidates)
            {
                if (Other.Id != SelectedId && Other.CarrierId == CarrierId && Other.Scheme == Scheme)
                    Candidates.push_back(std::move(Other));
            }
        }
        Definition.Candidates = std::move(Candidates);
        std::erase_if(Definition.Routes,
                      [&Definition](const auto& Route)
                      {
                          return std::none_of(Definition.Candidates.begin(), Definition.Candidates.end(),
                                              [&Route](const auto& Value)
                                              { return Value.Id == Route.Candidate; });
                      });
        if (std::none_of(Definition.Candidates.begin(), Definition.Candidates.end(),
                         [&Definition](const auto& Value)
                         { return Value.Id == Definition.DefaultCandidate; }))
        {
            Definition.DefaultCandidate = Core::InvalidCandidate;
        }
        Definition.Mode = Core::RecognitionMode::Configured;
        Definition.ConfiguredCandidate = SelectedId;
        return {};
    }

} // namespace Prism::Application::ProtocolProfile
