/**
 * @file Orchestrator.hpp
 * @brief Prism 配置校验的顺序编排入口。
 */
#pragma once

#include <Prism/Application/Configuration/ReferenceGraph.hpp>
#include <Prism/Application/Configuration/Validation/AdminAuth.hpp>
#include <Prism/Application/Configuration/Validation/Reference.hpp>
#include <Prism/Application/Configuration/Validation/Schema.hpp>
#include <Prism/Application/Configuration/ValidationCheck/Capability.hpp>
#include <Prism/Application/Configuration/ValidationCheck/Transport.hpp>

#include <string>
#include <unordered_set>
#include <vector>

namespace Prism::Application::Configuration::Validation
{

    /**
     * @brief 持有引用图、协议 descriptor 和阶段 ID 集合的同步冷校验对象。
     * @details 输入配置和选项由调用者保活。
     */
    class RefValOwn final
    {
    public:
        /**
         * @brief 构造配置引用图和阶段校验状态。
         * @param Configuration 借用的配置，须活到本对象使用结束。
         * @param Options 借用的校验选项，须活到本对象使用结束。
         */
        RefValOwn(const PrismConfig& Configuration, const ValidationOptions& Options)
            : Configuration_(Configuration), Options_(Options),
              Credentials_{Options, HasNonLoopbackListener(Configuration.Listeners)},
              References_(RefGraph::Build(Configuration)),
              ProtocolDescriptors_(Configuration.Protocols.size(), nullptr)
        {
        }

        /**
         * @brief 按固定阶段顺序执行引用、能力和路由校验。
         * @return 空结果表示通过；失败保留首个阶段的 code/path/message。
         * @details 重复调用不会重置阶段 ID 集合。
         * @note 同步冷调用；不接管 Configuration 或 Options，不执行取消、半关闭或异步操作。
         */
        [[nodiscard]] auto Validate()
            -> Result
        {
            if (const auto ResultValue = ValidateListeners(Configuration_, Ids_); !ResultValue)
            {
                return ResultValue;
            }
            if (const auto ResultValue = ValidateNativeTls(Configuration_); !ResultValue)
            {
                return ResultValue;
            }
            if (const auto ResultValue = ValidateBuiltins(Configuration_.Builtins, Options_, Ids_);
                !ResultValue)
            {
                return ResultValue;
            }
            if (const auto ResultValue = ValidateProtocolStage(); !ResultValue)
            {
                return ResultValue;
            }
            if (const auto ResultValue = ValidateCarriers(Configuration_.Carriers, Credentials_, Ids_);
                !ResultValue)
            {
                return ResultValue;
            }
            if (const auto ResultValue = ValidateBindingStage(); !ResultValue)
            {
                return ResultValue;
            }
            if (const auto ResultValue = ValidateBindingRouteStage(); !ResultValue)
            {
                return ResultValue;
            }
            if (const auto ResultValue = ValidateCarrierRouteAmbiguity(Configuration_, References_);
                !ResultValue)
            {
                return ResultValue;
            }
            if (const auto ResultValue = ValidateAccounts(Configuration_, Credentials_, Ids_); !ResultValue)
            {
                return ResultValue;
            }
            return ValidateRoutes(Configuration_, Ids_);
        }

    private:
        /**
         * @brief 校验协议定义及其 QUIC 专用字段。
         * @return 通过时为空结果，否则返回首个协议配置错误。
         */
        [[nodiscard]] auto ValidateProtocolStage()
            -> Result
        {
            for (std::size_t Index = 0; Index < Configuration_.Protocols.size(); ++Index)
            {
                const auto& Protocol = Configuration_.Protocols[Index];
                const auto Path = "Protocols[" + std::to_string(Index) + "]";
                if (const auto ResultValue = AddId(Ids_, Protocol.Id, Path + ".Id"); !ResultValue)
                {
                    return ResultValue;
                }
                if (Protocol.Name.empty() || Protocol.Builtin.empty())
                {
                    return Failure(ConfigurationErrorCode::InvalidValue, Path,
                        "protocol Name and Builtin are required");
                }
                if (Protocol.Name != Protocol.Builtin)
                {
                    return Failure(ConfigurationErrorCode::InvalidValue, Path + ".Name",
                        "protocol Name must match Builtin");
                }
                if (IsCarrierBuiltin(Protocol.Builtin))
                {
                    return Failure(ConfigurationErrorCode::InvalidValue, Path + ".Builtin",
                        "carrier builtin cannot be configured as a protocol");
                }
                if (Options_.Builtins)
                {
                    const auto* Entry =
                        FindBuiltinDescriptor(*Options_.Builtins, "protocol", Protocol.Builtin);
                    if (!Entry)
                    {
                        return Failure(ConfigurationErrorCode::MissingReference, Path + ".Builtin",
                            "protocol builtin is unavailable in the frozen snapshot");
                    }
                    ProtocolDescriptors_[Index] = Entry;
                }
                else if (Options_.RequireBuiltinSnapshot)
                {
                    return Failure(ConfigurationErrorCode::MissingReference, Path + ".Builtin",
                        "configured protocol requires a frozen builtin snapshot");
                }

                const bool IsQuic = Protocol.Builtin == "hysteria2" || Protocol.Builtin == "tuic";
                if (IsQuic && !QuicProtocolNames_.insert(Protocol.Builtin).second)
                {
                    return Failure(ConfigurationErrorCode::InvalidValue, Path + ".Builtin",
                        "duplicate QUIC protocol builtin");
                }
                if (IsQuic && !Protocol.Quic)
                {
                    return Failure(ConfigurationErrorCode::MissingField, Path + ".Quic",
                        "QUIC protocol configuration is required");
                }
                if (!IsQuic && Protocol.Quic)
                {
                    return Failure(ConfigurationErrorCode::InvalidValue, Path + ".Quic",
                        "Quic options are only valid for hysteria2 or tuic");
                }
                if (Protocol.Quic)
                {
                    if (Protocol.Builtin == "tuic" && !IsValidUuidText(Protocol.Quic->Uuid))
                    {
                        return Failure(ConfigurationErrorCode::InvalidValue, Path + ".Quic.Uuid",
                            "TUIC requires a 16-byte UUID text");
                    }
                    if (Protocol.Quic->Alpn != "h3")
                    {
                        return Failure(ConfigurationErrorCode::InvalidValue, Path + ".Quic.Alpn",
                            "Hysteria2 and TUIC require ALPN h3");
                    }
                    if (Protocol.Quic->ServerName.empty())
                    {
                        return Failure(ConfigurationErrorCode::MissingField, Path + ".Quic.ServerName",
                            "QUIC ServerName is required");
                    }
                    if (!QuicServerNames_.insert(Protocol.Quic->ServerName).second)
                    {
                        return Failure(ConfigurationErrorCode::InvalidValue, Path + ".Quic.ServerName",
                            "duplicate QUIC ServerName across shared QUIC listener");
                    }
                    constexpr std::uint32_t MaxQuicConcurrencyLimit = 65536U;
                    if (Protocol.Quic->MaxStreams == 0U || Protocol.Quic->MaxStreams > MaxQuicConcurrencyLimit ||
                        Protocol.Quic->MaxDatagrams == 0U || Protocol.Quic->MaxDatagrams > MaxQuicConcurrencyLimit)
                    {
                        return Failure(ConfigurationErrorCode::InvalidValue, Path + ".Quic",
                            "QUIC stream and datagram limits must be between 1 and 65536");
                    }
                    if (Protocol.Quic->HandshakeTimeoutMs == 0U)
                    {
                        return Failure(ConfigurationErrorCode::InvalidValue,
                            Path + ".Quic.HandshakeTimeoutMs", "QUIC handshake timeout must be positive");
                    }
                    if (Protocol.Quic->IdleTimeoutMs == 0U)
                    {
                        return Failure(ConfigurationErrorCode::InvalidValue, Path + ".Quic.IdleTimeoutMs",
                            "QUIC idle timeout must be positive");
                    }
                    if (const auto ResultValue = ValidateSecretReference(Protocol.Quic->CredentialSecretRef,
                            Path + ".Quic.CredentialSecretRef", Credentials_);
                        !ResultValue)
                    {
                        return ResultValue;
                    }
                }
            }
            return {};
        }

        /**
         * @brief 校验协议绑定、承载关联和流量能力。
         * @return 通过时为空结果，否则返回首个绑定配置错误。
         */
        [[nodiscard]] auto ValidateBindingStage()
            -> Result
        {
            for (std::size_t Index = 0; Index < Configuration_.ProtocolBindings.size(); ++Index)
            {
                const auto& Binding = Configuration_.ProtocolBindings[Index];
                const auto Path = "ProtocolBindings[" + std::to_string(Index) + "]";
                if (const auto ResultValue = AddId(Ids_, Binding.Id, Path + ".Id"); !ResultValue)
                {
                    return ResultValue;
                }
                if (Binding.ProtocolId.empty())
                {
                    return Failure(ConfigurationErrorCode::InvalidValue, Path + ".ProtocolId",
                        "ProtocolId is required");
                }
                const auto ProtocolIndex = References_.FindProtocolIndex(Binding.ProtocolId);
                if (!ProtocolIndex)
                {
                    return Failure(ConfigurationErrorCode::MissingReference, Path + ".ProtocolId",
                        "ProtocolId does not reference a configured protocol");
                }
                if (Binding.CarrierId)
                {
                    if (Binding.CarrierId->empty())
                    {
                        return Failure(ConfigurationErrorCode::InvalidValue, Path + ".CarrierId",
                            "CarrierId must not be empty when present");
                    }
                    const auto CarrierIndex = References_.FindCarrierIndex(*Binding.CarrierId);
                    if (!CarrierIndex)
                    {
                        return Failure(ConfigurationErrorCode::MissingReference, Path + ".CarrierId",
                            "CarrierId does not reference a configured carrier");
                    }
                    const auto& Protocol = Configuration_.Protocols[*ProtocolIndex];
                    const auto& Carrier = Configuration_.Carriers[*CarrierIndex];
                    if (IsStackProtocolBuiltin(Protocol.Builtin) &&
                        !(Protocol.Builtin == "anytls" && Carrier.Builtin == "native"))
                    {
                        return Failure(ConfigurationErrorCode::InvalidValue, Path + ".CarrierId",
                            "stack protocol can only use the native TLS outer carrier");
                    }
                }
                if (const auto ResultValue =
                        ValidateRecognitionRoute(Binding.Recognition, Path + ".Recognition");
                    !ResultValue)
                {
                    return ResultValue;
                }
                if (!Binding.TcpEnabled && !Binding.UdpEnabled)
                {
                    return Failure(ConfigurationErrorCode::InvalidValue, Path,
                        "at least one of TcpEnabled and UdpEnabled is required");
                }
                for (std::size_t MuxIndex = 0; MuxIndex < Binding.MuxModes.size(); ++MuxIndex)
                {
                    if (Binding.MuxModes[MuxIndex] == "4C64S" || Binding.MuxModes[MuxIndex] == "1C256S")
                    {
                        return Failure(ConfigurationErrorCode::InvalidValue,
                            Path + ".MuxModes[" + std::to_string(MuxIndex) + "]",
                            "mux connection profiles require a physical connection pool");
                    }
                    if (!IsMuxMode(Binding.MuxModes[MuxIndex]))
                    {
                        return Failure(ConfigurationErrorCode::UnknownMuxMode,
                            Path + ".MuxModes[" + std::to_string(MuxIndex) + "]", "unknown mux mode");
                    }
                }
                const auto& Protocol = Configuration_.Protocols[*ProtocolIndex];
                if (Protocol.Builtin == "anytls" && !Binding.MuxModes.empty())
                {
                    return Failure(ConfigurationErrorCode::InvalidValue, Path + ".MuxModes",
                        "AnyTLS owns application-layer multiplexing; generic mux modes are not supported");
                }
                const auto* Entry = ProtocolDescriptors_[*ProtocolIndex];
                if (Entry)
                {
                    const auto& Provides = Entry->Descriptor.Provides;
                    if (Binding.TcpEnabled &&
                        !Provides.Declares(Prism::Composition::Builtin::Capability::Stream))
                    {
                        return Failure(ConfigurationErrorCode::MissingCapability, Path + ".TcpEnabled",
                            "protocol builtin does not provide Stream");
                    }
                    if (Binding.UdpEnabled &&
                        !Provides.Declares(Prism::Composition::Builtin::Capability::Datagram) &&
                        !Provides.Declares(Prism::Composition::Builtin::Capability::Quic))
                    {
                        return Failure(ConfigurationErrorCode::MissingCapability, Path + ".UdpEnabled",
                            "protocol builtin does not provide Datagram or Quic");
                    }
                    if (!Binding.MuxModes.empty() &&
                        !Provides.Declares(Prism::Composition::Builtin::Capability::Multiplex))
                    {
                        return Failure(ConfigurationErrorCode::MissingCapability, Path + ".MuxModes",
                            "protocol builtin does not provide Multiplex");
                    }
                }
            }
            return {};
        }

        /**
         * @brief 检查同优先级绑定是否存在重叠识别路由。
         * @return 无歧义时为空结果，否则返回首个冲突错误。
         */
        [[nodiscard]] auto ValidateBindingRouteStage() const
            -> Result
        {
            for (std::size_t LeftIndex = 0; LeftIndex < Configuration_.ProtocolBindings.size(); ++LeftIndex)
            {
                const auto& Left = Configuration_.ProtocolBindings[LeftIndex];
                const auto LeftName = std::string_view(Left.Recognition.Pattern);
                if (LeftName.empty() && !Left.Recognition.Fallback)
                {
                    continue;
                }
                for (std::size_t RightIndex = LeftIndex + 1U;
                    RightIndex < Configuration_.ProtocolBindings.size(); ++RightIndex)
                {
                    const auto& Right = Configuration_.ProtocolBindings[RightIndex];
                    if (Left.Priority != Right.Priority ||
                        Left.Recognition.Fallback != Right.Recognition.Fallback)
                    {
                        continue;
                    }
                    const auto RightName = std::string_view(Right.Recognition.Pattern);
                    if (RightName.empty() && !Right.Recognition.Fallback)
                    {
                        continue;
                    }
                    if (LeftName.empty() || RightName.empty() ||
                        ServerNamePatternsOverlap(LeftName, RightName))
                    {
                        return Failure(ConfigurationErrorCode::InvalidValue,
                            "ProtocolBindings[" + std::to_string(RightIndex) + "].Recognition",
                            "protocol recognition route is ambiguous at equal priority");
                    }
                }
            }
            return {};
        }

        /** @brief 本次校验借用的配置。 */
        const PrismConfig& Configuration_;
        /** @brief 本次校验借用的选项。 */
        const ValidationOptions& Options_;
        /** @brief 适用于当前代理入口的凭据策略。 */
        const CredentialCheck Credentials_;
        /** @brief 配置标识和引用关系快照。 */
        RefGraph References_;
        /** @brief 已登记的配置阶段标识。 */
        std::unordered_set<std::string> Ids_;
        /** @brief 已配置的 QUIC 协议 builtin 名。 */
        std::unordered_set<std::string> QuicProtocolNames_;
        /** @brief 已配置的 QUIC ServerName 集合，保证多 QUIC 共享端口 SNI 唯一。 */
        std::unordered_set<std::string> QuicServerNames_;
        /** @brief 按协议位置保存的 builtin descriptor 指针。 */
        std::vector<BuiltinEntryPointer> ProtocolDescriptors_;
    };

    /**
     * @brief 按模式、引用、能力和路由阶段校验配置。
     * @param Request 调用期间有效的配置校验请求。
     * @return 通过时为空结果，否则返回首个配置错误。
     */
    [[nodiscard]] inline auto ValidateConfiguration(const ValidationRequest& Request)
        -> Result
    {
        const auto& Configuration = Request.Configuration;
        if (const auto ResultValue = ValidateSchema(Configuration); !ResultValue)
        {
            return ResultValue;
        }

        RefValOwn ReferenceOwner(Configuration, Request.Options);
        if (const auto ResultValue = ReferenceOwner.Validate(); !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue = ValidateDnsAndPublicSettings(Configuration); !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue = ValidateOperationsAuth(Configuration, Request.Options); !ResultValue)
        {
            return ResultValue;
        }
        return ValidateRequiredCapabilities(Configuration, Request.Options);
    }

} // namespace Prism::Application::Configuration::Validation
