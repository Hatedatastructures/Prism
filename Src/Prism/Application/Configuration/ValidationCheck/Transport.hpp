/**
 * @file Transport.hpp
 * @brief 提供 TLS 传输 的类型化选项与匹配规则校验。
 */
#pragma once

#include <Prism/Application/Configuration/Check/Publish.hpp>
#include <Prism/Application/Configuration/Validation/Reference.hpp>
#include <Prism/Application/Configuration/Validation/Secret.hpp>
#include <Prism/Application/Configuration/ValidationCheck/Protocol.hpp>

#include <string>
#include <string_view>
#include <variant>

namespace Prism::Application::Configuration::Validation
{

    /**
     * @brief 校验 传输 匹配条件中的服务器名称和 ALPN。
     * @param Match 调用期间借用的匹配条件。
     * @param Path 调用期间借用的配置路径。
     * @return 全部通过时成功，否则返回首个校验错误。
     */
    [[nodiscard]] inline auto ValidateCarrierMatch(const Prism::Contract::CarrierMatchOptions& Match,
        const std::string& Path)
        -> Result
    {
        if (const auto ResultValue = ValidateServerNames(Match.ServerNames, Path + ".ServerNames",
                ServerNameValidationPolicy{ServerNameRequirement::Optional, true, true});
            !ResultValue)
        {
            return ResultValue;
        }
        return ValidateAlpnList(Match.Alpn, Path + ".Alpn");
    }

    /**
     * @brief 传输 同步冷校验使用的配置和路径上下文。
     * @details 引用字段须在校验期间保持有效。
     */
    struct CarrierOptionsValidationContext final
    {
        /** @brief 调用期间借用的 传输 配置。 */
        const Prism::Contract::TransportConfig& Carrier;
        /** @brief 调用期间借用的 传输 配置路径。 */
        const std::string& Path;
        /** @brief 本上下文拥有的 传输 选项路径。 */
        const std::string OptionsPath;
        /** @brief 调用期间借用的秘密解析和凭据策略。 */
        const CredentialCheck& Credentials;
    };

    /**
     * @brief 要求 传输 的内建名称与类型化选项一致。
     * @param Context 调用期间借用的选项校验上下文。
     * @param Expected 期望的规范化内建名称。
     * @return 名称一致时成功，否则返回首个选项错误。
     */
    [[nodiscard]] inline auto RequireCarrierBuiltin(const CarrierOptionsValidationContext& Context,
        const std::string_view Expected)
        -> Result
    {
        if (CanonicalBuiltinName("carrier", Context.Carrier.Builtin) != Expected)
        {
            return Failure(ConfigurationErrorCode::InvalidCarrierOptions, Context.Path + ".Options.Type",
                "carrier Builtin does not match typed Options");
        }
        return {};
    }

    /**
     * @brief 同步校验 Native TLS 类型的 传输 选项。
     * @param TypedOptions 调用期间借用的类型化选项。
     * @param Context 调用期间借用的配置和校验上下文。
     * @return 通过时成功，否则返回按校验顺序遇到的首个错误。
     */
    [[nodiscard]] inline auto ValidateCarrierOptions(const Prism::Contract::NativeTlsOptions& TypedOptions,
        const CarrierOptionsValidationContext& Context)
        -> Result
    {
        if (const auto ResultValue = RequireCarrierBuiltin(Context, "native"); !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue = RequireText(TypedOptions.CertificateFile,
                Context.OptionsPath + ".CertificateFile", "CertificateFile is required");
            !ResultValue)
        {
            return ResultValue;
        }
        return RequireText(TypedOptions.PrivateKeyFile, Context.OptionsPath + ".PrivateKeyFile",
            "PrivateKeyFile is required");
    }

    /**
     * @brief 同步校验 Reality 传输 选项。
     * @param TypedOptions 调用期间借用的类型化选项。
     * @param Context 调用期间借用的配置和校验上下文。
     * @return 通过时成功，否则返回首个错误。
     */
    [[nodiscard]] inline auto ValidateCarrierOptions(const Prism::Contract::RealityOptions& TypedOptions,
        const CarrierOptionsValidationContext& Context)
        -> Result
    {
        if (const auto ResultValue = RequireCarrierBuiltin(Context, "reality"); !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue = RequireText(TypedOptions.HandshakeTarget,
                Context.OptionsPath + ".HandshakeTarget", "HandshakeTarget is required");
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue = ValidateHostPort(TypedOptions.HandshakeTarget,
                Context.OptionsPath + ".HandshakeTarget", "HandshakeTarget");
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue =
                ValidateServerNames(TypedOptions.ServerNames, Context.OptionsPath + ".ServerNames",
                    ServerNameValidationPolicy{ServerNameRequirement::Required, false, true});
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue = ValidateSecretReference(TypedOptions.PrivateKeyRef,
                Context.OptionsPath + ".PrivateKeyRef", Context.Credentials);
            !ResultValue)
        {
            return ResultValue;
        }
        return ValidateShortIds(TypedOptions.ShortIds, Context.OptionsPath + ".ShortIds");
    }

    /**
     * @brief 同步校验 ShadowTLS 传输 选项。
     * @param TypedOptions 调用期间借用的类型化选项。
     * @param Context 调用期间借用的配置和校验上下文。
     * @return 通过时成功，否则返回首个错误。
     */
    [[nodiscard]] inline auto ValidateCarrierOptions(const Prism::Contract::ShadowTlsOptions& TypedOptions,
        const CarrierOptionsValidationContext& Context)
        -> Result
    {
        if (const auto ResultValue = RequireCarrierBuiltin(Context, "shadowtls"); !ResultValue)
        {
            return ResultValue;
        }
        if (TypedOptions.Version != 3U)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, Context.OptionsPath + ".Version",
                "ShadowTls Version must be 3");
        }
        if (const auto ResultValue = ValidateSecretReference(TypedOptions.PasswordSecretRef,
                Context.OptionsPath + ".PasswordSecretRef", Context.Credentials);
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue = RequireText(TypedOptions.HandshakeDest,
                Context.OptionsPath + ".HandshakeDest", "HandshakeDest is required");
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue = ValidateHostPort(TypedOptions.HandshakeDest,
                Context.OptionsPath + ".HandshakeDest", "HandshakeDest");
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue =
                ValidateServerNames(TypedOptions.ServerNames, Context.OptionsPath + ".ServerNames",
                    ServerNameValidationPolicy{ServerNameRequirement::Required, false, false});
            !ResultValue)
        {
            return ResultValue;
        }
        if (!TypedOptions.StrictMode)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, Context.OptionsPath + ".StrictMode",
                "ShadowTls StrictMode must be true");
        }
        if (TypedOptions.HandshakeTimeoutMs != 5000U)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, Context.OptionsPath + ".HandshakeTimeoutMs",
                "ShadowTls HandshakeTimeoutMs must be 5000");
        }
        return PublishCheck::ValidateTimeout(TypedOptions.HandshakeTimeoutMs,
            Context.OptionsPath + ".HandshakeTimeoutMs");
    }

    /**
     * @brief 同步校验 ReSTLS 传输 选项。
     * @param TypedOptions 调用期间借用的类型化选项。
     * @param Context 调用期间借用的配置和校验上下文。
     * @return 通过时成功，否则返回首个错误。
     */
    [[nodiscard]] inline auto ValidateCarrierOptions(const Prism::Contract::RestlsOptions& TypedOptions,
        const CarrierOptionsValidationContext& Context)
        -> Result
    {
        if (const auto ResultValue = RequireCarrierBuiltin(Context, "restls"); !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue =
                ValidateServerNames(TypedOptions.ServerNames, Context.OptionsPath + ".ServerNames",
                    ServerNameValidationPolicy{ServerNameRequirement::Required, false, false});
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue =
                RequireText(TypedOptions.Host, Context.OptionsPath + ".Host", "Host is required");
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue =
                ValidateHostPort(TypedOptions.Host, Context.OptionsPath + ".Host", "Host");
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue = ValidateSecretReference(TypedOptions.PasswordSecretRef,
                Context.OptionsPath + ".PasswordSecretRef", Context.Credentials);
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue = RequireText(TypedOptions.VersionHint,
                Context.OptionsPath + ".VersionHint", "VersionHint is required");
            !ResultValue)
        {
            return ResultValue;
        }
        if (!IsValidToken(TypedOptions.VersionHint, 32U))
        {
            return Failure(ConfigurationErrorCode::InvalidValue, Context.OptionsPath + ".VersionHint",
                "VersionHint must be a non-empty ASCII token");
        }
        if (const auto ResultValue = RequireText(TypedOptions.RestlsScript,
                Context.OptionsPath + ".RestlsScript", "RestlsScript is required");
            !ResultValue)
        {
            return ResultValue;
        }
        if (!IsValidRestlsScript(TypedOptions.RestlsScript))
        {
            return Failure(ConfigurationErrorCode::InvalidValue, Context.OptionsPath + ".RestlsScript",
                "RestlsScript does not match the supported rule syntax");
        }
        if (TypedOptions.HandshakeTimeoutMs != 5000U)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, Context.OptionsPath + ".HandshakeTimeoutMs",
                "Restls HandshakeTimeoutMs must be 5000");
        }
        return PublishCheck::ValidateTimeout(TypedOptions.HandshakeTimeoutMs,
            Context.OptionsPath + ".HandshakeTimeoutMs");
    }

    /**
     * @brief 同步校验 WebSocket 传输 选项。
     * @param TypedOptions 调用期间借用的类型化选项。
     * @param Context 调用期间借用的配置和校验上下文。
     * @return 通过时成功，否则返回首个错误。
     */
    [[nodiscard]] inline auto ValidateCarrierOptions(const Prism::Contract::WebSocketOptions& TypedOptions,
        const CarrierOptionsValidationContext& Context)
        -> Result
    {
        if (Context.Carrier.Builtin != "ws" && Context.Carrier.Builtin != "websocket")
        {
            return Failure(ConfigurationErrorCode::InvalidCarrierOptions, Context.Path + ".Options.Type",
                "carrier Builtin does not match typed Options");
        }
        if (const auto ResultValue =
                RequireText(TypedOptions.Path, Context.OptionsPath + ".Path", "Path is required");
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue = ValidateHttpPath(TypedOptions.Path, Context.OptionsPath + ".Path");
            !ResultValue)
        {
            return ResultValue;
        }
        return ValidateOptionalHost(TypedOptions.Host, Context.OptionsPath + ".Host");
    }

    /**
     * @brief 同步校验 XHTTP 传输 选项。
     * @param TypedOptions 调用期间借用的类型化选项。
     * @param Context 调用期间借用的配置和校验上下文。
     * @return 通过时成功，否则返回首个错误。
     */
    [[nodiscard]] inline auto ValidateCarrierOptions(const Prism::Contract::XhttpOptions& TypedOptions,
        const CarrierOptionsValidationContext& Context)
        -> Result
    {
        if (const auto ResultValue = RequireCarrierBuiltin(Context, "xhttp"); !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue =
                RequireText(TypedOptions.Path, Context.OptionsPath + ".Path", "Path is required");
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue = ValidateHttpPath(TypedOptions.Path, Context.OptionsPath + ".Path");
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue = ValidateOptionalHost(TypedOptions.Host, Context.OptionsPath + ".Host");
            !ResultValue)
        {
            return ResultValue;
        }
        if (!IsXhttpMode(TypedOptions.Mode))
        {
            return Failure(ConfigurationErrorCode::InvalidValue, Context.OptionsPath + ".Mode",
                "unknown Xhttp mode");
        }
        return {};
    }

    /**
     * @brief 同步校验 Gun 传输 选项。
     * @param TypedOptions 调用期间借用的类型化选项。
     * @param Context 调用期间借用的配置和校验上下文。
     * @return 通过时成功，否则返回首个错误。
     */
    [[nodiscard]] inline auto ValidateCarrierOptions(const Prism::Contract::GunOptions& TypedOptions,
        const CarrierOptionsValidationContext& Context)
        -> Result
    {
        if (const auto ResultValue = RequireCarrierBuiltin(Context, "gun"); !ResultValue)
        {
            return ResultValue;
        }
        if (TypedOptions.Mode != "GunLite" && TypedOptions.Mode != "Grpc")
        {
            return Failure(ConfigurationErrorCode::InvalidValue, Context.OptionsPath + ".Mode",
                "Gun mode must be GunLite or Grpc");
        }
        if (const auto ResultValue =
                ValidateServerNames(TypedOptions.ServerNames, Context.OptionsPath + ".ServerNames",
                    ServerNameValidationPolicy{ServerNameRequirement::Required, false, false});
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue =
                RequireText(TypedOptions.Path, Context.OptionsPath + ".Path", "Path is required");
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue = ValidateHttpPath(TypedOptions.Path, Context.OptionsPath + ".Path");
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue = RequireText(TypedOptions.ServiceName,
                Context.OptionsPath + ".ServiceName", "ServiceName is required");
            !ResultValue)
        {
            return ResultValue;
        }
        if (!IsValidToken(TypedOptions.ServiceName, 255U))
        {
            return Failure(ConfigurationErrorCode::InvalidValue, Context.OptionsPath + ".ServiceName",
                "ServiceName must be an ASCII token");
        }
        return {};
    }

    /**
     * @brief 校验单个 传输 及其实例化选项。
     * @param Carrier 调用期间借用的 carrier 配置。
     * @param Path 调用期间借用的 传输 配置路径。
     * @param Credentials 调用期间借用的秘密解析和凭据策略。
     * @return 校验通过时成功，否则返回首个配置错误。
     */
    [[nodiscard]] inline auto ValidateCarrier(const Prism::Contract::TransportConfig& Carrier,
        const std::string& Path, const CredentialCheck& Credentials)
        -> Result
    {
        if (IsStackProtocolBuiltin(Carrier.Builtin))
        {
            return Failure(ConfigurationErrorCode::InvalidValue, Path + ".Builtin",
                "AnyTLS and TrustTunnel are stack protocols and cannot be carriers");
        }

        const CarrierOptionsValidationContext Context{Carrier, Path, Path + ".Options", Credentials};
        return std::visit([&Context](const auto& TypedOptions) -> Result
            { return ValidateCarrierOptions(TypedOptions, Context); }, Carrier.Options);
    }

    /**
     * @brief 按配置顺序校验 传输 集合并登记标识。
     * @param Carriers 调用期间借用的 传输 配置集合。
     * @param Credentials 调用期间借用的秘密解析和凭据策略。
     * @param[in,out] Ids 调用期间借用的标识集合；成功检查的标识会写入其中。
     * @return 全部 传输 有效时成功，否则返回首个配置错误。
     */
    [[nodiscard]] inline auto ValidateCarriers(const std::vector<Prism::Contract::TransportConfig>& Carriers,
        const CredentialCheck& Credentials, std::unordered_set<std::string>& Ids)
        -> Result
    {
        const auto& Options = Credentials.Options;
        for (std::size_t Index = 0; Index < Carriers.size(); ++Index)
        {
            const auto& Carrier = Carriers[Index];
            const auto Path = "Carriers[" + std::to_string(Index) + "]";
            if (const auto ResultValue = AddId(Ids, Carrier.Id, Path + ".Id"); !ResultValue)
            {
                return ResultValue;
            }
            if (Carrier.Name.empty() || Carrier.Builtin.empty())
            {
                return Failure(ConfigurationErrorCode::InvalidValue, Path,
                    "carrier Name and Builtin are required");
            }
            if (Options.Builtins)
            {
                if (!FindBuiltinDescriptor(*Options.Builtins, "carrier", Carrier.Builtin))
                {
                    return Failure(ConfigurationErrorCode::MissingReference, Path + ".Builtin",
                        "carrier builtin is unavailable in the frozen snapshot");
                }
            }
            else if (Options.RequireBuiltinSnapshot)
            {
                return Failure(ConfigurationErrorCode::MissingReference, Path + ".Builtin",
                    "configured carrier requires a frozen snapshot");
            }
            if (const auto ResultValue = ValidateCarrierMatch(Carrier.Match, Path + ".Match"); !ResultValue)
            {
                return ResultValue;
            }
            if (const auto ResultValue = ValidateCarrier(Carrier, Path, Credentials); !ResultValue)
            {
                return ResultValue;
            }
        }
        return {};
    }

} // namespace Prism::Application::Configuration::Validation
