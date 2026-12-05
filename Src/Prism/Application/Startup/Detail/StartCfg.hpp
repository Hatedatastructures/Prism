/**
 * @file StartCfg.hpp
 * @brief Prism 配置校验和启动期配置值解析。
 */

#pragma once

#include <Prism/Application/App.hpp>
#include <Prism/Application/Configuration/Config.hpp>
#include <Prism/Application/Startup/Detail/DiagRun.hpp>
#include <Prism/Application/Startup/Detail/Errors.hpp>
#include <Prism/Composition/Builtin/ProtoBuilt.hpp>
#include <Prism/Composition/Protocol/ProtoCat.hpp>
#include <Prism/Runtime/Recognition/Profile.hpp>

#include <boost/asio/ip/tcp.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace Prism::Application::ConfigurationStartup
{

    namespace Net = boost::asio;
    namespace Configuration = Prism::Application::Configuration;
    namespace Builtin = Prism::Composition::Builtin;
    namespace Core = Prism::Recognition;
    namespace Protocol = Prism::Composition::Protocol;

    /**
     * @brief 解析诊断日志级别名称。
     * @param Value 调用期间借用的配置值。
     * @return 匹配已知名称时返回级别，否则返回空值。
     */
    [[nodiscard]] inline auto ParseDiagnoseLogLevel(const std::string_view Value) noexcept
        -> std::optional<Prism::Diagnose::LogLevel>
    {
        using Prism::Diagnose::LogLevel;
        if (Value == "Trace")
            return LogLevel::Trace;
        if (Value == "Debug")
            return LogLevel::Debug;
        if (Value == "Info")
            return LogLevel::Info;
        if (Value == "Access")
            return LogLevel::Access;
        if (Value == "Warn")
            return LogLevel::Warn;
        if (Value == "Error")
            return LogLevel::Error;
        if (Value == "Critical")
            return LogLevel::Critical;
        if (Value == "Off")
            return LogLevel::Off;
        return std::nullopt;
    }

    /**
     * @brief 解析诊断渲染模式名称。
     * @param Value 调用期间借用的配置值。
     * @return 匹配已知名称时返回模式，否则返回空值。
     */
    [[nodiscard]] inline auto ParseDiagnoseRenderMode(const std::string_view Value) noexcept
        -> std::optional<Prism::Diagnose::RenderMode>
    {
        using Prism::Diagnose::RenderMode;
        if (Value == "CompactHuman")
            return RenderMode::CompactHuman;
        if (Value == "HumanWithFields")
            return RenderMode::HumanWithFields;
        if (Value == "Structured")
            return RenderMode::Structured;
        return std::nullopt;
    }

    /**
     * @brief 在冻结 builtin 快照中查找静态注册项。
     * @param Snapshot 调用期间借用的 builtin 快照，可为空。
     * @param Configured 调用期间借用的配置 builtin。
     * @return 找到时返回快照内条目，否则返回空指针。
     */
    [[nodiscard]] inline auto
    FindStaticBuiltin(const std::shared_ptr<const Builtin::BuiltSnap>& Snapshot,
                      const Configuration::BuiltinConfiguration& Configured)
        -> const Builtin::RegisteredBuiltin*
    {
        if (!Snapshot)
        {
            return nullptr;
        }
        for (const auto& Entry : Snapshot->Entries())
        {
            if (Entry.Descriptor.Kind.Value() == Configured.Kind &&
                Entry.Descriptor.Name.Value() == Configured.Name)
            {
                return &Entry;
            }
        }
        return nullptr;
    }

    /** @brief 冷验证导出的协议资源需求；仅本次启动校验拥有，不保存运行期状态。 */
    struct SupportedProtocols final
    {
        /** @brief 保存需要 TLS 资源的协议索引和描述符。 */
        struct TlsRequirement final
        {
            /** @brief 协议在配置数组中的零基下标。 */
            std::size_t Index;
            /** @brief 该协议对应的类型化描述符副本。 */
            Protocol::ProtocolDescriptor Descriptor;
        };

        /** @brief 按协议配置顺序保存的 TLS 资源需求。 */
        std::vector<TlsRequirement> TlsRequirements;
        /** @brief 是否发现以 TCP 入口配置的协议。 */
        bool HasTcpProtocol{false};
        /** @brief 是否发现以 QUIC 入口配置的协议。 */
        bool HasQuicProtocol{false};
    };

    /**
     * @brief 校验多个监听器共享的 socket 布局约束。
     * @param ConfigurationValue 调用期间借用的启动配置。
     * @return 布局有效时成功，否则返回首个配置错误。
     */
    [[nodiscard]] inline auto
    ValidateListenerLayout(const Configuration::PrismCfg& ConfigurationValue)
        -> std::expected<void, StartupError>
    {
        if (ConfigurationValue.Listeners.Tcp.empty() || ConfigurationValue.Listeners.Tcp.size() > 64U)
        {
            return std::unexpected(
                Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration, "Listeners.Tcp",
                                          "Prism requires between one and 64 configured TCP listeners"));
        }
        if (ConfigurationValue.Listeners.Udp.size() > 1U || ConfigurationValue.Listeners.Quic.size() > 1U)
        {
            return std::unexpected(Startup::MakeStartupError(
                StartupErrorCode::InvalidConfiguration, "Listeners",
                "Prism uses one shared UDP socket; configure at most one Udp and one Quic endpoint"));
        }
        if (!ConfigurationValue.Listeners.Udp.empty() && !ConfigurationValue.Listeners.Quic.empty())
        {
            const auto& Udp = ConfigurationValue.Listeners.Udp.front();
            const auto& Quic = ConfigurationValue.Listeners.Quic.front();
            if (Udp.Address != Quic.Address || Udp.Port != Quic.Port)
            {
                return std::unexpected(
                    Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration, "Listeners.Quic[0]",
                                              "Udp and Quic must share the same address and numeric port"));
            }
        }
        return {};
    }

    /**
     * @brief 按配置顺序检查协议并导出资源需求。
     * @param ConfigurationValue 调用期间借用的启动配置。
     * @return 全部协议有效时返回需求，否则返回首个配置错误。
     */
    [[nodiscard]] inline auto
    InspectSupportedProtocols(const Configuration::PrismCfg& ConfigurationValue)
        -> std::expected<SupportedProtocols, StartupError>
    {
        if (ConfigurationValue.Protocols.empty())
        {
            return std::unexpected(
                Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration, "Protocols",
                                          "Prism requires at least one configured TCP protocol"));
        }
        if (ConfigurationValue.Protocols.size() >= Core::CandidateBitmap::Capacity)
        {
            return std::unexpected(
                Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration, "Protocols",
                                          "Prism supports at most 127 TCP protocol candidates"));
        }
        std::unordered_set<Prism::Contract::ProtocolType> SeenProtocols;
        SupportedProtocols Needs;

        for (std::size_t Index = 0; Index < ConfigurationValue.Protocols.size(); ++Index)
        {
            const auto& Protocol = ConfigurationValue.Protocols[Index];
            const auto Descriptor = Protocol::ProtoCat::Find(Protocol.Builtin);
            const auto Path = "Protocols[" + std::to_string(Index) + "]";
            if (!Descriptor || Descriptor->Kind != Protocol::DescriptorKind::Protocol ||
                Protocol.Name != Protocol.Builtin)
            {
                return std::unexpected(
                    Startup::MakeStartupError(StartupErrorCode::UnsupportedService, Path,
                                              "configured protocol has no matching typed descriptor"));
            }
            if (!SeenProtocols.emplace(Descriptor->Id).second)
            {
                return std::unexpected(Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration, Path,
                                                                 "duplicate protocol candidate"));
            }
            if (Descriptor->SupportsQuic)
            {
                if (!Protocol.Quic)
                {
                    return std::unexpected(Startup::MakeStartupError(
                        StartupErrorCode::UnsupportedService, Path,
                        "configured QUIC protocol requires its typed QUIC configuration"));
                }
                Needs.HasQuicProtocol = true;
            }
            else if (Protocol.Quic)
            {
                return std::unexpected(
                    Startup::MakeStartupError(StartupErrorCode::UnsupportedService, Path + ".Quic",
                                              "configured protocol does not provide a QUIC binding"));
            }
            else if (Descriptor->SupportsTcp)
            {
                Needs.HasTcpProtocol = true;
            }
            else
            {
                return std::unexpected(
                    Startup::MakeStartupError(StartupErrorCode::UnsupportedService, Path,
                                              "configured protocol has no supported TCP or QUIC entry"));
            }
            if (Descriptor->TlsResource != Protocol::TlsResourceRequirement::None)
            {
                Needs.TlsRequirements.push_back({Index, *Descriptor});
            }
        }
        return Needs;
    }

    /**
     * @brief 校验协议所需监听器和原生证书资源。
     * @param ConfigurationValue 调用期间借用的启动配置。
     * @param Needs 调用期间借用的协议资源需求。
     * @return 前提全部满足时成功，否则返回首个资源错误。
     */
    [[nodiscard]] inline auto
    ValidateProtocolPrerequisites(const Configuration::PrismCfg& ConfigurationValue,
                                  const SupportedProtocols& Needs)
        -> std::expected<void, StartupError>
    {
        if (!Needs.HasTcpProtocol)
        {
            return std::unexpected(Startup::MakeStartupError(
                StartupErrorCode::UnsupportedService, "Protocols",
                "Prism requires at least one TCP protocol alongside QUIC protocols"));
        }
        if (Needs.HasQuicProtocol && ConfigurationValue.Listeners.Quic.empty())
        {
            return std::unexpected(Startup::MakeStartupError(
                StartupErrorCode::InvalidConfiguration, "Listeners.Quic",
                "a configured Hysteria2 or TUIC protocol requires a QUIC listener"));
        }
        const auto NativeCertificate = ConfigurationValue.NativeTls.Enabled &&
            !ConfigurationValue.NativeTls.CertificateFile.empty() &&
            !ConfigurationValue.NativeTls.PrivateKeyFile.empty();
        for (const auto& Requirement : Needs.TlsRequirements)
        {
            if (Requirement.Descriptor.TlsResource == Protocol::TlsResourceRequirement::NativeCertificate &&
                !NativeCertificate)
            {
                return std::unexpected(Startup::MakeStartupError(
                    StartupErrorCode::UnsupportedService, "Protocols",
                    std::string(Requirement.Descriptor.Name) +
                        " requires an enabled NativeTls certificate and private key"));
            }
        }
        return {};
    }

    /**
     * @brief 检查配置 carrier 并提供完整原生证书资源。
     * @param ConfigurationValue 调用期间借用的启动配置。
     * @return 存在完整原生证书 carrier 时为 true，否则为 false；失败时返回首个错误。
     */
    [[nodiscard]] inline auto
    InspectSupportedCarriers(const Configuration::PrismCfg& ConfigurationValue)
        -> std::expected<bool, StartupError>
    {
        bool HasNativeCarrier = false;
        for (std::size_t Index = 0; Index < ConfigurationValue.Carriers.size(); ++Index)
        {
            const auto& Carrier = ConfigurationValue.Carriers[Index];
            const auto Descriptor = Protocol::ProtoCat::Find(Carrier.Builtin);
            if (!Descriptor || Descriptor->Kind != Protocol::DescriptorKind::Carrier)
            {
                return std::unexpected(Startup::MakeStartupError(
                    StartupErrorCode::UnsupportedService, "Carriers[" + std::to_string(Index) + "]",
                    "configured carrier has no Prism admission callback: " + Carrier.Builtin));
            }
            if (const auto* Options = std::get_if<Prism::Contract::NativeTlsOptions>(&Carrier.Options);
                Options != nullptr && !Options->CertificateFile.empty() && !Options->PrivateKeyFile.empty())
            {
                HasNativeCarrier = true;
            }
        }
        return HasNativeCarrier;
    }

    /**
     * @brief 校验协议需求可用的外层 TLS 资源。
     * @param ConfigurationValue 调用期间借用的启动配置。
     * @param Needs 调用期间借用的协议资源需求。
     * @param HasNativeCarrier 是否已有完整原生证书 carrier。
     * @return 外层 TLS 满足要求时成功，否则返回首个资源错误。
     */
    [[nodiscard]] inline auto ValidateOuterTls(const Configuration::PrismCfg& ConfigurationValue,
                                               const SupportedProtocols& Needs, bool HasNativeCarrier)
        -> std::expected<void, StartupError>
    {
        const auto NativeCertificate = ConfigurationValue.NativeTls.Enabled &&
            !ConfigurationValue.NativeTls.CertificateFile.empty() &&
            !ConfigurationValue.NativeTls.PrivateKeyFile.empty();
        for (const auto& Requirement : Needs.TlsRequirements)
        {
            if (NativeCertificate)
            {
                continue;
            }
            if (Requirement.Descriptor.TlsResource ==
                    Protocol::TlsResourceRequirement::NativeCertificateOrCarrier &&
                HasNativeCarrier)
            {
                continue;
            }
            const auto IsQuic = Requirement.Descriptor.SupportsQuic;
            auto Path = std::string("Protocols[") + std::to_string(Requirement.Index) + "]";
            auto Message = std::string(Requirement.Descriptor.Name) +
                " requires an enabled NativeTls certificate and private key";
            if (IsQuic)
            {
                Path = "Listeners.Quic";
                Message =
                    "QUIC protocols require an enabled NativeTls certificate and private key or a native certificate carrier";
            }
            return std::unexpected(
                Startup::MakeStartupError(StartupErrorCode::UnsupportedService, Path, Message));
        }
        return {};
    }

    /**
     * @brief 校验路由和冻结 builtin 的可调用性。
     * @param ConfigurationValue 调用期间借用的启动配置。
     * @param Snapshot 调用期间借用的冻结 builtin 快照。
     * @return 绑定全部可用时成功，否则返回首个不支持服务错误。
     */
    [[nodiscard]] inline auto
    ValidateConfiguredBindings(const Configuration::PrismCfg& ConfigurationValue,
                               const std::shared_ptr<const Builtin::BuiltSnap>& Snapshot)
        -> std::expected<void, StartupError>
    {
        if (!ConfigurationValue.Routes.empty())
        {
            return std::unexpected(
                Startup::MakeStartupError(StartupErrorCode::UnsupportedService, "Routes",
                                          "configured routes are not wired into Prism startup"));
        }
        for (const auto& Configured : ConfigurationValue.Builtins)
        {
            const auto* Entry = FindStaticBuiltin(Snapshot, Configured);
            if (Entry == nullptr)
            {
                return std::unexpected(Startup::MakeStartupError(
                    StartupErrorCode::UnsupportedService, "Builtins." + Configured.Id,
                    "configured builtin has no registered Prism implementation"));
            }
            if (!Snapshot->Invoke(Builtin::InvocationRequest{Entry->Id}))
            {
                return std::unexpected(Startup::MakeStartupError(
                    StartupErrorCode::UnsupportedService, "Builtins." + Configured.Id,
                    "configured builtin descriptor has no callable Prism callback"));
            }
        }
        return {};
    }

    /**
     * @brief 按固定顺序校验所有启用的服务资源。
     * @param ConfigurationValue 调用期间借用的启动配置。
     * @param Snapshot 调用期间借用的冻结 builtin 快照。
     * @return 全部校验通过时成功，否则返回首个启动错误。
     */
    [[nodiscard]] inline auto
    ValidateSupportedServices(const Configuration::PrismCfg& ConfigurationValue,
                              const std::shared_ptr<const Builtin::BuiltSnap>& Snapshot)
        -> std::expected<void, StartupError>
    {
        if (const auto Layout = ValidateListenerLayout(ConfigurationValue); !Layout)
            return Layout;
        const auto Protocols = InspectSupportedProtocols(ConfigurationValue);
        if (!Protocols)
            return std::unexpected(Protocols.error());
        if (const auto Required = ValidateProtocolPrerequisites(ConfigurationValue, *Protocols); !Required)
            return Required;
        const auto Carriers = InspectSupportedCarriers(ConfigurationValue);
        if (!Carriers)
            return std::unexpected(Carriers.error());
        if (const auto Tls = ValidateOuterTls(ConfigurationValue, *Protocols, *Carriers); !Tls)
            return Tls;
        return ValidateConfiguredBindings(ConfigurationValue, Snapshot);
    }

    /**
     * @brief 判断凭据是否为内置示例值。
     * @param Credential 调用期间借用的凭据文本。
     * @return 与任一示例值相同时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto IsSampleCredential(const std::string_view Credential) noexcept
        -> bool
    {
        return Credential == "local-token" || Credential == "password" || Credential == "change-me" ||
            Credential == "changeme";
    }

    /**
     * @brief 禁止非回环监听器使用内置示例凭据。
     * @param ConfigurationValue 调用期间借用的启动配置。
     * @param Endpoint 调用期间借用的 TCP 监听端点。
     * @return 回环端点或无示例凭据时成功，否则返回首个凭据错误。
     */
    [[nodiscard]] inline auto
    ValidateSampleCredentials(const Configuration::PrismCfg& ConfigurationValue,
                              const Net::ip::tcp::endpoint& Endpoint)
        -> std::expected<void, StartupError>
    {
        if (Endpoint.address().is_loopback())
        {
            return {};
        }
        for (const auto& Account : ConfigurationValue.Accounts)
        {
            if (Account.SecretRef.empty() && IsSampleCredential(Account.Credential))
            {
                return std::unexpected(Startup::MakeStartupError(
                    StartupErrorCode::InvalidConfiguration, "Accounts." + Account.Id + ".Credential",
                    "sample credentials are only allowed on a loopback TCP listener"));
            }
        }
        return {};
    }

} // namespace Prism::Application::ConfigurationStartup
