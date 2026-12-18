/**
 * @file Json.hpp
 * @brief PrismConfig 的 glaze 映射。
 */
#pragma once

#include <Prism/Application/Configuration/Model/Document.hpp>

#include <glaze/glaze.hpp>

#include <array>
#include <string_view>

/** @brief 映射账户限额模式的 JSON 枚举值。 */
template <>
struct glz::meta<Prism::Account::LimitMode>
{
    using T = Prism::Account::LimitMode;
    /** @brief Inherit、Unlimited、Finite 与账户限额模式的枚举映射。 */
    static constexpr auto value =
        glz::enumerate("Inherit", T::Inherit, "Unlimited", T::Unlimited, "Finite", T::Finite);
};

/** @brief 映射账户结算周期的 JSON 枚举值。 */
template <>
struct glz::meta<Prism::Account::CycleKind>
{
    using T = Prism::Account::CycleKind;
    /** @brief Day、Week、Month、None 与账户结算周期的枚举映射。 */
    static constexpr auto value =
        glz::enumerate("Day", T::Day, "Week", T::Week, "Month", T::Month, "None", T::None);
};

/** @brief 映射单项账户限额的模式和数值。 */
template <>
struct glz::meta<Prism::Account::LimitConfiguration>
{
    using T = Prism::Account::LimitConfiguration;
    /** @brief 账户限额的 Mode 和 Value 字段映射。 */
    static constexpr auto value = glz::object("Mode", &T::Mode, "Value", &T::Value);
};

/** @brief 映射结算周期类型和时区偏移。 */
template <>
struct glz::meta<Prism::Account::CycleConfiguration>
{
    using T = Prism::Account::CycleConfiguration;
    /** @brief 结算周期的 Kind 和 OffsetMinutes 字段映射。 */
    static constexpr auto value = glz::object("Kind", &T::Kind, "OffsetMinutes", &T::OffsetMinutes);
};

/** @brief 映射账户连接、流量、速率和周期策略。 */
template <>
struct glz::meta<Prism::Account::PolicyConfig>
{
    using T = Prism::Account::PolicyConfig;
    /** @brief 账户连接数、流量、速率与结算周期的字段映射。 */
    static constexpr auto value =
        glz::object("Connections", &T::Connections, "Streams", &T::Streams, "TrafficBytes", &T::TrafficBytes,
            "UploadBytesPerSecond", &T::UploadBytesPerSecond, "DownloadBytesPerSecond",
            &T::DownloadBytesPerSecond, "AdmissionsPerSecond", &T::AdmissionsPerSecond, "Cycle", &T::Cycle);
};

/** @brief 映射单个监听端点的地址、期限和识别配置。 */
template <>
struct glz::meta<Prism::Application::Configuration::ListenerEndpoint>
{
    using T = Prism::Application::Configuration::ListenerEndpoint;
    /** @brief 监听端点的 Id、Address、Port、Timeout 和 Recognition 字段映射。 */
    static constexpr auto value = glz::object("Id", &T::Id, "Address", &T::Address, "Port", &T::Port,
        "Timeout", &T::Timeout, "Recognition", &T::Recognition);
};

/** @brief 映射 TCP、UDP 和 QUIC 监听配置。 */
template <>
struct glz::meta<Prism::Application::Configuration::ListenersConfiguration>
{
    using T = Prism::Application::Configuration::ListenersConfiguration;
    /** @brief Tcp、Udp、Quic 监听及 Timeout 字段映射。 */
    static constexpr auto value =
        glz::object("Tcp", &T::Tcp, "Udp", &T::Udp, "Quic", &T::Quic, "Timeout", &T::Timeout);
};

/** @brief 映射服务端 ECH 开关和密钥配置文件路径。 */
template <>
struct glz::meta<Prism::Application::Configuration::NativeTlsConfiguration::EchServerConfiguration>
{
    using T = Prism::Application::Configuration::NativeTlsConfiguration::EchServerConfiguration;
    /** @brief ECH 开关、私钥文件和 ECH 配置文件的字段映射。 */
    static constexpr auto value = glz::object("Enabled", &T::Enabled, "PrivateKeyFile", &T::PrivateKeyFile,
        "EchConfigFile", &T::EchConfigFile);
};

/** @brief 映射原生 TLS 的开关、证书和 ECH 配置。 */
template <>
struct glz::meta<Prism::Application::Configuration::NativeTlsConfiguration>
{
    using T = Prism::Application::Configuration::NativeTlsConfiguration;
    /** @brief 原生 TLS 开关、证书、私钥和 ECH 选项的字段映射。 */
    static constexpr auto value = glz::object("Enabled", &T::Enabled, "CertificateFile", &T::CertificateFile,
        "PrivateKeyFile", &T::PrivateKeyFile, "MinVersion", &T::MinVersion, "Ech", &T::Ech);
};

/** @brief 映射原生 TLS 承载的证书和私钥文件路径。 */
template <>
struct glz::meta<Prism::Contract::NativeTlsOptions>
{
    using T = Prism::Contract::NativeTlsOptions;
    /** @brief 原生 TLS 证书和私钥文件的字段映射。 */
    static constexpr auto value =
        glz::object("CertificateFile", &T::CertificateFile, "PrivateKeyFile", &T::PrivateKeyFile);
};

/** @brief 映射 Reality 承载的握手目标、名称和凭据引用。 */
template <>
struct glz::meta<Prism::Contract::RealityOptions>
{
    using T = Prism::Contract::RealityOptions;
    /** @brief Reality 握手目标、服务器名称和凭据引用等字段映射。 */
    static constexpr auto value = glz::object("HandshakeTarget", &T::HandshakeTarget, "ServerNames",
        &T::ServerNames, "PrivateKeyRef", &T::PrivateKeyRef, "ShortIds", &T::ShortIds);
};

/** @brief 映射 ShadowTLS 承载的版本、握手和凭据选项。 */
template <>
struct glz::meta<Prism::Contract::ShadowTlsOptions>
{
    using T = Prism::Contract::ShadowTlsOptions;
    /** @brief ShadowTLS 版本、凭据、握手目标和严格模式等字段映射。 */
    static constexpr auto value = glz::object("Version", &T::Version, "PasswordSecretRef",
        &T::PasswordSecretRef, "HandshakeDest", &T::HandshakeDest, "ServerNames", &T::ServerNames,
        "StrictMode", &T::StrictMode, "HandshakeTimeoutMs", &T::HandshakeTimeoutMs);
};

/** @brief 映射 Restls 承载的握手、脚本和凭据选项。 */
template <>
struct glz::meta<Prism::Contract::RestlsOptions>
{
    using T = Prism::Contract::RestlsOptions;
    /** @brief Restls 服务器名称、凭据、版本及脚本等字段映射。 */
    static constexpr auto value = glz::object("ServerNames", &T::ServerNames, "Host", &T::Host,
        "PasswordSecretRef", &T::PasswordSecretRef, "VersionHint", &T::VersionHint, "RestlsScript",
        &T::RestlsScript, "HandshakeTimeoutMs", &T::HandshakeTimeoutMs);
};

/** @brief 映射 WebSocket 承载的路径和主机名。 */
template <>
struct glz::meta<Prism::Contract::WebSocketOptions>
{
    using T = Prism::Contract::WebSocketOptions;
    /** @brief WebSocket 的 Path 和 Host 字段映射。 */
    static constexpr auto value = glz::object("Path", &T::Path, "Host", &T::Host);
};

/** @brief 映射 XHTTP 承载的路径、主机名和运行模式。 */
template <>
struct glz::meta<Prism::Contract::XhttpOptions>
{
    using T = Prism::Contract::XhttpOptions;
    /** @brief XHTTP 的 Path、Host 和 Mode 字段映射。 */
    static constexpr auto value = glz::object("Path", &T::Path, "Host", &T::Host, "Mode", &T::Mode);
};

/** @brief 映射 Gun 承载的名称、路径和服务选项。 */
template <>
struct glz::meta<Prism::Contract::GunOptions>
{
    using T = Prism::Contract::GunOptions;
    /** @brief Gun 的 ServerNames、Mode、Path 和 ServiceName 字段映射。 */
    static constexpr auto value = glz::object("ServerNames", &T::ServerNames, "Mode", &T::Mode, "Path",
        &T::Path, "ServiceName", &T::ServiceName);
};

/** @brief 定义承载选项变体的 JSON 类型标签。 */
template <>
struct glz::meta<Prism::Contract::CarrierOptions>
{
    /** @brief 承载选项 JSON 中用于选择变体的 Type 字段名。 */
    static constexpr std::string_view tag = "Type";
    /** @brief 承载选项变体按声明顺序对应的 JSON 类型名称。 */
    static constexpr auto ids =
        std::array{"NativeTls", "Reality", "ShadowTls", "Restls", "WebSocket", "Xhttp", "Gun"};
};

/** @brief 映射承载匹配的名称、ALPN、优先级和回落选项。 */
template <>
struct glz::meta<Prism::Contract::CarrierMatchOptions>
{
    using T = Prism::Contract::CarrierMatchOptions;
    /** @brief 承载匹配的服务器名称、ALPN、优先级和回落字段映射。 */
    static constexpr auto value = glz::object("ServerNames", &T::ServerNames, "Alpn", &T::Alpn, "Priority",
        &T::Priority, "Fallback", &T::Fallback);
};

/** @brief 映射字节池的初始容量、增长量和容量上限。 */
template <>
struct glz::meta<Prism::Application::Configuration::BytePoolConfiguration>
{
    using T = Prism::Application::Configuration::BytePoolConfiguration;
    /** @brief 字节池的 InitialBytes、GrowthBytes 和 LimitBytes 字段映射。 */
    static constexpr auto value = glz::object("InitialBytes", &T::InitialBytes, "GrowthBytes",
        &T::GrowthBytes, "LimitBytes", &T::LimitBytes);
};

/** @brief 映射工作线程、会话期限、连接和字节池配置。 */
template <>
struct glz::meta<Prism::Application::Configuration::RuntimeConfiguration>
{
    using T = Prism::Application::Configuration::RuntimeConfiguration;
    /** @brief worker 数量、能力、会话期限、连接上限、IPv6 及字节池字段映射。 */
    static constexpr auto value = glz::object("WorkerCount", &T::WorkerCount, "RequiredCapabilities",
        &T::RequiredCapabilities, "SessionTimeout", &T::SessionTimeout, "MaxConnections", &T::MaxConnections,
        "EnableIpv6", &T::EnableIpv6, "AllowPrivateOutbound", &T::AllowPrivateOutbound,
        "MaxConnectionsPerIp", &T::MaxConnectionsPerIp, "MaxAdmissionsPerIpPerSecond",
        &T::MaxAdmissionsPerIpPerSecond, "IngressBurstPerIp", &T::IngressBurstPerIp,
        "AuthFailureThreshold", &T::AuthFailureThreshold, "AuthBanSeconds", &T::AuthBanSeconds,
        "BytePool", &T::BytePool);
};

/** @brief 映射内建组件的标识、类别和能力依赖。 */
template <>
struct glz::meta<Prism::Application::Configuration::BuiltinConfiguration>
{
    using T = Prism::Application::Configuration::BuiltinConfiguration;
    /** @brief 内建组件的身份、类别、名称和能力依赖字段映射。 */
    static constexpr auto value = glz::object("Id", &T::Id, "Kind", &T::Kind, "Name", &T::Name, "Requires",
        &T::Requires, "Provides", &T::Provides);
};

/** @brief 映射协议实例的标识、内建组件和 QUIC 配置。 */
template <>
struct glz::meta<Prism::Contract::ProtocolConfig>
{
    using T = Prism::Contract::ProtocolConfig;
    /** @brief 协议实例的身份、内建组件、依赖及 QUIC 配置字段映射。 */
    static constexpr auto value = glz::object("Id", &T::Id, "Name", &T::Name, "Builtin", &T::Builtin,
        "Requires", &T::Requires, "Quic", &T::Quic);
};

/** @brief 映射协议 QUIC 会话的身份、容量和期限选项。 */
template <>
struct glz::meta<Prism::Contract::ProtocolConfig::QuicOptions>
{
    using T = Prism::Contract::ProtocolConfig::QuicOptions;
    /** @brief QUIC 的 ALPN、身份、流和包上限及超时等字段映射。 */
    static constexpr auto value =
        glz::object("Alpn", &T::Alpn, "ServerName", &T::ServerName, "CredentialSecretRef",
            &T::CredentialSecretRef, "MaxStreams", &T::MaxStreams, "MaxDatagrams", &T::MaxDatagrams, "Uuid",
            &T::Uuid, "HandshakeTimeoutMs", &T::HandshakeTimeoutMs, "IdleTimeoutMs", &T::IdleTimeoutMs);
};

/** @brief 映射识别路由的匹配模式和回落标记。 */
template <>
struct glz::meta<Prism::Contract::RecognitionRouteConfiguration>
{
    using T = Prism::Contract::RecognitionRouteConfiguration;
    /** @brief 识别路由的 Pattern 和 Fallback 字段映射。 */
    static constexpr auto value = glz::object("Pattern", &T::Pattern, "Fallback", &T::Fallback);
};

/** @brief 映射协议与承载绑定的入口能力及识别选项。 */
template <>
struct glz::meta<Prism::Contract::ProtocolBindingConfiguration>
{
    using T = Prism::Contract::ProtocolBindingConfiguration;
    /** @brief 协议绑定的身份、承载、传输模式及识别规则等字段映射。 */
    static constexpr auto value = glz::object("Id", &T::Id, "ProtocolId", &T::ProtocolId, "CarrierId",
        &T::CarrierId, "TcpEnabled", &T::TcpEnabled, "UdpEnabled", &T::UdpEnabled, "MuxModes", &T::MuxModes,
        "Priority", &T::Priority, "Recognition", &T::Recognition);
};

/** @brief 映射监听入口的识别模式和固定候选配置。 */
template <>
struct glz::meta<Prism::Application::Configuration::RecognitionConfiguration>
{
    using T = Prism::Application::Configuration::RecognitionConfiguration;
    /** @brief 监听识别的 Mode 和 ConfiguredCandidate 字段映射。 */
    static constexpr auto value =
        glz::object("Mode", &T::Mode, "ConfiguredCandidate", &T::ConfiguredCandidate);
};

/** @brief 映射承载实例的身份、匹配条件和选项。 */
template <>
struct glz::meta<Prism::Contract::TransportConfig>
{
    using T = Prism::Contract::TransportConfig;
    /** @brief 承载实例的身份、依赖、匹配规则和选项字段映射。 */
    static constexpr auto value = glz::object("Id", &T::Id, "Name", &T::Name, "Builtin", &T::Builtin,
        "Requires", &T::Requires, "Match", &T::Match, "Options", &T::Options);
};

/** @brief 映射账户组的标识、名称和策略。 */
template <>
struct glz::meta<Prism::Application::Configuration::AccountGroupConfiguration>
{
    using T = Prism::Application::Configuration::AccountGroupConfiguration;
    /** @brief 账户组的 Id、Name 和 Policy 字段映射。 */
    static constexpr auto value = glz::object("Id", &T::Id, "Name", &T::Name, "Policy", &T::Policy);
};

/** @brief 映射账户的身份、凭据引用和策略。 */
template <>
struct glz::meta<Prism::Application::Configuration::AccountConfiguration>
{
    using T = Prism::Application::Configuration::AccountConfiguration;
    /** @brief 账户身份、凭据引用、凭据与策略字段映射。 */
    static constexpr auto value = glz::object("Id", &T::Id, "GroupId", &T::GroupId, "SecretRef",
        &T::SecretRef, "Credential", &T::Credential, "Credentials", &T::Credentials, "Policy", &T::Policy);
};

/** @brief 映射路由规则的匹配条件、目标和能力依赖。 */
template <>
struct glz::meta<Prism::Application::Configuration::RouteConfiguration>
{
    using T = Prism::Application::Configuration::RouteConfiguration;
    /** @brief 路由的 Id、Match、Target 和 Requires 字段映射。 */
    static constexpr auto value =
        glz::object("Id", &T::Id, "Match", &T::Match, "Target", &T::Target, "Requires", &T::Requires);
};

/** @brief 映射 DNS 服务器列表和查询期限。 */
template <>
struct glz::meta<Prism::Application::Configuration::DnsConfiguration>
{
    using T = Prism::Application::Configuration::DnsConfiguration;
    /** @brief DNS 的 Servers 和 Timeout 字段映射。 */
    static constexpr auto value = glz::object("Servers", &T::Servers, "Timeout", &T::Timeout);
};

/** @brief 映射日志级别、输出位置、轮转和刷新选项。 */
template <>
struct glz::meta<Prism::Application::Configuration::LoggingConfiguration>
{
    using T = Prism::Application::Configuration::LoggingConfiguration;
    /** @brief 日志级别、渲染方式、文件、轮转和刷新配置的字段映射。 */
    static constexpr auto value = glz::object("Level", &T::Level, "RenderMode", &T::RenderMode, "Directory",
        &T::Directory, "FileName", &T::FileName, "Console", &T::Console, "RotateBytes", &T::RotateBytes,
        "RotateFiles", &T::RotateFiles, "FlushIntervalMs", &T::FlushIntervalMs);
};

/** @brief 映射诊断跟踪中各身份字段的输出开关。 */
template <>
struct glz::meta<Prism::Application::Configuration::TraceConfiguration>
{
    using T = Prism::Application::Configuration::TraceConfiguration;
    /** @brief 关联、worker、session 和 stream 身份输出开关的字段映射。 */
    static constexpr auto value = glz::object("IncludeCorrelation", &T::IncludeCorrelation, "IncludeWorker",
        &T::IncludeWorker, "IncludeSession", &T::IncludeSession, "IncludeStream", &T::IncludeStream);
};

/** @brief 映射统计开关和采集间隔。 */
template <>
struct glz::meta<Prism::Application::Configuration::StatisticsConfiguration>
{
    using T = Prism::Application::Configuration::StatisticsConfiguration;
    /** @brief 统计的 Enabled 和 Interval 字段映射。 */
    static constexpr auto value = glz::object("Enabled", &T::Enabled, "Interval", &T::Interval);
};

/** @brief 映射管理员认证密码源、会话期限与防攻击策略字段。 */
template <>
struct glz::meta<Prism::Application::Configuration::AdminAuthConfig>
{
    using T = Prism::Application::Configuration::AdminAuthConfig;
    /** @brief 管理员密码哈希、秘密引用、会话期限和防暴破限额字段映射。 */
    static constexpr auto value = glz::object("PasswordHash", &T::PasswordHash, "PasswordSecretRef",
        &T::PasswordSecretRef, "SessionIdleSeconds", &T::SessionIdleSeconds, "SessionMaxSeconds",
        &T::SessionMaxSeconds, "MaxActiveSessions", &T::MaxActiveSessions, "MaxAuthFailures",
        &T::MaxAuthFailures, "AuthBanSeconds", &T::AuthBanSeconds, "GlobalLockThreshold",
        &T::GlobalLockThreshold, "GlobalLockSeconds", &T::GlobalLockSeconds);
};

/** @brief 映射管理服务的入口、期限和管理员认证配置。 */
template <>
struct glz::meta<Prism::Application::Configuration::OperationsConfiguration>
{
    using T = Prism::Application::Configuration::OperationsConfiguration;
    /** @brief 管理服务的开关、地址、超时、并发上限和管理员认证字段映射。 */
    static constexpr auto value = glz::object("Enabled", &T::Enabled, "Endpoint", &T::Endpoint, "Timeout",
        &T::Timeout, "MaxConnections", &T::MaxConnections, "Auth", &T::Auth);
};

/** @brief 映射存储目录和历史数据容量上限。 */
template <>
struct glz::meta<Prism::Application::Configuration::StorageConfiguration>
{
    using T = Prism::Application::Configuration::StorageConfiguration;
    /** @brief 存储的 Directory 和 HistoryMaxBytes 字段映射。 */
    static constexpr auto value =
        glz::object("Directory", &T::Directory, "HistoryMaxBytes", &T::HistoryMaxBytes);
};

/** @brief 映射热重载开关和确认期限。 */
template <>
struct glz::meta<Prism::Application::Configuration::HotReloadConfiguration>
{
    using T = Prism::Application::Configuration::HotReloadConfiguration;
    /** @brief 热重载的 Enabled 和 AckTimeout 字段映射。 */
    static constexpr auto value = glz::object("Enabled", &T::Enabled, "AckTimeout", &T::AckTimeout);
};

/** @brief 映射应用停机期限。 */
template <>
struct glz::meta<Prism::Application::Configuration::ShutdownConfiguration>
{
    using T = Prism::Application::Configuration::ShutdownConfiguration;
    /** @brief 应用停机的 Timeout 字段映射。 */
    static constexpr auto value = glz::object("Timeout", &T::Timeout);
};

/** @brief 映射 Prism 应用根配置的 JSON 字段。 */
template <>
struct glz::meta<Prism::Application::Configuration::PrismConfig>
{
    using T = Prism::Application::Configuration::PrismConfig;
    /** @brief Prism 根配置的运行时、监听、协议、账户及管理等字段映射。 */
    static constexpr auto value = glz::object("SchemaVersion", &T::SchemaVersion, "Runtime", &T::Runtime,
        "Listeners", &T::Listeners, "NativeTls", &T::NativeTls, "Builtins", &T::Builtins, "Protocols",
        &T::Protocols, "Carriers", &T::Carriers, "ProtocolBindings", &T::ProtocolBindings, "AccountGroups",
        &T::AccountGroups, "Accounts", &T::Accounts, "Secrets", &T::Secrets, "Routes", &T::Routes, "Dns",
        &T::Dns, "Logging", &T::Logging, "Trace", &T::Trace, "Statistics", &T::Statistics, "Operations",
        &T::Operations, "Storage", &T::Storage, "HotReload", &T::HotReload, "Shutdown", &T::Shutdown);
};
