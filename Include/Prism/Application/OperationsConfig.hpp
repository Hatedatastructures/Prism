/**
 * @file OperationsConfig.hpp
 * @brief 管理面配置视图与已有秘密来源合并接口。
 */
#pragma once

#include <Prism/Account/Policy/Config.hpp>
#include <Prism/Application/Admin/Models.hpp>
#include <Prism/Application/Configuration/Model/Document.hpp>
#include <Prism/Application/Configuration/Model/Json.hpp>
#include <Prism/Contracts/Ingress/TransportConfig.hpp>
#include <Prism/Infra/Fault/Failure.hpp>

#include <glaze/glaze.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace Prism::Application::OperationsConfiguration
{

    namespace Configuration = Prism::Application::Configuration;

    /** @brief 管理面展示的账户配置，不包含内联凭据。 */
    struct AccountReference final
    {
        /** @brief 账户标识。 */
        std::string Id;
        /** @brief 账户凭据的秘密引用名称。 */
        std::string SecretRef;
        /** @brief 可选的账户组标识。 */
        std::optional<Configuration::AccountGroupId> GroupId;
        /** @brief 账户自身的策略配置。 */
        Prism::Account::PolicyConfig Policy;
    };

    /** @brief 管理面展示的 QUIC 协议配置。 */
    struct QuicReference final
    {
        /** @brief 协议协商使用的 ALPN。 */
        std::string Alpn{"h3"};
        /** @brief TLS 服务端名称。 */
        std::string ServerName;
        /** @brief QUIC 凭据的秘密引用名称。 */
        std::string CredentialSecretRef;
        /** @brief 允许的最大流数量。 */
        std::uint32_t MaxStreams{64};
        /** @brief 允许的包数量上限。 */
        std::uint32_t MaxDatagrams{64};
        /** @brief 握手超时，单位为毫秒。 */
        std::uint32_t HandshakeTimeoutMs{5000};
        /** @brief 空闲超时，单位为毫秒。 */
        std::uint32_t IdleTimeoutMs{30000};
    };

    /** @brief 管理面展示的协议实例配置。 */
    struct ProtocolReference final
    {
        /** @brief 协议实例标识。 */
        std::string Id;
        /** @brief 协议实例名称。 */
        std::string Name;
        /** @brief 使用的内建协议名称。 */
        std::string Builtin;
        /** @brief 此实例要求的能力名称。 */
        std::vector<std::string> Requires;
        /** @brief 可选的 QUIC 配置。 */
        std::optional<QuicReference> Quic;
    };

    /** @brief 管理面展示的管理员认证配置，不包含密码哈希。 */
    struct AdminAuthReference final
    {
        /** @brief 外部秘密引用名称。 */
        std::string PasswordSecretRef;
        /** @brief 管理会话空闲过期时长，单位为秒。 */
        std::uint32_t SessionIdleSeconds{900};
        /** @brief 管理会话绝对过期时长，单位为秒。 */
        std::uint32_t SessionMaxSeconds{28800};
        /** @brief 最大活跃管理会话数。 */
        std::uint32_t MaxActiveSessions{8};
        /** @brief 触发源 IP 封禁的连续认证失败次数。 */
        std::uint32_t MaxAuthFailures{5};
        /** @brief 源 IP 基础封禁时长，单位为秒。 */
        std::uint32_t AuthBanSeconds{60};
        /** @brief 全局认证失败锁定阈值。 */
        std::uint32_t GlobalLockThreshold{20};
        /** @brief 全局锁定冷却时长，单位为秒。 */
        std::uint32_t GlobalLockSeconds{300};
    };

    /** @brief 管理面展示的管理服务配置，隐藏管理员密码哈希。 */
    struct OperationsReference final
    {
        /** @brief 是否启用管理服务。 */
        bool Enabled{false};
        /** @brief 管理服务监听地址及端口。 */
        std::string Endpoint{"127.0.0.1:9090"};
        /** @brief 管理服务超时配置，单位为毫秒。 */
        std::uint32_t Timeout{1000};
        /** @brief 最大并发连接数。 */
        std::uint32_t MaxConnections{32};
        /** @brief 隐藏密码哈希后的管理员认证配置。 */
        AdminAuthReference Auth{};
    };

    /** @brief 可供管理面序列化的配置视图。 */
    struct PublicConfiguration final
    {
        /** @brief 配置格式版本。 */
        std::uint32_t SchemaVersion{1};
        /** @brief 运行时配置。 */
        Configuration::RuntimeConfiguration Runtime{};
        /** @brief 监听器配置。 */
        Configuration::ListenersConfiguration Listeners{};
        /** @brief 原生 TLS 配置。 */
        Configuration::NativeTlsConfiguration NativeTls{};
        /** @brief 内建组件配置。 */
        std::vector<Configuration::BuiltinConfiguration> Builtins;
        /** @brief 协议实例的公开配置。 */
        std::vector<ProtocolReference> Protocols;
        /** @brief 传输载体配置。 */
        std::vector<Prism::Contract::TransportConfig> Carriers;
        /** @brief 协议与载体绑定配置。 */
        std::vector<Prism::Contract::ProtocolBindingConfiguration> ProtocolBindings;
        /** @brief 账户组配置。 */
        std::vector<Configuration::AccountGroupConfiguration> AccountGroups;
        /** @brief 账户的公开配置。 */
        std::vector<AccountReference> Accounts;
        /** @brief 路由配置。 */
        std::vector<Configuration::RouteConfiguration> Routes;
        /** @brief DNS 配置。 */
        Configuration::DnsConfiguration Dns{};
        /** @brief 日志配置。 */
        Configuration::LoggingConfiguration Logging{};
        /** @brief 跟踪输出配置。 */
        Configuration::TraceConfiguration Trace{};
        /** @brief 统计配置。 */
        Configuration::StatisticsConfiguration Statistics{};
        /** @brief 隐藏密码哈希后的管理面配置。 */
        OperationsReference Operations{};
        /** @brief 持久存储配置。 */
        Configuration::StorageConfiguration Storage{};
        /** @brief 配置热重载设置。 */
        Configuration::HotReloadConfiguration HotReload{};
        /** @brief 停机设置。 */
        Configuration::ShutdownConfiguration Shutdown{};
    };

} // namespace Prism::Application::OperationsConfiguration

template <>
struct glz::meta<Prism::Application::OperationsConfiguration::AccountReference>;
template <>
struct glz::meta<Prism::Application::OperationsConfiguration::QuicReference>;
template <>
struct glz::meta<Prism::Application::OperationsConfiguration::ProtocolReference>;
template <>
struct glz::meta<Prism::Application::OperationsConfiguration::AdminAuthReference>;
template <>
struct glz::meta<Prism::Application::OperationsConfiguration::OperationsReference>;
template <>
struct glz::meta<Prism::Application::OperationsConfiguration::PublicConfiguration>;

namespace Prism::Application::OperationsConfiguration
{

    /** @brief 管理面配置 JSON 的最大字节数。 */
    inline constexpr std::size_t MaxSafeConfigurationBytes{64U * 1024U};

    /**
     * @brief 从运行配置构造管理面公开视图。
     * @param Source 当前运行配置。
     * @return 配置视图，不包含账户内联凭据、QUIC 内联 UUID 和管理员密码哈希。
     */
    [[nodiscard]] auto PublicView(const Configuration::PrismConfig& Source)
        -> PublicConfiguration;

    /**
     * @brief 为候选配置中的同名账户、QUIC 协议和管理员认证补用当前配置的已有秘密来源。
     * @param Current 提供现有秘密的配置。
     * @param[in,out] Candidate 待补充秘密来源的候选配置。
     * @note 账户已有秘密引用或 QUIC 已有内联 UUID 时，不覆盖对应项；
     *       账户没有秘密引用时，同名现有账户的内联凭据会覆盖候选中的对应值；
     *       候选配置同时省略 PasswordHash 和 PasswordSecretRef 时，保留当前 PasswordHash。
     */
    auto MergeExistingSecretSources(const Configuration::PrismConfig& Current,
        Configuration::PrismConfig& Candidate)
        -> void;

} // namespace Prism::Application::OperationsConfiguration

/** @brief 管理账户引用的公开 JSON 字段映射。 */
template <>
struct glz::meta<Prism::Application::OperationsConfiguration::AccountReference>
{
    /** @brief 此映射对应的账户公开视图类型。 */
    using T = Prism::Application::OperationsConfiguration::AccountReference;
    /** @brief 公开账户的身份、秘密引用、账户组和策略字段映射。 */
    static constexpr auto value =
        glz::object("Id", &T::Id, "SecretRef", &T::SecretRef, "GroupId", &T::GroupId, "Policy", &T::Policy);
};

/** @brief 管理 QUIC 引用的公开 JSON 字段映射。 */
template <>
struct glz::meta<Prism::Application::OperationsConfiguration::QuicReference>
{
    /** @brief 此映射对应的 QUIC 公开视图类型。 */
    using T = Prism::Application::OperationsConfiguration::QuicReference;
    /** @brief 公开 QUIC 的 ALPN、名称、秘密引用、容量和超时字段映射。 */
    static constexpr auto value = glz::object("Alpn", &T::Alpn, "ServerName", &T::ServerName,
        "CredentialSecretRef", &T::CredentialSecretRef, "MaxStreams", &T::MaxStreams, "MaxDatagrams",
        &T::MaxDatagrams, "HandshakeTimeoutMs", &T::HandshakeTimeoutMs, "IdleTimeoutMs", &T::IdleTimeoutMs);
};

/** @brief 管理协议引用的公开 JSON 字段映射。 */
template <>
struct glz::meta<Prism::Application::OperationsConfiguration::ProtocolReference>
{
    /** @brief 此映射对应的协议公开视图类型。 */
    using T = Prism::Application::OperationsConfiguration::ProtocolReference;
    /** @brief 公开协议的身份、内建组件、能力依赖和 QUIC 选项字段映射。 */
    static constexpr auto value = glz::object("Id", &T::Id, "Name", &T::Name, "Builtin", &T::Builtin,
        "Requires", &T::Requires, "Quic", &T::Quic);
};

/** @brief 管理管理员认证引用的公开 JSON 字段映射。 */
template <>
struct glz::meta<Prism::Application::OperationsConfiguration::AdminAuthReference>
{
    /** @brief 此映射对应的管理员认证公开视图类型。 */
    using T = Prism::Application::OperationsConfiguration::AdminAuthReference;
    /** @brief 隐藏密码哈希后的管理员认证字段映射。 */
    static constexpr auto value = glz::object("PasswordSecretRef", &T::PasswordSecretRef,
        "SessionIdleSeconds", &T::SessionIdleSeconds, "SessionMaxSeconds", &T::SessionMaxSeconds,
        "MaxActiveSessions", &T::MaxActiveSessions, "MaxAuthFailures", &T::MaxAuthFailures,
        "AuthBanSeconds", &T::AuthBanSeconds, "GlobalLockThreshold", &T::GlobalLockThreshold,
        "GlobalLockSeconds", &T::GlobalLockSeconds);
};

/** @brief 管理服务引用的公开 JSON 字段映射。 */
template <>
struct glz::meta<Prism::Application::OperationsConfiguration::OperationsReference>
{
    /** @brief 此映射对应的管理服务公开视图类型。 */
    using T = Prism::Application::OperationsConfiguration::OperationsReference;
    /** @brief 公开管理服务的开关、监听地址、期限、并发和认证元数据映射。 */
    static constexpr auto value = glz::object("Enabled", &T::Enabled, "Endpoint", &T::Endpoint, "Timeout",
        &T::Timeout, "MaxConnections", &T::MaxConnections, "Auth", &T::Auth);
};

/** @brief 管理面公开配置视图的 JSON 字段映射。 */
template <>
struct glz::meta<Prism::Application::OperationsConfiguration::PublicConfiguration>
{
    /** @brief 此映射对应的完整公开配置类型。 */
    using T = Prism::Application::OperationsConfiguration::PublicConfiguration;
    /** @brief 管理面公开配置中的运行时、监听、协议、账户及管理等字段映射。 */
    static constexpr auto value = glz::object("SchemaVersion", &T::SchemaVersion, "Runtime", &T::Runtime,
        "Listeners", &T::Listeners, "NativeTls", &T::NativeTls, "Builtins", &T::Builtins, "Protocols",
        &T::Protocols, "Carriers", &T::Carriers, "ProtocolBindings", &T::ProtocolBindings, "AccountGroups",
        &T::AccountGroups, "Accounts", &T::Accounts, "Routes", &T::Routes, "Dns", &T::Dns, "Logging",
        &T::Logging, "Trace", &T::Trace, "Statistics", &T::Statistics, "Operations", &T::Operations,
        "Storage", &T::Storage, "HotReload", &T::HotReload, "Shutdown", &T::Shutdown);
};

namespace Prism::Application::OperationsConfiguration
{

    /**
     * @brief 将配置的公开视图序列化为受大小限制的 JSON。
     * @param Source 调用期间借用的配置；公开视图不输出账户内联凭据和 QUIC UUID。
     * @return 成功返回 JSON；序列化失败返回 ConfigErr，超过上限返回 ResourceUnavailable。
     */
    [[nodiscard]] auto SerializePublicConfiguration(const Configuration::PrismConfig& Source)
        -> std::expected<std::string, Prism::Fault::Failure>;

} // namespace Prism::Application::OperationsConfiguration
