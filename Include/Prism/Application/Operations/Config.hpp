/**
 * @file Config.hpp
 * @brief 管理面配置视图与已有秘密来源合并接口。
 */
#pragma once

#include <Prism/Account/PolicyCfg.hpp>
#include <Prism/Application/Configuration/PrismCfg.hpp>
#include <Prism/Contract/Ingress/CarrConfig.hpp>
#include <Prism/Application/Configuration/ConfigJson.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Operations/Models.hpp>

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
        Prism::Account::PolicyCfg Policy;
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
        /** @brief 允许的数据报数量上限。 */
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
        std::vector<Prism::Contract::CarrConfig> Carriers;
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
        /** @brief 管理面配置。 */
        Configuration::OperationsConfiguration Operations{};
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
struct glz::meta<Prism::Application::OperationsConfiguration::PublicConfiguration>;

namespace Prism::Application::OperationsConfiguration
{

    /** @brief 管理面配置 JSON 的最大字节数。 */
    inline constexpr std::size_t MaxSafeConfigurationBytes{64U * 1024U};

    /**
     * @brief 从运行配置构造管理面公开视图。
     * @param Source 当前运行配置。
     * @return 配置视图，不包含账户内联凭据和 QUIC 内联 UUID。
     */
    [[nodiscard]] auto PublicView(const Configuration::PrismCfg& Source)
        -> PublicConfiguration;

    /**
     * @brief 为候选配置中的同名账户和 QUIC 协议补用当前配置的内联秘密。
     * @param Current 提供现有秘密的配置。
     * @param[in,out] Candidate 待补充秘密来源的候选配置。
     * @note 账户已有秘密引用或 QUIC 已有内联 UUID 时，不覆盖对应项。
     *       账户没有秘密引用时，同名现有账户的内联凭据会覆盖候选中的对应值。
     */
    auto MergeExistingSecretSources(const Configuration::PrismCfg& Current,
                                    Configuration::PrismCfg& Candidate)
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
    static constexpr auto value =
        glz::object("Alpn", &T::Alpn, "ServerName", &T::ServerName, "CredentialSecretRef",
                    &T::CredentialSecretRef, "MaxStreams", &T::MaxStreams, "MaxDatagrams", &T::MaxDatagrams,
                    "HandshakeTimeoutMs", &T::HandshakeTimeoutMs, "IdleTimeoutMs", &T::IdleTimeoutMs);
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

/** @brief 管理面公开配置视图的 JSON 字段映射。 */
template <>
struct glz::meta<Prism::Application::OperationsConfiguration::PublicConfiguration>
{
    /** @brief 此映射对应的完整公开配置类型。 */
    using T = Prism::Application::OperationsConfiguration::PublicConfiguration;
    /** @brief 管理面公开配置中的运行时、监听、协议、账户及管理等字段映射。 */
    static constexpr auto value = glz::object(
        "SchemaVersion", &T::SchemaVersion, "Runtime", &T::Runtime, "Listeners", &T::Listeners, "NativeTls",
        &T::NativeTls, "Builtins", &T::Builtins, "Protocols", &T::Protocols, "Carriers", &T::Carriers,
        "ProtocolBindings", &T::ProtocolBindings, "AccountGroups", &T::AccountGroups, "Accounts",
        &T::Accounts, "Routes", &T::Routes, "Dns", &T::Dns, "Logging", &T::Logging, "Trace", &T::Trace,
        "Statistics", &T::Statistics, "Operations", &T::Operations, "Storage", &T::Storage, "HotReload",
        &T::HotReload, "Shutdown", &T::Shutdown);
};

namespace Prism::Application::OperationsConfiguration
{

    /**
     * @brief 将配置的公开视图序列化为受大小限制的 JSON。
     * @param Source 调用期间借用的配置；公开视图不输出账户内联凭据和 QUIC UUID。
     * @return 成功返回 JSON；序列化失败返回 ConfigErr，超过上限返回 ResourceUnavailable。
     */
    [[nodiscard]] auto SerializePublicConfiguration(const Configuration::PrismCfg& Source)
        -> std::expected<std::string, Prism::Fault::Failure>;

} // namespace Prism::Application::OperationsConfiguration
