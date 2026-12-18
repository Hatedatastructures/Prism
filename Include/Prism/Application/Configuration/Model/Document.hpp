/**
 * @file Document.hpp
 * @brief Prism 的严格 PascalCase 配置模型。
 */
#pragma once
#include <Prism/Account/Policy/Config.hpp>
#include <Prism/Contracts/Ingress/ProtocolConfig.hpp>
#include <Prism/Contracts/Ingress/TransportConfig.hpp>
#include <Prism/Infra/Memory/Pool/Models.hpp>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace Prism::Application::Configuration
{

    /** @brief 监听端点的协议识别配置。 */
    struct RecognitionConfiguration final
    {
        /** @brief 协议识别模式名称。 */
        std::string Mode{"Configured"};
        /** @brief 指定的候选标识；Configured 模式下 -1 自动选择单个候选。 */
        std::int32_t ConfiguredCandidate{-1};
    };

    /** @brief 单个监听端点的配置。 */
    struct ListenerEndpoint final
    {
        /** @brief 监听端点标识。 */
        std::string Id;
        /** @brief 监听地址文本。 */
        std::string Address{"0.0.0.0"};
        /** @brief 监听端口。 */
        std::uint16_t Port{0};
        /** @brief 端点的超时配置，单位为毫秒。 */
        std::uint32_t Timeout{5000};
        /** @brief 端点的协议识别配置。 */
        RecognitionConfiguration Recognition{};
    };

    /** @brief TCP、UDP 和 QUIC 监听配置。 */
    struct ListenersConfiguration final
    {
        /** @brief TCP 监听端点。 */
        std::vector<ListenerEndpoint> Tcp;
        /** @brief UDP 监听端点。 */
        std::vector<ListenerEndpoint> Udp;
        /** @brief QUIC 监听端点。 */
        std::vector<ListenerEndpoint> Quic;
        /** @brief 监听器公共超时配置，单位为毫秒。 */
        std::uint32_t Timeout{5000};
    };

    /** @brief 原生 TLS 服务端配置。 */
    struct NativeTlsConfiguration final
    {
        /** @brief 是否启用原生 TLS。 */
        bool Enabled{false};
        /** @brief 服务端证书文件路径。 */
        std::string CertificateFile;
        /** @brief 服务端私钥文件路径。 */
        std::string PrivateKeyFile;
        /** @brief 允许协商的最低 TLS 版本，支持 TLS1.2 或 TLS1.3。 */
        std::string MinVersion{"TLS1.2"};

        /** @brief 服务端 ECH 配置。 */
        struct EchServerConfiguration final
        {
            /** @brief 是否启用 ECH。 */
            bool Enabled{false};
            /** @brief ECH 私钥文件路径。 */
            std::string PrivateKeyFile;
            /** @brief ECH 配置文件路径。 */
            std::string EchConfigFile;
        } Ech;
    };

    /** @brief 字节池配置使用的块大小，单位为字节。 */
    inline constexpr std::uint64_t BytePoolBlockBytes{64ULL * 1024ULL};
    /** @brief 字节池容量的配置上限，单位为字节。 */
    inline constexpr std::uint64_t MaxBytePoolLimitBytes{16ULL * 1024ULL * 1024ULL * 1024ULL};

    /** @brief 进程和全部 worker 共用的按需增长内存池边界。 */
    struct BytePoolConfiguration final
    {
        /** @brief 初始容量，单位为字节。 */
        std::uint64_t InitialBytes{BytePoolBlockBytes};
        /** @brief 每次增长的容量，单位为字节。 */
        std::uint64_t GrowthBytes{BytePoolBlockBytes};
        /** @brief 容量上限，单位为字节。 */
        std::uint64_t LimitBytes{128ULL * 1024ULL * 1024ULL};
    };

    /**
     * @brief 将字节池配置转换为固定块数的运行时选项。
     * @param Configured 待转换的容量配置。
     * @return 配置有效时返回选项；容量、块尺寸或数值范围无效时返回空值。
     */
    [[nodiscard]] inline auto MakeBytePoolOptions(const BytePoolConfiguration& Configured) noexcept
        -> std::optional<Prism::Memory::BytePoolOptions>
    {
        constexpr auto BlockSize = Prism::Memory::BytePoolOptions{}.BlockSize;
        if (BlockSize == 0 || Configured.InitialBytes == 0 || Configured.GrowthBytes == 0 ||
            Configured.LimitBytes == 0 || Configured.InitialBytes % BytePoolBlockBytes != 0 ||
            Configured.GrowthBytes % BytePoolBlockBytes != 0 ||
            Configured.LimitBytes % BytePoolBlockBytes != 0 ||
            Configured.InitialBytes > Configured.LimitBytes ||
            Configured.GrowthBytes > Configured.LimitBytes || Configured.LimitBytes > MaxBytePoolLimitBytes ||
            Configured.LimitBytes > std::numeric_limits<std::size_t>::max())
        {
            return std::nullopt;
        }
        if (BytePoolBlockBytes != BlockSize)
        {
            return std::nullopt;
        }
        const auto LimitBlocks = Configured.LimitBytes / BytePoolBlockBytes;
        if (LimitBlocks > std::numeric_limits<std::size_t>::max())
        {
            return std::nullopt;
        }
        return Prism::Memory::BytePoolOptions{.BlockSize = BlockSize,
            .BlockCount = static_cast<std::size_t>(LimitBlocks),
            .InitialBlockCount = static_cast<std::size_t>(Configured.InitialBytes / BytePoolBlockBytes),
            .GrowthBlockCount = static_cast<std::size_t>(Configured.GrowthBytes / BytePoolBlockBytes)};
    }

    /** @brief worker、会话和进程资源配置。 */
    struct RuntimeConfiguration final
    {
        /** @brief 配置的 worker 数量。 */
        std::uint32_t WorkerCount{1};
        /** @brief 运行时要求的能力名称。 */
        std::vector<std::string> RequiredCapabilities;
        /** @brief 会话超时配置，单位为毫秒。 */
        std::uint32_t SessionTimeout{30000};
        /** @brief 进程级活动 TCP 会话上限；0 表示不限制。 */
        std::uint32_t MaxConnections{4096};
        /** @brief 是否保留向上游拨号的 IPv6 候选。 */
        bool EnableIpv6{true};
        /** @brief 是否允许出站连接访问回环、内网及链路本地地址。 */
        bool AllowPrivateOutbound{false};
        /** @brief 单源 IP 前缀允许的最大并发入站连接数；0 表示不限。 */
        std::uint32_t MaxConnectionsPerIp{1024};
        /** @brief 单源 IP 前缀每秒允许的新增入站准入速率；0 表示不限。 */
        std::uint32_t MaxAdmissionsPerIpPerSecond{500};
        /** @brief 单源 IP 前缀入站令牌桶突发容量；0 表示按速率默认。 */
        std::uint32_t IngressBurstPerIp{1000};
        /** @brief 触发临时封禁的连续认证失败阈值；0 表示不启用。 */
        std::uint32_t AuthFailureThreshold{30};
        /** @brief 触发临时封禁后的冷却秒数。 */
        std::uint32_t AuthBanSeconds{60};
        /** @brief 进程共享字节池配置。 */
        BytePoolConfiguration BytePool{};
    };

    /** @brief 配置中声明的内建组件。 */
    struct BuiltinConfiguration final
    {
        /** @brief 配置项标识。 */
        std::string Id;
        /** @brief 内建组件类别。 */
        std::string Kind;
        /** @brief 内建组件名称。 */
        std::string Name;
        /** @brief 所需的能力名称。 */
        std::vector<std::string> Requires;
        /** @brief 声明提供的能力名称。 */
        std::vector<std::string> Provides;
    };

    /** @brief 配置文件中稳定、按字符串持久化的账户组 ID。 */
    using AccountGroupId = std::string;

    /** @brief 账户组的稳定标识、名称及可继承策略。 */
    struct AccountGroupConfiguration final
    {
        /** @brief 账户组标识。 */
        AccountGroupId Id;
        /** @brief 账户组显示名称。 */
        std::string Name;
        /** @brief 供组内账户继承的策略配置。 */
        Prism::Account::PolicyConfig Policy;
    };

    /** @brief 账户身份、凭据和资源策略配置。 */
    struct AccountConfiguration final
    {
        /** @brief 账户的稳定名称。 */
        std::string Id;
        /** @brief 可选的所属账户组标识。 */
        std::optional<AccountGroupId> GroupId;
        /** @brief 通用凭据引用的秘密名称。 */
        std::string SecretRef;
        /** @brief 内联通用凭据。 */
        std::string Credential;
        /** @brief 按协议键保存的内联凭据。 */
        std::map<std::string, std::string> Credentials;
        /** @brief 账户自身的策略配置。 */
        Prism::Account::PolicyConfig Policy;
    };

    /** @brief 路由匹配和目标配置。 */
    struct RouteConfiguration final
    {
        /** @brief 路由标识。 */
        std::string Id;
        /** @brief 路由匹配条件。 */
        std::string Match;
        /** @brief 路由目标。 */
        std::string Target;
        /** @brief 路由要求的能力名称。 */
        std::vector<std::string> Requires;
    };

    /** @brief DNS 服务器和超时配置。 */
    struct DnsConfiguration final
    {
        /** @brief DNS 服务器地址列表。 */
        std::vector<std::string> Servers;
        /** @brief DNS 超时，单位为毫秒。 */
        std::uint32_t Timeout{1000};
    };

    /** @brief 日志输出和轮转配置。 */
    struct LoggingConfiguration final
    {
        /** @brief 日志级别名称。 */
        std::string Level{"Info"};
        /** @brief 日志呈现模式名称。 */
        std::string RenderMode{"CompactHuman"};
        /** @brief 日志目录。 */
        std::string Directory{"logs"};
        /** @brief 日志文件名。 */
        std::string FileName{"prism.log"};
        /** @brief 是否启用控制台输出。 */
        bool Console{false};
        /** @brief 日志文件轮转阈值，单位为字节。 */
        std::uint64_t RotateBytes{64ULL * 1024ULL * 1024ULL};
        /** @brief 轮转时保留的历史文件数。 */
        std::uint32_t RotateFiles{8};
        /** @brief 日志刷新间隔，单位为毫秒。 */
        std::uint32_t FlushIntervalMs{250};
    };

    /** @brief 诊断输出中的身份字段选择。 */
    struct TraceConfiguration final
    {
        /** @brief 是否包含关联标识。 */
        bool IncludeCorrelation{true};
        /** @brief 是否包含 worker 标识。 */
        bool IncludeWorker{true};
        /** @brief 是否包含会话标识。 */
        bool IncludeSession{true};
        /** @brief 是否包含流标识。 */
        bool IncludeStream{false};
    };

    /** @brief 统计服务配置。 */
    struct StatisticsConfiguration final
    {
        /** @brief 是否启用统计。 */
        bool Enabled{true};
        /** @brief 统计刷新间隔，单位为毫秒。 */
        std::uint32_t Interval{1000};
    };

    /** @brief 管理服务管理员认证与防暴力破解策略配置。 */
    struct AdminAuthConfig final
    {
        /** @brief 规范 scrypt 密码哈希（格式为 scrypt$N$r$p$salt_hex$hash_hex）。 */
        std::string PasswordHash;
        /** @brief 通过外部秘密解析器注入的密码或哈希引用名，不得写在 JSON Secrets 中。 */
        std::string PasswordSecretRef;
        /** @brief 管理会话空闲过期时长，单位为秒。 */
        std::uint32_t SessionIdleSeconds{900};
        /** @brief 管理会话绝对过期时长，单位为秒。 */
        std::uint32_t SessionMaxSeconds{28800};
        /** @brief 允许同时存在的最大活跃管理会话数。 */
        std::uint32_t MaxActiveSessions{8};
        /** @brief 触发源 IP 封禁的连续认证失败次数。 */
        std::uint32_t MaxAuthFailures{5};
        /** @brief 源 IP 基础封禁时长，单位为秒。 */
        std::uint32_t AuthBanSeconds{60};
        /** @brief 全局认证失败锁定阈值。 */
        std::uint32_t GlobalLockThreshold{20};
        /** @brief 全局认证失败锁定冷却时长，单位为秒。 */
        std::uint32_t GlobalLockSeconds{300};
    };

    /** @brief 管理服务配置。 */
    struct OperationsConfiguration final
    {
        /** @brief 是否启用管理服务。 */
        bool Enabled{false};
        /** @brief 管理服务监听地址及端口（仅允许回环地址）。 */
        std::string Endpoint{"127.0.0.1:9090"};
        /** @brief 管理服务超时配置，单位为毫秒。 */
        std::uint32_t Timeout{1000};
        /** @brief 管理服务允许的最大并发连接数；0 表示不限。 */
        std::uint32_t MaxConnections{32};
        /** @brief 管理员密码认证、会话期限与防攻击策略配置。 */
        AdminAuthConfig Auth{};
    };

    /** @brief 空目录使用配置旁 data/配置名；显式路径按配置目录解析。 */
    struct StorageConfiguration final
    {
        /** @brief 存储目录配置。 */
        std::string Directory;
        /** @brief 历史数据容量上限，单位为字节。 */
        std::uint64_t HistoryMaxBytes{4ULL * 1024ULL * 1024ULL * 1024ULL};
    };

    /** @brief 配置热重载设置。 */
    struct HotReloadConfiguration final
    {
        /** @brief 是否允许热重载。 */
        bool Enabled{true};
        /** @brief 重载确认超时，单位为毫秒。 */
        std::uint32_t AckTimeout{5000};
    };

    /** @brief 应用停机配置。 */
    struct ShutdownConfiguration final
    {
        /** @brief 停机超时，单位为毫秒。 */
        std::uint32_t Timeout{5000};
    };

    /** @brief Prism 应用的完整配置。 */
    struct PrismConfig final
    {
        /** @brief 配置模式版本。 */
        std::uint32_t SchemaVersion{1};
        /** @brief 运行时资源配置。 */
        RuntimeConfiguration Runtime{};
        /** @brief 监听端点配置。 */
        ListenersConfiguration Listeners{};
        /** @brief 原生 TLS 配置。 */
        NativeTlsConfiguration NativeTls{};
        /** @brief 内建组件声明。 */
        std::vector<BuiltinConfiguration> Builtins;
        /** @brief 协议实例配置。 */
        std::vector<Prism::Contract::ProtocolConfig> Protocols;
        /** @brief 承载实例配置。 */
        std::vector<Prism::Contract::TransportConfig> Carriers;
        /** @brief 协议与承载绑定配置。 */
        std::vector<Prism::Contract::ProtocolBindingConfiguration> ProtocolBindings;
        /** @brief 账户组配置。 */
        std::vector<AccountGroupConfiguration> AccountGroups;
        /** @brief 账户配置。 */
        std::vector<AccountConfiguration> Accounts;
        /** @brief 按引用名称保存的内联秘密。 */
        std::map<std::string, std::string> Secrets;
        /** @brief 路由配置。 */
        std::vector<RouteConfiguration> Routes;
        /** @brief DNS 配置。 */
        DnsConfiguration Dns{};
        /** @brief 日志配置。 */
        LoggingConfiguration Logging{};
        /** @brief 诊断身份字段配置。 */
        TraceConfiguration Trace{};
        /** @brief 统计配置。 */
        StatisticsConfiguration Statistics{};
        /** @brief 管理服务配置。 */
        OperationsConfiguration Operations{};
        /** @brief 存储配置。 */
        StorageConfiguration Storage{};
        /** @brief 热重载配置。 */
        HotReloadConfiguration HotReload{};
        /** @brief 停机配置。 */
        ShutdownConfiguration Shutdown{};

        /**
         * @brief 创建使用成员默认值的配置。
         * @return 默认初始化的配置。
         */
        [[nodiscard]] static auto Defaults()
            -> PrismConfig
        {
            return {};
        }
    };

} // namespace Prism::Application::Configuration
