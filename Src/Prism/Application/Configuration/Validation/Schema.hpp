/**
 * @file Schema.hpp
 * @brief 配置 schema、监听器和 protocol-independent public settings 校验。
 */
#pragma once

#include <Prism/Account/Usage/Store.hpp>
#include <Prism/Application/Configuration/Check/Publish.hpp>
#include <Prism/Application/Configuration/Validation/Rule.hpp>
#include <Prism/Application/Configuration/Validation/Secret.hpp>
#include <Prism/Infra/Support/WorkCount.hpp>
#include <Prism/Network/DomainName.hpp>

#include <boost/asio/ip/address.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_set>
#include <variant>
#include <vector>

namespace Prism::Application::Configuration::Validation
{

    /** @brief 配置允许设置的 worker 数量上限。 */
    inline constexpr std::uint32_t MaxWorkerCount =
        static_cast<std::uint32_t>(Prism::Foundation::MaxWorkerCount);
    /** @brief 进程级活动会话上限的配置上界；0 表示不限制，须与根租约双倍裕量匹配。 */
    inline constexpr std::uint32_t MaxConnectionsLimit = Prism::Account::MaxSupportedConnections;
    /** @brief 单源 IP 入站速率与突发容量上限。 */
    inline constexpr std::uint32_t MaxIngressRateLimit = 10000000U;

    /**
     * @brief 检查代理入口是否包含非回环监听地址。
     * @param Listeners 同步借用的 TCP、UDP 与 QUIC 入口配置。
     * @return 任一地址无法确认为回环时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto HasNonLoopbackListener(const ListenersConfiguration& Listeners)
        -> bool
    {
        const auto NonLoopback = [](const ListenerEndpoint& Endpoint)
        {
            boost::system::error_code Error;
            const auto Address = boost::asio::ip::make_address(Endpoint.Address, Error);
            return Error || !Address.is_loopback();
        };
        return std::ranges::any_of(Listeners.Tcp, NonLoopback) ||
            std::ranges::any_of(Listeners.Udp, NonLoopback) ||
            std::ranges::any_of(Listeners.Quic, NonLoopback);
    }

    /**
     * @brief 校验配置 schema、运行时限额和字节池参数。
     * @param Configuration 调用期间借用的完整配置。
     * @return 全部有效时成功，否则返回首个版本、限额或字节池错误。
     */
    [[nodiscard]] inline auto ValidateSchema(const PrismConfig& Configuration)
        -> Result
    {
        if (Configuration.SchemaVersion != 1U)
        {
            return Failure(ConfigurationErrorCode::UnsupportedSchemaVersion, "SchemaVersion",
                "only schema version 1 is supported");
        }
        if (Configuration.Runtime.WorkerCount > MaxWorkerCount)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Runtime.WorkerCount",
                "WorkerCount must be 0 (auto) or between 1 and 4096");
        }
        if (const auto ResultValue =
                PublishCheck::ValidateTimeout(Configuration.Runtime.SessionTimeout, "Runtime.SessionTimeout");
            !ResultValue)
        {
            return ResultValue;
        }
        if (Configuration.Runtime.MaxConnections > MaxConnectionsLimit)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Runtime.MaxConnections",
                "MaxConnections must not exceed 32768");
        }
        if (Configuration.Runtime.MaxConnectionsPerIp > MaxConnectionsLimit)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Runtime.MaxConnectionsPerIp",
                "MaxConnectionsPerIp must not exceed 32768");
        }
        if (Configuration.Runtime.MaxAdmissionsPerIpPerSecond > MaxIngressRateLimit)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Runtime.MaxAdmissionsPerIpPerSecond",
                "MaxAdmissionsPerIpPerSecond must not exceed 10000000");
        }
        if (Configuration.Runtime.IngressBurstPerIp > MaxIngressRateLimit)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Runtime.IngressBurstPerIp",
                "IngressBurstPerIp must not exceed 10000000");
        }
        if (Configuration.Runtime.AuthBanSeconds == 0U || Configuration.Runtime.AuthBanSeconds > 86400U)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Runtime.AuthBanSeconds",
                "AuthBanSeconds must be between 1 and 86400");
        }
        const auto& BytePool = Configuration.Runtime.BytePool;
        if (BytePool.InitialBytes == 0U || BytePool.InitialBytes % BytePoolBlockBytes != 0U)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Runtime.BytePool.InitialBytes",
                "InitialBytes must be a positive multiple of 65536");
        }
        if (BytePool.GrowthBytes == 0U || BytePool.GrowthBytes % BytePoolBlockBytes != 0U)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Runtime.BytePool.GrowthBytes",
                "GrowthBytes must be a positive multiple of 65536");
        }
        if (BytePool.LimitBytes == 0U || BytePool.LimitBytes % BytePoolBlockBytes != 0U)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Runtime.BytePool.LimitBytes",
                "LimitBytes must be a positive multiple of 65536");
        }
        if (BytePool.InitialBytes > BytePool.LimitBytes)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Runtime.BytePool.InitialBytes",
                "InitialBytes must not exceed LimitBytes");
        }
        if (BytePool.GrowthBytes > BytePool.LimitBytes)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Runtime.BytePool.GrowthBytes",
                "GrowthBytes must not exceed LimitBytes");
        }
        if (BytePool.LimitBytes > MaxBytePoolLimitBytes || !MakeBytePoolOptions(BytePool))
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Runtime.BytePool.LimitBytes",
                "LimitBytes must not exceed 16 GiB");
        }

        return {};
    }

    /**
     * @brief 校验一组监听端点并登记其标识。
     * @param Endpoints 调用期间借用的监听端点列表。
     * @param Path 调用期间借用的配置路径前缀。
     * @param[in,out] Ids 同步借用的全局标识集合；失败前已登记的标识会保留。
     * @return 全部有效时成功，否则返回首个标识、地址或超时错误。
     */
    [[nodiscard]] inline auto ValidateEndpoints(const std::vector<ListenerEndpoint>& Endpoints,
        const std::string& Path, std::unordered_set<std::string>& Ids)
        -> Result
    {
        for (std::size_t Index = 0; Index < Endpoints.size(); ++Index)
        {
            const auto& Endpoint = Endpoints[Index];
            const auto ItemPath = Path + "[" + std::to_string(Index) + "]";
            if (const auto ResultValue = AddId(Ids, Endpoint.Id, ItemPath + ".Id"); !ResultValue)
            {
                return ResultValue;
            }
            if (Endpoint.Address.empty())
            {
                return Failure(ConfigurationErrorCode::InvalidValue, ItemPath + ".Address",
                    "listener Address is required");
            }
            if (Endpoint.Port == 0U)
            {
                return Failure(ConfigurationErrorCode::InvalidValue, ItemPath + ".Port",
                    "port must be between 1 and 65535");
            }
            if (const auto ResultValue =
                    PublishCheck::ValidateTimeout(Endpoint.Timeout, ItemPath + ".Timeout");
                !ResultValue)
            {
                return ResultValue;
            }
        }
        return {};
    }

    /**
     * @brief 校验 TCP、UDP 和 QUIC 监听器及其识别设置。
     * @param Configuration 调用期间借用的完整配置。
     * @param[in,out] Ids 同步借用的全局标识集合；失败前已登记的标识会保留。
     * @return 全部有效时成功，否则返回首个数量、端点、超时或识别配置错误。
     */
    [[nodiscard]] inline auto ValidateListeners(const PrismConfig& Configuration,
        std::unordered_set<std::string>& Ids)
        -> Result
    {
        if (Configuration.Listeners.Tcp.empty())
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Listeners.Tcp",
                "Prism requires at least one configured TCP listener");
        }
        if (Configuration.Listeners.Tcp.size() > 64U)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Listeners.Tcp",
                "Prism supports at most 64 configured TCP listeners");
        }
        if (Configuration.Listeners.Udp.size() > 1U || Configuration.Listeners.Quic.size() > 1U)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Listeners",
                "configure at most one Udp and one Quic listener");
        }
        if (const auto ResultValue = ValidateEndpoints(Configuration.Listeners.Tcp, "Listeners.Tcp", Ids);
            !ResultValue)
        {
            return ResultValue;
        }
        for (std::size_t Index = 0; Index < Configuration.Listeners.Tcp.size(); ++Index)
        {
            const auto& Endpoint = Configuration.Listeners.Tcp[Index];
            const auto& Recognition = Endpoint.Recognition;
            const auto Path = "Listeners.Tcp[" + std::to_string(Index) + "].Recognition";
            if (Index != 0U && Endpoint.Timeout != Configuration.Listeners.Tcp.front().Timeout)
            {
                return Failure(ConfigurationErrorCode::InvalidValue,
                    "Listeners.Tcp[" + std::to_string(Index) + "].Timeout",
                    "all TCP listeners must use the same session and dial timeout");
            }
            const bool ConfiguredMode = Recognition.Mode == "Configured";
            if (!ConfiguredMode && Recognition.Mode != "MixedTrial" && Recognition.Mode != "Deterministic")
            {
                return Failure(ConfigurationErrorCode::InvalidValue, Path + ".Mode",
                    "mode must be Configured, MixedTrial, or Deterministic");
            }
            if (Recognition.ConfiguredCandidate < -1 || Recognition.ConfiguredCandidate > 127)
            {
                return Failure(ConfigurationErrorCode::InvalidValue, Path + ".ConfiguredCandidate",
                    "ConfiguredCandidate must be between -1 and 127");
            }
            if (!ConfiguredMode && Recognition.ConfiguredCandidate != -1)
            {
                return Failure(ConfigurationErrorCode::InvalidValue, Path + ".ConfiguredCandidate",
                    "ConfiguredCandidate is only valid in Configured mode");
            }
            if (Configuration.Listeners.Tcp.size() > 1U && !ConfiguredMode)
            {
                return Failure(ConfigurationErrorCode::InvalidValue, Path + ".Mode",
                    "multiple TCP listeners require Configured recognition per listener");
            }
        }
        if (const auto ResultValue = ValidateEndpoints(Configuration.Listeners.Udp, "Listeners.Udp", Ids);
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue = ValidateEndpoints(Configuration.Listeners.Quic, "Listeners.Quic", Ids);
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue =
                PublishCheck::ValidateTimeout(Configuration.Listeners.Timeout, "Listeners.Timeout");
            !ResultValue)
        {
            return ResultValue;
        }
        if (!Configuration.Listeners.Udp.empty() && !Configuration.Listeners.Quic.empty())
        {
            const auto& Udp = Configuration.Listeners.Udp.front();
            const auto& Quic = Configuration.Listeners.Quic.front();
            if (Udp.Address != Quic.Address || Udp.Port != Quic.Port)
            {
                return Failure(ConfigurationErrorCode::InvalidValue, "Listeners.Quic[0]",
                    "Udp and Quic must share the same address and numeric port");
            }
        }
        return {};
    }

    /**
     * @brief 校验原生 TLS 证书和 ECH 文件条件。
     * @param Configuration 调用期间借用的完整配置。
     * @return 文件条件有效时成功，否则返回缺失字段或无效值错误。
     */
    [[nodiscard]] inline auto ValidateNativeTls(const PrismConfig& Configuration)
        -> Result
    {
        if (Configuration.NativeTls.MinVersion != "TLS1.2" && Configuration.NativeTls.MinVersion != "TLS1.3")
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "NativeTls.MinVersion",
                "MinVersion must be TLS1.2 or TLS1.3");
        }
        if (Configuration.NativeTls.Enabled &&
            (Configuration.NativeTls.CertificateFile.empty() ||
                Configuration.NativeTls.PrivateKeyFile.empty()))
        {
            return Failure(ConfigurationErrorCode::MissingField, "NativeTls",
                "Enabled NativeTls requires CertificateFile and PrivateKeyFile");
        }
        const auto& Ech = Configuration.NativeTls.Ech;
        if (Ech.Enabled && (Ech.PrivateKeyFile.empty() || Ech.EchConfigFile.empty()))
        {
            return Failure(ConfigurationErrorCode::MissingField, "NativeTls.Ech",
                "Enabled ECH requires PrivateKeyFile and EchConfigFile");
        }
        if (!Ech.Enabled && (!Ech.PrivateKeyFile.empty() || !Ech.EchConfigFile.empty()))
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "NativeTls.Ech",
                "ECH key paths require Enabled");
        }
        if (Ech.Enabled && !Configuration.NativeTls.Enabled)
        {
            bool HasNativeTlsContext = false;
            for (const auto& Carrier : Configuration.Carriers)
            {
                const auto* Options = std::get_if<Prism::Contract::NativeTlsOptions>(&Carrier.Options);
                if (Carrier.Builtin == "native" && Options && !Options->CertificateFile.empty() &&
                    !Options->PrivateKeyFile.empty())
                {
                    HasNativeTlsContext = true;
                    break;
                }
            }
            if (!HasNativeTlsContext)
            {
                return Failure(ConfigurationErrorCode::MissingField, "NativeTls.Ech",
                    "ECH server keys require an enabled Native TLS context");
            }
        }
        return {};
    }

    /**
     * @brief 校验账户组的策略、标识、名称和账户引用。
     * @param Configuration 调用期间借用的完整配置。
     * @return 全部有效时成功，否则返回首个策略、重复标识或缺失引用错误。
     */
    [[nodiscard]] inline auto ValidateAccountGroups(const PrismConfig& Configuration)
        -> Result
    {
        std::unordered_set<std::string> GroupIds;
        std::unordered_set<std::string> GroupNames;
        for (std::size_t Index = 0; Index < Configuration.AccountGroups.size(); ++Index)
        {
            const auto& Group = Configuration.AccountGroups[Index];
            const auto Path = "AccountGroups[" + std::to_string(Index) + "]";
            if (!Prism::Account::ValidatePolicyCfg(Group.Policy))
                return Failure(ConfigurationErrorCode::InvalidValue, Path + ".Policy", "用户组资源策略无效");
            if (Group.Id.empty())
            {
                return Failure(ConfigurationErrorCode::InvalidValue, Path + ".Id", "group Id is required");
            }
            if (!GroupIds.insert(Group.Id).second)
            {
                return Failure(ConfigurationErrorCode::DuplicateId, Path + ".Id", "group Id must be unique");
            }
            if (Group.Name.empty())
            {
                return Failure(ConfigurationErrorCode::InvalidValue, Path + ".Name",
                    "group Name is required");
            }
            if (!GroupNames.insert(Group.Name).second)
            {
                return Failure(ConfigurationErrorCode::InvalidValue, Path + ".Name",
                    "group Name must be unique");
            }
        }

        for (std::size_t Index = 0; Index < Configuration.Accounts.size(); ++Index)
        {
            const auto& Account = Configuration.Accounts[Index];
            if (!Account.GroupId)
            {
                continue;
            }
            const auto Path = "Accounts[" + std::to_string(Index) + "].GroupId";
            if (Account.GroupId->empty())
            {
                return Failure(ConfigurationErrorCode::InvalidValue, Path,
                    "GroupId must be nonempty when present");
            }
            if (!GroupIds.contains(*Account.GroupId))
            {
                return Failure(ConfigurationErrorCode::MissingReference, Path,
                    "GroupId does not reference a configured AccountGroup");
            }
        }
        return {};
    }

    /**
     * @brief 校验账户组、账户策略、标识和凭据来源。
     * @param Configuration 调用期间借用的完整配置。
     * @param Check 调用期间借用的秘密解析和凭据策略。
     * @param[in,out] Ids 同步借用的全局标识集合；失败前已登记的标识会保留。
     * @return 全部有效时成功，否则返回首个策略、标识或秘密引用错误。
     */
    [[nodiscard]] inline auto ValidateAccounts(const PrismConfig& Configuration,
        const CredentialCheck& Check, std::unordered_set<std::string>& Ids)
        -> Result
    {
        if (const auto ResultValue = ValidateAccountGroups(Configuration); !ResultValue)
        {
            return ResultValue;
        }
        for (std::size_t Index = 0; Index < Configuration.Accounts.size(); ++Index)
        {
            const auto& Account = Configuration.Accounts[Index];
            const auto Path = "Accounts[" + std::to_string(Index) + "]";
            if (!Prism::Account::ValidatePolicyCfg(Account.Policy))
                return Failure(ConfigurationErrorCode::InvalidValue, Path + ".Policy", "账户资源策略无效");
            if (const auto ResultValue = AddId(Ids, Account.Id, Path + ".Id"); !ResultValue)
            {
                return ResultValue;
            }
            if (Account.SecretRef.empty() && Account.Credential.empty())
            {
                return Failure(ConfigurationErrorCode::InvalidValue, Path,
                    "Credential or SecretRef is required");
            }
            if (!Account.SecretRef.empty())
            {
                if (const auto ResultValue =
                        ValidateSecretReference(Account.SecretRef, Path + ".SecretRef", Check);
                    !ResultValue)
                {
                    return ResultValue;
                }
            }
            else if (const auto ResultValue =
                         ValidateCredentialValue(Account.Credential, Path + ".Credential", Check);
                     !ResultValue)
            {
                return ResultValue;
            }
            for (const auto& [Protocol, Secret] : Account.Credentials)
            {
                if (const auto ResultValue =
                        ValidateCredentialValue(Secret, Path + ".Credentials." + Protocol, Check);
                    !ResultValue)
                {
                    return ResultValue;
                }
            }
        }
        return {};
    }

    /**
     * @brief 校验路由标识、匹配条件和目标。
     * @param Configuration 调用期间借用的完整配置。
     * @param[in,out] Ids 同步借用的全局标识集合；失败前已登记的标识会保留。
     * @return 全部有效时成功，否则返回首个标识或必填字段错误。
     */
    [[nodiscard]] inline auto ValidateRoutes(const PrismConfig& Configuration,
        std::unordered_set<std::string>& Ids)
        -> Result
    {
        for (std::size_t Index = 0; Index < Configuration.Routes.size(); ++Index)
        {
            const auto& Route = Configuration.Routes[Index];
            const auto Path = "Routes[" + std::to_string(Index) + "]";
            if (const auto ResultValue = AddId(Ids, Route.Id, Path + ".Id"); !ResultValue)
            {
                return ResultValue;
            }
            if (Route.Match.empty() || Route.Target.empty())
            {
                return Failure(ConfigurationErrorCode::InvalidValue, Path,
                    "route Match and Target are required");
            }
        }
        return {};
    }

    /**
     * @brief 校验单个 DNS 上游条目语法、协议前缀、主机和可选端口。
     * @param Entry 调用期间借用的上游服务器字符串。
     * @param Path 调用期间借用的配置路径。
     * @return 合法时返回空值，否则返回 InvalidValue 配置错误。
     */
    [[nodiscard]] auto ValidateDnsServerEntry(std::string_view Entry, const std::string& Path)
        -> Result;

    /**
     * @brief 校验 DNS 及与协议无关的公开设置。
     * @param Configuration 调用期间借用的完整配置。
     * @return 全部有效时成功，否则返回首个 DNS、日志、管理或超时错误。
     */
    [[nodiscard]] inline auto ValidateDnsAndPublicSettings(const PrismConfig& Configuration)
        -> Result
    {
        for (std::size_t Index = 0; Index < Configuration.Dns.Servers.size(); ++Index)
        {
            const auto Path = "Dns.Servers[" + std::to_string(Index) + "]";
            if (const auto ResultValue = ValidateDnsServerEntry(Configuration.Dns.Servers[Index], Path);
                !ResultValue)
            {
                return ResultValue;
            }
        }
        if (const auto ResultValue = PublishCheck::ValidateTimeout(Configuration.Dns.Timeout, "Dns.Timeout");
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue = PublishCheck::ValidateLogging(Configuration.Logging); !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue =
                PublishCheck::ValidateOperationsEndpoint(Configuration.Operations.Endpoint);
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue =
                PublishCheck::ValidateTimeout(Configuration.Statistics.Interval, "Statistics.Interval");
            !ResultValue)
        {
            return ResultValue;
        }
        if (Configuration.Operations.MaxConnections > 4096U)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Operations.MaxConnections",
                "Operations.MaxConnections must not exceed 4096");
        }
        if (const auto ResultValue =
                PublishCheck::ValidateTimeout(Configuration.Operations.Timeout, "Operations.Timeout");
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue =
                PublishCheck::ValidateTimeout(Configuration.HotReload.AckTimeout, "HotReload.AckTimeout");
            !ResultValue)
        {
            return ResultValue;
        }
        return PublishCheck::ValidateTimeout(Configuration.Shutdown.Timeout, "Shutdown.Timeout");
    }

} // namespace Prism::Application::Configuration::Validation
