/**
 * @file Schema.hpp
 * @brief 配置 schema、监听器和 protocol-independent public settings 校验。
 */
#pragma once

#include <Prism/Application/Configuration/PubCfgChk.hpp>
#include <Prism/Application/Configuration/Validation/Detail/Common.hpp>
#include <Prism/Application/Configuration/Validation/Detail/Secret.hpp>
#include <Prism/Foundation/Utility/WorkCount.hpp>

#include <cstdint>
#include <string>
#include <unordered_set>
#include <variant>
#include <vector>

namespace Prism::Application::Configuration::Validation
{

    /** @brief 配置允许设置的 worker 数量上限。 */
    inline constexpr std::uint32_t MaxWorkerCount =
        static_cast<std::uint32_t>(Prism::Foundation::MaxWorkerCount);
    /** @brief 进程级活动会话上限的配置上界；0 表示不限制。 */
    inline constexpr std::uint32_t MaxConnectionsLimit = 1024U * 1024U;

    /**
     * @brief 校验配置 schema、运行时限额和字节池参数。
     * @param Configuration 调用期间借用的完整配置。
     * @return 全部有效时成功，否则返回首个版本、限额或字节池错误。
     */
    [[nodiscard]] inline auto ValidateSchema(const PrismCfg& Configuration)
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
        if (const auto ResultValue = PubCfgChk::ValidateTimeout(
                Configuration.Runtime.SessionTimeout, "Runtime.SessionTimeout");
            !ResultValue)
        {
            return ResultValue;
        }
        if (Configuration.Runtime.MaxConnections > MaxConnectionsLimit)
        {
            return Failure(ConfigurationErrorCode::InvalidValue, "Runtime.MaxConnections",
                           "MaxConnections must not exceed 1048576");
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
                    PubCfgChk::ValidateTimeout(Endpoint.Timeout, ItemPath + ".Timeout");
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
    [[nodiscard]] inline auto ValidateListeners(const PrismCfg& Configuration,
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
        if (const auto ResultValue = PubCfgChk::ValidateTimeout(Configuration.Listeners.Timeout,
                                                                              "Listeners.Timeout");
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
    [[nodiscard]] inline auto ValidateNativeTls(const PrismCfg& Configuration)
        -> Result
    {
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
    [[nodiscard]] inline auto ValidateAccountGroups(const PrismCfg& Configuration)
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
     * @param Options 调用期间借用的秘密解析和引用检查选项。
     * @param[in,out] Ids 同步借用的全局标识集合；失败前已登记的标识会保留。
     * @return 全部有效时成功，否则返回首个策略、标识或秘密引用错误。
     */
    [[nodiscard]] inline auto ValidateAccounts(const PrismCfg& Configuration,
                                               const ValidationOptions& Options,
                                               std::unordered_set<std::string>& Ids)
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
                        ValidateSecretReference(Account.SecretRef, Path + ".SecretRef", Options);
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
    [[nodiscard]] inline auto ValidateRoutes(const PrismCfg& Configuration,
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
     * @brief 校验 DNS 及与协议无关的公开设置。
     * @param Configuration 调用期间借用的完整配置。
     * @return 全部有效时成功，否则返回首个 DNS、日志、管理或超时错误。
     */
    [[nodiscard]] inline auto ValidateDnsAndPublicSettings(const PrismCfg& Configuration)
        -> Result
    {
        for (std::size_t Index = 0; Index < Configuration.Dns.Servers.size(); ++Index)
        {
            if (Configuration.Dns.Servers[Index].empty())
            {
                return Failure(ConfigurationErrorCode::InvalidValue,
                               "Dns.Servers[" + std::to_string(Index) + "]", "DNS server must not be empty");
            }
        }
        if (const auto ResultValue =
                PubCfgChk::ValidateTimeout(Configuration.Dns.Timeout, "Dns.Timeout");
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue = PubCfgChk::ValidateLogging(Configuration.Logging);
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue =
                PubCfgChk::ValidateOperationsEndpoint(Configuration.Operations.Endpoint);
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue = PubCfgChk::ValidateTimeout(
                Configuration.Statistics.Interval, "Statistics.Interval");
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue = PubCfgChk::ValidateTimeout(
                Configuration.Operations.Timeout, "Operations.Timeout");
            !ResultValue)
        {
            return ResultValue;
        }
        if (const auto ResultValue = PubCfgChk::ValidateTimeout(
                Configuration.HotReload.AckTimeout, "HotReload.AckTimeout");
            !ResultValue)
        {
            return ResultValue;
        }
        return PubCfgChk::ValidateTimeout(Configuration.Shutdown.Timeout, "Shutdown.Timeout");
    }

} // namespace Prism::Application::Configuration::Validation
