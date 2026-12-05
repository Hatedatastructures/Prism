/**
 * @file Generation.hpp
 * @brief Prism generation、账户、入口和日志配置的启动阶段。
 */

#pragma once

#include <Prism/Account/Account.hpp>
#include <Prism/Application/App.hpp>
#include <Prism/Application/Assembly/Account.hpp>
#include <Prism/Application/Assembly/Capability.hpp>
#include <Prism/Application/Assembly/Dns.hpp>
#include <Prism/Application/Startup/Detail/BoundSvc.hpp>
#include <Prism/Application/Configuration/Config.hpp>
#include <Prism/Application/Startup/Detail/StartCfg.hpp>
#include <Prism/Application/Startup/Detail/Errors.hpp>
#include <Prism/Composition/Builtin/ProtoBuilt.hpp>
#include <Prism/Foundation/Generation/Lifetime.hpp>

#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>

#include <array>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Application::Startup::GenerationPhase
{

    namespace Net = boost::asio;
    namespace Configuration = Prism::Application::Configuration;
    namespace Builtin = Prism::Composition::Builtin;
    namespace Assembly = Prism::Application::Assembly;

    /** @brief 保存启动时配置代次的来源路径和密钥解析器。 */
    struct Request final
    {
        /** @brief 待解析的配置文件路径。 */
        std::filesystem::path ConfigurationPath;
        /** @brief 根据名称解析配置密钥的回调。 */
        std::function<std::optional<std::string>(std::string_view)> SecretResolver;
    };

    /** @brief 持有启动时编译的配置代次、账户和监听端点。 */
    struct Result final
    {
        /** @brief 构造得到的不可变配置代次。 */
        Configuration::SharedConfigurationGeneration Generation;
        /** @brief 已准备的账户目录及其 runtime 事务。 */
        AcctCat Accounts;
        /** @brief 已校验并探测绑定的 TCP 端点。 */
        std::vector<Net::ip::tcp::endpoint> Endpoints;
        /** @brief 配置的首个 UDP 或 QUIC 入口端点；未配置时为空。 */
        std::optional<Net::ip::udp::endpoint> UdpEndpoint;
        /** @brief 启用管理服务时解析出的 TCP 端点。 */
        std::optional<Net::ip::tcp::endpoint> OperationsEndpoint;
        /** @brief 启动配置指定的日志级别。 */
        std::optional<Prism::Diagnose::LogLevel> ConfiguredLogLevel;
        /** @brief 启动配置指定的日志渲染模式。 */
        std::optional<Prism::Diagnose::RenderMode> ConfiguredRenderMode;
        /** @brief 与该代次关联的共享使用状态。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
    };

    /**
     * @brief 解析、校验配置并构造不可变代次，不启动运行时入口。
     * @param RequestValue 按值接收的配置路径和密钥解析器。
     * @return 成功返回配置代次；读取、校验、内建注册或代次构造失败时返回启动错误。
     * @note 返回代次并不表示运行时已发布它。
     */
    [[nodiscard]] inline auto BuildGeneration(Request RequestValue)
        -> std::expected<Configuration::SharedConfigurationGeneration, StartupError>
    {
        const auto Capabilities = Assembly::ApplicationCapabilities();
        Configuration::ValidationOptions Validation;
        Validation.Secrets = Configuration::SecretFind(std::move(RequestValue.SecretResolver));
        Validation.AvailableCapabilities = Capabilities;
        auto Prepared = Configuration::CfgParser::PrepareFile(
            Configuration::LoadRequest{RequestValue.ConfigurationPath, std::move(Validation)});
        if (!Prepared)
        {
            auto ErrorCode = StartupErrorCode::InvalidConfiguration;
            if (Prepared.error().Code == Configuration::ConfigurationErrorCode::FileOpen)
            {
                ErrorCode = StartupErrorCode::MissingConfiguration;
            }
            return std::unexpected(
                Startup::MakeStartupError(ErrorCode, Prepared.error().Path, Prepared.error().Message));
        }

        const auto Required = Assembly::RequiredCapabilities(Prepared->Configuration());
        if (!Required)
        {
            return std::unexpected(Required.error());
        }

        auto Registry = Builtin::MakeStaticBuiltinRegistry();
        const auto Registered = Builtin::RegisterStaticBuiltins(Registry, {});
        if (!Registered)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Builtin, {},
                                                             "Prism builtin registration failed"));
        }
        const auto Snapshot =
            Registry.Freeze(Builtin::FreezeRequest{*Required, "Prism", Prism::GenerationId{1}});
        if (!Snapshot)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Builtin, {},
                                                             "Prism builtin snapshot freeze failed"));
        }

        if (const auto Supported =
                ConfigurationStartup::ValidateSupportedServices(Prepared->Configuration(), *Snapshot);
            !Supported)
        {
            return std::unexpected(Supported.error());
        }

        const auto Generation =
            Configuration::GenBuilder::Build(Configuration::PreparedGenerationBuildRequest{
                std::move(*Prepared), *Snapshot, Capabilities, Prism::GenerationId{1}});
        if (!Generation)
        {
            return std::unexpected(Startup::MakeStartupError(
                StartupErrorCode::Generation, Generation.error().Path, Generation.error().Message));
        }

        return *Generation;
    }

    /**
     * @brief 准备账户目录和 runtime 事务，并提交账户存储快照。
     * @param Phase 已有有效代次的启动阶段结果；成功时写入账户目录。
     * @return 成功表示目录和事务已准备、存储快照已提交；失败返回启动错误。
     * @note 该步骤不提交目录中的 runtime 事务。
     */
    [[nodiscard]] inline auto BuildAccounts(Result& Phase)
        -> std::expected<void, StartupError>
    {
        auto Identities = std::make_shared<AcctIdReg>();
        auto IdentityPreparation = Identities->BeginPreparation();
        if (!IdentityPreparation)
        {
            return std::unexpected(
                Startup::MakeStartupError(StartupErrorCode::Runtime, "Accounts", "账户身份准备owner不可用"));
        }
        auto Store = std::make_shared<Prism::Account::AccountStore>(Prism::Account::StoreOptions{
            .WorkerCount = static_cast<std::uint32_t>(Phase.Generation->Configuration().Runtime.WorkerCount),
            .RuntimeRegistry = Identities->RuntimeRegistry(),
            .RevokeRuntimesOnSeal = false});
        auto Prepared = Assembly::PrepareAccountCatalog({Phase.Generation, Store, *IdentityPreparation});
        if (!Prepared)
            return std::unexpected(Prepared.error());
        const auto RuntimePrepared = Store->PrepareRuntimeTransaction(Prepared->Update);
        if (!RuntimePrepared)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime, "Accounts",
                                                             "账户 runtime 事务无法准备"));
        }
        const auto Published = Store->CommitSnapshot(Prepared->Update);
        if (!Published)
            return std::unexpected(
                Startup::MakeStartupError(StartupErrorCode::Runtime, "Accounts", "账户快照发布被拒绝"));
        Prepared->Catalog.RuntimeTransaction = *RuntimePrepared;
        Phase.Accounts = std::move(Prepared->Catalog);
        return {};
    }

    /**
     * @brief 校验入口与日志配置并探测 TCP 绑定，不启动协程。
     * @param Phase 已有有效代次的启动阶段结果；成功时写入端点、日志配置和使用状态。
     * @return 成功表示配置已解析及 TCP 绑定可探测；失败返回相应启动错误。
     * @note 绑定探测不保留监听 socket。
     */
    [[nodiscard]] inline auto BuildEntrypoints(Result& Phase)
        -> std::expected<void, StartupError>
    {
        const auto& TcpConfigurations = Phase.Generation->Configuration().Listeners.Tcp;
        std::vector<Net::ip::tcp::endpoint> Endpoints;
        Endpoints.reserve(TcpConfigurations.size());
        for (std::size_t Index = 0; Index < TcpConfigurations.size(); ++Index)
        {
            const auto Endpoint = BoundaryStartup::MakeEndpoint(TcpConfigurations[Index], Index);
            if (!Endpoint)
                return std::unexpected(Endpoint.error());
            if (const auto Credentials = ConfigurationStartup::ValidateSampleCredentials(
                    Phase.Generation->Configuration(), *Endpoint);
                !Credentials)
            {
                return std::unexpected(Credentials.error());
            }
            if (const auto Available = BoundaryStartup::CheckBindAvailable(*Endpoint, Index); !Available)
            {
                return std::unexpected(Available.error());
            }
            Endpoints.push_back(*Endpoint);
        }

        std::optional<Net::ip::udp::endpoint> UdpEndpoint;
        if (!Phase.Generation->Configuration().Listeners.Udp.empty())
        {
            const auto ParsedUdp =
                BoundaryStartup::MakeUdpEndpoint(Phase.Generation->Configuration().Listeners.Udp.front());
            if (!ParsedUdp)
            {
                return std::unexpected(ParsedUdp.error());
            }
            UdpEndpoint = *ParsedUdp;
        }
        else if (!Phase.Generation->Configuration().Listeners.Quic.empty())
        {
            const auto ParsedQuic =
                BoundaryStartup::MakeUdpEndpoint(Phase.Generation->Configuration().Listeners.Quic.front());
            if (!ParsedQuic)
            {
                return std::unexpected(ParsedQuic.error());
            }
            UdpEndpoint = *ParsedQuic;
        }

        std::optional<Net::ip::tcp::endpoint> OperationsEndpoint;
        if (Phase.Generation->Configuration().Operations.Enabled)
        {
            const auto ParsedOperations = BoundaryStartup::MakeOperationsEndpoint(
                Phase.Generation->Configuration().Operations.Endpoint);
            if (!ParsedOperations)
            {
                return std::unexpected(ParsedOperations.error());
            }
            OperationsEndpoint = *ParsedOperations;
        }

        const auto ConfiguredLogLevel =
            ConfigurationStartup::ParseDiagnoseLogLevel(Phase.Generation->Configuration().Logging.Level);
        if (!ConfiguredLogLevel)
        {
            return std::unexpected(Startup::MakeStartupError(
                StartupErrorCode::InvalidConfiguration, "Logging.Level", "unsupported Prism logging level"));
        }
        const auto ConfiguredRenderMode = ConfigurationStartup::ParseDiagnoseRenderMode(
            Phase.Generation->Configuration().Logging.RenderMode);
        if (!ConfiguredRenderMode)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration,
                                                             "Logging.RenderMode",
                                                             "unsupported Prism logging render mode"));
        }

        Phase.Endpoints = std::move(Endpoints);
        Phase.UdpEndpoint = std::move(UdpEndpoint);
        Phase.OperationsEndpoint = std::move(OperationsEndpoint);
        Phase.ConfiguredLogLevel = *ConfiguredLogLevel;
        Phase.ConfiguredRenderMode = *ConfiguredRenderMode;
        Phase.UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        return {};
    }

    /**
     * @brief 依次构造配置代次、账户目录和入口启动数据。
     * @param RequestValue 按值接收的配置路径和密钥解析器。
     * @return 成功返回准备好的阶段结果；任一步失败返回该步骤的启动错误。
     */
    [[nodiscard]] inline auto Build(Request RequestValue)
        -> std::expected<Result, StartupError>
    {
        const auto Generation = BuildGeneration(std::move(RequestValue));
        if (!Generation)
            return std::unexpected(Generation.error());
        Result Phase;
        Phase.Generation = *Generation;
        if (const auto Accounts = BuildAccounts(Phase); !Accounts)
            return std::unexpected(Accounts.error());
        if (const auto Entrypoints = BuildEntrypoints(Phase); !Entrypoints)
            return std::unexpected(Entrypoints.error());
        return Phase;
    }
} // namespace Prism::Application::Startup::GenerationPhase
