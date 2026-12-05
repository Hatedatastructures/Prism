/**
 * @file Prepare.hpp
 * @brief Reload 候选账户与完整 generation 服务图的 prepare owner。
 */
#pragma once

#include <Prism/Account/Store.hpp>
#include <Prism/Application/Assembly/Account.hpp>
#include <Prism/Application/Assembly/Dns.hpp>
#include <Prism/Application/Assembly/Network.hpp>
#include <Prism/Application/Assembly/Provider.hpp>
#include <Prism/Application/Assembly/Worker/Session.hpp>
#include <Prism/Application/Configuration/CfgParser.hpp>
#include <Prism/Application/RunGenSnap.hpp>
#include <Prism/Application/Startup/Detail/Acceptors.hpp>
#include <Prism/Application/Startup/Detail/BoundSvc.hpp>
#include <Prism/Application/Startup/Detail/StartCfg.hpp>
#include <Prism/Application/Startup/Detail/Datagram.hpp>
#include <Prism/Application/Startup/Detail/DiagRun.hpp>
#include <Prism/Application/Startup/Detail/Protocol.hpp>
#include <Prism/Application/Startup/Detail/AppState.hpp>
#include <Prism/Boundary/Datagram/Listener.hpp>
#include <Prism/Net/Datagram/AssocFact.hpp>
#include <Prism/Net/Datagram/UdpEgress.hpp>
#include <Prism/Net/Dialer/Dialer.hpp>
#include <Prism/Net/Services/DialEgress.hpp>
#include <Prism/Net/Services/RelaySvc.hpp>
#include <Prism/Net/Services/WorkerDial.hpp>
#include <Prism/Operations/Models.hpp>
#include <Prism/Protocols/Http3/Server.hpp>
#include <Prism/Runtime/WorkGroup.hpp>
#include <Prism/Transport/Reliable.hpp>

#include <boost/asio/awaitable.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Application::ReloadGenerationPreparation
{

    /** @brief Boost.Asio 命名空间别名。 */
    namespace Net = boost::asio;
    /** @brief Application 装配命名空间别名。 */
    namespace Assembly = Prism::Application::Assembly;
    /** @brief Application 配置命名空间别名。 */
    namespace Configuration = Prism::Application::Configuration;
    /** @brief Composition provider 命名空间别名。 */
    namespace Provider = Prism::Composition::Provider;
    /** @brief 应用运行状态的共享 owner 类型。 */
    using RuntimeState = Prism::Application::App::AppState;
    /** @brief 运行 generation 快照值类型。 */
    using RuntimeSnapshot = Prism::Application::RunGenSnap;
    /** @brief 运行 generation 快照的共享类型。 */
    using SharedRuntimeSnapshot = Prism::Application::SharedRuntimeGenerationSnapshot;
    /** @brief 应用公共故障值类型。 */
    using Failure = Prism::Fault::Failure;

    /**
     * @brief 将候选启动错误映射为 reload failure。
     * @param Error 借用的待映射启动错误。
     * @return 有原始 cause 时返回该 cause；否则返回 ConfigErr。
     */
    [[nodiscard]] inline auto FailureForStartup(const StartupError& Error) noexcept
        -> Failure
    {
        if (Error.Cause.Failed())
        {
            return Error.Cause;
        }
        return Failure{Prism::Fault::Code::ConfigErr};
    }

    /**
     * @brief 将诊断准备错误映射为 reload failure。
     * @param Error 借用的待映射诊断错误。
     * @return 按诊断错误码返回配置、文件、阻塞或资源失败。
     */
    [[nodiscard]] inline auto FailureForDiagnose(const DiagnoseRuntimeError& Error) noexcept
        -> Failure
    {
        /** @brief 诊断失败码的短别名。 */
        using ErrorCode = DiagnoseRuntimeErrorCode;
        switch (Error.Code)
        {
        case ErrorCode::InvalidOptions:
            return Failure{Prism::Fault::Code::ConfigErr};
        case ErrorCode::Directory:
        case ErrorCode::FileOpen:
        case ErrorCode::LegacyArchive:
            return Failure{Prism::Fault::Code::FileOpenfail};
        case ErrorCode::ConfigurationConflict:
        case ErrorCode::OwnerConflict:
            return Failure{Prism::Fault::Code::Blocked};
        case ErrorCode::WorkerStart:
        case ErrorCode::ResourceUnavailable:
            return Failure{Prism::Fault::Code::ResourceUnavailable};
        }
        return Failure{Prism::Fault::Code::Blocked};
    }

    /**
     * @brief 从候选配置生成诊断运行时配置。
     * @param ConfigurationValue 借用的候选配置值。
     * @param GenerationId 写入诊断上下文的 generation ID。
     * @return 有效时返回完整诊断配置；日志级别或模式无效时返回 ConfigErr。
     */
    [[nodiscard]] inline auto
    MakeDiagnoseConfiguration(const Configuration::PrismCfg& ConfigurationValue,
                              const std::uint64_t GenerationId)
        -> std::expected<DiagnoseRuntimeConfiguration, Failure>
    {
        const auto Level = ConfigurationStartup::ParseDiagnoseLogLevel(ConfigurationValue.Logging.Level);
        const auto Mode =
            ConfigurationStartup::ParseDiagnoseRenderMode(ConfigurationValue.Logging.RenderMode);
        if (!Level || !Mode)
        {
            return std::unexpected(Failure{Prism::Fault::Code::ConfigErr});
        }
        DiagnoseRuntimeConfiguration Result;
        Result.Logging.Level = *Level;
        Result.Logging.Directory = ConfigurationValue.Logging.Directory;
        Result.Logging.FileName = ConfigurationValue.Logging.FileName;
        Result.Logging.Console = ConfigurationValue.Logging.Console;
        Result.Logging.RotateBytes = ConfigurationValue.Logging.RotateBytes;
        Result.Logging.RotateFiles = ConfigurationValue.Logging.RotateFiles;
        Result.Mode = *Mode;
        Result.TraceSelection = Prism::Text::TraceFlags{
            ConfigurationValue.Trace.IncludeCorrelation, ConfigurationValue.Trace.IncludeWorker,
            ConfigurationValue.Trace.IncludeSession, ConfigurationValue.Trace.IncludeStream};
        Result.FlushIntervalMs = ConfigurationValue.Logging.FlushIntervalMs;
        Result.GenerationId = GenerationId;
        return Result;
    }

    /**
     * @brief 为候选 generation 准备独立账户目录。
     * @param Generation 借用的候选配置 generation。
     * @param CurrentAccounts 借用的当前账户目录与身份注册表。
     * @return 成功返回已提交快照的候选账户目录；准备失败返回对应 failure。
     */
    [[nodiscard]] inline auto
    MakeCandidateAccounts(const Configuration::SharedConfigurationGeneration& Generation,
                          const AcctCat& CurrentAccounts)
        -> std::expected<AcctCat, Failure>
    {
        if (!Generation || !CurrentAccounts.Store || !CurrentAccounts.Identities ||
            !CurrentAccounts.Identities->RuntimeRegistry())
        {
            return std::unexpected(Failure{Prism::Fault::Code::Blocked});
        }
        auto IdentityPreparation = CurrentAccounts.Identities->BeginPreparation();
        if (!IdentityPreparation)
        {
            return std::unexpected(IdentityPreparation.error());
        }
        auto Store = std::make_shared<Prism::Account::AccountStore>(
            Prism::Account::StoreOptions{.WorkerCount = Generation->Configuration().Runtime.WorkerCount,
                                         .RuntimeRegistry = CurrentAccounts.Identities->RuntimeRegistry(),
                                         .RevokeRuntimesOnSeal = false});
        auto Prepared = Assembly::PrepareAccountCatalog({Generation, Store, *IdentityPreparation});
        if (!Prepared)
        {
            return std::unexpected(FailureForStartup(Prepared.error()));
        }
        auto& MutableUpdate = Prepared->Update;
        const auto RuntimePrepared = Store->PrepareRuntimeTransaction(MutableUpdate);
        if (!RuntimePrepared)
        {
            return std::unexpected(RuntimePrepared.error());
        }
        const auto SnapshotCommitted = Store->CommitSnapshot(MutableUpdate);
        if (!SnapshotCommitted)
        {
            return std::unexpected(SnapshotCommitted.error());
        }
        Prepared->Catalog.RuntimeTransaction = MutableUpdate.DetachRuntimeTransaction();
        return AcctCat{std::move(Prepared->Catalog)};
    }

    /**
     * @brief 创建保留解析器和拨号超时配置的流拨号函数。
     * @param Executor 拨号器使用的执行器副本。
     * @param Resolver 由返回函数经拨号器共享保活的解析器。
     * @param Timeout 每次拨号使用的超时时间。
     * @return 连接目标并返回流或拨号失败的异步函数。
     */
    [[nodiscard]] inline auto MakeDialFunction(const Net::any_io_executor Executor,
                                               const std::shared_ptr<Prism::Network::Dns::Resolver>& Resolver,
                                               const std::chrono::milliseconds Timeout)
        -> Prism::Network::DialStreamFn
    {
        auto Dialer = std::make_shared<Prism::Network::Dialer::Dialer>(
            Executor, Prism::Network::Dialer::DialOptions{Timeout, true, Resolver});
        return [Dialer](const Prism::Network::Target& Target)
                   -> Net::awaitable<std::expected<Prism::Network::DialStream, Failure>>
        {
            auto Socket = co_await Dialer->Connect(Target);
            if (!Socket)
                co_return std::unexpected(Socket.error());
            co_return Prism::Network::DialStream{std::move(*Socket)};
        };
    }

    /** @brief 持有候选代次已准备的解析器、会话和拨号服务。 */
    struct PreparedCandidateNetworkServices final
    {
        /** @brief 候选 generation 共用的 DNS 解析器。 */
        std::shared_ptr<Prism::Network::Dns::Resolver> Resolver;
        /** @brief 替换候选 generation 上下文的共享会话服务。 */
        Prism::Runtime::SharedSessionServices Session;
        /** @brief 每个应用 worker 对应的拨号服务。 */
        std::vector<std::shared_ptr<Prism::Network::Services::WorkerDial>> WorkerDials;
        /** @brief 候选会话使用的握手超时毫秒数。 */
        std::chrono::milliseconds HandshakeTimeout{};
        /** @brief 候选 relay 的空闲超时毫秒数。 */
        std::chrono::milliseconds RelayIdleTimeout{};
    };

    /**
     * @brief 准备候选 generation 的解析、会话和 worker 拨号服务。
     * @param State 借用的运行状态及 worker 集合。
     * @param Current 借用的当前 generation 快照。
     * @param Generation 借用的候选配置 generation。
     * @return 成功返回已绑定候选配置的服务集合，否则返回映射后的 failure。
     * @details 配置须至少包含一个 TCP listener。
     */
    [[nodiscard]] inline auto
    PrepareCandidateNetworkServices(const std::shared_ptr<RuntimeState>& State,
                                    const SharedRuntimeSnapshot& Current,
                                    const Configuration::SharedConfigurationGeneration& Generation)
        -> std::expected<PreparedCandidateNetworkServices, Failure>
    {
        if (!State || !State->Process || !Current || !Generation || !Current->Services.Session)
        {
            return std::unexpected(Failure{Prism::Fault::Code::Blocked});
        }
        const auto& ConfigurationValue = Generation->Configuration();
        PreparedCandidateNetworkServices Prepared;
        Prepared.Resolver = std::make_shared<Prism::Network::Dns::Resolver>(
            State->Io.get_executor(), Assembly::MakeDnsConfig(ConfigurationValue.Dns));
        Prepared.HandshakeTimeout =
            std::chrono::milliseconds(ConfigurationValue.Listeners.Tcp.front().Timeout);
        Prepared.RelayIdleTimeout = std::chrono::milliseconds(ConfigurationValue.Runtime.SessionTimeout);
        const auto NativeTls =
            BoundaryStartup::MakeNativeTlsContext(ConfigurationValue, State->ConfigurationPath);
        if (!NativeTls)
        {
            return std::unexpected(FailureForStartup(NativeTls.error()));
        }

        Prepared.WorkerDials.reserve(State->Process->Workers().Size());
        for (std::size_t Index = 0; Index < State->Process->Workers().Size(); ++Index)
        {
            const auto WorkerId = Prism::WorkerId{static_cast<std::uint64_t>(Index + 1U)};
            auto* Worker = State->Process->Workers().Find(WorkerId);
            if (!Worker)
            {
                return std::unexpected(Failure{Prism::Fault::Code::Blocked});
            }
            auto Dial = std::make_shared<Prism::Network::Services::WorkerDial>(
                Prism::Network::Services::WorkerDialOptions{Worker->Executor(),
                                                            Assembly::MakeDnsConfig(ConfigurationValue.Dns),
                                                            Prepared.HandshakeTimeout, true});
            Prepared.WorkerDials.push_back(std::move(Dial));
        }

        const auto DiagnoseConfiguration =
            MakeDiagnoseConfiguration(Generation->Configuration(), Generation->Id().Value());
        if (!DiagnoseConfiguration)
        {
            return std::unexpected(DiagnoseConfiguration.error());
        }
        if (!State->Diagnose || !Current->Services.Session)
        {
            return std::unexpected(Failure{Prism::Fault::Code::Blocked});
        }
        const auto DiagnoseEpoch = State->Diagnose->PrepareEpoch(*DiagnoseConfiguration);
        if (!DiagnoseEpoch)
        {
            return std::unexpected(FailureForDiagnose(DiagnoseEpoch.error()));
        }
        auto Session = std::make_shared<Prism::Runtime::SessionServices>(*Current->Services.Session);
        Session->Generation = Generation;
        Session->ProcessContext = Current->Services.Session->ProcessContext.WithRenderEpoch(*DiagnoseEpoch)
                                      .With(Prism::Diagnose::Fields::Generation, Generation->Id());
        Session->NativeTls = *NativeTls;
        Session->HandshakeTimeout = Prepared.HandshakeTimeout;
        Session->RelayIdleTimeout = Prepared.RelayIdleTimeout;
        Session->Dial =
            MakeDialFunction(State->Io.get_executor(), Prepared.Resolver, Prepared.HandshakeTimeout);
        Prepared.Session = std::move(Session);
        return Prepared;
    }

    /** @brief 保存候选代次装配协议提供者所需的运行时和资源。 */
    struct CandidateProviderAssemblyRequest final
    {
        /** @brief 应用运行状态的共享 owner。 */
        std::shared_ptr<RuntimeState> State;
        /** @brief 当前 generation 的只读快照。 */
        SharedRuntimeSnapshot Current;
        /** @brief 待装配的候选配置 generation。 */
        Configuration::SharedConfigurationGeneration Generation;
        /** @brief 已准备的候选账户目录。 */
        AcctCat Accounts;
        /** @brief 已准备的候选网络服务。 */
        PreparedCandidateNetworkServices Network;
    };

    /** @brief 持有候选代次已准备的协议绑定和接入选择。 */
    struct PreparedCandidateProviderServices final
    {
        /** @brief 候选 generation 使用的 provider 绑定目录。 */
        std::shared_ptr<Provider::BoundCat> Bindings;
        /** @brief 记录候选 generation 使用状态的共享对象。 */
        std::shared_ptr<Prism::Foundation::GenerationUseState> UseState;
        /** @brief 候选 generation 的只读 datagram 接入选择。 */
        std::shared_ptr<const Prism::Contract::DgramSel> DatagramSelection;
        /** @brief 每个应用 worker 对应的候选会话服务。 */
        std::vector<Prism::Runtime::SessionServices> WorkerSessions;
        /** @brief 协议装配继续保留的网络服务。 */
        PreparedCandidateNetworkServices Network;
    };

    /**
     * @brief 构建候选 provider 绑定、协议 profile 和 worker 会话。
     * @param Request 按值接收的装配输入；其共享会话会被更新，成功资源移交结果。
     * @return 成功返回完整 provider 服务；配置或装配失败返回对应 failure。
     */
    [[nodiscard]] inline auto PrepareCandidateProviderServices(CandidateProviderAssemblyRequest Request)
        -> std::expected<PreparedCandidateProviderServices, Failure>
    {
        const auto& ConfigurationValue = Request.Generation->Configuration();
        PreparedCandidateProviderServices Prepared;
        Prepared.UseState = std::make_shared<Prism::Foundation::GenerationUseState>();
        Request.Network.Session->GenerationUseState = Prepared.UseState;
        Prism::Contract::DatagramServices UdpOptions;
        UdpOptions.Resolve = [Resolver = Request.Network.Resolver](Prism::Network::Target Target)
            -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Failure>>
        { return Assembly::ResolveUdpTarget(Resolver, std::move(Target)); };
        UdpOptions.IdleTimeout = Request.Network.RelayIdleTimeout;
        UdpOptions.Traffic = Request.Network.Session->Traffic;

        Provider::ConfigurationInput Inputs{Request.Generation,
                                            Prepared.UseState,
                                            ConfigurationValue.Protocols,
                                            ConfigurationValue.ProtocolBindings,
                                            {}};
        for (const auto& Protocol : Inputs.Protocols)
        {
            const auto* Authentication = Request.Accounts.Find(Protocol.Id);
            if (!Authentication)
            {
                return std::unexpected(Failure{Prism::Fault::Code::ConfigErr});
            }
            Inputs.Authentication.emplace(Protocol.Id, *Authentication);
        }

        Provider::BindingServices BindingServices{
            Request.State->Io.get_executor(),
            UdpOptions,
            std::make_shared<Prism::Network::UdpEgress>(Request.Network.Resolver),
            {},
            {}};
        BindingServices.NativeTls = Request.Network.Session->NativeTls;
        if (Request.State->Process)
        {
            auto Executors =
                Startup::ProtocolServices::MakeQuicExecutorPool(Request.State->Process->Workers());
            if (!Executors)
                return std::unexpected(FailureForStartup(Executors.error()));
            BindingServices.Quic.AssociationExecutors = std::move(*Executors);
        }
        const auto ProtocolExecutor = Request.State->Io.get_executor();
        if (Request.State->DatagramListener)
        {
            BindingServices.Sender = std::make_shared<Prism::Boundary::DatagramSender>(
                Request.State->DatagramListener->SharedSocket());
            const auto Socket = Request.State->DatagramListener->SharedSocket();
            BindingServices.Quic.Listener = {Socket->get_executor(), ProtocolExecutor, Socket,
                                             Request.Network.Session->NativeTls,
                                             Request.State->DatagramListener->SharedSender()};
        }
        auto StreamEgress = std::make_shared<Prism::Network::DialEgress>(
            Prism::Network::StreamEgressOptions{Request.State->Io.get_executor(), Request.Network.Resolver,
                                                Request.Network.HandshakeTimeout});
        Prism::Contract::StreamServices StreamServices{StreamEgress, Request.Network.Session->Traffic,
                                                       Request.Network.RelayIdleTimeout, 65535U,
                                                       Request.State->Process->Resources().Bytes};
        BindingServices.Quic.Streams = StreamEgress;
        BindingServices.Quic.Associations =
            std::make_shared<Prism::Network::AssocFact>(Request.Network.Resolver);
        BindingServices.Quic.Traffic = Request.Network.Session->Traffic;
        BindingServices.Quic.Trace = Request.Network.Session->ProcessContext;
        BindingServices.Http3 = std::make_shared<Prism::Http3::ServerFactory>();
        BindingServices.Quic.Relay = std::make_shared<Prism::Network::RelaySvc>(
            Prism::Network::StreamRelayOptions{.Traffic = StreamServices.Traffic,
                                               .BufferSize = StreamServices.BufferSize,
                                               .IdleTimeout = StreamServices.IdleTimeout,
                                               .Bytes = StreamServices.Bytes});
        BindingServices.Streams = StreamServices;

        auto Providers = Assembly::BuildProviderCatalog(std::move(Inputs), std::move(BindingServices));
        if (!Providers)
        {
            return std::unexpected(FailureForStartup(Providers.error()));
        }
        Prepared.Bindings = std::make_shared<Provider::BoundCat>(std::move(*Providers));
        const auto DatagramSelection = Startup::DatagramServices::MakeIngressSelection(
            Startup::DatagramServices::IngressSelectionPreparation{
                Prepared.Bindings, Request.Generation, Prepared.UseState,
                Request.Current->Services.DatagramSelection});
        if (!DatagramSelection)
        {
            return std::unexpected(Failure{Prism::Fault::Code::ConfigErr});
        }
        Prepared.DatagramSelection = *DatagramSelection;
        const ProtocolProfile::ProtocolFactoryContext Context{ConfigurationValue,
                                                              *Request.Generation,
                                                              Request.Accounts,
                                                              Request.Network.Session->NativeTls,
                                                              Request.Network.Session->Dial,
                                                              Prepared.Bindings.get(),
                                                              UdpOptions,
                                                              StreamServices};
        const auto Profiles = ProtocolProfile::MakeTcpProfiles(Context);
        if (!Profiles)
        {
            return std::unexpected(FailureForStartup(Profiles.error()));
        }
        Request.Network.Session->ListenerProfiles = *Profiles;
        const auto Primary = (*Profiles)->Entries.find(ConfigurationValue.Listeners.Tcp.front().Id);
        if (Primary == (*Profiles)->Entries.end())
        {
            return std::unexpected(Failure{Prism::Fault::Code::ConfigErr});
        }
        Request.Network.Session->Profile = Primary->second.Profile;
        Request.Network.Session->ResolveCandidate = Primary->second.ResolveCandidate;
        const auto WorkerSessions = MakeWorkerSessionServices(WorkerSessionServicesPreparation{
            Request.Network.Session, &Request.State->Process->Workers(), Request.Network.WorkerDials});
        if (!WorkerSessions)
        {
            return std::unexpected(WorkerSessions.error());
        }
        Prepared.WorkerSessions = std::move(*WorkerSessions);
        Prepared.Network = std::move(Request.Network);
        return Prepared;
    }

    /**
     * @brief 同步装配并冻结候选 generation 运行快照。
     * @param State 同步准备期间借用的应用运行状态。
     * @param Current 同步准备期间借用的当前 generation 快照。
     * @param Generation 按值接收并在成功时移入新快照的候选配置。
     * @return 成功返回冻结的候选快照；账户、网络、provider 或冻结失败时返回 failure。
     * @details 全部服务装配完成后才冻结快照。
     */
    [[nodiscard]] inline auto MakeCandidateSnapshot(const std::shared_ptr<RuntimeState>& State,
                                                    const SharedRuntimeSnapshot& Current,
                                                    Configuration::SharedConfigurationGeneration Generation)
        -> std::expected<SharedRuntimeSnapshot, Failure>
    {
        if (!State || !Current || !Generation)
        {
            return std::unexpected(Failure{Prism::Fault::Code::Blocked});
        }
        auto Accounts = MakeCandidateAccounts(Generation, Current->Accounts);
        if (!Accounts)
        {
            return std::unexpected(Accounts.error());
        }
        auto Network = PrepareCandidateNetworkServices(State, Current, Generation);
        if (!Network)
        {
            return std::unexpected(Network.error());
        }
        auto Providers = PrepareCandidateProviderServices(
            CandidateProviderAssemblyRequest{State, Current, Generation, *Accounts, std::move(*Network)});
        if (!Providers)
        {
            return std::unexpected(Providers.error());
        }

        PreparedRuntimeGenerationServices PreparedServices;
        auto& ServiceGraph = PreparedServices.Graph();
        ServiceGraph.Session = std::move(Providers->Network.Session);
        ServiceGraph.Providers = std::move(Providers->Bindings);
        ServiceGraph.Resolver = std::move(Providers->Network.Resolver);
        ServiceGraph.WorkerDials = std::move(Providers->Network.WorkerDials);
        ServiceGraph.WorkerSessions = std::move(Providers->WorkerSessions);
        ServiceGraph.UseState = std::move(Providers->UseState);
        ServiceGraph.DatagramSelection = std::move(Providers->DatagramSelection);
        ServiceGraph.OwnResolver = true;
        ServiceGraph.OwnWorkerDials = true;
        auto FrozenServices = std::move(PreparedServices).Freeze();
        if (!FrozenServices)
        {
            return std::unexpected(FrozenServices.error());
        }
        return SharedRuntimeSnapshot{std::make_shared<const RuntimeSnapshot>(
            std::move(Generation), std::move(*Accounts), std::move(*FrozenServices))};
    }

} // namespace Prism::Application::ReloadGenerationPreparation
