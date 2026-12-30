/**
 * @file Boundary.hpp
 * @brief Prism 启动阶段的独立资源装配责任。
 */
#pragma once
#include <Prism/Application/App.hpp>
#include <Prism/Application/Assembly/WorkerSession.hpp>
#include <Prism/Application/Shutdown/Shutdown.hpp>
#include <Prism/Application/Startup/Plan/Generation.hpp>
#include <Prism/Application/Startup/Prep/BoundServices.hpp>
#include <Prism/Application/Startup/Prep/Packet.hpp>
#include <Prism/Application/Startup/State.hpp>
#include <Prism/Application/Storage/Lifecycle.hpp>
#include <Prism/Network/Dialer/Worker.hpp>
#include <Prism/Runtime/WorkGroup.hpp>

#include <vector>

namespace Prism::Application::Startup::BoundaryPhase
{
    namespace Net = boost::asio;

    /**
     * @brief 监听失败时标记应用失败并请求一次停机。
     * @param Owner 运行时弱引用；已销毁时不操作。
     */
    inline auto OnListenerFailure(const std::weak_ptr<App::AppState>& Owner) noexcept
        -> void
    {
        const auto State = Owner.lock();
        if (!State)
        {
            return;
        }
        State->ExitCode.store(1, std::memory_order_release);
        State->Phase.store(RuntimePhase::Failed, std::memory_order_release);
        auto RunOnCoordinator = [State]() noexcept
        {
            Shutdown::MarkShutdownFailed(State);
            if (!State->StopRequested.exchange(true, std::memory_order_acq_rel))
            {
                Shutdown::ScheduleShutdown(State);
            }
        };
        if (State->ShutdownCoordinator.running_in_this_thread())
        {
            RunOnCoordinator();
            return;
        }
        try
        {
            Net::post(State->ShutdownCoordinator, std::move(RunOnCoordinator));
        }
        catch (...)
        {
            if (!State->StopRequested.exchange(true, std::memory_order_acq_rel))
            {
                Shutdown::ScheduleShutdown(State);
            }
        }
    }

    /**
     * @brief 冻结并发布初始运行代次快照。
     * @param Runtime 非空运行时，须已装配发布器和进程资源。
     * @param Phase 初始代次及其使用状态。
     * @return 已有快照或新快照提交成功时返回成功；装配或发布失败返回启动错误。
     * @note 发布后身份提交仍可能失败；启动事务负责失败路径。
     */
    [[nodiscard]] inline auto PublishInitialSnapshot(const std::shared_ptr<App::AppState>& Runtime,
        const GenerationPhase::Result& Phase)
        -> std::expected<void, StartupError>
    {
        if (Runtime->GenerationPublisher->Current())
        {
            return {};
        }
        if (!Runtime->Generation || !Runtime->Services)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime, "Generation",
                "initial runtime generation is incomplete"));
        }
        std::vector<std::shared_ptr<Prism::Network::Services::WorkerDial>> WorkerDials;
        WorkerDials.reserve(Runtime->Process->Workers().Size());
        for (std::size_t Index = 0; Index < Runtime->Process->Workers().Size(); ++Index)
        {
            const auto WorkerId = Prism::WorkerId{static_cast<std::uint64_t>(Index + 1U)};
            const auto* Worker = Runtime->Process->Workers().Find(WorkerId);
            if (!Worker)
            {
                return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime, "Workers",
                    "initial worker dial service is unavailable"));
            }
            const auto Dial = Worker->DialService();
            if (!Dial)
            {
                return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime, "Workers",
                    "initial worker dial service is unavailable"));
            }
            WorkerDials.push_back(Dial);
        }
        auto Services = std::make_shared<Prism::Runtime::SessionServices>(*Runtime->Services);
        Services->Generation = Runtime->Generation;
        Services->GenerationUseState = Phase.UseState;
        const auto WorkerSessions = MakeWorkerSessionServices(
            WorkerSessionServicesPreparation{Services, &Runtime->Process->Workers(), WorkerDials});
        if (!WorkerSessions)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime, "Workers",
                "initial worker session services are incomplete"));
        }
        if (!Phase.UseState)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime, "Generation",
                "initial generation use state is unavailable"));
        }
        auto PublishedAccounts = Runtime->Accounts;
        const auto DatagramSelection = DatagramServices::MakeIngressSelection(
            DatagramServices::IngressSelectionPreparation{Runtime->ProviderBindings, Runtime->Generation,
                Phase.UseState, {}});
        if (!DatagramSelection)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Generation,
                DatagramSelection.error().Path, "initial raw/QUIC ingress binding is invalid"));
        }
        PreparedRuntimeGenerationServices PreparedServices;
        auto& ServiceGraph = PreparedServices.Graph();
        ServiceGraph.Session = std::move(Services);
        ServiceGraph.Providers = Runtime->ProviderBindings;
        ServiceGraph.Resolver = Runtime->DnsResolver;
        ServiceGraph.WorkerDials = std::move(WorkerDials);
        ServiceGraph.WorkerSessions = std::move(*WorkerSessions);
        ServiceGraph.UseState = Phase.UseState;
        ServiceGraph.DatagramSelection = *DatagramSelection;
        auto FrozenServices = std::move(PreparedServices).Freeze();
        if (!FrozenServices)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime, "Generation",
                "initial runtime services are incomplete"));
        }
        auto Candidate = std::make_shared<const RunGenSnap>(Runtime->Generation, std::move(PublishedAccounts),
            std::move(*FrozenServices));
        if (!Candidate->Accounts.Store || !Candidate->Accounts.IdentityPreparation)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime, "Accounts",
                "initial account identity preparation is missing"));
        }
        const auto IdentityStaged = Candidate->Accounts.IdentityPreparation->StageCommit();
        if (!IdentityStaged)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime, "Accounts",
                "initial account identities could not be staged"));
        }
        auto Prepared =
            Runtime->GenerationPublisher->Prepare({}, Candidate, Candidate->Accounts.Store->AccountIds());
        if (!Prepared)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime, "Generation",
                "initial runtime snapshot publication failed"));
        }
        const auto RuntimePublished = Candidate->Accounts.RuntimeTransaction->Publish();
        if (!RuntimePublished)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime, "Accounts",
                "initial account runtime transaction did not publish"));
        }
        const auto Published = Runtime->GenerationPublisher->Publish(*Prepared);
        if (!Published)
        {
            Candidate->Accounts.RuntimeTransaction->Rollback();
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime, "Generation",
                "initial runtime snapshot publication failed"));
        }
        if (!Candidate->Accounts.IdentityPreparation->Commit())
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime, "Accounts",
                "initial account identities did not commit"));
        }
        Candidate->Accounts.RuntimeTransaction->Finalize();
        return {};
    }

    /**
     * @brief 发布初始快照、预热用量并启动 worker 和监听入口。
     * @param Runtime 非空运行时，须具有已装配的进程、配置和服务。
     * @param Phase 初始代次、使用状态和监听端点。
     * @return 各启动步骤成功时返回成功；快照、预热或监听失败返回启动错误。
     * @note 失败资源交由启动事务处理；取消和最终关闭由 Shutdown 驱动。
     */
    inline auto Start(const std::shared_ptr<App::AppState>& Runtime, const GenerationPhase::Result& Phase)
        -> std::expected<void, StartupError>
    {
        if (const auto Published = PublishInitialSnapshot(Runtime, Phase); !Published)
        {
            return std::unexpected(Published.error());
        }
        if (const auto Warmed = StorageLifecycle::WarmUsage(Runtime); !Warmed)
        {
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime, "Accounts",
                "account usage could not be warmed"));
        }
        const auto WeakState = std::weak_ptr<App::AppState>(Runtime);
        const auto& ConfiguredListeners = Runtime->Generation->Configuration().Listeners.Tcp;
        // 单 Worker 模式将 TCP 监听器直接绑定到 Worker 0 执行器，消除跨线程唤醒与单核线程上下文切换。
        Net::any_io_executor ListenerExecutor = Runtime->Io.get_executor();
        if (Runtime->Process->Workers().Size() == 1U)
        {
            if (auto* OnlyWorker = Runtime->Process->Workers().Find(Prism::WorkerId{1U}))
                ListenerExecutor = OnlyWorker->Executor();
        }
        const auto& RuntimeConfig = Runtime->Generation->Configuration().Runtime;
        Runtime->TcpResources =
            std::make_shared<Prism::Runtime::TcpRes>(ListenerExecutor, RuntimeConfig.MaxConnections);
        Runtime->Listeners.reserve(ConfiguredListeners.size());
        for (const auto& Configured : ConfiguredListeners)
        {
            Prism::Runtime::TcpListen::Options ListenerOptions;
            ListenerOptions.Executor = ListenerExecutor;
            ListenerOptions.Factory = BoundaryStartup::MakeSessionFactory(
                Configured.Id, Runtime->Listeners.size() + 1U);
            ListenerOptions.WorkerCount = RuntimeConfig.WorkerCount;
            ListenerOptions.MaxConnections = RuntimeConfig.MaxConnections;
            ListenerOptions.Resources = Runtime->TcpResources;
            ListenerOptions.Workers = &Runtime->Process->Workers();
            ListenerOptions.Publication = Runtime->GenerationPublisher;
            ListenerOptions.AcquireGenerationUse = BoundaryStartup::AcquireListenerGenerationUse;
            ListenerOptions.Ingress = Runtime->IngressGuard;
            ListenerOptions.OnFailure = [WeakState](const Prism::Fault::Code) noexcept
            { OnListenerFailure(WeakState); };
            Runtime->Listeners.push_back(
                std::make_unique<Prism::Runtime::TcpListen>(std::move(ListenerOptions)));
        }
        Runtime->StartWorkers(Runtime->Generation->Configuration().Runtime.WorkerCount);

        for (std::size_t Index = 0; Index < Runtime->Listeners.size(); ++Index)
        {
            if (const auto Started = BoundaryStartup::StartListener(Runtime, Phase.Endpoints[Index], Index);
                !Started)
            {
                return std::unexpected(Started.error());
            }
        }
        if (Phase.UdpEndpoint)
        {
            if (const auto Started = BoundaryStartup::StartDatagramListener(Runtime, *Phase.UdpEndpoint);
                !Started)
            {
                return std::unexpected(Started.error());
            }
            Runtime->QuicPacketGateway->MarkSocketReady();
            Runtime->QuicPacketGateway->MarkReceiveLoopReady();
            const auto Active = Runtime->ActiveGenerationSnapshot();
            std::shared_ptr<const Prism::Contract::DatagramSelect> Selection;
            if (Active)
            {
                Selection = Active->Services.DatagramSelection;
            }
            std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot> Quic;
            if (Selection)
            {
                Quic = Selection->Quic();
            }
            if (Quic && Quic->HasListener())
            {
                Runtime->QuicPacketGateway->MarkHandshakeReady();
                Runtime->QuicPacketGateway->MarkProtocolReady();
            }
        }
        return {};
    }
} // namespace Prism::Application::Startup::BoundaryPhase
