/**
 * @file Boundary.hpp
 * @brief Prism 启动阶段的独立资源装配责任。
 */
#pragma once
#include <Prism/Application/Application.hpp>
#include <Prism/Application/Startup/Detail/BoundaryServices.hpp>
#include <Prism/Application/Startup/Detail/RuntimeState.hpp>
#include <Prism/Application/Shutdown/Detail/Shutdown.hpp>
#include <Prism/Runtime/WorkerGroup.hpp>
#include <Prism/Application/Startup/Detail/Generation.hpp>
#include <Prism/Application/Startup/Detail/Datagram.hpp>
#include <Prism/Application/Storage/Detail/Lifecycle.hpp>
#include <Prism/Application/Assembly/Worker/Session.hpp>
#include <Prism/Net/Services/WorkerDialService.hpp>
#include <vector>
namespace Prism::Application::Startup::BoundaryPhase
{
    namespace Net = boost::asio;
    inline auto OnListenerFailure(const std::weak_ptr<Application::RuntimeState>& Owner) noexcept -> void
    {
        if (const auto State = Owner.lock())
        {
            Shutdown::MarkShutdownFailed(State);
            if (!State->StopRequested.exchange(true, std::memory_order_acq_rel))
                Shutdown::ScheduleShutdown(State);
        }
    }
    /** @brief 把启动已编译的配置、账户、协议和worker dial services冻结为唯一活动snapshot。 */
    [[nodiscard]] inline auto PublishInitialSnapshot(
        const std::shared_ptr<Application::RuntimeState>& Runtime,
        const GenerationPhase::Result& Phase)
        -> std::expected<void, StartupError>
    {
        if (Runtime->GenerationPublisher->Current())
        {
            return {};
        }
        if (!Runtime->Generation || !Runtime->Services)
        {
            return std::unexpected(Startup::MakeStartupError(
                StartupErrorCode::Runtime, "Generation", "initial runtime generation is incomplete"));
        }
        std::vector<std::shared_ptr<Prism::Network::Services::WorkerDialService>> WorkerDials;
        WorkerDials.reserve(Runtime->Process->Workers().Size());
        for (std::size_t Index = 0; Index < Runtime->Process->Workers().Size(); ++Index)
        {
            const auto WorkerId = Prism::WorkerId{static_cast<std::uint64_t>(Index + 1U)};
            const auto* Worker = Runtime->Process->Workers().Find(WorkerId);
            if (!Worker)
            {
                return std::unexpected(Startup::MakeStartupError(
                    StartupErrorCode::Runtime, "Workers", "initial worker dial service is unavailable"));
            }
            const auto Dial = Worker->DialService();
            if (!Dial)
            {
                return std::unexpected(Startup::MakeStartupError(
                    StartupErrorCode::Runtime, "Workers", "initial worker dial service is unavailable"));
            }
            WorkerDials.push_back(Dial);
        }
        auto Services = std::make_shared<Prism::Runtime::SessionServices>(*Runtime->Services);
        Services->Generation = Runtime->Generation;
        Services->GenerationUseState = Phase.UseState;
        const auto WorkerSessions = MakeWorkerSessionServices(
            WorkerSessionServicesPreparation{
                Services, &Runtime->Process->Workers(), WorkerDials});
        if (!WorkerSessions)
        {
            return std::unexpected(Startup::MakeStartupError(
                StartupErrorCode::Runtime, "Workers", "initial worker session services are incomplete"));
        }
        if (!Phase.UseState)
        {
            return std::unexpected(Startup::MakeStartupError(
                StartupErrorCode::Runtime, "Generation", "initial generation use state is unavailable"));
        }
        auto PublishedAccounts = Runtime->Accounts;
        const auto DatagramSelection = DatagramServices::MakeIngressSelection(
            DatagramServices::IngressSelectionPreparation{
                Runtime->ProviderBindings, Runtime->Generation, Phase.UseState, {}});
        if (!DatagramSelection)
        {
            return std::unexpected(Startup::MakeStartupError(
                StartupErrorCode::Generation, DatagramSelection.error().Path,
                "initial raw/QUIC ingress binding is invalid"));
        }
        PreparedRuntimeGenerationServices PreparedServices;
        auto &ServiceGraph = PreparedServices.Graph();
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
            return std::unexpected(Startup::MakeStartupError(
                StartupErrorCode::Runtime, "Generation", "initial runtime services are incomplete"));
        }
        auto Candidate = std::make_shared<const RuntimeGenerationSnapshot>(
            Runtime->Generation, std::move(PublishedAccounts), std::move(*FrozenServices));
        if (!Candidate->Accounts.Store || !Candidate->Accounts.IdentityPreparation)
        {
            return std::unexpected(Startup::MakeStartupError(
                StartupErrorCode::Runtime, "Accounts", "initial account identity preparation is missing"));
        }
        const auto IdentityStaged = Candidate->Accounts.IdentityPreparation->StageCommit();
        if (!IdentityStaged)
        {
            return std::unexpected(Startup::MakeStartupError(
                StartupErrorCode::Runtime, "Accounts", "initial account identities could not be staged"));
        }
        auto Prepared = Runtime->GenerationPublisher->Prepare(
            {}, Candidate, Candidate->Accounts.Store->AccountIds());
        if (!Prepared)
        {
            return std::unexpected(Startup::MakeStartupError(
                StartupErrorCode::Runtime, "Generation", "initial runtime snapshot publication failed"));
        }
        const auto RuntimePublished = Candidate->Accounts.RuntimeTransaction->Publish();
        if (!RuntimePublished)
        {
            return std::unexpected(Startup::MakeStartupError(
                StartupErrorCode::Runtime, "Accounts",
                "initial account runtime transaction did not publish"));
        }
        const auto Published = Runtime->GenerationPublisher->Publish(*Prepared);
        if (!Published)
        {
            Candidate->Accounts.RuntimeTransaction->Rollback();
            return std::unexpected(Startup::MakeStartupError(
                StartupErrorCode::Runtime, "Generation", "initial runtime snapshot publication failed"));
        }
        if (!Candidate->Accounts.IdentityPreparation->Commit())
        {
            return std::unexpected(Startup::MakeStartupError(
                StartupErrorCode::Runtime, "Accounts", "initial account identities did not commit"));
        }
        Candidate->Accounts.RuntimeTransaction->Finalize();
        return {};
    }
    /** @brief 在 runtime/worker executor 启动监听；typed 失败交给事务，取消和最终关闭由 Shutdown 驱动。 */
    inline auto Start(const std::shared_ptr<Application::RuntimeState>& Runtime,
        const GenerationPhase::Result& Phase) -> std::expected<void, StartupError>
    {
        if (const auto Published = PublishInitialSnapshot(Runtime, Phase); !Published)
        {
            return std::unexpected(Published.error());
        }
        if (const auto Warmed = StorageLifecycle::WarmUsage(Runtime); !Warmed)
        {
            return std::unexpected(Startup::MakeStartupError(
                StartupErrorCode::Runtime, "Accounts", "account usage could not be warmed"));
        }
        const auto WeakState = std::weak_ptr<Application::RuntimeState>(Runtime);
        const auto& ConfiguredListeners = Runtime->Generation->Configuration().Listeners.Tcp;
        Runtime->TcpResources = std::make_shared<Prism::Runtime::TcpListenerResources>(
            Runtime->Io.get_executor(), Runtime->Generation->Configuration().Runtime.MaxConnections);
        Runtime->Listeners.reserve(ConfiguredListeners.size());
        for (const auto& Configured : ConfiguredListeners)
        {
            Prism::Runtime::TcpListener::Options ListenerOptions;
            ListenerOptions.Executor = Runtime->Io.get_executor();
            ListenerOptions.Factory = BoundaryStartup::MakeSessionFactory(Configured.Id);
            ListenerOptions.WorkerCount = Runtime->Generation->Configuration().Runtime.WorkerCount;
            ListenerOptions.MaxConnections =
                Runtime->Generation->Configuration().Runtime.MaxConnections;
            ListenerOptions.Resources = Runtime->TcpResources;
            ListenerOptions.Workers = &Runtime->Process->Workers();
            ListenerOptions.Publication = Runtime->GenerationPublisher;
            ListenerOptions.OnFailure = [WeakState](const Prism::Fault::Code) noexcept
            { OnListenerFailure(WeakState); };
            Runtime->Listeners.push_back(
                std::make_unique<Prism::Runtime::TcpListener>(std::move(ListenerOptions)));
        }
        Runtime->StartWorkers(Runtime->Generation->Configuration().Runtime.WorkerCount);

        for (std::size_t Index = 0; Index < Runtime->Listeners.size(); ++Index)
        {
            if (const auto Started = BoundaryStartup::StartListener(
                    Runtime, Phase.Endpoints[Index], Index); !Started)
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
            const auto Selection = Active ? Active->Services.DatagramSelection
                : std::shared_ptr<const Prism::Contract::DatagramIngressSelection>{};
            const auto Quic = Selection ? Selection->Quic()
                : std::shared_ptr<const Prism::Contract::QuicIngressBindingSnapshot>{};
            if (Quic && Quic->HasListener())
            {
                Runtime->QuicPacketGateway->MarkHandshakeReady();
                Runtime->QuicPacketGateway->MarkProtocolReady();
            }
        }
        return {};
    }
} // namespace Prism::Application::Startup::BoundaryPhase
