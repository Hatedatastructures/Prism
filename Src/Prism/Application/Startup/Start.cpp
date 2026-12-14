/** @file Start.cpp @brief Prism 应用启动事务与就绪发布实现。 */

#include <Prism/Application/Account/PublishPolicy.hpp>
#include <Prism/Application/App.hpp>
#include <Prism/Application/Shutdown/CloseFault.hpp>
#include <Prism/Application/Startup/Plan/Boundary.hpp>
#include <Prism/Application/Startup/Plan/Generation.hpp>
#include <Prism/Application/Startup/Plan/Process.hpp>
#include <Prism/Application/Startup/Prep/BoundServices.hpp>
#include <Prism/Application/Startup/Prep/Packet.hpp>
#include <Prism/Application/Startup/Prep/Protocol.hpp>
#include <Prism/Application/Startup/Prep/Quic.hpp>
#include <Prism/Application/Startup/Runtime.hpp>
#include <Prism/Application/Startup/StartTransaction.hpp>
#include <Prism/Application/Startup/State.hpp>
#include <Prism/Application/Startup/Tasks/Errors.hpp>
#include <Prism/Application/Startup/Tasks/Operations.hpp>
#include <Prism/Application/Storage/Lifecycle.hpp>
#include <Prism/Telemetry/Diagnostic/Logger.hpp>

#include <chrono>
#include <exception>
#include <iostream>
#include <memory>
#include <string>
#include <utility>

namespace Prism::Application
{

    namespace
    {

        namespace Assembly = Prism::Application::Assembly;

        /**
         * @brief 选择就绪信息输出流。
         * @param Output 可选的调用方输出流。
         * @return 调用方输出流；为空时返回标准输出。
         */
        [[nodiscard]] auto ReadinessOutput(std::ostream* Output) noexcept
            -> std::ostream&
        {
            if (Output)
            {
                return *Output;
            }
            return std::cout;
        }

        /**
         * @brief 将已就绪的监听端口与 QUIC 状态格式化为大驼峰摘要。
         * @param Ready 当前代次的就绪快照。
         * @return 类似 "Tcp:18080 Udp:18080 Quic:Ready" 的摘要文本。
         */
        [[nodiscard]] auto FormatReadyEndpoints(const Readiness& Ready)
            -> std::string
        {
            std::string Summary;
            Summary.append("Tcp:");
            if (Ready.TcpPorts.empty())
            {
                Summary.append("None");
            }
            else
            {
                for (std::size_t Index = 0U; Index < Ready.TcpPorts.size(); ++Index)
                {
                    if (Index != 0U)
                    {
                        Summary.push_back(',');
                    }
                    Summary.append(std::to_string(Ready.TcpPorts[Index]));
                }
            }
            if (Ready.UdpPort != 0U)
            {
                Summary.append(" Udp:");
                Summary.append(std::to_string(Ready.UdpPort));
                if (!Ready.UdpReady)
                {
                    Summary.append("(NotReady)");
                }
            }
            if (Ready.QuicReady)
            {
                Summary.append(" Quic:Ready");
            }
            else if (Ready.QuicSocketReady || Ready.QuicHandshakeReady || Ready.QuicProtocolReady)
            {
                Summary.append(" Quic:Partial");
            }
            return Summary;
        }

        /** @brief 在控制线程发布唯一启动结果并写入就绪诊断。 */
        [[nodiscard]] auto PublishReadyState(const std::shared_ptr<App::AppState>& Runtime,
            std::ostream& Output)
            -> Readiness
        {
            Prism::Boundary::DatagramListenerHealth UdpHealth{};
            if (Runtime->DatagramListener)
            {
                UdpHealth = Runtime->DatagramListener->Health();
            }
            Prism::Boundary::QuicPacketGatewayHealth QuicHealth{};
            if (Runtime->QuicPacketGateway)
            {
                QuicHealth = Runtime->QuicPacketGateway->Health();
            }
            std::uint16_t OperationsPort = 0;
            if (Runtime->ManagementController)
            {
                OperationsPort =
                    static_cast<std::uint16_t>(Runtime->ManagementController->LocalEndpoint().port());
            }
            std::uint16_t UdpPort = 0;
            if (UdpHealth.Bound)
            {
                UdpPort = static_cast<std::uint16_t>(Runtime->DatagramListener->LocalEndpoint().port());
            }
            std::vector<std::uint16_t> TcpPorts;
            for (const auto& Endpoint : Runtime->TcpEndpoints())
            {
                TcpPorts.push_back(Endpoint.port());
            }
            Runtime->Ready = Readiness{std::move(TcpPorts), OperationsPort, Runtime->Generation->Id(),
                UdpPort, UdpHealth.Healthy(),
                !Runtime->Generation->Configuration().Listeners.Quic.empty() && QuicHealth.Healthy(),
                UdpHealth.Bound, QuicHealth.SocketReady, QuicHealth.HandshakeReady, QuicHealth.ProtocolReady};
            Runtime->Phase.store(RuntimePhase::Ready, std::memory_order_release);
            if (Runtime->Events)
            {
                Prism::Statistics::DetailedEvent Event;
                Event.Timestamp =
                    static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::system_clock::now().time_since_epoch())
                            .count());
                Event.Generation = Runtime->Generation->Id();
                Event.Process = Runtime->Process->Id();
                Event.Kind = Prism::Statistics::EventKind::GenerationReloaded;
                Event.Severity = Prism::Statistics::EventSeverity::Info;
                Event.Detail = "application ready";
                (void)Runtime->Events->Append(std::move(Event));
            }
            Output << "PrismReady (Gen:" << Runtime->Ready.Generation.Value() << ") {"
                   << FormatReadyEndpoints(Runtime->Ready) << "}\n"
                   << std::flush;
            return Runtime->Ready;
        }

    } // namespace

    namespace Startup
    {

        /** @brief 在控制线程装配未发布运行时；失败由启动事务排空并回收。 */
        auto RunStartup(const std::shared_ptr<App::AppState>& Runtime, const GenerationPhase::Result& Phase,
            const std::filesystem::path& ConfigurationPath)
            -> std::expected<void, StartupError>
        {
            Runtime->ConfigurationPath = ConfigurationPath;
            if (auto Result = ProcessServices::Build(Runtime, Phase); !Result)
            {
                return Result;
            }
            if (auto Result = ProtocolServices::Prepare(Runtime, ConfigurationPath); !Result)
            {
                return Result;
            }
            if (Phase.UdpEndpoint)
            {
                DatagramServices::Build(Runtime, Phase);
            }
            if (auto Result = ProtocolServices::Bind(Runtime, Phase); !Result)
            {
                return Result;
            }
            if (auto Result = BoundaryPhase::Start(Runtime, Phase); !Result)
            {
                return Result;
            }
            return OperationsPhase::Start(Runtime, Phase);
        }

    } // namespace Startup

    auto App::Start()
        -> std::expected<Readiness, StartupError>
    {
        if (State_ && State_->Phase.load(std::memory_order_acquire) != RuntimePhase::Ready)
        {
            if (!LastError_)
            {
                LastError_ = Startup::MakeStartupError(StartupErrorCode::Runtime, {},
                    "Prism application cannot restart after stop");
            }
            return std::unexpected(*LastError_);
        }
        if (Readiness_)
        {
            return *Readiness_;
        }
        if (LastError_)
        {
            return std::unexpected(*LastError_);
        }
        try
        {
            const auto Phase = Startup::GenerationPhase::Build(Startup::GenerationPhase::Request{
                Options_.ConfigurationPath, std::move(Options_.SecretResolver)});
            if (!Phase)
            {
                LastError_ = Phase.error();
                return std::unexpected(*LastError_);
            }
            const auto& Config = Phase->Generation->Configuration();
            const auto BytePool =
                Prism::Application::Configuration::MakeBytePoolOptions(Config.Runtime.BytePool);
            if (!BytePool)
            {
                LastError_ = Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration,
                    "Runtime.BytePool", "byte pool configuration cannot be represented as runtime options");
                return std::unexpected(*LastError_);
            }
            auto Runtime =
                std::make_shared<AppState>(AppState::Options{.WorkerCount = Config.Runtime.WorkerCount,
                    .Generation = Phase->Generation->Id(),
                    .Dns = Assembly::MakeDnsConfig(Config.Dns, Config.Runtime.AllowPrivateOutbound,
                        Config.Runtime.EnableIpv6),
                    .BytePool = *BytePool,
                    .Outbound = Prism::Network::ResolveOutboundPolicy(Config.Runtime.AllowPrivateOutbound),
                    .EnableIpv6 = Config.Runtime.EnableIpv6});
            std::expected<void, Prism::Fault::Failure> AdmissionAuthority{
                std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Blocked})};
            if (Phase->Accounts.Identities)
            {
                AdmissionAuthority = Phase->Accounts.Identities->RuntimeRegistry()->AttachAdmissionAuthority(
                    Runtime->GenerationPublisher);
            }
            if (!AdmissionAuthority)
            {
                LastError_ = Startup::MakeStartupError(StartupErrorCode::Runtime, "Accounts",
                    "账户准入authority未能绑定运行时publication");
                return std::unexpected(*LastError_);
            }
            ObserveClosingFailures(Runtime);
            Startup::StartTxn Transaction(Runtime);
            Runtime->Generation = Phase->Generation;
            Runtime->Accounts = Phase->Accounts;
            if (Runtime->Accounts.Identities)
            {
                const auto Policies = Runtime->Accounts.Identities->RuntimeRegistry()->AttachPolicySource(
                    std::make_shared<Prism::Application::PubPolicy>(Runtime->GenerationPublisher));
                if (!Policies)
                {
                    LastError_ = Startup::MakeStartupError(StartupErrorCode::Runtime, "Accounts",
                        "account policy source could not be attached");
                    return std::unexpected(*LastError_);
                }
            }
            if (const auto Storage = StorageLifecycle::Open(Runtime, Options_.ConfigurationPath); !Storage)
            {
                LastError_ = Storage.error();
                return std::unexpected(*LastError_);
            }
            Runtime->OperationsWebDirectory = Options_.OperationsWebDirectory;
            if (Config.Operations.WebDirectory)
            {
                const auto& ConfiguredDirectory = *Config.Operations.WebDirectory;
                if (ConfiguredDirectory.empty())
                {
                    Runtime->OperationsWebDirectory = std::filesystem::path{};
                }
                else
                {
                    Runtime->OperationsWebDirectory = BoundaryStartup::ResolveConfigurationPath(
                        Options_.ConfigurationPath, ConfiguredDirectory);
                }
            }
            const auto Started = Startup::RunStartup(Runtime, *Phase, Options_.ConfigurationPath);
            if (!Started)
            {
                LastError_ = Started.error();
                return std::unexpected(*LastError_);
            }
            const auto Ready = PublishReadyState(Runtime, ReadinessOutput(Options_.Output));
            State_ = Transaction.Commit();
            Readiness_ = Ready;
            (void)Prism::Diagnose::Info(Runtime->RootContext, "[PrismReady] (Gen:{} W:{}) {{{}}}",
                Ready.Generation.Value(), Runtime->Process->Workers().Size(), FormatReadyEndpoints(Ready));
            return *Readiness_;
        }
        catch (const std::exception& Error)
        {
            LastError_ = Startup::MakeStartupError(StartupErrorCode::Runtime, {},
                "Prism runtime construction failed: " + std::string(Error.what()));
        }
        catch (...)
        {
            LastError_ = Startup::MakeStartupError(StartupErrorCode::Runtime, {},
                "Prism runtime construction failed with an unknown exception");
        }
        return std::unexpected(*LastError_);
    }

} // namespace Prism::Application
