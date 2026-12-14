/** @file Operations.cpp @brief 管理服务身份生成与启动实现。 */

#include <Prism/Application/Admin/Controller.hpp>
#include <Prism/Application/Admin/Web/Loader.hpp>
#include <Prism/Application/Commands/Query/Admin.hpp>
#include <Prism/Application/Commands/Startup.hpp>
#include <Prism/Application/Startup/Plan/Generation.hpp>
#include <Prism/Application/Startup/State.hpp>
#include <Prism/Application/Startup/Tasks/Errors.hpp>
#include <Prism/Application/Startup/Tasks/Operations.hpp>
#include <Prism/Application/Storage/StoreRun.hpp>
#include <Prism/Infra/Crypto/Random.hpp>

#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace Prism::Application::Startup::OperationsPhase
{
    namespace
    {
        /** @brief 严格读取存储生成的小写十六进制，保证 wire 与存储 incarnation 逐字一致。 */
        [[nodiscard]] auto ParseStorageIncarnation(const std::string_view Text)
            -> std::optional<Prism::Operations::BootstrapIdentity::Incarnation>
        {
            Prism::Operations::BootstrapIdentity::Incarnation Result{};
            if (Text.size() != Result.size() * 2U)
                return std::nullopt;
            for (std::size_t Index = 0; Index < Result.size(); ++Index)
            {
                const auto Pair = Text.substr(Index * 2U, 2U);
                for (const auto Character : Pair)
                {
                    const bool IsHexDigit =
                        (Character >= '0' && Character <= '9') || (Character >= 'a' && Character <= 'f');
                    if (!IsHexDigit)
                        return std::nullopt;
                }
                unsigned Value = 0;
                const auto Parsed = std::from_chars(Pair.data(), Pair.data() + Pair.size(), Value, 16);
                const bool IsParsedFully =
                    Parsed.ec == std::errc{} && Parsed.ptr == Pair.data() + Pair.size();
                if (!IsParsedFully)
                    return std::nullopt;
                Result[Index] = static_cast<std::uint8_t>(Value);
            }
            return Result;
        }
    } // namespace

    [[nodiscard]] auto CreateIdentity(const Prism::ProcessId Process,
        const Prism::Application::Storage::StoreRun& Storage, const Prism::Runtime::TrafficCnt* Traffic)
        -> std::expected<std::shared_ptr<const Prism::Operations::BootstrapIdentity>, Prism::Fault::Failure>
    {
        const auto& InstanceKey = Storage.InstanceKey();
        const auto Incarnation = ParseStorageIncarnation(Storage.Incarnation());
        const bool HasStorageIdentity = Process &&
            InstanceKey.find_first_not_of(" \t\r\n\f\v") != std::string::npos && Incarnation.has_value();
        if (!HasStorageIdentity)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        Prism::Operations::BootstrapIdentity::CommandToken Token{};
        if (const auto Randomized = Prism::Crypto::FillRandom(Token); !Randomized)
        {
            return std::unexpected(Randomized.error());
        }
        Prism::Operations::BootstrapIdentity::Options Options;
        Options.Process = Process;
        Options.InstanceKey = InstanceKey;
        Options.HistoryEnabled = Traffic != nullptr;
        Options.ProcessIncarnation = *Incarnation;
        Options.Token = std::move(Token);
        return std::make_shared<const Prism::Operations::BootstrapIdentity>(std::move(Options));
    }

    /** @brief 在应用冷启动路径装配独立管理 io/thread，再注册进程信号。 */
    auto Start(const std::shared_ptr<App::AppState>& Runtime, const GenerationPhase::Result& Phase)
        -> std::expected<void, StartupError>
    {
        if (Phase.OperationsEndpoint)
        {
            const bool HasIdentityOwner = Runtime->Process && Runtime->StorageOwner;
            if (!HasIdentityOwner)
            {
                return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime,
                    "Operations.Bootstrap", "Operations process or storage identity is unavailable"));
            }
            const auto Bootstrap = CreateIdentity(Runtime->Process->Id(), *Runtime->StorageOwner,
                Runtime->Traffic.get());
            if (!Bootstrap)
            {
                auto Message = "Operations identity or command credential generation failed with code " +
                    std::to_string(static_cast<unsigned>(Bootstrap.error().Code));
                if (Bootstrap.error().Native)
                {
                    Message.append(": ").append(Bootstrap.error().Native.message());
                }
                return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime,
                    "Operations.Bootstrap", std::move(Message)));
            }
            OperationsManagementQueries::ConfigureHistory(*Runtime);
            Prism::Operations::Controller::Options Options;
            Options.BindEndpoint = *Phase.OperationsEndpoint;
            Options.Handlers = OperationsStartup::MakeOperationsHandlers(Runtime);
            Options.Bootstrap = *Bootstrap;
            std::error_code WebCatalogError;
            if (!Runtime->OperationsWebDirectory.empty() &&
                std::filesystem::is_regular_file(Runtime->OperationsWebDirectory / "catalog.json",
                    WebCatalogError))
            {
                const auto Resources = Prism::Operations::Web::LoadCatalog(Runtime->OperationsWebDirectory);
                if (!Resources)
                {
                    return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime,
                        "Operations.Web", "管理资源清单加载或完整性检查失败"));
                }
                Options.WebResources = *Resources;
            }
            const auto& OperationsConfig = Runtime->Generation->Configuration().Operations;
            Options.ReadDeadline = std::chrono::milliseconds(OperationsConfig.Timeout);
            Options.DrainTimeout =
                std::chrono::milliseconds(Runtime->Generation->Configuration().Shutdown.Timeout);
            Options.MaxConnections = OperationsConfig.MaxConnections;
            Options.ExposeBootstrapToken = OperationsConfig.ExposeBootstrapToken;
            Options.Ingress = Prism::Foundation::IngressGuard::Create(Prism::Foundation::IngressGuardConfig{
                .MaxConcurrentPerIp = OperationsConfig.MaxConnections,
                .RatePerSecondPerIp = 20U,
                .BurstPerIp = 40U,
                .AuthFailureThreshold = 5U,
                .AuthBanDuration = std::chrono::seconds{60}});
            auto ControllerOwner = std::make_shared<Prism::Operations::Controller>(std::move(Options));
            if (const auto Started = OperationsStartup::StartOperations(*ControllerOwner); !Started)
            {
                return std::unexpected(Started.error());
            }
            Runtime->ManagementController = std::move(ControllerOwner);
        }
        return OperationsStartup::ArmSignals(Runtime);
    }

} // namespace Prism::Application::Startup::OperationsPhase
