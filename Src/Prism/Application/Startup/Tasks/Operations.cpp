/**
 * @file Operations.cpp
 * @brief 管理服务身份、Fail-Closed 管理员认证与启动实现。
 */

#include <Prism/Application/Startup/Tasks/Operations.hpp>

#include <Prism/Application/Admin/Controller.hpp>
#include <Prism/Application/Admin/SessionStore.hpp>
#include <Prism/Application/Commands/Query/Admin.hpp>
#include <Prism/Application/Commands/Startup.hpp>
#include <Prism/Application/Startup/Plan/Generation.hpp>
#include <Prism/Application/Startup/State.hpp>
#include <Prism/Application/Startup/Tasks/Errors.hpp>
#include <Prism/Application/Storage/StoreRun.hpp>
#include <Prism/Infra/Crypto/PasswordHash.hpp>
#include <Prism/Runtime/Control/GenerationPublish.hpp>
#include <Prism/Telemetry/Statistics/EventRing.hpp>

#include <boost/asio/post.hpp>

#include <atomic>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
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
            {
                return std::nullopt;
            }
            for (std::size_t Index = 0U; Index < Result.size(); ++Index)
            {
                const auto Pair = Text.substr(Index * 2U, 2U);
                for (const auto Character : Pair)
                {
                    const bool IsHexDigit =
                        (Character >= '0' && Character <= '9') || (Character >= 'a' && Character <= 'f');
                    if (!IsHexDigit)
                    {
                        return std::nullopt;
                    }
                }
                unsigned Value = 0U;
                const auto Parsed = std::from_chars(Pair.data(), Pair.data() + Pair.size(), Value, 16);
                const bool IsParsedFully =
                    Parsed.ec == std::errc{} && Parsed.ptr == Pair.data() + Pair.size();
                if (!IsParsedFully)
                {
                    return std::nullopt;
                }
                Result[Index] = static_cast<std::uint8_t>(Value);
            }
            return Result;
        }

        /** @brief 按 Fail-Closed 策略从配置哈希或已解析秘密构造不可变密码校验器。 */
        [[nodiscard]] auto ResolveAdminVerifier(
            const Prism::Application::Configuration::ConfigGen& Generation)
            -> std::expected<Prism::Crypto::PasswordVerifier, StartupError>
        {
            const auto& Auth = Generation.Configuration().Operations.Auth;
            if (!Auth.PasswordHash.empty())
            {
                auto Parsed = Prism::Crypto::ParsePasswordHash(Auth.PasswordHash);
                if (!Parsed)
                {
                    return std::unexpected(Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration,
                        "Operations.Auth.PasswordHash", "invalid scrypt password hash"));
                }
                return std::move(*Parsed);
            }
            if (!Auth.PasswordSecretRef.empty())
            {
                const auto SecretView = Generation.LookupSecret(Auth.PasswordSecretRef);
                if (SecretView.empty())
                {
                    return std::unexpected(Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration,
                        "Operations.Auth.PasswordSecretRef", "admin password secret is unavailable"));
                }
                const std::string_view SecretText(
                    reinterpret_cast<const char*>(SecretView.data()), SecretView.size());
                if (SecretText.starts_with("scrypt$"))
                {
                    auto Parsed = Prism::Crypto::ParsePasswordHash(SecretText);
                    if (!Parsed)
                    {
                        return std::unexpected(Startup::MakeStartupError(
                            StartupErrorCode::InvalidConfiguration, "Operations.Auth.PasswordSecretRef",
                            "resolved scrypt password hash is invalid"));
                    }
                    return std::move(*Parsed);
                }
                auto Derived = Prism::Crypto::MakePasswordVerifier(SecretText);
                if (!Derived)
                {
                    return std::unexpected(Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration,
                        "Operations.Auth.PasswordSecretRef",
                        "resolved admin password failed strength or scrypt derivation check"));
                }
                return std::move(*Derived);
            }
            return std::unexpected(Startup::MakeStartupError(StartupErrorCode::InvalidConfiguration,
                "Operations.Auth", "enabled Operations requires Auth.PasswordHash or Auth.PasswordSecretRef"));
        }

        /** @brief 将脱敏的认证审计事件转换为 DetailedEvent 结构。 */
        [[nodiscard]] auto FormatAuditDetail(const Prism::Operations::AuthAuditEvent& Audit)
            -> std::string
        {
            std::string Detail{"admin_auth "};
            switch (Audit.Kind)
            {
            case Prism::Operations::AuthAuditKind::LoginSucceeded:
                Detail.append("login_succeeded");
                break;
            case Prism::Operations::AuthAuditKind::LoginFailed:
                Detail.append("login_failed");
                break;
            case Prism::Operations::AuthAuditKind::LoginRateLimited:
                Detail.append("login_rate_limited");
                break;
            case Prism::Operations::AuthAuditKind::LoginGlobalLocked:
                Detail.append("login_global_locked");
                break;
            case Prism::Operations::AuthAuditKind::LoginBusy:
                Detail.append("login_busy");
                break;
            case Prism::Operations::AuthAuditKind::TokenRejected:
                Detail.append("token_rejected");
                break;
            case Prism::Operations::AuthAuditKind::LoggedOut:
                Detail.append("logged_out");
                break;
            case Prism::Operations::AuthAuditKind::RevokedAll:
                Detail.append("revoked_all");
                break;
            }
            if (!Audit.Peer.empty())
            {
                Detail.append(" peer=").append(Audit.Peer);
            }
            if (!Audit.SessionId.empty())
            {
                Detail.append(" session_id=").append(Audit.SessionId);
            }
            if (Audit.Count != 0U)
            {
                Detail.append(" count=").append(std::to_string(Audit.Count));
            }
            return Detail;
        }

        /**
         * @brief 在控制线程补全进程身份并写入事件环。
         * @param Runtime 可能已结束的应用状态。
         * @param Event 管理线程已复制的事件，优先使用产生事件时的代次标识。
         */
        auto AppendAuditEvent(const std::shared_ptr<App::AppState>& Runtime,
            Prism::Statistics::DetailedEvent Event)
            -> void
        {
            const bool HasDestination = Runtime && Runtime->Events && Runtime->Process;
            if (!HasDestination)
            {
                return;
            }
            if (!Event.Generation)
            {
                // 关闭时发布器先于管理服务清空。最后的配置只允许在控制线程读取。
                if (!Runtime->Generation)
                {
                    return;
                }
                Event.Generation = Runtime->Generation->Id();
            }
            Event.Process = Runtime->Process->Id();
            if (!Runtime->Events->Append(std::move(Event)))
            {
                Runtime->ObservationFailures.fetch_add(1U, std::memory_order_relaxed);
            }
        }

        /**
         * @brief 在管理线程读取一次原子发布快照，仅向控制线程传递代次标识和事件值。
         * @param WeakRuntime 投递期间尝试锁定的应用状态。
         * @param Audit 只在本次调用中借用的脱敏审计事实。
         */
        auto PostAuditEvent(std::weak_ptr<App::AppState> WeakRuntime,
            const Prism::Operations::AuthAuditEvent& Audit)
            -> void
        {
            const auto Locked = WeakRuntime.lock();
            if (!Locked)
            {
                return;
            }
            Prism::Statistics::DetailedEvent Event;
            Event.Timestamp = static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::system_clock::now().time_since_epoch())
                    .count());
            if (const auto Published = Locked->GenerationPublisher->Current())
            {
                Event.Generation = Published->Id();
            }
            const bool IsSuccess = Audit.Kind == Prism::Operations::AuthAuditKind::LoginSucceeded ||
                Audit.Kind == Prism::Operations::AuthAuditKind::LoggedOut ||
                Audit.Kind == Prism::Operations::AuthAuditKind::RevokedAll;
            if (IsSuccess)
            {
                Event.Kind = Prism::Statistics::EventKind::OperationCompleted;
                Event.Severity = Prism::Statistics::EventSeverity::Info;
            }
            else
            {
                Event.Kind = Prism::Statistics::EventKind::OperationFailed;
                Event.Severity = Prism::Statistics::EventSeverity::Warning;
            }
            Event.Detail = FormatAuditDetail(Audit);
            boost::asio::post(Locked->Io,
                [WeakRuntime = std::move(WeakRuntime), Event = std::move(Event)]() mutable
                {
                    AppendAuditEvent(WeakRuntime.lock(), std::move(Event));
                });
        }

    } // namespace

    auto MakeAuditCallback(const std::shared_ptr<App::AppState>& Runtime)
        -> Prism::Operations::SessionStore::AuditCallback
    {
        std::weak_ptr<App::AppState> WeakRuntime = Runtime;
        return [WeakRuntime](const Prism::Operations::AuthAuditEvent& Audit)
        { PostAuditEvent(WeakRuntime, Audit); };
    }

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
        Prism::Operations::BootstrapIdentity::Options Options;
        Options.Process = Process;
        Options.InstanceKey = InstanceKey;
        Options.HistoryEnabled = Traffic != nullptr;
        Options.ProcessIncarnation = *Incarnation;
        return std::make_shared<const Prism::Operations::BootstrapIdentity>(std::move(Options));
    }

    /** @brief 在应用冷启动路径装配独立管理 io/thread 与强认证存储，再注册进程信号。 */
    auto Start(const std::shared_ptr<App::AppState>& Runtime, const GenerationPhase::Result& Phase)
        -> std::expected<void, StartupError>
    {
        if (Phase.OperationsEndpoint)
        {
            const bool HasIdentityOwner = Runtime->Process && Runtime->StorageOwner && Runtime->Generation;
            if (!HasIdentityOwner)
            {
                return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime,
                    "Operations.Bootstrap", "Operations process or storage identity is unavailable"));
            }
            const auto Bootstrap = CreateIdentity(Runtime->Process->Id(), *Runtime->StorageOwner,
                Runtime->Traffic.get());
            if (!Bootstrap)
            {
                auto Message = "Operations identity generation failed with code " +
                    std::to_string(static_cast<unsigned>(Bootstrap.error().Code));
                if (Bootstrap.error().Native)
                {
                    Message.append(": ").append(Bootstrap.error().Native.message());
                }
                return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime,
                    "Operations.Bootstrap", std::move(Message)));
            }
            auto Verifier = ResolveAdminVerifier(*Runtime->Generation);
            if (!Verifier)
            {
                return std::unexpected(Verifier.error());
            }
            const auto& OperationsConfig = Runtime->Generation->Configuration().Operations;
            const auto& AuthConfig = OperationsConfig.Auth;
            Prism::Operations::SessionPolicy Policy;
            Policy.IdleTimeout = std::chrono::seconds{AuthConfig.SessionIdleSeconds};
            Policy.MaxLifetime = std::chrono::seconds{AuthConfig.SessionMaxSeconds};
            Policy.MaxActiveSessions = AuthConfig.MaxActiveSessions;
            Policy.MaxAuthFailures = AuthConfig.MaxAuthFailures;
            Policy.AuthBanDuration = std::chrono::seconds{AuthConfig.AuthBanSeconds};
            Policy.GlobalLockThreshold = AuthConfig.GlobalLockThreshold;
            Policy.GlobalLockDuration = std::chrono::seconds{AuthConfig.GlobalLockSeconds};
            auto Sessions = std::make_shared<Prism::Operations::SessionStore>(
                Prism::Operations::SessionStore::Options{
                    .Verifier = std::move(*Verifier),
                    .Policy = Policy,
                    .OnAudit = MakeAuditCallback(Runtime),
                });

            OperationsManagementQueries::ConfigureHistory(*Runtime);
            Prism::Operations::Controller::Options Options;
            Options.BindEndpoint = *Phase.OperationsEndpoint;
            Options.Handlers = OperationsStartup::MakeOperationsHandlers(Runtime);
            Options.Bootstrap = *Bootstrap;
            Options.Sessions = std::move(Sessions);
            Options.ReadDeadline = std::chrono::milliseconds(OperationsConfig.Timeout);
            Options.DrainTimeout =
                std::chrono::milliseconds(Runtime->Generation->Configuration().Shutdown.Timeout);
            Options.MaxConnections = OperationsConfig.MaxConnections;
            Options.Ingress = Prism::Foundation::IngressGuard::Create(Prism::Foundation::IngressGuardConfig{
                .MaxConcurrentPerIp = OperationsConfig.MaxConnections,
                .RatePerSecondPerIp = 20U,
                .BurstPerIp = 40U,
                .AuthFailureThreshold = AuthConfig.MaxAuthFailures,
                .AuthBanDuration = std::chrono::seconds{AuthConfig.AuthBanSeconds}});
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
