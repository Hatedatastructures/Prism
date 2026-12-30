/**
 * @file Config.cpp
 * @brief Operations 安全配置视图、合并与查询实现。
 */
#include <Prism/Application/Commands/Query/Config.hpp>
#include <Prism/Application/OperationsConfig.hpp>

#include <glaze/glaze.hpp>

#include <expected>
#include <memory>
#include <string>
#include <utility>

namespace Prism::Application::OperationsConfiguration
{

    [[nodiscard]] auto MakeQuery(const std::shared_ptr<Prism::Application::App::AppState>& State,
        const Prism::Operations::ConfigurationQuery& Query)
        -> Prism::Operations::QueryRes
    {
        if (!State)
        {
            return Prism::Operations::QueryRes::Unavailable(Query.Correlation);
        }
        const auto Snapshot = State->ActiveGenerationSnapshot();
        if (!Snapshot || !Snapshot->Generation)
        {
            return Prism::Operations::QueryRes::Unavailable(Query.Correlation);
        }
        auto Json = SerializePublicConfiguration(Snapshot->Generation->Configuration());
        if (!Json)
        {
            auto Result = Prism::Operations::QueryRes::Unavailable(Query.Correlation);
            if (Json.error().Code == Prism::Fault::Code::ResourceUnavailable)
            {
                Result.Message = "configuration_snapshot_limit";
            }
            else
            {
                Result.Message = "configuration_snapshot_failed";
            }
            return Result;
        }
        Prism::Operations::ConfigurationSnapshot Value;
        Value.Generation = Snapshot->Id();
        Value.Reloadable = Snapshot->Generation->Configuration().HotReload.Enabled;
        Value.Json = std::move(*Json);
        return Prism::Operations::QueryRes::Configuration(Query.Correlation, std::move(Value));
    }

    [[nodiscard]] auto SerializePublicConfiguration(const Configuration::PrismConfig& Source)
        -> std::expected<std::string, Prism::Fault::Failure>
    {
        auto Json = glz::write_json(PublicView(Source));
        if (!Json)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ConfigErr});
        }
        if (Json->size() > MaxSafeConfigurationBytes)
        {
            return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::ResourceUnavailable});
        }
        return std::move(*Json);
    }

    auto MergeExistingSecretSources(const Configuration::PrismConfig& Current,
        Configuration::PrismConfig& Candidate)
        -> void
    {
        for (auto& Account : Candidate.Accounts)
        {
            if (!Account.SecretRef.empty())
            {
                continue;
            }
            for (const auto& Existing : Current.Accounts)
            {
                if (Existing.Id != Account.Id)
                {
                    continue;
                }
                Account.Credential = Existing.Credential;
                Account.Credentials = Existing.Credentials;
                break;
            }
        }
        for (auto& Protocol : Candidate.Protocols)
        {
            if (!Protocol.Quic || !Protocol.Quic->Uuid.empty())
            {
                continue;
            }
            for (const auto& Existing : Current.Protocols)
            {
                if (Existing.Id != Protocol.Id || !Existing.Quic)
                {
                    continue;
                }
                Protocol.Quic->Uuid = Existing.Quic->Uuid;
                break;
            }
        }
        const bool PreserveAdminHash = Candidate.Operations.Auth.PasswordHash.empty() &&
            Candidate.Operations.Auth.PasswordSecretRef.empty();
        if (PreserveAdminHash)
        {
            Candidate.Operations.Auth.PasswordHash = Current.Operations.Auth.PasswordHash;
        }
    }

    [[nodiscard]] auto PublicView(const Configuration::PrismConfig& Source)
        -> PublicConfiguration
    {
        PublicConfiguration Result;
        Result.SchemaVersion = Source.SchemaVersion;
        Result.Runtime = Source.Runtime;
        Result.Listeners = Source.Listeners;
        Result.NativeTls = Source.NativeTls;
        Result.Builtins = Source.Builtins;
        Result.Protocols.reserve(Source.Protocols.size());
        for (const auto& Protocol : Source.Protocols)
        {
            ProtocolReference Item;
            Item.Id = Protocol.Id;
            Item.Name = Protocol.Name;
            Item.Builtin = Protocol.Builtin;
            Item.Requires = Protocol.Requires;
            if (Protocol.Quic)
            {
                const auto& Quic = *Protocol.Quic;
                Item.Quic = QuicReference{Quic.Alpn, Quic.ServerName, Quic.CredentialSecretRef,
                    Quic.MaxStreams, Quic.MaxDatagrams, Quic.HandshakeTimeoutMs, Quic.IdleTimeoutMs};
            }
            Result.Protocols.push_back(std::move(Item));
        }
        Result.Carriers = Source.Carriers;
        Result.ProtocolBindings = Source.ProtocolBindings;
        Result.AccountGroups = Source.AccountGroups;
        Result.Accounts.reserve(Source.Accounts.size());
        for (const auto& Account : Source.Accounts)
        {
            Result.Accounts.push_back(
                AccountReference{Account.Id, Account.SecretRef, Account.GroupId, Account.Policy});
        }
        Result.Routes = Source.Routes;
        Result.Dns = Source.Dns;
        Result.Logging = Source.Logging;
        Result.Trace = Source.Trace;
        Result.Statistics = Source.Statistics;
        Result.Operations = OperationsReference{
            .Enabled = Source.Operations.Enabled,
            .Endpoint = Source.Operations.Endpoint,
            .Timeout = Source.Operations.Timeout,
            .MaxConnections = Source.Operations.MaxConnections,
            .Auth = AdminAuthReference{
                .PasswordSecretRef = Source.Operations.Auth.PasswordSecretRef,
                .SessionIdleSeconds = Source.Operations.Auth.SessionIdleSeconds,
                .SessionMaxSeconds = Source.Operations.Auth.SessionMaxSeconds,
                .MaxActiveSessions = Source.Operations.Auth.MaxActiveSessions,
                .MaxAuthFailures = Source.Operations.Auth.MaxAuthFailures,
                .AuthBanSeconds = Source.Operations.Auth.AuthBanSeconds,
                .GlobalLockThreshold = Source.Operations.Auth.GlobalLockThreshold,
                .GlobalLockSeconds = Source.Operations.Auth.GlobalLockSeconds,
            },
        };
        Result.Storage = Source.Storage;
        Result.HotReload = Source.HotReload;
        Result.Shutdown = Source.Shutdown;
        return Result;
    }

} // namespace Prism::Application::OperationsConfiguration
