/**
 * @file RestartPolicy.cpp
 * @brief Prism 重启字段差异策略实现。
 */
#include <Prism/Application/RestartPolicy.hpp>

#include <algorithm>
#include <cstddef>

namespace Prism::Application::Reload::RestartPolicy
{
    auto SameListenerShape(const std::vector<Configuration::ListenerEndpoint>& Left,
        const std::vector<Configuration::ListenerEndpoint>& Right) noexcept
        -> bool
    {
        if (Left.size() != Right.size())
        {
            return false;
        }
        for (std::size_t Index = 0; Index < Left.size(); ++Index)
        {
            if (Left[Index].Id != Right[Index].Id || Left[Index].Address != Right[Index].Address ||
                Left[Index].Port != Right[Index].Port || Left[Index].Timeout != Right[Index].Timeout ||
                Left[Index].Recognition.Mode != Right[Index].Recognition.Mode ||
                Left[Index].Recognition.ConfiguredCandidate != Right[Index].Recognition.ConfiguredCandidate)
            {
                return false;
            }
        }
        return true;
    }

    auto SameQuicEngineKinds(const Configuration::PrismConfig& Left,
        const Configuration::PrismConfig& Right) noexcept
        -> bool
    {
        std::size_t LeftCount = 0;
        std::size_t RightCount = 0;
        for (const auto& Protocol : Left.Protocols)
        {
            if (!Protocol.Quic)
            {
                continue;
            }
            ++LeftCount;
            const auto It = std::find_if(Right.Protocols.begin(), Right.Protocols.end(),
                [&Protocol](const auto& Candidate) { return Candidate.Id == Protocol.Id; });
            if (It == Right.Protocols.end() || !It->Quic || It->Builtin != Protocol.Builtin ||
                It->Name != Protocol.Name)
            {
                return false;
            }
        }
        for (const auto& Protocol : Right.Protocols)
        {
            if (Protocol.Quic)
            {
                ++RightCount;
            }
        }
        return LeftCount == RightCount;
    }

    namespace
    {
        /**
         * @brief 对比运行时配置字段并追加需重启项。
         * @param Current 当前运行配置中的运行时段。
         * @param Candidate 候选配置中的运行时段。
         * @param[in,out] Fields 累计需重启字段名的输出列表。
         */
        auto AppendRuntimeRestartFields(const Configuration::RuntimeConfiguration& Current,
            const Configuration::RuntimeConfiguration& Candidate, std::vector<std::string>& Fields)
            -> void
        {
            if (Current.WorkerCount != Candidate.WorkerCount)
            {
                Fields.emplace_back("Runtime.WorkerCount");
            }
            if (Current.MaxConnections != Candidate.MaxConnections)
            {
                Fields.emplace_back("Runtime.MaxConnections");
            }
            if (Current.MaxConnectionsPerIp != Candidate.MaxConnectionsPerIp)
            {
                Fields.emplace_back("Runtime.MaxConnectionsPerIp");
            }
            if (Current.MaxAdmissionsPerIpPerSecond != Candidate.MaxAdmissionsPerIpPerSecond)
            {
                Fields.emplace_back("Runtime.MaxAdmissionsPerIpPerSecond");
            }
            if (Current.IngressBurstPerIp != Candidate.IngressBurstPerIp)
            {
                Fields.emplace_back("Runtime.IngressBurstPerIp");
            }
            if (Current.AuthFailureThreshold != Candidate.AuthFailureThreshold)
            {
                Fields.emplace_back("Runtime.AuthFailureThreshold");
            }
            if (Current.AuthBanSeconds != Candidate.AuthBanSeconds)
            {
                Fields.emplace_back("Runtime.AuthBanSeconds");
            }
            if (Current.BytePool.InitialBytes != Candidate.BytePool.InitialBytes)
            {
                Fields.emplace_back("Runtime.BytePool.InitialBytes");
            }
            if (Current.BytePool.GrowthBytes != Candidate.BytePool.GrowthBytes)
            {
                Fields.emplace_back("Runtime.BytePool.GrowthBytes");
            }
            if (Current.BytePool.LimitBytes != Candidate.BytePool.LimitBytes)
            {
                Fields.emplace_back("Runtime.BytePool.LimitBytes");
            }
        }

        /**
         * @brief 对比管理服务及管理员认证字段并追加需重启项。
         * @param Current 当前运行配置中的管理服务段。
         * @param Candidate 候选配置中的管理服务段。
         * @param[in,out] Fields 累计需重启字段名的输出列表。
         */
        auto AppendOperationsRestartFields(const Configuration::OperationsConfiguration& Current,
            const Configuration::OperationsConfiguration& Candidate, std::vector<std::string>& Fields)
            -> void
        {
            if (Current.Enabled != Candidate.Enabled)
            {
                Fields.emplace_back("Operations.Enabled");
            }
            if (Current.Endpoint != Candidate.Endpoint)
            {
                Fields.emplace_back("Operations.Endpoint");
            }
            if (Current.Timeout != Candidate.Timeout)
            {
                Fields.emplace_back("Operations.Timeout");
            }
            if (Current.MaxConnections != Candidate.MaxConnections)
            {
                Fields.emplace_back("Operations.MaxConnections");
            }
            if (Current.Auth.PasswordHash != Candidate.Auth.PasswordHash)
            {
                Fields.emplace_back("Operations.Auth.PasswordHash");
            }
            if (Current.Auth.PasswordSecretRef != Candidate.Auth.PasswordSecretRef)
            {
                Fields.emplace_back("Operations.Auth.PasswordSecretRef");
            }
            if (Current.Auth.SessionIdleSeconds != Candidate.Auth.SessionIdleSeconds)
            {
                Fields.emplace_back("Operations.Auth.SessionIdleSeconds");
            }
            if (Current.Auth.SessionMaxSeconds != Candidate.Auth.SessionMaxSeconds)
            {
                Fields.emplace_back("Operations.Auth.SessionMaxSeconds");
            }
            if (Current.Auth.MaxActiveSessions != Candidate.Auth.MaxActiveSessions)
            {
                Fields.emplace_back("Operations.Auth.MaxActiveSessions");
            }
            if (Current.Auth.MaxAuthFailures != Candidate.Auth.MaxAuthFailures)
            {
                Fields.emplace_back("Operations.Auth.MaxAuthFailures");
            }
            if (Current.Auth.AuthBanSeconds != Candidate.Auth.AuthBanSeconds)
            {
                Fields.emplace_back("Operations.Auth.AuthBanSeconds");
            }
            if (Current.Auth.GlobalLockThreshold != Candidate.Auth.GlobalLockThreshold)
            {
                Fields.emplace_back("Operations.Auth.GlobalLockThreshold");
            }
            if (Current.Auth.GlobalLockSeconds != Candidate.Auth.GlobalLockSeconds)
            {
                Fields.emplace_back("Operations.Auth.GlobalLockSeconds");
            }
        }
    } // namespace

    auto RestartRequiredFields(const Input Request)
        -> std::vector<std::string>
    {
        std::vector<std::string> Fields;
        const auto& Current = Request.Current;
        const auto& Candidate = Request.Candidate;
        AppendRuntimeRestartFields(Current.Runtime, Candidate.Runtime, Fields);
        if (!SameListenerShape(Current.Listeners.Tcp, Candidate.Listeners.Tcp))
        {
            Fields.emplace_back("Listeners.Tcp");
        }
        if (!SameListenerShape(Current.Listeners.Udp, Candidate.Listeners.Udp))
        {
            Fields.emplace_back("Listeners.Udp");
        }
        if (!SameListenerShape(Current.Listeners.Quic, Candidate.Listeners.Quic))
        {
            Fields.emplace_back("Listeners.Quic");
        }
        AppendOperationsRestartFields(Current.Operations, Candidate.Operations, Fields);
        if (Current.Logging.Directory != Candidate.Logging.Directory)
        {
            Fields.emplace_back("Logging.Directory");
        }
        if (Current.Logging.FileName != Candidate.Logging.FileName)
        {
            Fields.emplace_back("Logging.FileName");
        }
        if (Current.Storage.Directory != Candidate.Storage.Directory)
        {
            Fields.emplace_back("Storage.Directory");
        }
        if (Current.Storage.HistoryMaxBytes != Candidate.Storage.HistoryMaxBytes)
        {
            Fields.emplace_back("Storage.HistoryMaxBytes");
        }
        if (Current.Statistics.Enabled != Candidate.Statistics.Enabled)
        {
            Fields.emplace_back("Statistics.Enabled");
        }
        if (!SameQuicEngineKinds(Current, Candidate))
        {
            Fields.emplace_back("Protocols.Quic.Engine");
        }
        return Fields;
    }
} // namespace Prism::Application::Reload::RestartPolicy
