/**
 * @file Process.hpp
 * @brief Prism 启动阶段的独立资源装配责任。
 */
#pragma once
#include <Prism/Application/App.hpp>
#include <Prism/Application/Assembly/Network.hpp>
#include <Prism/Application/Shutdown/Shutdown.hpp>
#include <Prism/Application/Startup/Plan/Generation.hpp>
#include <Prism/Application/Startup/State.hpp>
#include <Prism/Infra/Text/View.hpp>
#include <Prism/Network/Transport/Relay/BufferPool.hpp>
#include <Prism/Network/Transport/Relay/Lane.hpp>
#include <Prism/Runtime/WorkGroup.hpp>

#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <string_view>
#include <system_error>

namespace Prism::Application::Startup::ProcessServices
{
    namespace Net = boost::asio;
    namespace Assembly = Prism::Application::Assembly;
    namespace Provider = Prism::Composition::Provider;

    /**
     * @brief 解析本机 relay 缓冲大小的环境覆盖值。
     * @return 合法覆盖值的字节数；未提供或无效时返回一个池块的字节数。
     */
    [[nodiscard]] inline auto NativeRelayBufferSize() noexcept
        -> std::size_t
    {
        constexpr auto DefaultSize = Prism::Transport::BufferPool::BlockSize;
        if (const auto* Text = std::getenv("PRISM_RELAY_BUFFER_BYTES"); Text && *Text)
        {
            const std::string_view ValueText{Text};
            std::size_t Value = 0;
            const auto Parsed = std::from_chars(ValueText.data(), ValueText.data() + ValueText.size(), Value);
            if (Parsed.ec == std::errc{} && Parsed.ptr == ValueText.data() + ValueText.size() &&
                Value >= 2U && Value <= Prism::Transport::RelayLaneInput::MaxBufferSize)
            {
                return Value;
            }
        }
        return DefaultSize;
    }

    /**
     * @brief 在运行时装配日志、统计、DNS 和会话服务。
     * @param Runtime 非空应用状态；须已具有代次、进程、任务注册表和发布器。
     * @param Phase 已解析日志级别和渲染模式的启动阶段结果。
     * @return 装配成功返回成功；日志安装或统计绑定失败返回启动错误。
     * @note 控制线程调用；失败时已装配资源由启动事务处理关闭。
     */
    inline auto Build(const std::shared_ptr<App::AppState>& Runtime, const GenerationPhase::Result& Phase)
        -> std::expected<void, StartupError>
    {
        const auto& ConfiguredProtocols = Runtime->Generation->Configuration().Protocols;
        Runtime->QuicConfigured = std::any_of(ConfiguredProtocols.begin(), ConfiguredProtocols.end(),
            [](const auto& Protocol) { return Protocol.Quic.has_value(); });
        Runtime->Diagnose = std::make_unique<DiagRun>();
        DiagnoseRuntimeConfiguration DiagnoseConfiguration;
        DiagnoseConfiguration.Logging.Level = *Phase.ConfiguredLogLevel;
        DiagnoseConfiguration.Mode = *Phase.ConfiguredRenderMode;
        DiagnoseConfiguration.Logging.Directory = Runtime->Generation->Configuration().Logging.Directory;
        DiagnoseConfiguration.Logging.FileName = Runtime->Generation->Configuration().Logging.FileName;
        DiagnoseConfiguration.Logging.Console = Runtime->Generation->Configuration().Logging.Console;
        DiagnoseConfiguration.Logging.RotateBytes = Runtime->Generation->Configuration().Logging.RotateBytes;
        DiagnoseConfiguration.Logging.RotateFiles = Runtime->Generation->Configuration().Logging.RotateFiles;
        DiagnoseConfiguration.FlushIntervalMs = Runtime->Generation->Configuration().Logging.FlushIntervalMs;
        DiagnoseConfiguration.GenerationId = Runtime->Generation->Id().Value();
        DiagnoseConfiguration.TraceSelection =
            Prism::Text::TraceFlags{Runtime->Generation->Configuration().Trace.IncludeCorrelation,
                Runtime->Generation->Configuration().Trace.IncludeWorker,
                Runtime->Generation->Configuration().Trace.IncludeSession,
                Runtime->Generation->Configuration().Trace.IncludeStream};
        if (const auto Installed = Runtime->Diagnose->Install(DiagnoseConfiguration); !Installed)
        {
            return std::unexpected(
                Startup::MakeStartupError(StartupErrorCode::Runtime, "Logging", Installed.error().Message));
        }
        Runtime->DiagnoseFlushInterval = std::chrono::milliseconds{DiagnoseConfiguration.FlushIntervalMs};
        Shutdown::ArmDiagnoseFlush(Runtime);
        Runtime->RootContext = Prism::Diagnose::LogContext::Empty()
                                   .WithRenderEpoch(Runtime->Diagnose->CurrentEpoch())
                                   .With(Prism::Diagnose::Fields::Process, Runtime->Process->Id());
        const auto RuntimeGeneration = Runtime->Generation->Id();
        if (RuntimeGeneration.Value() > 1U)
        {
            Runtime->RootContext =
                Runtime->RootContext.With(Prism::Diagnose::Fields::Generation, RuntimeGeneration);
        }
        Runtime->WorkerContexts.reserve(Runtime->Process->Workers().Size());
        const auto& TraceConfig = Runtime->Generation->Configuration().Trace;
        const bool TraceRingEnabled = Runtime->Generation->Configuration().Operations.Enabled ||
            TraceConfig.IncludeCorrelation || TraceConfig.IncludeWorker || TraceConfig.IncludeSession ||
            TraceConfig.IncludeStream;
        for (std::size_t Index = 0; Index < Runtime->Process->Workers().Size(); ++Index)
        {
            const auto WorkerId = Prism::WorkerId{static_cast<std::uint64_t>(Index + 1U)};
            Runtime->WorkerContexts.push_back(
                Runtime->RootContext.With(Prism::Diagnose::Fields::Worker, WorkerId));
            if (auto* Worker = Runtime->Process->Workers().Find(WorkerId))
                Worker->SetTraceEnabled(TraceRingEnabled);
        }
        Runtime->Services = std::make_shared<Prism::Runtime::SessionServices>();
        Runtime->Services->ProcessContext = Runtime->RootContext;
        Runtime->Services->Bytes = Runtime->Process->Resources().Bytes;
        Runtime->Services->NativeRelayBufferSize = NativeRelayBufferSize();
        Shutdown::ArmMemoryMaintenance(Runtime);
        const auto& Statistics = Runtime->Generation->Configuration().Statistics;
        if (Statistics.Enabled)
        {
            Runtime->Traffic = std::make_shared<Prism::Runtime::TrafficCnt>(
                Prism::Runtime::TrafficCnt::Options{.Process = Runtime->Process->Id(),
                    .Generation = Runtime->Generation->Id(),
                    .Publication = Runtime->GenerationPublisher,
                    .Workers = Runtime->Process->Workers().Size()},
                Runtime->Io.get_executor());
            const auto RuntimeBound = Runtime->Tasks->BindTrafficSink(Runtime->Traffic);
            if (!RuntimeBound)
            {
                return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime, "Statistics",
                    "进程任务统计绑定失败"));
            }
            for (std::size_t Index = 0; Index < Runtime->Process->Workers().Size(); ++Index)
            {
                const auto WorkerId = Prism::WorkerId{static_cast<std::uint64_t>(Index + 1U)};
                auto* Worker = Runtime->Process->Workers().Find(WorkerId);
                if (!Worker)
                {
                    return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime, "Statistics",
                        "统计绑定时缺少 worker"));
                }
                const auto WorkerBound = Worker->TaskRegistry().BindTrafficSink(Runtime->Traffic);
                if (!WorkerBound)
                {
                    return std::unexpected(Startup::MakeStartupError(StartupErrorCode::Runtime, "Statistics",
                        "worker 任务统计绑定失败"));
                }
            }
            Runtime->Services->Traffic = Runtime->Traffic;
            Runtime->Services->RecognitionLatency = Runtime->Traffic;
            Runtime->StatisticsFlushInterval = std::chrono::milliseconds{Statistics.Interval};
            Shutdown::ArmStatisticsFlush(Runtime);
            Shutdown::ArmStatisticsDrain(Runtime);
        }
        Runtime->DnsResolver = std::make_shared<Prism::Network::Dns::Resolver>(Runtime->Io.get_executor(),
            Assembly::MakeDnsConfig(Runtime->Generation->Configuration().Dns,
                Runtime->Generation->Configuration().Runtime.AllowPrivateOutbound,
                Runtime->Generation->Configuration().Runtime.EnableIpv6));
        const auto& RuntimeConfig = Runtime->Generation->Configuration().Runtime;
        Runtime->IngressGuard = Prism::Foundation::IngressGuard::Create(
            Prism::Foundation::IngressGuardConfig{.MaxConcurrentPerIp = RuntimeConfig.MaxConnectionsPerIp,
                .RatePerSecondPerIp = RuntimeConfig.MaxAdmissionsPerIpPerSecond,
                .BurstPerIp = RuntimeConfig.IngressBurstPerIp,
                .AuthFailureThreshold = RuntimeConfig.AuthFailureThreshold,
                .AuthBanDuration = std::chrono::seconds{RuntimeConfig.AuthBanSeconds}});
        return {};
    }
} // namespace Prism::Application::Startup::ProcessServices
