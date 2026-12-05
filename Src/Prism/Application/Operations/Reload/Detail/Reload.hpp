/**
 * @file Reload.hpp
 * @brief Operations Reload 命令的候选编译、worker 准备与唯一发布 owner。
 */
#pragma once

#include <Prism/Application/Configuration/CfgParser.hpp>
#include <Prism/Application/Operations/Configuration/Detail/FileTxn.hpp>
#include <Prism/Application/Operations/Config.hpp>
#include <Prism/Application/Configuration/Command/Detail/Outcome.hpp>
#include <Prism/Application/Reload/RestartPol.hpp>
#include <Prism/Application/Configuration/ReloadCtrl.hpp>
#include <Prism/Application/RunGenSnap.hpp>
#include <Prism/Application/Startup/Detail/AppState.hpp>
#include <Prism/Application/Reload/Candidate/Detail/Prepare.hpp>
#include <Prism/Application/Reload/Transaction/Detail/Generation.hpp>
#include <Prism/Application/Reload/Transaction/Detail/Publish.hpp>
#include <Prism/Application/Operations/Detail/CmdOwner.hpp>
#include <Prism/Operations/Models.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Application::OperationsReload
{

    namespace Net = boost::asio;
    namespace Configuration = Prism::Application::Configuration;
    using RuntimeState = Prism::Application::App::AppState;
    using RuntimeSnapshot = Prism::Application::RunGenSnap;
    using SharedRuntimeSnapshot = Prism::Application::SharedRuntimeGenerationSnapshot;
    using Failure = Prism::Fault::Failure;
    using Outcome = Prism::Application::CommandOperationOwner::ShutdownOutcome;

    using ReloadWork = Prism::Application::Reload::ReloadWork;

    /** @brief 持有运行时，并在析构时释放配置持久化占用标志。 */
    struct ConfigurationPersistenceLease final
    {
        /**
         * @brief 接管已占用持久化标志的运行时。
         * @param Value 持有标志的运行时。
         */
        explicit ConfigurationPersistenceLease(std::shared_ptr<RuntimeState> Value) : State(std::move(Value))
        {
        }

        /** @brief 释放持久化占用标志。 */
        ~ConfigurationPersistenceLease()
        {
            if (State)
            {
                State->ConfigurationPersistenceActive.store(false, std::memory_order_release);
            }
        }

        /** @brief 持有持久化占用标志的运行时。 */
        std::shared_ptr<RuntimeState> State;
    };

    /** @brief 持久化重载所需的候选、运行时和独占租约。 */
    struct PersistedReloadRequest final
    {
        /** @brief 候选代次、关联标识和截止时间。 */
        ReloadWork Work;
        /** @brief 执行重载的运行时。 */
        std::shared_ptr<RuntimeState> State;
        /** @brief 持久化工作关联的操作标识。 */
        std::uint64_t Operation;
        /** @brief 保活至持久化重载结束的独占租约。 */
        std::shared_ptr<ConfigurationPersistenceLease> PersistenceLease;
    };

    /**
     * @brief 解析重载请求并准备候选配置代次。
     * @param Current 当前运行时代次及其配置，不能为空。
     * @param Command 提供候选配置和基准代次的命令。
     * @return 成功返回候选配置代次；解析、校验或冲突时返回配置错误。
     */
    [[nodiscard]] inline auto ParseCandidate(const std::shared_ptr<const RuntimeSnapshot>& Current,
                                             const Prism::Operations::ReloadCommand& Command)
        -> std::expected<Configuration::SharedConfigurationGeneration, Configuration::CfgError>
    {
        auto Parsed = Configuration::CfgParser::ParseForOperationsReload(Command.ConfigurationJson);
        if (!Parsed)
        {
            return std::unexpected(Parsed.error());
        }
        Prism::Application::OperationsConfiguration::MergeExistingSecretSources(
            Current->Generation->Configuration(), *Parsed);

        Configuration::ReloadRequest Request;
        Request.BaseGeneration = Command.BaseGeneration;
        Request.Configuration = std::move(*Parsed);
        Request.Builtins = Current->Generation->Builtins();
        Request.AvailableCapabilities = Current->Generation->AvailableCapabilities();
        const auto Generation = Current->Generation;
        Request.SecretResolver = [Generation](const std::string_view Reference) -> std::optional<std::string>
        {
            const auto Secret = Generation->LookupSecret(Reference);
            if (Secret.empty())
            {
                return std::nullopt;
            }
            return std::string(reinterpret_cast<const char*>(Secret.data()), Secret.size());
        };

        Configuration::ReloadCtrl Coordinator;
        const auto Prepared = Coordinator.Prepare(Current->Generation, std::move(Request));
        if (!Prepared)
        {
            return std::unexpected(Prepared.error());
        }
        return *Prepared;
    }

    /**
     * @brief 准备并发布候选运行时代次。
     * @param Work 按值持有的候选及重载参数。
     * @param State 按值持有的运行时。
     * @return 等待发布或失败回滚完成，返回操作结果。
     */
    [[nodiscard]] inline auto RunPreparedReload(ReloadWork Work, std::shared_ptr<RuntimeState> State)
        -> Net::awaitable<Outcome>
    {
        auto Prepared = co_await Prism::Application::Reload::PrepareGenerationReload(State, Work);
        if (!Prepared)
        {
            co_return co_await Prism::Application::Reload::PublicationTransaction::Abort(
                State, std::move(Work.Candidate), Prepared.error());
        }
        co_return co_await Prism::Application::Reload::PublicationTransaction::PublishPreparedReload(
            State, std::move(*Prepared));
    }

    /**
     * @brief 准备候选代次、持久化配置并发布结果。
     * @param Request 按值持有的候选、运行时、操作标识和持久化租约。
     * @return 等待准备、持久化及发布或失败处理结束，返回操作结果。
     * @note 发布失败时先尝试回滚文件；租约由请求保留至协程帧释放。
     */
    [[nodiscard]] auto RunPersistedReload(PersistedReloadRequest Request)
        -> Net::awaitable<Outcome>;

    /**
     * @brief 验证并启动配置重载或仅验证候选代次。
     * @param State 当前运行时；为空时返回不可用。
     * @param Command 重载模式、配置和基准代次。
     * @param Completion 用于交付已受理操作最终结果的句柄。
     * @return 返回受理结果或同步发现的冲突、校验与资源错误。
     */
    [[nodiscard]] inline auto StartReload(const std::shared_ptr<RuntimeState>& State,
                                          const Prism::Operations::ReloadCommand& Command,
                                          const Prism::Operations::OperationCompletion& Completion)
        -> Prism::Operations::CommandResult
    {
        if (!State)
        {
            return Prism::Operations::CommandResult::Unavailable(Command.Correlation);
        }
        const auto Current = State->ActiveGenerationSnapshot();
        if (!Current)
        {
            return Prism::Operations::CommandResult::Unavailable(Command.Correlation);
        }
        if (!State->Process)
        {
            return Prism::Operations::CommandResult::Unavailable(Command.Correlation);
        }
        if (Command.BaseGeneration != Current->Id())
        {
            return Prism::Operations::CommandResult::Conflict(Command.Correlation, Current->Id());
        }
        if (!Current->Generation->Configuration().HotReload.Enabled)
        {
            return Prism::Operations::CommandResult::Rejected(Command.Correlation);
        }
        auto Generation = ParseCandidate(Current, Command);
        if (!Generation)
        {
            return Prism::Application::ConfigurationCommandOutcome::Invalid(Command.Correlation,
                                                                            Generation.error());
        }
        auto RestartFields = Prism::Application::Reload::RestartPolicy::RestartRequiredFields(
            {Current->Generation->Configuration(), (*Generation)->Configuration()});
        if (!RestartFields.empty())
        {
            auto Result =
                Prism::Operations::CommandResult::RestartRequired(Command.Correlation, Current->Id());
            Result.RestartRequiredFields = std::move(RestartFields);
            return Result;
        }
        std::shared_ptr<ConfigurationPersistenceLease> PersistenceLease;
        if (Command.Mode == Prism::Operations::ReloadMode::ApplyAndPersist)
        {
            if (State->ConfigurationPath.empty())
            {
                auto Rejected = Prism::Operations::CommandResult::Rejected(Command.Correlation);
                Rejected.Message = "configuration_path_unavailable";
                return Rejected;
            }
            bool Expected = false;
            if (!State->ConfigurationPersistenceActive.compare_exchange_strong(Expected, true,
                                                                               std::memory_order_acq_rel))
            {
                auto Rejected = Prism::Operations::CommandResult::Rejected(Command.Correlation);
                Rejected.Message = "configuration_persistence_busy";
                return Rejected;
            }
            try
            {
                PersistenceLease = std::make_shared<ConfigurationPersistenceLease>(State);
            }
            catch (...)
            {
                State->ConfigurationPersistenceActive.store(false, std::memory_order_release);
                return Prism::Operations::CommandResult::Unavailable(Command.Correlation);
            }
        }
        auto Candidate =
            ReloadGenerationPreparation::MakeCandidateSnapshot(State, Current, std::move(*Generation));
        if (!Candidate)
        {
            return Prism::Operations::CommandResult::FromFailure(Command.Correlation, Candidate.error());
        }
        const auto AckTimeout =
            std::chrono::milliseconds(Current->Generation->Configuration().HotReload.AckTimeout);
        const auto Deadline = std::chrono::steady_clock::now() + AckTimeout;
        if (Command.Mode == Prism::Operations::ReloadMode::ValidateOnly)
        {
            return Prism::Application::CommandOperationOwner::StartScopedCommand(
                Prism::Application::CommandOperationOwner::ScopedCommandRequest{
                    State, Completion, Command.Correlation, Deadline,
                    Prism::Operations::CommandTargetScope{
                        Prism::Operations::ProcessTargetScope{State->Process->Id()}},
                    Prism::Application::Reload::PublicationTransaction::DrainValidated(State,
                                                                                       std::move(*Candidate)),
                    Current->Id()});
        }
        const auto ResultGeneration = (*Candidate)->Id();
        if (PersistenceLease)
        {
            return Prism::Application::CommandOperationOwner::StartScopedCommand(
                Prism::Application::CommandOperationOwner::ScopedCommandRequest{
                    State, Completion, Command.Correlation, Deadline,
                    Prism::Operations::CommandTargetScope{
                        Prism::Operations::ProcessTargetScope{State->Process->Id()}},
                    RunPersistedReload(PersistedReloadRequest{
                        ReloadWork{std::move(*Candidate), Current->Id(), Command.Correlation, Deadline},
                        State, Completion.Id().Value(), std::move(PersistenceLease)}),
                    ResultGeneration});
        }
        return Prism::Application::CommandOperationOwner::StartScopedCommand(
            Prism::Application::CommandOperationOwner::ScopedCommandRequest{
                State, Completion, Command.Correlation, Deadline,
                Prism::Operations::CommandTargetScope{
                    Prism::Operations::ProcessTargetScope{State->Process->Id()}},
                RunPreparedReload(
                    ReloadWork{std::move(*Candidate), Current->Id(), Command.Correlation, Deadline}, State),
                ResultGeneration});
    }

} // namespace Prism::Application::OperationsReload
