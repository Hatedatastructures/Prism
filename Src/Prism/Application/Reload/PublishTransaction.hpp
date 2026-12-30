/**
 * @file PublishTransaction.hpp
 * @brief 通过单次 generation CAS 提交 Reload 并接管旧 snapshot retirement。
 */
#pragma once

#include <Prism/Application/Commands/Query/Admin.hpp>
#include <Prism/Application/Reload/GenerationTransaction.hpp>
#include <Prism/Application/Shutdown/Shutdown.hpp>
#include <Prism/Application/Startup/State.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Telemetry/Diagnostic/Logger.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <chrono>
#include <expected>
#include <memory>
#include <system_error>
#include <utility>

namespace Prism::Application::Reload::PublicationTransaction
{

    namespace Net = boost::asio;
    /** @brief 共享应用运行时句柄。 */
    using RuntimeState = Prism::Application::App::AppState;
    /** @brief foundation 层的 typed failure。 */
    using Failure = Prism::Fault::Failure;
    /** @brief 无成功值或 typed failure 的发布结果。 */
    using Outcome = std::expected<void, Failure>;
    /** @brief 区分重载发布是否已跨过代次 CAS 提交点。 */
    enum class PublishStage : std::uint8_t
    {
        /** @brief 尚未跨过代次提交点，外部配置文件可以安全回滚。 */
        BeforeCommit,
        /** @brief 已跨过代次提交点，外部配置文件不得再回滚到旧代次。 */
        Committed,
    };

    /** @brief 发布结果及所处的不可逆提交阶段。 */
    struct PublishReport final
    {
        /** @brief 发布和本地收尾的结果；成功时无错误。 */
        Outcome Result{};
        /** @brief 返回结果时所处的提交阶段。 */
        PublishStage Stage{PublishStage::BeforeCommit};
    };
    /** @brief 已准备但尚未发布的 Reload 代次。 */
    using PreparedReload = Prism::Application::Reload::PreparedGenerationReload;
    /** @brief 共享只读运行时代次快照。 */
    using SharedRuntimeSnapshot = Prism::Application::SharedRuntimeGenerationSnapshot;

    /**
     * @brief 失败时排空完整候选图；未完成退休的 owner 交 RuntimeState 重试。
     * @param State 借用至等待结束的运行时；可空。
     * @param Candidate 按值接管的候选快照；可空。
     * @param Cause 排空尝试结束后返回的失败原因。
     * @return 等待候选回滚与排空结束后返回 Cause。
     */
    [[nodiscard]] inline auto Abort(const std::shared_ptr<RuntimeState>& State,
        SharedRuntimeSnapshot Candidate, const Failure Cause)
        -> Net::awaitable<Outcome>
    {
        if (Candidate)
        {
            if (Candidate->Accounts.IdentityPreparation)
            {
                Candidate->Accounts.IdentityPreparation->Rollback();
            }
            if (Candidate->Accounts.RuntimeTransaction)
            {
                Candidate->Accounts.RuntimeTransaction->Rollback();
            }
            const auto Retired = co_await Candidate->DrainOwnedServices();
            if (!Retired && State)
            {
                State->RetiredGenerationSnapshots.push_back(std::move(Candidate));
                State->ObservationFailures.fetch_add(1, std::memory_order_relaxed);
                Prism::Application::Shutdown::ScheduleGenerationReaper(State);
            }
        }
        co_return std::unexpected(Cause);
    }

    /**
     * @brief ValidateOnly 仅在完整候选图完成排空后返回成功终态。
     * @param State 按值持有的运行时；可空。
     * @param Candidate 按值接管的候选快照；可空。
     * @return 等待候选排空结束；成功时无值，失败时返回首因。
     */
    [[nodiscard]] inline auto DrainValidated(std::shared_ptr<RuntimeState> State,
        SharedRuntimeSnapshot Candidate)
        -> Net::awaitable<Outcome>
    {
        if (!Candidate)
        {
            co_return std::unexpected(Failure{Prism::Fault::Code::Blocked});
        }
        if (Candidate->Accounts.IdentityPreparation)
        {
            Candidate->Accounts.IdentityPreparation->Rollback();
        }
        if (Candidate->Accounts.RuntimeTransaction)
        {
            Candidate->Accounts.RuntimeTransaction->Rollback();
        }
        const auto Result = co_await Candidate->DrainOwnedServices();
        if (!Result && State)
        {
            State->RetiredGenerationSnapshots.push_back(std::move(Candidate));
            State->ObservationFailures.fetch_add(1, std::memory_order_relaxed);
            Prism::Application::Shutdown::ScheduleGenerationReaper(State);
            co_return std::unexpected(Result.error());
        }
        co_return Outcome{};
    }

    /**
     * @brief CAS 后本地收尾失败时保留首因并停止已不一致的运行时。
     * @param State 同步借用的运行时；可空。
     * @param Cause 本地收尾失败的首因。
     * @return 已保存的首个失败原因；State 为空时返回 Cause。
     */
    [[nodiscard]] inline auto FailCommittedReload(const std::shared_ptr<RuntimeState>& State,
        const Failure Cause)
        -> Outcome
    {
        if (!State)
        {
            return std::unexpected(Cause);
        }
        const auto Recorded = State->RecordShutdownFailure(Cause);
        State->StopForFatal();
        return std::unexpected(Recorded);
    }

    /**
     * @brief 只重试 publication gate 的瞬时竞争；所有等待共享原始命令 deadline。
     * @param State 借用至等待结束的运行时；缺 publisher 时返回 Blocked。
     * @param Prepared 借用至等待结束的待发布代次及其 deadline。
     * @return 等待 gate 受理或失败；受理时无值，否则返回 typed failure。
     */
    [[nodiscard]] inline auto PublishUntilDeadline(const std::shared_ptr<RuntimeState>& State,
        PreparedReload& Prepared)
        -> Net::awaitable<Outcome>
    {
        if (!State || !State->GenerationPublisher)
        {
            co_return std::unexpected(Failure{Prism::Fault::Code::Blocked});
        }
        for (;;)
        {
            const auto Published = State->GenerationPublisher->Publish(Prepared.Token);
            if (Published)
            {
                co_return Outcome{};
            }
            if (Published.error() != Prism::Runtime::GenPublish::PublishError::AdmissionBusy)
            {
                co_return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
            }
            if (std::chrono::steady_clock::now() >= Prepared.Deadline)
            {
                co_return std::unexpected(Failure{Prism::Fault::Code::Timeout});
            }
            Net::steady_timer Retry(co_await Net::this_coro::executor);
            Retry.expires_after(std::chrono::milliseconds(1));
            boost::system::error_code WaitError;
            co_await Retry.async_wait(Net::redirect_error(Net::use_awaitable, WaitError));
            if (WaitError)
            {
                co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(WaitError)));
            }
            if (State->Phase.load(std::memory_order_acquire) != RuntimePhase::Ready)
            {
                co_return std::unexpected(Failure{Prism::Fault::Code::Canceled});
            }
        }
    }

    /**
     * @brief CAS 成功后提交已冻结身份映射并登记旧代 snapshot 的 retirement owner。
     * @param State 同步借用的运行时；可空。
     * @param Prepared 同步借用的已发布代次；其 Current 可空。
     * @return 运行时发布完成时无值，否则返回已记录首因。
     */
    [[nodiscard]] inline auto FinishCommittedReload(const std::shared_ptr<RuntimeState>& State,
        PreparedReload& Prepared)
        -> Outcome
    {
        if (!State || !Prepared.Current)
        {
            return FailCommittedReload(State, Failure{Prism::Fault::Code::Blocked});
        }
        if (!Prepared.Identity || !Prepared.Candidate || !Prepared.Candidate->Services.Session ||
            !Prepared.Candidate->Services.UseState ||
            Prepared.Candidate->Services.Session->GenerationUseState !=
                Prepared.Candidate->Services.UseState ||
            !State->Diagnose)
        {
            return FailCommittedReload(State, Failure{Prism::Fault::Code::Blocked});
        }
        const auto& CandidateSession = Prepared.Candidate->Services.Session;
        const auto Epoch = CandidateSession->ProcessContext.RenderEpoch();
        const auto EpochPublished = Epoch &&
            Prepared.WorkerContexts.size() == Prepared.Candidate->Services.WorkerSessions.size() &&
            State->Diagnose->PublishEpoch(Epoch);
        State->RetiredGenerationSnapshots.push_back(Prepared.Current);
        if (!EpochPublished)
        {
            return FailCommittedReload(State, Failure{Prism::Fault::Code::Blocked});
        }
        const auto IdentityCommitted = Prepared.Identity->Commit();
        if (!IdentityCommitted)
        {
            return FailCommittedReload(State, IdentityCommitted.error());
        }
        State->ReleaseInitialContextPins();
        State->Services = CandidateSession;
        State->ProviderBindings = Prepared.Candidate->Services.Providers;
        State->Generation = Prepared.Candidate->Generation;
        State->Accounts = Prepared.Candidate->Accounts;
        State->DiagnoseFlushInterval = std::chrono::milliseconds{Epoch->Value().Settings.FlushIntervalMs};
        try
        {
            OperationsManagementQueries::ConfigureHistory(*State);
            Prism::Application::Shutdown::ArmDiagnoseFlush(State);
        }
        catch (...)
        {
            return FailCommittedReload(State,
                Prism::Application::CommandOperationOwner::FailureFromException(std::current_exception()));
        }
        Prism::Application::Shutdown::ScheduleGenerationReaper(State);
        (void)Prism::Diagnose::Info(CandidateSession->ProcessContext, "[PrismReload] (Gen:{} -> {})",
            Prepared.Current->Id().Value(), Prepared.Candidate->Id().Value());
        return {};
    }

    /**
     * @brief 在跨过提交点前校验本地收尾所需的会话、诊断与 worker 上下文前提。
     * @param State 同步借用的运行时；可空。
     * @param Prepared 同步借用的待发布代次。
     * @return 前提全部满足返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto CanCommitReloadLocally(const std::shared_ptr<RuntimeState>& State,
        const PreparedReload& Prepared) noexcept
        -> bool
    {
        if (!State || !Prepared.Current || !Prepared.Identity || !Prepared.Candidate ||
            !Prepared.Candidate->Services.Session || !Prepared.Candidate->Services.UseState ||
            Prepared.Candidate->Services.Session->GenerationUseState !=
                Prepared.Candidate->Services.UseState ||
            !State->Diagnose)
        {
            return false;
        }
        const auto& CandidateSession = Prepared.Candidate->Services.Session;
        const auto Epoch = CandidateSession->ProcessContext.RenderEpoch();
        return Epoch && Prepared.WorkerContexts.size() == Prepared.Candidate->Services.WorkerSessions.size();
    }

    /**
     * @brief 完成一次 Reload publication 并返回是否已跨过不可逆提交点。
     * @param State 借用至等待结束的运行时；可空。
     * @param Prepared 按值接管的已准备 Reload 代次。
     * @return 等待发布或失败回滚结束，返回结果与提交阶段。
     */
    [[nodiscard]] inline auto PublishPreparedReloadWithStage(const std::shared_ptr<RuntimeState>& State,
        PreparedReload Prepared)
        -> Net::awaitable<PublishReport>
    {
        if (!State || !Prepared.Candidate || !Prepared.Current || !Prepared.Identity)
        {
            const auto Aborted =
                co_await Abort(State, std::move(Prepared.Candidate), Failure{Prism::Fault::Code::Blocked});
            co_return PublishReport{Aborted, PublishStage::BeforeCommit};
        }
        if (!Prepared.Candidate->Accounts.RuntimeTransaction || !CanCommitReloadLocally(State, Prepared))
        {
            const auto Aborted =
                co_await Abort(State, std::move(Prepared.Candidate), Failure{Prism::Fault::Code::Blocked});
            co_return PublishReport{Aborted, PublishStage::BeforeCommit};
        }
        const auto RuntimePublished = Prepared.Candidate->Accounts.RuntimeTransaction->Publish();
        if (!RuntimePublished)
        {
            const auto Aborted = co_await Abort(State, std::move(Prepared.Candidate), RuntimePublished.error());
            co_return PublishReport{Aborted, PublishStage::BeforeCommit};
        }
        const auto Published = co_await PublishUntilDeadline(State, Prepared);
        if (!Published)
        {
            const auto Aborted = co_await Abort(State, std::move(Prepared.Candidate), Published.error());
            co_return PublishReport{Aborted, PublishStage::BeforeCommit};
        }
        Prepared.Candidate->Accounts.RuntimeTransaction->Finalize();
        co_return PublishReport{FinishCommittedReload(State, Prepared), PublishStage::Committed};
    }

    /**
     * @brief 完成一次 Reload publication；失败候选仍由同一 owner 真实 Drain。
     * @param State 借用至等待结束的运行时；可空。
     * @param Prepared 按值接管的已准备 Reload 代次。
     * @return 等待发布或失败回滚结束；成功时无值，否则返回 typed failure。
     */
    [[nodiscard]] inline auto PublishPreparedReload(const std::shared_ptr<RuntimeState>& State,
        PreparedReload Prepared)
        -> Net::awaitable<Outcome>
    {
        const auto Report = co_await PublishPreparedReloadWithStage(State, std::move(Prepared));
        co_return Report.Result;
    }

} // namespace Prism::Application::Reload::PublicationTransaction
