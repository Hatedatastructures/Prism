/**
 * @file Generation.hpp
 * @brief 准备 Reload generation、worker ACK 与账户身份事务，不发布 live 状态。
 */
#pragma once

#include <Prism/Application/Account/AcctIdReg.hpp>
#include <Prism/Application/Operations/Detail/CmdOwner.hpp>
#include <Prism/Application/RunGenSnap.hpp>
#include <Prism/Application/Startup/Detail/AppState.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Foundation/Utility/Diagnose/LogContext.hpp>
#include <Prism/Runtime/GenPublish.hpp>
#include <Prism/Runtime/WorkGroup.hpp>

#include <boost/asio/awaitable.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <exception>
#include <memory>
#include <utility>
#include <vector>

namespace Prism::Application::Reload
{

    namespace Net = boost::asio;
    using RuntimeState = Prism::Application::App::AppState;
    using RuntimeSnapshot = Prism::Application::RunGenSnap;
    using SharedRuntimeSnapshot = Prism::Application::SharedRuntimeGenerationSnapshot;
    using Failure = Prism::Fault::Failure;
    using LogContext = Prism::Diagnose::LogContext;
    using PublicationToken = Prism::Runtime::GenPublish::PrepareToken;
    using IdentityPreparation = Prism::Application::AccountIdentityPreparation;

    /** @brief 进入 Reload 命令后由同一个协程 owner 持有的候选工作。 */
    struct ReloadWork final
    {
        /** @brief 待准备并在成功时移交的候选快照。 */
        SharedRuntimeSnapshot Candidate;
        /** @brief 发起命令时要求的当前代次。 */
        Prism::GenerationId Base{};
        /** @brief 本次命令的关联标识。 */
        Prism::RequestId Correlation{};
        /** @brief worker 准备使用的命令截止时间。 */
        std::chrono::steady_clock::time_point Deadline;
    };

    /** @brief worker 与发布器共同确认后可交给唯一 CAS 发布者的完整事务。 */
    struct PreparedGenerationReload final
    {
        /** @brief 准备完成的候选快照。 */
        SharedRuntimeSnapshot Candidate;
        /** @brief 准备时观察到的当前快照。 */
        SharedRuntimeSnapshot Current;
        /** @brief 发布器准备的单次发布令牌。 */
        PublicationToken Token;
        /** @brief 已暂存提交的账户身份事务。 */
        std::shared_ptr<IdentityPreparation> Identity;
        /** @brief 候选代次中各 worker 使用的诊断上下文。 */
        std::vector<LogContext> WorkerContexts;
        /** @brief 原命令的截止时间。 */
        std::chrono::steady_clock::time_point Deadline;
    };

    /** @brief 只含一次 worker prepare 所需的 generation 与命令 deadline。 */
    struct WorkerPreparationRequest final
    {
        /** @brief 准备时要求的当前代次。 */
        Prism::GenerationId Base{};
        /** @brief 按值持有的候选快照。 */
        SharedRuntimeSnapshot Candidate;
        /** @brief 检查准备结果时使用的截止时间。 */
        std::chrono::steady_clock::time_point Deadline;
    };

    /** @brief 为发布器固定同一当前 generation 与完整候选账户成员集合。 */
    struct PublicationPreparationRequest final
    {
        /** @brief 发布器准备时使用的当前快照。 */
        SharedRuntimeSnapshot Current;
        /** @brief 发布器准备时使用的候选快照。 */
        SharedRuntimeSnapshot Candidate;
    };

    /**
     * @brief 将发布器的准备错误映射为稳定的管理接口失败。
     * @param Error 发布器返回的准备错误。
     * @return 容量限制映射为 ResourceUnavailable，关闭映射为 Canceled，其余映射为 InvalidArgument。
     */
    [[nodiscard]] inline auto
    MapPublicationPrepareError(const Prism::Runtime::GenPublish::PrepareError Error) noexcept
        -> Failure
    {
        if (Error == Prism::Runtime::GenPublish::PrepareError::RetentionLimit ||
            Error == Prism::Runtime::GenPublish::PrepareError::AccountLimit ||
            Error == Prism::Runtime::GenPublish::PrepareError::RevocationLimit)
        {
            return Failure{Prism::Fault::Code::ResourceUnavailable};
        }
        if (Error == Prism::Runtime::GenPublish::PrepareError::Closed)
        {
            return Failure{Prism::Fault::Code::Canceled};
        }
        return Failure{Prism::Fault::Code::InvalidArgument};
    }

    /**
     * @brief 准备单次发布令牌，不改变当前发布状态。
     * @param State 同步借用的运行时状态，可为空。
     * @param Request 同步借用的当前与候选快照。
     * @return 成功返回令牌；缺少资源或发布器准备失败时返回错误。
     */
    [[nodiscard]] inline auto PreparePublication(const std::shared_ptr<RuntimeState>& State,
                                                 const PublicationPreparationRequest& Request)
        -> std::expected<PublicationToken, Failure>
    {
        if (!State || !State->GenerationPublisher || !Request.Current || !Request.Candidate ||
            !Request.Candidate->Accounts.Store)
        {
            return std::unexpected(Failure{Prism::Fault::Code::Blocked});
        }
        const Prism::Foundation::GenerationPin CurrentPin = Request.Current;
        const Prism::Foundation::GenerationPin CandidatePin = Request.Candidate;
        const auto Token = State->GenerationPublisher->Prepare(
            CurrentPin, CandidatePin, Request.Candidate->Accounts.Store->AccountIds());
        if (!Token)
        {
            return std::unexpected(MapPublicationPrepareError(Token.error()));
        }
        return *Token;
    }

    /**
     * @brief 按回执顺序核对 worker 身份和候选代次。
     * @param Request 同步借用的准备请求；候选快照须非空。
     * @param Acknowledgements 同步借用的 worker 准备回执。
     * @return 所有提供的回执均匹配时成功；任一回执不匹配时返回 ResourceUnavailable。
     * @note 空回执集合也返回成功，本函数不单独检查回执数量。
     */
    [[nodiscard]] inline auto
    ValidateWorkerAcknowledgements(const WorkerPreparationRequest& Request,
                                   const std::vector<Prism::Runtime::GenerationPrepareAck>& Acknowledgements)
        -> std::expected<void, Failure>
    {
        for (std::size_t Index = 0; Index < Acknowledgements.size(); ++Index)
        {
            const auto ExpectedWorker = Prism::WorkerId{static_cast<std::uint64_t>(Index + 1U)};
            const auto& Ack = Acknowledgements[Index];
            if (Ack.Worker != ExpectedWorker || Ack.Base != Request.Base ||
                Ack.Candidate != Request.Candidate->Id() ||
                Ack.Status != Prism::Runtime::GenerationPrepareStatus::Prepared)
            {
                return std::unexpected(Failure{Prism::Fault::Code::ResourceUnavailable});
            }
        }
        return {};
    }

    /**
     * @brief 收集并核验 worker 的候选代次准备回执。
     * @param State 借用的运行时状态，须有效至协程结束。
     * @param Request 借用的准备请求，须有效至协程结束。
     * @return 等待准备结束；回执通过校验时成功，资源缺失、准备失败、停机或超时时返回错误。
     */
    [[nodiscard]] inline auto PrepareWorkers(const std::shared_ptr<RuntimeState>& State,
                                             const WorkerPreparationRequest& Request)
        -> Net::awaitable<std::expected<void, Failure>>
    {
        if (!State || !State->Process || !Request.Candidate)
        {
            co_return std::unexpected(Failure{Prism::Fault::Code::Blocked});
        }
        const Prism::Foundation::GenerationPin CandidatePin = Request.Candidate;
        const auto Acknowledgements =
            co_await State->Process->Workers().PrepareGeneration(Request.Base, CandidatePin);
        if (!Acknowledgements)
        {
            co_return std::unexpected(Acknowledgements.error());
        }
        if (State->Phase.load(std::memory_order_acquire) != RuntimePhase::Ready)
        {
            co_return std::unexpected(Failure{Prism::Fault::Code::Canceled});
        }
        if (std::chrono::steady_clock::now() >= Request.Deadline)
        {
            co_return std::unexpected(Failure{Prism::Fault::Code::Timeout});
        }
        co_return ValidateWorkerAcknowledgements(Request, *Acknowledgements);
    }

    /**
     * @brief 预留退休快照容量并暂存账户身份事务。
     * @param State 同步借用的运行时状态，可为空。
     * @param Candidate 同步借用的候选快照，可为空。
     * @return 成功返回身份事务；资源缺失、停机或暂存失败时返回错误。
     */
    [[nodiscard]] inline auto StageIdentityAndRetirement(const std::shared_ptr<RuntimeState>& State,
                                                         const SharedRuntimeSnapshot& Candidate)
        -> std::expected<std::shared_ptr<IdentityPreparation>, Failure>
    {
        if (!State || !Candidate)
        {
            return std::unexpected(Failure{Prism::Fault::Code::Blocked});
        }
        try
        {
            State->RetiredGenerationSnapshots.reserve(State->RetiredGenerationSnapshots.size() + 1U);
        }
        catch (...)
        {
            return std::unexpected(
                Prism::Application::CommandOperationOwner::FailureFromException(std::current_exception()));
        }
        if (State->Phase.load(std::memory_order_acquire) != RuntimePhase::Ready)
        {
            return std::unexpected(Failure{Prism::Fault::Code::Canceled});
        }
        auto Identity = Candidate->Accounts.IdentityPreparation;
        if (!Identity)
        {
            return std::unexpected(Failure{Prism::Fault::Code::Blocked});
        }
        const auto Staged = Identity->StageCommit();
        if (!Staged)
        {
            return std::unexpected(Staged.error());
        }
        if (!Candidate->Accounts.RuntimeTransaction)
        {
            return std::unexpected(Failure{Prism::Fault::Code::Blocked});
        }
        return Identity;
    }

    /**
     * @brief 发布前复制候选代次的 worker 诊断上下文。
     * @param State 同步借用的运行时状态，可为空。
     * @param Candidate 同步借用的候选快照，可为空。
     * @return 成功返回上下文集合；资源缺失、状态不一致或分配失败时返回错误。
     */
    [[nodiscard]] inline auto PrepareWorkerContexts(const std::shared_ptr<RuntimeState>& State,
                                                    const SharedRuntimeSnapshot& Candidate)
        -> std::expected<std::vector<LogContext>, Failure>
    {
        if (!State || !State->Process || !Candidate || !Candidate->Services.Session ||
            !Candidate->Services.UseState ||
            Candidate->Services.Session->GenerationUseState != Candidate->Services.UseState ||
            Candidate->Services.WorkerSessions.size() != State->Process->Workers().Size())
        {
            return std::unexpected(Failure{Prism::Fault::Code::Blocked});
        }
        const auto Epoch = Candidate->Services.Session->ProcessContext.RenderEpoch();
        if (!Epoch || Candidate->Services.Session->ProcessContext.Failed())
        {
            return std::unexpected(Failure{Prism::Fault::Code::ResourceUnavailable});
        }
        std::vector<LogContext> Contexts;
        try
        {
            Contexts.reserve(Candidate->Services.WorkerSessions.size());
            for (const auto& Worker : Candidate->Services.WorkerSessions)
            {
                if (Worker.GenerationUseState != Candidate->Services.UseState ||
                    Worker.ProcessContext.Failed() || Worker.ProcessContext.RenderEpoch() != Epoch)
                {
                    return std::unexpected(Failure{Prism::Fault::Code::Blocked});
                }
                Contexts.push_back(Worker.ProcessContext);
            }
        }
        catch (...)
        {
            return std::unexpected(
                Prism::Application::CommandOperationOwner::FailureFromException(std::current_exception()));
        }
        return Contexts;
    }

    /**
     * @brief 准备候选代次发布事务，不写当前发布状态。
     * @param State 借用的运行时状态，须有效至协程结束。
     * @param[in,out] Work 借用的候选工作，须有效至协程结束；成功时移出候选快照。
     * @return 等待准备结束；成功返回可发布事务，资源、代次或准备失败时返回错误。
     */
    [[nodiscard]] inline auto PrepareGenerationReload(const std::shared_ptr<RuntimeState>& State,
                                                      ReloadWork& Work)
        -> Net::awaitable<std::expected<PreparedGenerationReload, Failure>>
    {
        if (!State || !State->Process || !State->GenerationPublisher || !Work.Candidate)
        {
            co_return std::unexpected(Failure{Prism::Fault::Code::Blocked});
        }
        if (State->Phase.load(std::memory_order_acquire) != RuntimePhase::Ready)
        {
            co_return std::unexpected(Failure{Prism::Fault::Code::Canceled});
        }
        const auto Current = State->ActiveGenerationSnapshot();
        if (!Current || Current->Id() != Work.Base)
        {
            co_return std::unexpected(Failure{Prism::Fault::Code::InvalidArgument});
        }
        const auto Token = PreparePublication(State, PublicationPreparationRequest{Current, Work.Candidate});
        if (!Token)
        {
            co_return std::unexpected(Token.error());
        }
        const auto Workers = co_await PrepareWorkers(
            State, WorkerPreparationRequest{Work.Base, Work.Candidate, Work.Deadline});
        if (!Workers)
        {
            co_return std::unexpected(Workers.error());
        }
        const auto WorkerContexts = PrepareWorkerContexts(State, Work.Candidate);
        if (!WorkerContexts)
        {
            co_return std::unexpected(WorkerContexts.error());
        }
        const auto Identity = StageIdentityAndRetirement(State, Work.Candidate);
        if (!Identity)
        {
            co_return std::unexpected(Identity.error());
        }
        co_return PreparedGenerationReload{std::move(Work.Candidate),  Current,      *Token, *Identity,
                                           std::move(*WorkerContexts), Work.Deadline};
    }

} // namespace Prism::Application::Reload
