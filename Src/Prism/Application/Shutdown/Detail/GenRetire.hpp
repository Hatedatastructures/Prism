/**
 * @file GenRetire.hpp
 * @brief 应用停机时按真实物理回执退休活动与历史 generation owner。
 * @details 保留首因并继续处理各代次。
 */
#pragma once

#include <Prism/Application/RunGenSnap.hpp>
#include <Prism/Application/Shutdown/Detail/BoundOp.hpp>
#include <Prism/Application/Shutdown/Detail/Types.hpp>
#include <Prism/Application/Startup/Detail/AppState.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
#include <system_error>
#include <utility>

namespace Prism::Application::Shutdown::GenerationRetirement
{
    namespace Net = boost::asio;
    /** @brief generation 排空和退休操作使用的基础失败类型。 */
    using Failure = Prism::Fault::Failure;

    /** @brief 持有配置代次退休过程的运行时、期限和首个失败。 */
    struct GenerationRetirementRun final
    {
        /** @brief 退休期间保活的应用运行时状态。 */
        std::shared_ptr<App::AppState> Runtime;
        /** @brief 所有 generation 共用的绝对截止期限。 */
        ShutdownDeadline Deadline;
        /** @brief 需要跨代次保留的首个持久失败。 */
        std::optional<Failure> FirstFailure;
    };

    /**
     * @brief 检查失败是否允许继续重试。
     * @param Cause 本轮排空或退休失败。
     * @return 失败码为 Canceled、WouldBlock 或 Blocked 时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto IsRetryableAttemptFailure(const Failure Cause) noexcept
        -> bool
    {
        return Cause.Failed() &&
            (Cause.Code == Prism::Fault::Code::Canceled || Cause.Code == Prism::Fault::Code::WouldBlock ||
             Cause.Code == Prism::Fault::Code::Blocked);
    }

    /**
     * @brief 保留首个非取消、非阻塞的失败。
     * @param FirstFailure 要更新的首个失败槽位；已有值时不覆盖。
     * @param Cause 本次观察到的失败。
     */
    inline auto PreserveFirstFailure(std::optional<Failure>& FirstFailure, const Failure Cause)
        -> void
    {
        if (!FirstFailure && Cause.Failed() && Cause.Code != Prism::Fault::Code::Canceled &&
            Cause.Code != Prism::Fault::Code::WouldBlock)
        {
            FirstFailure = Cause;
        }
    }

    /**
     * @brief 保留非重试性尝试失败。
     * @param FirstFailure 要更新的首个失败槽位。
     * @param Cause 本次排空尝试失败。
     */
    inline auto PreserveAttemptFailure(std::optional<Failure>& FirstFailure, const Failure Cause)
        -> void
    {
        if (!IsRetryableAttemptFailure(Cause))
        {
            PreserveFirstFailure(FirstFailure, Cause);
        }
    }

    /**
     * @brief 记录 owner 的持久排空失败并更新首个失败槽位。
     * @param FirstFailure 要更新的首个失败槽位。
     * @param State 调用期间有效的应用状态，接收退休失败记录。
     * @param Owner 调用期间有效的 generation owner，提供持久排空失败。
     * @return owner 报告持久失败时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto PreserveOwnerFailure(std::optional<Failure>& FirstFailure,
                                                   const std::shared_ptr<App::AppState>& State,
                                                   const SharedRuntimeGenerationSnapshot& Owner)
        -> bool
    {
        const auto Cause = Owner->FirstDrainFailure();
        if (!Cause)
        {
            return false;
        }
        State->RecordGenerationRetirementFailure(Owner->Id(), *Cause);
        PreserveFirstFailure(FirstFailure, *Cause);
        return true;
    }

    /**
     * @brief 排空一个 generation 快照拥有的服务。
     * @param Owner 要排空的 generation owner。
     * @return 等待排空结束并交付结果；owner 为空时返回 Blocked。
     */
    [[nodiscard]] inline auto DrainSnapshot(SharedRuntimeGenerationSnapshot Owner)
        -> Net::awaitable<ShutdownOutcome>
    {
        if (!Owner)
        {
            co_return std::unexpected(Failure{Prism::Fault::Code::Blocked});
        }
        co_return co_await Owner->DrainOwnedServices();
    }

    /** @brief 记录一次运行时快照排空和实物退休的结果。 */
    struct SnapshotDrainAttempt final
    {
        /** @brief drain 协程是否已经完成。 */
        bool Completed{false};
        /** @brief owner 是否已确认物理退休。 */
        bool PhysicallyRetired{false};
        /** @brief 本轮最终排空结果。 */
        ShutdownOutcome Outcome{};
        /** @brief owner 记录的持久排空失败。 */
        std::optional<Failure> DurableFailure;
    };

    /**
     * @brief 取得未退休尝试的错误。
     * @param Outcome 本轮排空结果。
     * @return 失败时返回原错误，成功但仍未退休时返回 Blocked。
     */
    [[nodiscard]] inline auto AttemptFailureOrBlocked(const ShutdownOutcome& Outcome) noexcept
        -> Failure
    {
        if (!Outcome)
        {
            return Outcome.error();
        }
        return Failure{Prism::Fault::Code::Blocked};
    }

    /**
     * @brief 在截止期限前排空并等待 generation 物理退休。
     * @param State 接收退休失败记录的应用状态，须有效至等待结束。
     * @param Deadline 本次尝试共用的绝对截止期限。
     * @param Owner 要排空并等待退休的 generation owner，须有效至等待结束。
     * @return 等待单轮重试循环结束，并返回完成、物理退休和失败状态。
     */
    [[nodiscard]] inline auto
    DrainSnapshotUntilRetired(const std::shared_ptr<App::AppState>& State,
                              const ShutdownDeadline Deadline, const SharedRuntimeGenerationSnapshot& Owner)
        -> Net::awaitable<SnapshotDrainAttempt>
    {
        SnapshotDrainAttempt Attempt;
        if (!State || !Owner)
        {
            Attempt.Completed = true;
            Attempt.Outcome = std::unexpected(Failure{Prism::Fault::Code::Blocked});
            co_return Attempt;
        }

        auto Executor = co_await Net::this_coro::executor;
        auto RetryTimer = Net::steady_timer(Executor);
        auto FirstAttemptFailure = std::optional<Failure>{};
        for (;;)
        {
            if (Attempt.Completed)
            {
                Attempt.PhysicallyRetired = Owner->PhysicalRetirementComplete();
                Attempt.DurableFailure = Owner->FirstDrainFailure();
            }
            if (Attempt.Completed && Attempt.PhysicallyRetired)
            {
                if (Attempt.DurableFailure)
                {
                    Attempt.Outcome = std::unexpected(*Attempt.DurableFailure);
                }
                else if (FirstAttemptFailure)
                {
                    Attempt.Outcome = std::unexpected(*FirstAttemptFailure);
                }
                else
                {
                    Attempt.Outcome = ShutdownOutcome{};
                }
                co_return Attempt;
            }
            if (std::chrono::steady_clock::now() >= Deadline)
            {
                if (Attempt.DurableFailure)
                {
                    Attempt.Outcome = std::unexpected(*Attempt.DurableFailure);
                }
                else if (FirstAttemptFailure)
                {
                    Attempt.Outcome = std::unexpected(*FirstAttemptFailure);
                }
                else
                {
                    Attempt.Outcome = std::unexpected(
                        Failure{Prism::Fault::Code::Timeout, std::make_error_code(std::errc::timed_out)});
                }
                co_return Attempt;
            }

            auto Operation = DrainSnapshot(Owner);
            const auto Wait = co_await ShutdownOperation::Await(
                ShutdownOperation::Request{State, Deadline, std::move(Operation)});
            Attempt.Completed = Wait.Completed;
            Attempt.Outcome = Wait.Outcome;
            if (!Wait.Completed)
            {
                Attempt.PhysicallyRetired = false;
                Attempt.DurableFailure.reset();
                Attempt.Outcome = std::unexpected(ShutdownOperation::FailureFromReceipt(Wait));
                co_return Attempt;
            }
            Attempt.PhysicallyRetired = Owner->PhysicalRetirementComplete();
            Attempt.DurableFailure = Owner->FirstDrainFailure();
            if (!Wait.Outcome && !Attempt.DurableFailure)
            {
                PreserveAttemptFailure(FirstAttemptFailure, Wait.Outcome.error());
            }
            if (Attempt.DurableFailure)
            {
                Attempt.Outcome = std::unexpected(*Attempt.DurableFailure);
            }
            if (Attempt.PhysicallyRetired)
            {
                if (Attempt.DurableFailure)
                {
                    Attempt.Outcome = std::unexpected(*Attempt.DurableFailure);
                }
                else if (FirstAttemptFailure)
                {
                    Attempt.Outcome = std::unexpected(*FirstAttemptFailure);
                }
                else
                {
                    Attempt.Outcome = ShutdownOutcome{};
                }
                co_return Attempt;
            }

            const auto RetryAt =
                std::min(Deadline, std::chrono::steady_clock::now() + std::chrono::milliseconds(1));
            RetryTimer.expires_at(RetryAt);
            boost::system::error_code Error;
            co_await RetryTimer.async_wait(Net::redirect_error(Net::use_awaitable, Error));
            if (Error && Error != Net::error::operation_aborted)
            {
                Attempt.Outcome =
                    std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
                co_return Attempt;
            }
        }
    }

    /**
     * @brief 等待周期 generation reaper 在停机期限内退出。
     * @param State 持有 reaper 状态和信号的应用状态，须有效至等待结束。
     * @param Deadline 等待 reaper 退出的绝对截止期限。
     * @return reaper 已退出时成功；计时错误或超时返回对应失败。
     */
    [[nodiscard]] inline auto WaitForReaper(const std::shared_ptr<App::AppState>& State,
                                            const ShutdownDeadline Deadline)
        -> Net::awaitable<ShutdownOutcome>
    {
        while (State->GenerationReaperRunning.load(std::memory_order_acquire))
        {
            State->GenerationReaperSignal.expires_at(Deadline);
            if (!State->GenerationReaperRunning.load(std::memory_order_acquire))
            {
                break;
            }
            boost::system::error_code Error;
            co_await State->GenerationReaperSignal.async_wait(Net::redirect_error(Net::use_awaitable, Error));
            if (Error == Net::error::operation_aborted)
            {
                continue;
            }
            if (Error)
            {
                co_return std::unexpected(Prism::Fault::FromNative(static_cast<std::error_code>(Error)));
            }
            co_return std::unexpected(
                Failure{Prism::Fault::Code::Timeout, std::make_error_code(std::errc::timed_out)});
        }
        co_return ShutdownOutcome{};
    }

    /**
     * @brief 排空并移除当前已可退休的历史 generation。
     * @param State 持有历史 generation 快照的应用状态。
     * @return 所有尝试均无需保留失败时成功，否则返回首个持久失败。
     */
    [[nodiscard]] inline auto ReapRetiredGenerationSnapshots(std::shared_ptr<App::AppState> State)
        -> Net::awaitable<ShutdownOutcome>
    {
        if (!State || State->Phase.load(std::memory_order_acquire) != RuntimePhase::Ready)
        {
            co_return ShutdownOutcome{};
        }
        std::optional<Failure> FirstFailure;
        for (std::size_t Index = 0; Index < State->RetiredGenerationSnapshots.size();)
        {
            if (State->Phase.load(std::memory_order_acquire) != RuntimePhase::Ready)
            {
                break;
            }
            const auto Owner = State->RetiredGenerationSnapshots[Index];
            if (!Owner->CanRetire() || !Owner->Services.UseState->CloseAdmissionIfUnused())
            {
                ++Index;
                continue;
            }
            const auto Result = co_await DrainSnapshot(Owner);
            if (!Owner->PhysicalRetirementComplete())
            {
                if (!PreserveOwnerFailure(FirstFailure, State, Owner))
                {
                    if (!Result)
                    {
                        PreserveAttemptFailure(FirstFailure, Result.error());
                    }
                }
                ++Index;
                continue;
            }
            if (!PreserveOwnerFailure(FirstFailure, State, Owner) && !Result)
            {
                PreserveAttemptFailure(FirstFailure, Result.error());
            }
            const auto Retired = std::find_if(State->RetiredGenerationSnapshots.begin(),
                                              State->RetiredGenerationSnapshots.end(),
                                              [&Owner](const auto& Value) { return Value == Owner; });
            if (Retired == State->RetiredGenerationSnapshots.end())
            {
                PreserveFirstFailure(FirstFailure, Failure{Prism::Fault::Code::Blocked});
                ++Index;
                continue;
            }
            State->RetiredGenerationSnapshots.erase(Retired);
        }
        if (FirstFailure)
        {
            co_return std::unexpected(*FirstFailure);
        }
        co_return ShutdownOutcome{};
    }

    /**
     * @brief 排空活动 generation 并清除其精确发布别名。
     * @param Run 本次退休过程的状态，须有效至等待结束。
     * @param Owner 当前活动 owner，须有效至等待结束。
     * @return 等待排空完成；完成且物理退休时清除对应发布状态。
     */
    [[nodiscard]] inline auto DrainActiveGeneration(GenerationRetirementRun& Run,
                                                    const SharedRuntimeGenerationSnapshot& Owner)
        -> Net::awaitable<void>
    {
        const auto Attempt = co_await DrainSnapshotUntilRetired(Run.Runtime, Run.Deadline, Owner);
        if (!Attempt.Completed)
        {
            PreserveFirstFailure(Run.FirstFailure, AttemptFailureOrBlocked(Attempt.Outcome));
            co_return;
        }
        if (!Attempt.PhysicallyRetired)
        {
            if (!PreserveOwnerFailure(Run.FirstFailure, Run.Runtime, Owner))
            {
                PreserveAttemptFailure(Run.FirstFailure, AttemptFailureOrBlocked(Attempt.Outcome));
            }
            co_return;
        }
        if (!PreserveOwnerFailure(Run.FirstFailure, Run.Runtime, Owner) && !Attempt.Outcome)
        {
            PreserveAttemptFailure(Run.FirstFailure, Attempt.Outcome.error());
        }
        if (!Run.Runtime->GenerationPublisher || !Run.Runtime->GenerationPublisher->Clear())
        {
            PreserveFirstFailure(Run.FirstFailure, Failure{Prism::Fault::Code::Blocked});
            co_return;
        }
        if (Run.Runtime->ProviderBindings == Owner->Services.Providers)
        {
            Run.Runtime->ProviderBindings.reset();
        }
        if (Run.Runtime->Services == Owner->Services.Session)
        {
            Run.Runtime->Services.reset();
        }
    }

    /**
     * @brief 在共用期限内处理全部历史 generation owner。
     * @param Run 本次退休过程的状态，须有效至等待结束。
     * @return 等待各 owner 的排空尝试结束，并移除已物理退休项。
     */
    [[nodiscard]] inline auto DrainRetiredGenerations(GenerationRetirementRun& Run)
        -> Net::awaitable<void>
    {
        auto& Owners = Run.Runtime->RetiredGenerationSnapshots;
        for (std::size_t Index = 0; Index < Owners.size();)
        {
            const auto Owner = Owners[Index];
            const auto Attempt = co_await DrainSnapshotUntilRetired(Run.Runtime, Run.Deadline, Owner);
            if (!Attempt.Completed)
            {
                PreserveFirstFailure(Run.FirstFailure, AttemptFailureOrBlocked(Attempt.Outcome));
                ++Index;
                continue;
            }
            if (!Attempt.PhysicallyRetired)
            {
                if (!PreserveOwnerFailure(Run.FirstFailure, Run.Runtime, Owner))
                {
                    PreserveAttemptFailure(Run.FirstFailure, AttemptFailureOrBlocked(Attempt.Outcome));
                }
                ++Index;
                continue;
            }
            if (!PreserveOwnerFailure(Run.FirstFailure, Run.Runtime, Owner) && !Attempt.Outcome)
            {
                PreserveAttemptFailure(Run.FirstFailure, Attempt.Outcome.error());
            }
            const auto Retired = std::find_if(Owners.begin(), Owners.end(),
                                              [&Owner](const auto& Value) { return Value == Owner; });
            if (Retired == Owners.end())
            {
                PreserveFirstFailure(Run.FirstFailure, Failure{Prism::Fault::Code::Blocked});
                ++Index;
                continue;
            }
            Owners.erase(Retired);
        }
    }

    /**
     * @brief 关闭账户准入后按同一绝对期限排空活动及所有 retired generation。
     * @param State 持有 publisher、活动别名与 retired snapshot owner 的应用状态；引用须有效至协程完成。
     * @param Deadline 本次 shutdown 共用期限；此函数不重置或延长期限。
     * @return 所有 owner 物理退休且无 drain 错误时成功；失败保留首因与 Native。
     *         仅在 drain 协程完成且独立物理回执为真时释放对应 owner，否则保留原 publication/vector。
     * @details 在应用控制 executor 上调用。
     */
    [[nodiscard]] inline auto
    DrainGenerationSnapshots(const std::shared_ptr<App::AppState>& State,
                             const ShutdownDeadline Deadline)
        -> Net::awaitable<ShutdownOutcome>
    {
        if (!State)
        {
            co_return std::unexpected(Failure{Prism::Fault::Code::Blocked});
        }
        const auto Reaper = co_await WaitForReaper(State, Deadline);
        if (!Reaper)
        {
            co_return std::unexpected(Reaper.error());
        }
        GenerationRetirementRun Run{State, Deadline, {}};
        if (!State->GenerationPublisher)
        {
            PreserveFirstFailure(Run.FirstFailure, Failure{Prism::Fault::Code::Blocked});
        }
        else
        {
            const auto ClosedAccounts = State->GenerationPublisher->CloseAllAccounts();
            if (!ClosedAccounts)
            {
                PreserveFirstFailure(Run.FirstFailure, ClosedAccounts.error());
            }
        }
        const auto Active = State->ActiveGenerationSnapshot();
        if (Active)
        {
            co_await DrainActiveGeneration(Run, Active);
        }
        co_await DrainRetiredGenerations(Run);
        if (Run.FirstFailure)
        {
            co_return std::unexpected(*Run.FirstFailure);
        }
        co_return ShutdownOutcome{};
    }
} // namespace Prism::Application::Shutdown::GenerationRetirement
