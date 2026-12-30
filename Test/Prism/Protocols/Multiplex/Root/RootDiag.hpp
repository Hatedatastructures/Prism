/**
 * @file RootDiag.hpp
 * @brief 真实 Mux 根会话测量和诊断阶段记录。
 */
#pragma once

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <string_view>

#include "../State/RootState.hpp"
#include "../State/RootStats.hpp"

namespace Prism::Testing::MuxRealRoot
{
    /**
     * @brief 获取真实根会话模式的诊断名称。
     * @param Mode 要显示的多路复用模式。
     * @return 对应的静态名称；未知值返回 unknown。
     */
    inline auto RealRootModeName(RealRootMode Mode)
        -> std::string_view;

    /**
     * @brief 登记当前 lane 的测量就绪状态。
     * @param State 保存 lane 与共享测量窗口的状态。
     * @return 首次登记或无测量窗口时返回 true；已登记时返回 false。
     */
    inline auto ClaimRealMeasureReady(const std::shared_ptr<RootState>& State)
        -> bool
    {
        if (!State->Window)
        {
            return true;
        }
        bool Expected = false;
        if (!State->ReadyClaimed.compare_exchange_strong(Expected, true, std::memory_order_acq_rel,
                std::memory_order_acquire))
        {
            return false;
        }
        State->MeasureReady.store(true, std::memory_order_release);
        State->Window->Ready.fetch_add(1U, std::memory_order_acq_rel);
        State->Window->ReadyOrFailed.fetch_add(1U, std::memory_order_acq_rel);
        NotifyRealMeasureWindow(State->Window);
        return true;
    }

    /**
     * @brief 为提前失败的 lane 登记就绪或失败计数。
     * @param State 保存 lane 与共享测量窗口的状态。
     * @return 首次登记或无测量窗口时返回 true；已登记时返回 false。
     */
    inline auto ClaimRealMeasureFailureReadiness(const std::shared_ptr<RootState>& State)
        -> bool
    {
        if (!State->Window)
        {
            return true;
        }
        bool Expected = false;
        if (!State->ReadyClaimed.compare_exchange_strong(Expected, true, std::memory_order_acq_rel,
                std::memory_order_acquire))
        {
            return false;
        }
        State->Window->ReadyOrFailed.fetch_add(1U, std::memory_order_acq_rel);
        NotifyRealMeasureWindow(State->Window);
        return true;
    }

    /**
     * @brief 登记 lane 的测量终态并通知等待方。
     * @param State 保存 lane 与共享测量窗口的状态。
     * @param Terminal 要登记的终态。
     * @return 首次登记或无测量窗口时返回 true；已有终态时返回 false。
     */
    inline auto ClaimRealMeasureTerminal(const std::shared_ptr<RootState>& State,
        const RealMeasureTerminal Terminal)
        -> bool
    {
        if (!State->Window)
        {
            return true;
        }
        auto Expected = RealMeasureTerminal::Pending;
        if (!State->MeasureTerminal.compare_exchange_strong(Expected, Terminal, std::memory_order_acq_rel,
                std::memory_order_acquire))
        {
            return false;
        }
        if (Terminal == RealMeasureTerminal::Complete)
        {
            State->Window->MeasureCompleted.fetch_add(1U, std::memory_order_acq_rel);
        }
        else
        {
            State->Window->MeasureFailed.fetch_add(1U, std::memory_order_acq_rel);
        }
        NotifyRealMeasureWindow(State->Window);
        return true;
    }

    /**
     * @brief 读取诊断阶段对应的位标记。
     * @param Stage 需要转换的诊断阶段。
     * @return 该阶段的整数位标记。
     */
    [[nodiscard]] constexpr auto RealDiagnosticStageBit(const RealDiagnosticStage Stage) noexcept
        -> std::uint32_t
    {
        return static_cast<std::uint32_t>(Stage);
    }

    /**
     * @brief 获取诊断阶段的显示名称。
     * @param Stage 需要显示的诊断阶段。
     * @return 对应的静态名称；未知值返回 unknown。
     */
    [[nodiscard]] inline auto RealDiagnosticStageName(const RealDiagnosticStage Stage) noexcept
        -> std::string_view
    {
        switch (Stage)
        {
        case RealDiagnosticStage::Connect:
            return "connect";
        case RealDiagnosticStage::Authenticate:
            return "auth";
        case RealDiagnosticStage::Open:
            return "open";
        case RealDiagnosticStage::Literal:
            return "literal";
        case RealDiagnosticStage::MeasureReady:
            return "measure-ready";
        case RealDiagnosticStage::MeasureGo:
            return "measure-go";
        case RealDiagnosticStage::TransferComplete:
            return "transfer-complete";
        case RealDiagnosticStage::RootFinished:
            return "root-finished";
        case RealDiagnosticStage::Drained:
            return "drain";
        case RealDiagnosticStage::ThreadJoined:
            return "thread-joined";
        case RealDiagnosticStage::WeakExpired:
            return "weak-expired";
        case RealDiagnosticStage::QuotaZero:
            return "quota-zero";
        }
        return "unknown";
    }

    /**
     * @brief 在启用诊断或跟踪时更新传输阶段。
     * @param State 保存诊断开关和传输跟踪的根状态。
     * @param Stage 要记录的传输阶段。
     */
    inline auto SetRealTransferStage(const std::shared_ptr<RootState>& State, const RealTransferStage Stage)
        -> void
    {
        if (!State->Diagnostic && !State->Trace.Enabled)
        {
            return;
        }
        State->Trace.SetStage(Stage);
    }

    /**
     * @brief 首次到达诊断阶段时记录位标记并输出阶段信息。
     * @param State 保存诊断开关、跟踪和已记录阶段的根状态。
     * @param Stage 需要登记的诊断阶段。
     * @note 未启用诊断和跟踪或仅记录传输阶段时不登记。
     */
    inline auto MarkRealDiagnosticStage(const std::shared_ptr<RootState>& State,
        const RealDiagnosticStage Stage)
        -> void
    {
        if (!State->Diagnostic && !State->Trace.Enabled)
        {
            return;
        }
        if (State->Trace.StageOnly)
        {
            return;
        }
        const auto Bit = RealDiagnosticStageBit(Stage);
        const auto Previous = State->DiagnosticStages.fetch_or(Bit, std::memory_order_acq_rel);
        if ((Previous & Bit) != 0U)
        {
            return;
        }
        const auto Mode = RealRootModeName(State->Mode);
        const auto Name = RealDiagnosticStageName(Stage);
        std::printf("real-root-matrix diagnostic-only=1 mode=%.*s round=%zu lane=%zu stage=%.*s\n",
            static_cast<int>(Mode.size()), Mode.data(), State->DiagnosticRound, State->DiagnosticLane,
            static_cast<int>(Name.size()), Name.data());
        std::fflush(stdout);
    }

} // namespace Prism::Testing::MuxRealRoot
