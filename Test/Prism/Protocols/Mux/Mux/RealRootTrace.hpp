#pragma once

/**
 * @file RealRootTrace.hpp
 * @brief 真实 Mux 矩阵的可选低开销传输进度状态。
 */

#include <atomic>
#include <chrono>
#include <cstdint>
#include <string_view>

namespace Prism::Testing::MuxRealRoot
{
    enum class RealTransferStage : std::uint8_t
    {
        Idle,
        AwaitStart,
        StartReceived,
        Writing,
        Reading,
        AwaitEnd,
        Complete,
        Failed,
        Cancelled,
    };

    struct RealTraceState final
    {
        bool Enabled{false};
        bool StageOnly{false};
        std::atomic<RealTransferStage> Stage{RealTransferStage::Idle};
        std::atomic<std::int64_t> StageStartedNanoseconds{0};
        std::atomic<bool> StartPosted{false};
        std::atomic<bool> StartDelivered{false};
        std::atomic<bool> StartReceived{false};
        std::atomic<bool> EndPosted{false};
        std::atomic<bool> EndDelivered{false};
        std::atomic<bool> EndReceived{false};
        std::atomic<std::uint64_t> WriteBytes{0};
        std::atomic<std::uint64_t> ReadBytes{0};

        inline auto SetStage(const RealTransferStage Value) noexcept -> void
        {
            if (!StageOnly)
            {
                const auto Now = std::chrono::duration_cast<std::chrono::nanoseconds>(
                    std::chrono::steady_clock::now().time_since_epoch());
                StageStartedNanoseconds.store(Now.count(), std::memory_order_release);
            }
            Stage.store(Value, std::memory_order_release);
        }
    };

    [[nodiscard]] inline auto RealTransferStageName(const RealTransferStage Stage) noexcept
        -> std::string_view
    {
        switch (Stage)
        {
        case RealTransferStage::Idle:
            return "idle";
        case RealTransferStage::AwaitStart:
            return "await-start";
        case RealTransferStage::StartReceived:
            return "start-received";
        case RealTransferStage::Writing:
            return "writing";
        case RealTransferStage::Reading:
            return "reading";
        case RealTransferStage::AwaitEnd:
            return "await-end";
        case RealTransferStage::Complete:
            return "complete";
        case RealTransferStage::Failed:
            return "failed";
        case RealTransferStage::Cancelled:
            return "cancelled";
        }
        return "unknown";
    }
} // namespace Prism::Testing::MuxRealRoot
