#pragma once

/**
 * @file RootTrace.hpp
 * @brief 真实 Mux 矩阵的可选低开销传输进度状态。
 */

#include <atomic>
#include <chrono>
#include <cstdint>
#include <string_view>

namespace Prism::Testing::MuxRealRoot
{
    /** @brief 表示真实根会话传输所处的阶段。 */
    enum class RealTransferStage : std::uint8_t
    {
        /** @brief 尚未开始传输阶段记录。 */
        Idle,

        /** @brief 正在等待测量开始门控。 */
        AwaitStart,

        /** @brief 已收到测量开始门控。 */
        StartReceived,

        /** @brief 正在写出当前数据块。 */
        Writing,

        /** @brief 正在读取当前数据块回显。 */
        Reading,

        /** @brief 正在等待测量结束门控。 */
        AwaitEnd,

        /** @brief 全部数据块已完成传输。 */
        Complete,

        /** @brief 传输已进入失败终态。 */
        Failed,

        /** @brief 为取消终态预留的阶段值。 */
        Cancelled,
    };

    /** @brief 保存真实根会话测试的阶段追踪状态。 */
    struct RootTrace final
    {
        /** @brief 是否启用传输阶段与事件记录。 */
        bool Enabled{false};

        /** @brief 是否仅记录阶段并跳过时间戳和细分诊断。 */
        bool StageOnly{false};

        /** @brief 最近一次记录的传输阶段。 */
        std::atomic<RealTransferStage> Stage{RealTransferStage::Idle};

        /** @brief 最近一次阶段更新的 steady clock 纳秒时间。 */
        std::atomic<std::int64_t> StageStartedNanoseconds{0};

        /** @brief 是否已尝试投递开始门控。 */
        std::atomic<bool> StartPosted{false};

        /** @brief 开始门控是否已进入测量通道。 */
        std::atomic<bool> StartDelivered{false};

        /** @brief 测量协程是否已收到开始门控。 */
        std::atomic<bool> StartReceived{false};

        /** @brief 是否已尝试投递结束门控。 */
        std::atomic<bool> EndPosted{false};

        /** @brief 结束门控是否已进入测量通道。 */
        std::atomic<bool> EndDelivered{false};

        /** @brief 测量协程是否已收到结束门控。 */
        std::atomic<bool> EndReceived{false};

        /** @brief 已累计写出的成功字节数。 */
        std::atomic<std::uint64_t> WriteBytes{0};

        /** @brief 已累计读到的成功字节数。 */
        std::atomic<std::uint64_t> ReadBytes{0};

        /**
         * @brief 更新传输阶段。
         * @param Value 要记录的阶段。
         * @note StageOnly 为 true 时不更新时间戳。
         */
        inline auto SetStage(const RealTransferStage Value) noexcept
            -> void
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

    /**
     * @brief 获取传输阶段的静态名称。
     * @param Stage 待查询的阶段。
     * @return 已知阶段的名称；未知值返回 unknown。
     */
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
