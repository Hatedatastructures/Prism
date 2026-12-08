/**
 * @file Prepare.hpp
 * @brief MixedTrial 候选认证试探和控制 race owner。
 */

#pragma once

#include <Prism/Runtime/Recognition/Trial/Types.hpp>
#include <Prism/Runtime/Recognition/Types.hpp>

#include <boost/asio/awaitable.hpp>

#include <chrono>
#include <cstddef>
#include <memory>
#include <vector>

namespace Prism::Recognition
{

    /**
     * @class TrialPrepare
     * @brief 按候选顺序执行 prepare，并把每次等待与取消/超时做 race。
     * @note 候选 ID 和试探计数由调用方结果 owner 保持，准备结果仅在本轮返回。
     */
    class TrialPrepare
    {
    public:
        /**
         * @brief 接收候选试探的共享配置与借用状态。
         * @param Context 包含 Profile、结果、控制状态和截止时刻的输入。
         * @note Context 中的 Profile、结果和控制指针须非空；结果与控制状态须在 Prepare 等待结束前保持有效。
         */
        explicit TrialPrepare(MixedTrialAttemptContext Context);

        /**
         * @brief 按顺序执行一轮候选准备。
         * @param Candidates 按值接收的候选编号序列。
         * @param Snapshot 按值持有的预读快照。
         * @return 等待一轮试探或控制事件结束，返回结果及受控状态。
         * @note 调用方须保活本对象及构造时借用的状态至等待结束。
         */
        auto Prepare(std::vector<CandidateId> Candidates, ProbeSnapshot Snapshot)
            -> Net::awaitable<detail::ControlRaceResult<MixedTrialAttemptResult>>;

    private:
        /**
         * @brief 根据截止时刻计算剩余预算。
         * @return 预算副本；有限截止时刻已到时超时值为零。
         */
        [[nodiscard]] auto RemainingBudget() const
            -> RecognitionBudget;

        /**
         * @brief 检查取消或截止时间并写入终态。
         * @param[out] Outcome 接收受控终态的结果。
         * @return 已设置终态时为 true，否则为 false。
         */
        auto SetControlTerminal(MixedTrialAttemptResult& Outcome) const
            -> bool;

        /** @brief 共享的识别配置。 */
        SharedProfile Profile_;
        /** @brief 借用的结果，用于记录试探计数。 */
        RecognizeResult* Result_{nullptr};
        /** @brief 借用的取消与期限控制。 */
        const RecognitionControl* Control_{nullptr};
        /** @brief 本轮使用的有效截止时刻。 */
        RecognitionControl::Clock::time_point Deadline_{};
    };

} // namespace Prism::Recognition
