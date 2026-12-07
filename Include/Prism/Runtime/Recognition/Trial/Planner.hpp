/**
 * @file Planner.hpp
 * @brief MixedTrial 候选计划和结构检查 owner。
 */

#pragma once

#include <Prism/Runtime/Recognition/Candidate/Select.hpp>
#include <Prism/Runtime/Recognition/ProbeBuffer.hpp>
#include <Prism/Runtime/Recognition/Profile/Profile.hpp>
#include <Prism/Runtime/Recognition/Trial/Types.hpp>
#include <Prism/Runtime/Recognition/Types.hpp>

#include <cstddef>
#include <memory>
#include <utility>
#include <vector>

namespace Prism::Recognition
{

    /**
     * @class TrialPlan
     * @brief 按 Profile 发布顺序建立候选集合和下一次读取边界。
     * @details 只执行索引、边界和纯结构检查，不执行认证 I/O。
     */
    class TrialPlan
    {
    public:
        /**
         * @brief 按值接收候选计划使用的 Profile。
         * @param Profile 共享的识别 Profile；结构检查时须非空。
         */
        explicit TrialPlan(SharedProfile Profile) : Profile_(std::move(Profile))
        {
        }

        /**
         * @brief 按 Profile 发布顺序获取全部候选。
         * @return 候选编号列表；没有 Profile 时为空。
         */
        [[nodiscard]] auto AllCandidates() const
            -> std::vector<CandidateId>;

        /**
         * @brief 查询候选集合的最小初始边界。
         * @param Candidates 调用期间借用的候选编号。
         * @return 总字节边界，不小于一；非空候选取最小边界与预算的较小者，空列表取预算，没有 Profile 时为一。
         */
        [[nodiscard]] auto MinimumBoundary(const std::vector<CandidateId>& Candidates) const
            -> std::size_t;

        /**
         * @brief 按首字节索引和发布顺序筛选候选。
         * @param Buffer 调用期间借用的预读缓冲。
         * @return 候选编号列表；没有 Profile 或首字节时为空。
         */
        [[nodiscard]] auto IndexedCandidates(const ProbeBuf& Buffer) const
            -> std::vector<CandidateId>;

        /**
         * @brief 对候选集合执行结构检查。
         * @param Candidates 调用期间借用的候选编号。
         * @param Snapshot 调用期间借用的预读快照。
         * @return 活动候选、结构候选及下一读取边界。
         * @note 调用前须提供非空 Profile；候选回调异常向调用方传播。
         */
        [[nodiscard]] auto InspectCandidates(const std::vector<CandidateId>& Candidates,
            const ProbeSnapshot& Snapshot) const
            -> MixedTrialInspection;

    private:
        /** @brief 共享的候选和预算配置。 */
        SharedProfile Profile_;
    };

} // namespace Prism::Recognition
