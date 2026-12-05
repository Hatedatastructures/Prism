/**
 * @file TrialPick.hpp
 * @brief MixedTrial 路由收敛、候选胜者和结果元数据 owner。
 */

#pragma once

#include <cstddef>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

#include <Prism/Runtime/Recognition/PrepCand.hpp>
#include <Prism/Runtime/Recognition/CandSelect.hpp>
#include <Prism/Runtime/Recognition/TrialTypes.hpp>
#include <Prism/Runtime/Recognition/RecConfig.hpp>

namespace Prism::Recognition
{

    /**
     * @class TrialPick
     * @brief 只负责候选集合收敛、优先级决策和结果字段归一化。
     */
    class TrialPick
    {
    public:
        /**
         * @brief 按值接收候选决策使用的 Profile。
         * @param Profile 共享的识别 Profile；路由查询时须非空。
         */
        explicit TrialPick(SharedProfile Profile) : Profile_(std::move(Profile))
        {
        }

        /**
         * @brief 根据预读快照解析 TLS 路由。
         * @param Snapshot 调用期间借用的预读快照。
         * @return 路由候选、适用状态及下一读取边界。
         * @note 调用前须提供非空 Profile。
         */
        [[nodiscard]] auto ResolveRoute(const ProbeSnapshot& Snapshot) const
            -> detail::RouteDecision;

        /**
         * @brief 将候选限制到路由目标。
         * @param Candidates 按值接收的候选编号。
         * @param RouteCandidate 调用期间借用的可选路由目标。
         * @return 有目标时仅保留该编号；没有目标时返回原候选。
         */
        [[nodiscard]] auto RestrictToRoute(std::vector<CandidateId> Candidates,
                                           const std::optional<CandidateId>& RouteCandidate) const
            -> std::vector<CandidateId>;

        /**
         * @brief 从候选列表移除已拒绝的编号。
         * @param Candidates 按值接收的候选编号。
         * @param Rejected 调用期间借用的拒绝编号。
         * @return 保留原有相对顺序的候选列表。
         */
        [[nodiscard]] static auto RemoveRejected(std::vector<CandidateId> Candidates,
                                                 const std::vector<CandidateId>& Rejected)
            -> std::vector<CandidateId>;

        /**
         * @brief 从已准备候选中选择胜者并报告歧义。
         * @param Prepared 调用期间借用的候选列表。
         * @return 空列表返回无效编号；最高优先级唯一时返回该候选，并列时按认证候选规则判断歧义。
         * @note 并列时仅一个已认证密文候选且其余均为纯结构明文时，该密文候选胜出。
         */
        [[nodiscard]] static auto SelectWinner(const std::vector<PrepCand>& Prepared)
            -> MixedTrialWinner;

        /**
         * @brief 将候选身份和协议字段写入识别结果。
         * @param[in,out] Result 接收字段的结果。
         * @param Handle 调用期间借用的候选句柄。
         */
        static auto InitializeResult(RecognizeResult& Result, const CandHandle& Handle)
            -> void;

        /**
         * @brief 归一化提交状态并更新识别结果。
         * @param[in,out] Result 接收提交状态和载体的结果。
         * @param[in,out] Committed 需要归一化的提交结果。
         * @param Handle 调用期间借用的候选句柄。
         */
        static auto NormalizeCommit(RecognizeResult& Result, CommitResult& Committed,
                                    const CandHandle& Handle)
            -> void;

    private:
        /** @brief 共享的路由和候选配置。 */
        SharedProfile Profile_;
    };

} // namespace Prism::Recognition
