/**
 * @file Types.hpp
 * @brief 混合模式试探过程使用的结果、上下文与决策类型。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Runtime/Recognition/Candidate/Handle.hpp>
#include <Prism/Runtime/Recognition/Candidate/Prepare.hpp>
#include <Prism/Runtime/Recognition/Config.hpp>
#include <Prism/Runtime/Recognition/ProbeBuffer.hpp>
#include <Prism/Runtime/Recognition/Profile/Profile.hpp>
#include <Prism/Runtime/Recognition/Types.hpp>

#include <cstddef>
#include <system_error>
#include <vector>

namespace Prism::Recognition
{

    /**
     * @struct MixedTrialInspection
     * @brief 一次结构检查产生的候选计划。
     */
    struct MixedTrialInspection
    {
        /** @brief 尚未被结构检查拒绝的候选。 */
        std::vector<CandidateId> Active;
        /** @brief 已达到结构匹配或认证状态的候选。 */
        std::vector<CandidateId> Structural;
        /** @brief 需要更多数据时的下一总字节边界。 */
        std::size_t Required{0};
        /** @brief 是否存在需要更多数据的候选。 */
        bool NeedMore{false};
    };

    /**
     * @struct MixedTrialAttemptResult
     * @brief 一轮候选试探结果。
     */
    struct MixedTrialAttemptResult
    {
        /** @brief 本轮已接受的准备结果。 */
        std::vector<CandidatePrep> Prepared;
        /** @brief 本轮明确拒绝的候选编号。 */
        std::vector<CandidateId> Rejected;
        /** @brief 当前或导致终态的候选编号。 */
        CandidateId Candidate{InvalidCandidate};
        /** @brief 本轮识别状态。 */
        RecognitionStatus Status{RecognitionStatus::Accepted};
        /** @brief 本轮终态保留的错误。 */
        std::error_code Error{};
        /** @brief 连接是否已标记污染。 */
        bool Polluted{false};
        /** @brief 是否已产生终态。 */
        bool Terminal{false};
        /** @brief 是否需要更多预读数据。 */
        bool NeedMore{false};
        /** @brief 需要更多数据时的下一总字节边界。 */
        std::size_t Required{0};
    };

    /**
     * @struct MixedTrialAttemptContext
     * @brief 试探 owner 的稳定输入。
     */
    struct MixedTrialAttemptContext
    {
        /** @brief 共享持有的识别 Profile。 */
        SharedProfile Profile;
        /** @brief 借用的识别结果，用于更新试探计数；TrialPrepare 使用期间须保持有效且非空。 */
        RecognizeResult* Result{nullptr};
        /** @brief 借用的取消与期限控制；TrialPrepare 使用期间须保持有效且非空。 */
        const RecognitionControl* Control{nullptr};
        /** @brief 本轮有效截止时刻。 */
        RecognitionControl::Clock::time_point Deadline{};
    };

    /**
     * @struct MixedTrialTerminalRequest
     * @brief 终态检查和回放清理所需的借用输入；调用检查时各指针须非空。
     */
    struct MixedTrialTerminalRequest
    {
        /** @brief 接收终态的借用结果。 */
        RecognizeResult* Result{nullptr};
        /** @brief 借用的取消控制。 */
        const RecognitionControl* Control{nullptr};
        /** @brief 需要检查的有效截止时刻。 */
        RecognitionControl::Clock::time_point Deadline{};
        /** @brief 借用的预读缓冲。 */
        ProbeBuf* Buffer{nullptr};
        /** @brief 借用的入站载体句柄。 */
        const SharedIoTransport* Inbound{nullptr};
        /** @brief 是否在观察到控制终态时请求取消底层等待。 */
        bool InvokeCancel{true};
    };

    /**
     * @struct MixedTrialCommitRequest
     * @brief 已准备候选提交所需的输入。
     */
    struct MixedTrialCommitRequest
    {
        /** @brief 按值持有的识别结果。 */
        RecognizeResult Result;
        /** @brief 按值持有的一次性准备结果。 */
        CandidatePrep Prepared;
        /** @brief 按值持有的候选句柄。 */
        CandidateHandle Handle;
        /** @brief 共享持有的入站载体。 */
        SharedIoTransport Inbound;
        /** @brief 借用至提交等待结束的预读缓冲。 */
        ProbeBuf* Buffer{nullptr};
        /** @brief 按值持有的取消控制。 */
        RecognitionControl Control;
        /** @brief 本次提交使用的有效截止时刻。 */
        RecognitionControl::Clock::time_point Deadline{};
    };

    /**
     * @struct MixedTrialWinner
     * @brief 最高优先级候选的胜者及歧义决策。
     */
    struct MixedTrialWinner
    {
        /** @brief 胜出候选；没有候选时为 InvalidCandidate。 */
        CandidateId Candidate{InvalidCandidate};
        /** @brief 最高优先级候选是否仍存在歧义。 */
        bool Ambiguous{false};
    };

} // namespace Prism::Recognition
