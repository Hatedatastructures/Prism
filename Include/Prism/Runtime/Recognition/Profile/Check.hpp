/**
 * @file Check.hpp
 * @brief Profile 启动阶段的模式、预算和候选校验
 * @details 校验只读取 ProfileSpec，不创建在线状态。
 */

#pragma once

#include <Prism/Runtime/Recognition/Candidate/Candidate.hpp>
#include <Prism/Runtime/Recognition/Profile/Types.hpp>
#include <Prism/Runtime/Recognition/Types.hpp>

#include <optional>
#include <vector>

namespace Prism::Recognition::ProfileSupport
{

    /**
     * @brief 校验识别模式。
     * @param Mode 待校验的模式。
     * @return 支持时为空，否则返回 InvalidMode。
     */
    [[nodiscard]] auto ValidateMode(RecognitionMode Mode)
        -> std::optional<ProfileError>;

    /**
     * @brief 校验识别预算的支持范围。
     * @param Budget 调用期间借用的预算。
     * @return 校验成功时为空，否则返回首个预算错误。
     */
    [[nodiscard]] auto ValidateBudget(const RecognitionBudget& Budget)
        -> std::optional<ProfileError>;

    /**
     * @brief 校验候选数量与模式和预算的关系。
     * @param Spec 调用期间借用的编译输入。
     * @return 校验成功时为空，否则返回首个数量错误。
     */
    [[nodiscard]] auto ValidateCandidateCount(const ProfileSpec& Spec)
        -> std::optional<ProfileError>;

    /**
     * @brief 判断候选是否需要准备回调。
     * @param Candidate 调用期间借用的候选。
     * @return 声明需要认证或类别为 Opaque 时为 true，否则为 false。
     */
    [[nodiscard]] auto RequiresPrepare(const CandidateSpec& Candidate) noexcept
        -> bool;

    /**
     * @brief 判断候选是否按不透明候选处理。
     * @param Candidate 调用期间借用的候选。
     * @return 类别为 Opaque 或声明需要认证时为 true，否则为 false。
     */
    [[nodiscard]] auto IsOpaque(const CandidateSpec& Candidate) noexcept
        -> bool;

    /**
     * @brief 判断候选是否属于 TLS。
     * @param Candidate 调用期间借用的候选。
     * @return 类别为 TLS 载体或协议为 TLS 时为 true，否则为 false。
     */
    [[nodiscard]] auto IsTlsCandidate(const CandidateSpec& Candidate) noexcept
        -> bool;

    /**
     * @brief 按编号查找候选是否存在。
     * @param Candidates 调用期间借用的候选列表。
     * @param Id 待查找的候选编号。
     * @return 找到时为 true，否则为 false。
     */
    [[nodiscard]] auto ContainsCandidate(const std::vector<CandidateSpec>& Candidates,
        CandidateId Id) noexcept
        -> bool;

    /**
     * @brief 获取候选用于索引的首字节集合。
     * @param Candidate 调用期间借用的候选。
     * @return 显式首字节副本；未配置时 TLS 使用 0x16，其他候选返回空集合。
     */
    [[nodiscard]] auto FirstBytesFor(const CandidateSpec& Candidate)
        -> std::vector<std::uint8_t>;

    /**
     * @brief 校验候选编号、名称、预算和必需回调。
     * @param Spec 调用期间借用的编译输入。
     * @return 校验成功时为空，否则返回首个候选错误。
     * @note 名称去重所需的内存分配异常向调用方传播。
     */
    [[nodiscard]] auto ValidateCandidates(const ProfileSpec& Spec)
        -> std::optional<ProfileError>;

    /**
     * @brief 校验确定性候选的首字节和回落选择器。
     * @param Spec 调用期间借用的编译输入。
     * @return 没有冲突时为空，否则返回选择器错误。
     */
    [[nodiscard]] auto ValidateDeterministicSelectors(const ProfileSpec& Spec)
        -> std::optional<ProfileError>;

    /**
     * @brief 校验特定模式的候选组合和默认目标。
     * @param Spec 调用期间借用的编译输入。
     * @return 校验成功时为空，否则返回首个模式错误；QUIC 载体及 Hysteria2、TUIC 候选返回 QuicCandidateRequiresGateway。
     */
    [[nodiscard]] auto ValidateModeSpecificCandidates(const ProfileSpec& Spec)
        -> std::optional<ProfileError>;

} // namespace Prism::Recognition::ProfileSupport
