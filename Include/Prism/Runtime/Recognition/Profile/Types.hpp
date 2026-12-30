/**
 * @file Types.hpp
 * @brief Prism 识别 Profile 编译错误与输入规格类型。
 */
#pragma once

#include <Prism/Runtime/Recognition/Candidate/Candidate.hpp>
#include <Prism/Runtime/Recognition/Types.hpp>

#include <cstdint>
#include <string>
#include <vector>

namespace Prism::Recognition
{

    /**
     * @enum ProfileError
     * @brief Profile 编译失败原因。
     */
    enum class ProfileError : std::uint8_t
    {
        /** @brief 识别模式不受支持，或空候选表重复发布失败。 */
        InvalidMode,
        /** @brief 配置模式的候选数量或组合不受支持。 */
        ConfiguredCandidateCount,
        /** @brief 配置指定的候选不存在。 */
        ConfiguredCandidateNotFound,
        /** @brief 当前模式不接受指定的配置候选。 */
        ConfiguredCandidateNotAllowed,
        /** @brief 需要候选的识别模式没有候选。 */
        MixedTrialRequiresCandidate,
        /** @brief 候选编号重复。 */
        DuplicateCandidateId,
        /** @brief 候选名称重复。 */
        DuplicateCandidateName,
        /** @brief 候选名称为空。 */
        EmptyCandidateName,
        /** @brief 候选编号越界，或决策表因已发布或边界为零而拒绝构造。 */
        CandidateIdOutOfRange,
        /** @brief 候选数量超过配置预算。 */
        CandidateLimitExceeded,
        /** @brief 候选数量或预算超过位图容量。 */
        CandidateCapacityExceeded,
        /** @brief 路由数量或预算超出允许范围。 */
        MaxRoutesExceeded,
        /** @brief 候选名称或名称预算超出允许范围。 */
        CandidateNameTooLong,
        /** @brief scheme 名称或名称预算超出允许范围。 */
        SchemeNameTooLong,
        /** @brief 预读字节预算超过支持上限。 */
        MaxProbeBytesExceeded,
        /** @brief 密码学试探预算超过支持上限。 */
        MaxCryptoTrialsExceeded,
        /** @brief 候选最小字节边界为零。 */
        InvalidMinimumBytes,
        /** @brief 候选最小字节边界超过预读预算。 */
        MinimumBytesExceedsBudget,
        /** @brief 超时时长无效。 */
        InvalidTimeout,
        /** @brief 缺少候选结构检查回调。 */
        MissingInspect,
        /** @brief 需要准备的候选缺少准备回调。 */
        MissingPrepare,
        /** @brief 候选缺少提交回调。 */
        MissingCommit,
        /** @brief 提前响应候选与不透明认证候选冲突。 */
        EarlyResponseOpaqueConflict,
        /** @brief 路由或默认候选引用了不存在的候选。 */
        DanglingRoute,
        /** @brief 规范化后的路由模式重复。 */
        DuplicateRoute,
        /** @brief 路由模式不符合主机名或通配规则。 */
        InvalidRoutePattern,
        /** @brief 缺少装配候选所需的解析器。 */
        MissingResolver,
        /** @brief 缺少所需的认证器。 */
        MissingAuthenticator,
        /** @brief QUIC 候选需要由网关路径处理。 */
        QuicCandidateRequiresGateway,
        /** @brief TLS 载体候选缺少 scheme。 */
        MissingCarrierScheme,
        /** @brief 确定性候选缺少可用选择器。 */
        DeterministicCandidateNeedsSelector,
        /** @brief 确定性候选的选择器相互冲突。 */
        DeterministicSelectorConflict,
        /** @brief 确定性模式的 TLS 路由目标不是 TLS 候选。 */
        DeterministicRouteRequiresTlsCandidate,
        /** @brief TLS 路由目标不是 TLS 候选。 */
        TlsRouteRequiresTlsCandidate,
    };

    /**
     * @brief Profile 错误转为诊断字符串
     * @param Error 编译错误
     * @return 稳定的错误名；未知枚举值返回 unknown_profile_error。
     */
    [[nodiscard]] auto ToStringView(ProfileError Error) noexcept
        -> std::string_view;

    /**
     * @struct RouteBinding
     * @brief SNI 模式到候选 ID 的编译期绑定。
     */
    struct RouteBinding
    {
        /** @brief 精确域名或单标签通配模式，例如 *.example.com。 */
        std::string Pattern;
        /** @brief 路由匹配时选择的候选编号。 */
        CandidateId Candidate{InvalidCandidate};

        /** @brief 创建空模式和无效候选的路由绑定。 */
        RouteBinding() = default;

        /**
         * @brief 按值接收路由模式和目标。
         * @param PatternValue 精确或通配路由模式。
         * @param CandidateValue 路由目标候选编号。
         */
        RouteBinding(std::string PatternValue, CandidateId CandidateValue)
            : Pattern(std::move(PatternValue)), Candidate(CandidateValue)
        {
        }
    };

    /**
     * @struct ProfileSpec
     * @brief Profile 编译输入。
     */
    struct ProfileSpec
    {
        /** @brief 要编译的识别模式。 */
        RecognitionMode Mode{RecognitionMode::Configured};
        /** @brief 配置模式选中的候选编号。 */
        CandidateId ConfiguredCandidate{InvalidCandidate};
        /** @brief 路由未匹配时使用的候选编号。 */
        CandidateId DefaultCandidate{InvalidCandidate};
        /** @brief 识别和编译时使用的预算。 */
        RecognitionBudget Budget{};
        /** @brief 待校验和排序的候选声明。 */
        std::vector<CandidateSpec> Candidates;
        /** @brief 待校验的 SNI 路由绑定。 */
        std::vector<RouteBinding> Routes;
    };

} // namespace Prism::Recognition
