/**
 * @file CandSelect.hpp
 * @brief 配置识别候选匹配与路由选择。
 */

#pragma once

#include <Prism/Runtime/Recognition/CandHandle.hpp>
#include <Prism/Runtime/Recognition/Profile.hpp>
#include <Prism/Runtime/Recognition/Types.hpp>

#include <cstddef>
#include <optional>
#include <vector>

namespace Prism::Recognition
{

    namespace detail
    {
        /**
         * @struct RouteDecision
         * @brief 同一预读快照上的 SNI 路由解析结果
         */
        struct RouteDecision
        {
            /** @brief 命中或默认的路由候选；无结果时为空。 */
            std::optional<CandidateId> Candidate;
            /** @brief NeedMore 时需要的总字节数。 */
            std::size_t Required{0};
            /** @brief 当前输入是否适用 TLS 路由检查。 */
            bool Applicable{false};
            /** @brief 是否需要继续预读。 */
            bool NeedMore{false};
            /** @brief 外层 ClientHello 带 ECH 扩展；不代表真实 ECH 已被接受。 */
            bool HasEchOffer{false};
        };

        /**
         * @brief 判断候选是否参与 TLS 路由。
         * @param Handle 调用期间借用的候选句柄。
         * @return 协议为 TLS 或类别为 TLS 载体时为 true，否则为 false。
         */
        [[nodiscard]] auto IsTlsRouteCandidate(const CandHandle& Handle) noexcept
            -> bool;

        /**
         * @brief 判断候选集合中是否存在 TLS 路由候选。
         * @param Profile 调用期间借用的识别 Profile。
         * @param Candidates 调用期间借用的候选编号。
         * @return 存在时为 true，否则为 false。
         */
        [[nodiscard]] auto HasTlsRouteCandidate(const Profile& Profile,
                                                const std::vector<CandidateId>& Candidates) noexcept
            -> bool;

        /**
         * @brief 从同一 ProbeSnapshot 解析 SNI 并查找 Profile route
         * @param Profile 调用期间借用的不可变识别 Profile。
         * @param Snapshot 调用期间借用的连接预读快照。
         * @return 路由状态、候选及下一读取边界；无匹配和默认候选时 Candidate 为空。
         * @note 识别模式在候选协议为 TLS 或类别为 TLS 载体时使用该结果；空候选的后续处理由识别模式决定。
         */
        [[nodiscard]] auto ResolveSniRoute(const Profile& Profile, const ProbeSnapshot& Snapshot)
            -> RouteDecision;

        /**
         * @brief 获取当前 TLS ClientHello 扫描器给出的下一读取边界
         * @param Snapshot 调用期间借用的连接预读快照。
         * @return 需要补齐的绝对字节数；非 TLS 或已结束时返回 0
         * @details 只扫描已捕获字节，不执行 I/O。
         */
        [[nodiscard]] auto TlsProbeRequired(const ProbeSnapshot& Snapshot)
            -> std::size_t;

    } // namespace detail

} // namespace Prism::Recognition
