/**
 * @file Routes.hpp
 * @brief Profile 精确路由、单标签通配路由和默认候选的编译及查询。
 */

#pragma once

#include <Prism/Runtime/Recognition/Candidate/Candidate.hpp>
#include <Prism/Runtime/Recognition/Profile/Types.hpp>
#include <Prism/Runtime/Recognition/Types.hpp>

#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace Prism::Recognition
{

    /** @brief 已规范化的单标签通配路由。 */
    struct ProfileWildcardRoute
    {
        /** @brief 去掉星号后保留前导点的后缀。 */
        std::string Suffix;
        /** @brief 匹配时选中的候选编号。 */
        CandidateId Candidate{InvalidCandidate};
    };

    /** @brief 精确、通配和默认候选的路由索引。 */
    struct ProfileRouteIndex
    {
        /** @brief 规范化主机名到候选编号的精确映射。 */
        std::unordered_map<std::string, CandidateId> Exact;
        /** @brief 通配路由；BuildRoutes 完成后按后缀长度降序排列。 */
        std::vector<ProfileWildcardRoute> Wildcards;
        /** @brief 没有路由匹配时使用的候选编号。 */
        CandidateId DefaultCandidate{InvalidCandidate};
    };

    /**
     * @brief 一次路由构造所需的借用输入和输出。
     * @note 引用须在 BuildRoutes 调用期间保持有效。
     */
    struct ProfileRouteBuildContext
    {
        /** @brief 本次编译使用的识别模式。 */
        RecognitionMode Mode{RecognitionMode::Configured};
        /** @brief 待校验的路由绑定。 */
        const std::vector<RouteBinding>& Routes;
        /** @brief 路由可引用的候选。 */
        const std::vector<CandidateSpec>& Candidates;
        /** @brief 路由数量预算。 */
        const RecognitionBudget& Budget;
        /** @brief 待安装的默认候选编号。 */
        CandidateId DefaultCandidate{InvalidCandidate};
        /** @brief 接收构造结果的索引。 */
        ProfileRouteIndex& Index;
    };

} // namespace Prism::Recognition

namespace Prism::Recognition::ProfileSupport
{
    /**
     * @brief 将 ASCII 大写转为小写并移除末尾的点。
     * @param Value 调用期间借用的路由名称。
     * @return 规范化后的名称副本。
     */
    [[nodiscard]] auto NormalizeRouteName(std::string_view Value)
        -> std::string;

    /**
     * @brief 校验单个主机名标签。
     * @param Label 调用期间借用的标签。
     * @return 非空且只包含字母、数字或内部连字符时为 true，否则为 false。
     */
    [[nodiscard]] auto IsValidHostLabel(std::string_view Label) noexcept
        -> bool;

    /**
     * @brief 校验由点分隔的主机名。
     * @param Host 调用期间借用的主机名。
     * @return 非空且所有标签有效时为 true，否则为 false；不检查 DNS 长度上限。
     */
    [[nodiscard]] auto IsValidHostname(std::string_view Host) noexcept
        -> bool;

    /**
     * @brief 校验精确或单标签通配路由模式。
     * @param Pattern 调用期间借用的模式。
     * @return 模式有效时为 true，否则为 false。
     */
    [[nodiscard]] auto IsValidRoutePattern(std::string_view Pattern) noexcept
        -> bool;

    /**
     * @brief 将路由绑定校验并加入索引。
     * @param Context 调用期间借用的候选、路由、预算和输出索引。
     * @return 构造成功时为空，否则返回首个路由错误。
     * @note 不清空已有索引；使用新索引可避免与既有条目相互影响。失败或分配异常时输出可能已部分更新。
     */
    [[nodiscard]] auto BuildRoutes(ProfileRouteBuildContext Context)
        -> std::optional<ProfileError>;

    /**
     * @brief 按 SNI 查询精确、单标签通配或默认候选。
     * @param Index 调用期间借用的路由索引。
     * @param Sni 调用期间借用的客户端 SNI。
     * @return 精确匹配优先，其次按 Index 的通配路由顺序返回首个单标签匹配；无匹配时使用默认候选，均无时为空。
     * @note 查询会构造规范化字符串，内存分配异常向调用方传播。
     */
    [[nodiscard]] auto LookupRoute(const ProfileRouteIndex& Index, std::string_view Sni)
        -> std::optional<CandidateId>;

} // namespace Prism::Recognition::ProfileSupport
