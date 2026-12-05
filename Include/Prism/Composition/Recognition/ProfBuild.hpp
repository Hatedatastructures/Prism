/**
 * @file ProfBuild.hpp
 * @brief 构建并一起发布识别 Profile 与 winner-only 候选 resolver。
 */

#pragma once

#include <Prism/Composition/Recognition/CandFact.hpp>
#include <Prism/Composition/Recognition/LayerMaker.hpp>
#include <Prism/Contract/Ingress/StrmFact.hpp>

#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Composition::Recognition
{

    namespace Core = Prism::Recognition;

    namespace detail
    {

        /**
         * @brief 规范化协议名称中的 ASCII 字母。
         * @param Value 调用期间借用的协议名称。
         * @return 小写名称；输入为空或包含不支持的字符时返回空字符串。
         */
        [[nodiscard]] auto NormalizeProtocol(std::string_view Value)
            -> std::string;

        /**
         * @brief 规范化载体 scheme 中的 ASCII 字母。
         * @param Value 调用期间借用的 scheme。
         * @return 小写名称；输入为空或包含不支持的字符时返回空字符串。
         */
        [[nodiscard]] auto NormalizeScheme(std::string_view Value)
            -> std::string;

        /**
         * @brief 解析受支持的协议名称。
         * @param Value 调用期间借用的协议名称。
         * @return 已识别时返回协议类型，否则返回空值。
         */
        [[nodiscard]] auto ParseProtocol(std::string_view Value)
            -> std::optional<Prism::Contract::ProtocolType>;

        /**
         * @brief 判断协议是否使用 QUIC 入口。
         * @param Protocol 待判断的协议类型。
         * @return Hysteria2 或 TUIC 返回 true，其他类型返回 false。
         */
        [[nodiscard]] auto IsQuicProtocol(Prism::Contract::ProtocolType Protocol) noexcept
            -> bool;

        /**
         * @brief 将指向候选的非空路由模式补充到载体候选的服务端名称中。
         * @param Config 调用期间借用的识别配置。
         * @param Candidate 按值接收的候选。
         * @return 补充名称后的候选；没有 scheme 时保持原样。
         */
        [[nodiscard]] auto WithRouteServerNames(const RecognitionDefinition& Config,
                                                CandidateDefinition Candidate)
            -> CandidateDefinition;

        /**
         * @brief 判断两个候选是否具有相同的外层载体配置。
         * @param Left 调用期间借用的左侧候选。
         * @param Right 调用期间借用的右侧候选。
         * @return 非空载体标识和所有外层匹配字段均相同时返回 true，否则返回 false。
         */
        [[nodiscard]] auto SameOuter(const CandidateDefinition& Left, const CandidateDefinition& Right)
            -> bool;

        /**
         * @brief 将候选配置的身份、优先级和可识别协议写入绑定。
         * @param Candidate 调用期间借用的候选配置。
         * @param Binding 按引用更新的候选绑定。
         */
        auto ApplyCandidateMetadata(const CandidateDefinition& Candidate, CandidateBinding& Binding)
            -> void;

    } // namespace detail

    /**
     * @struct ProfileBuilderOptions
     * @brief 识别配置的编译选项。
     */
    struct ProfileBuilderOptions
    {
        /** @brief 识别模式。 */
        Core::RecognitionMode Mode{Core::RecognitionMode::Configured};
        /** @brief 配置模式选中的候选标识。 */
        Core::CandidateId ConfiguredCandidate{Core::InvalidCandidate};
        /** @brief 路由未匹配时使用的默认候选标识。 */
        Core::CandidateId DefaultCandidate{Core::InvalidCandidate};
        /** @brief 识别使用的总预算。 */
        Core::RecognitionBudget Budget{};
        /** @brief 待编译的路由绑定。 */
        std::vector<Core::RouteBinding> Routes;
    };

    /**
     * @struct ProfileBuildResult
     * @brief 已编译的识别配置与候选接入器查询函数。
     */
    struct ProfileBuildResult
    {
        /** @brief 共享持有的只读识别配置。 */
        Core::SharedProfile Profile;
        /** @brief 按候选标识查询接入器的函数。 */
        std::function<std::shared_ptr<Prism::Contract::StrmFact>(Core::CandidateId)> Resolver;

        /**
         * @brief 按标识查询候选接入器。
         * @param Id 待查询的候选标识。
         * @return 对应接入器的共享指针；查询函数不可用或未找到时为空。
         */
        [[nodiscard]] auto Resolve(Core::CandidateId Id) const
            -> std::shared_ptr<Prism::Contract::StrmFact>;

        /**
         * @brief 查询识别配置与接入器查询函数是否齐全。
         * @return 两者均有效时返回 true，否则返回 false。
         */
        [[nodiscard]] explicit operator bool() const noexcept
        {
            return Profile != nullptr && static_cast<bool>(Resolver);
        }
    };

    /**
     * @class ProfBuild
     * @brief 从 Composition 候选绑定构建 immutable recognition Profile
     */
    class ProfBuild
    {
    public:
        /**
         * @brief 从已拥有的 candidate binding 列表编译 immutable profile。
         * @param Bindings 按值移动；成功后 Profile 与 resolver 接管 Accept shared owners。
         * @param Options 按值移动的模式、路由和预算；不保存调用方地址。
         * @return ProfileBuildResult 或 typed ProfileError；失败不发布半成品 owner。
         * @note 同步 cold CPU 操作，无 cancellation/executor、网络 I/O、half-close 或最终关闭；
         *       成功后的 protocol/root owner 负责运行期关闭。
         */
        [[nodiscard]] static auto Build(std::vector<CandidateBinding> Bindings,
                                        ProfileBuilderOptions Options = {})
            -> std::expected<ProfileBuildResult, Core::ProfileError>;

        /**
         * @brief 移动一个 candidate binding 后复用列表编译路径。
         * @param Binding 按值移动，Accept owner 由返回的 resolver 接管。
         * @param Options 按值移动的 profile 选项。
         * @return typed ProfileError 或 immutable profile；不执行 I/O/cancellation。
         * @note 没有 stream half-close 或最终关闭者语义；成功 owner 由 resolver/protocol 管理。
         */
        [[nodiscard]] static auto Build(CandidateBinding Binding, ProfileBuilderOptions Options = {})
            -> std::expected<ProfileBuildResult, Core::ProfileError>;

        /**
         * @brief 从 cold definition 借用调用期 factory 构造并编译 profile。
         * @param Definition 同步借用的 definition；函数不保存其地址。
         * @param Factory 同步调用的 candidate builder，返回值拥有 Accept owner。
         * @return immutable profile/resolver 或 typed ProfileError；缺 factory/候选会失败。
         * @note 纯同步 cold assembly，无网络 I/O、取消、executor、half-close 或最终关闭者；
         *       运行期关闭归返回的 protocol/root owner；工厂或内部分配异常可传播。
         */
        [[nodiscard]] static auto Build(const RecognitionDefinition& Definition, CandidateBuilder Factory)
            -> std::expected<ProfileBuildResult, Core::ProfileError>;
    };

    /**
     * @brief 从候选绑定构造识别配置和接入器查询函数。
     * @param Bindings 按值接收的候选绑定。
     * @param Options 按值接收的模式、路由和预算。
     * @return 成功返回编译结果；候选或配置无效时返回错误。
     */
    [[nodiscard]] auto BuildProfile(std::vector<CandidateBinding> Bindings,
                                    ProfileBuilderOptions Options = {})
        -> std::expected<ProfileBuildResult, Core::ProfileError>;

} // namespace Prism::Composition::Recognition
