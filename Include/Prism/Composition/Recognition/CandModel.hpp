/**
 * @file CandModel.hpp
 * @brief Composition 候选元数据与 winner-only 接入器的拥有型容器。
 */

#pragma once

#include <Prism/Contract/Ingress/StrmFact.hpp>
#include <Prism/Runtime/Recognition/InnerRoute.hpp>
#include <Prism/Runtime/Recognition/Profile.hpp>

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace Prism::Composition::Recognition
{

    namespace Core = Prism::Recognition;

    /**
     * @struct CandidateOptions
     * @brief 候选的稳定元数据。
     */
    struct CandidateOptions
    {
        /** @brief 候选的运行时标识。 */
        Core::CandidateId Id{Core::InvalidCandidate};
        /** @brief 候选名称。 */
        std::string Name;
        /** @brief 同层候选的优先级。 */
        std::uint16_t Priority{0};
        /** @brief 候选所属识别层级。 */
        std::uint8_t Tier{0};
        /** @brief 是否作为回落候选。 */
        bool Fallback{false};
        /** @brief 冷路径正式绑定身份；运行期回调不从名称反推。 */
        std::string BindingId;
        /** @brief 当前绑定是否支持 UDP 准入；未绑定候选保持 false。 */
        bool UdpEnabled{false};
    };

    /**
     * @struct CandidateDefinition
     * @brief 监听前候选的纯值配置，不拥有协议接入器、认证器或 I/O。
     */
    struct CandidateDefinition final
    {
        /** @brief 候选的运行时标识。 */
        Core::CandidateId Id{Core::InvalidCandidate};
        /** @brief 候选名称。 */
        std::string Name;
        /** @brief 配置的协议类型名称。 */
        std::string Protocol;
        /** @brief 同层候选的优先级。 */
        std::uint16_t Priority{0};
        /** @brief 候选所属识别层级。 */
        std::uint8_t Tier{0};
        /** @brief 是否作为回落候选。 */
        bool Fallback{false};
        /** @brief TLS 载体选择使用的 scheme。 */
        std::string Scheme;
        /** @brief 关联的服务端名称匹配条件。 */
        std::vector<std::string> ServerNames;
        /** @brief 关联的 ALPN 匹配条件。 */
        std::vector<std::string> Alpn;
        /** @brief 关联的载体实例标识。 */
        std::string CarrierId;
        /** @brief 关联的协议实例标识。 */
        std::string ProtocolId;
        /** @brief 配置绑定的稳定冷身份，不能由名称后缀替代。 */
        std::string BindingId;
        /** @brief 该绑定是否支持 UDP 准入。 */
        bool UdpEnabled{false};
    };

    /**
     * @struct RecognitionDefinition
     * @brief ProfBuild 同步消费并编译为 Runtime profile 的识别配置。
     * @details Routes 与 Candidates 不跨 await。
     */
    struct RecognitionDefinition final
    {
        /** @brief 是否由显式识别配置构造。 */
        bool Explicit{false};
        /** @brief 候选的识别模式。 */
        Core::RecognitionMode Mode{Core::RecognitionMode::Configured};
        /** @brief 配置模式选中的候选标识。 */
        Core::CandidateId ConfiguredCandidate{Core::InvalidCandidate};
        /** @brief 路由未匹配时使用的默认候选标识。 */
        Core::CandidateId DefaultCandidate{Core::InvalidCandidate};
        /** @brief 识别使用的总预算。 */
        Core::RecognitionBudget Budget{};
        /** @brief 监听前准备的候选配置。 */
        std::vector<CandidateDefinition> Candidates;
        /** @brief 待编译的路由绑定。 */
        std::vector<Core::RouteBinding> Routes;
    };

    /**
     * @struct CandidateBinding
     * @brief Runtime 候选与其 winner-only 接入器。
     */
    struct CandidateBinding
    {
        /** @brief 结构检查、认证准备及提交回调。 */
        Core::CandidateSpec Spec;
        /** @brief 共享持有的协议接入器，候选胜出后由会话使用。 */
        std::shared_ptr<Prism::Contract::StrmFact> Accept;
        /** @brief TLS 载体完成后用于内层试探和接入的绑定。 */
        std::shared_ptr<const Core::InnerProtocolBinding> Inner;
    };

    /**
     * @brief 根据候选纯值配置构造接入绑定的函数。
     * @note 构造时同步借用候选；不能构造时返回空值。
     */
    using CandidateBuilder = std::function<std::optional<CandidateBinding>(const CandidateDefinition&)>;

} // namespace Prism::Composition::Recognition
