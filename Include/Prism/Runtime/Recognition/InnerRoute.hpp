/**
 * @file InnerRoute.hpp
 * @brief TLS 解包后内层候选的运行期探测与准入。
 */
#pragma once

#include <Prism/Contract/Ingress/StrmFact.hpp>
#include <Prism/Runtime/Recognition/Candidate.hpp>

#include <memory>
#include <vector>

namespace Prism::Recognition
{
    /**
     * @brief 内层协议的不可变识别规格及接入工厂。
     * @details 分派器共享持有此绑定。
     */
    struct InnerProtocolBinding final
    {
        /** @brief 内层候选的识别规格。 */
        CandidateSpec Spec;
        /** @brief 胜出后接管入站载体的协议工厂。 */
        std::shared_ptr<Prism::Contract::StrmFact> Accept;
    };

    /**
     * @brief 为已解包的载体构造内层协议分派器。
     * @param Candidates 按值接收的候选及其协议接入工厂，分派器共享持有其所有权。
     * @return 可多次发起连接接入的共享工厂；调用者须持有至每次 Accept 协程完成。
     * @details 按已接受候选的优先级选择胜者。
     * @note 最高优先级并列时拒绝；预读字节和终态随载体交给胜出工厂，代次状态和准备结果保持同源。
     *       取消效果取决于在途异步操作；拒绝时由 InboundAdm 尝试退休载体，未完成时保留 owner。
     *       调用方遵守入站载体的执行域约束；成功后的数据面由实际 owner 关闭。
     */
    [[nodiscard]] auto
    MakeInnerProtocolDispatch(std::vector<std::shared_ptr<const InnerProtocolBinding>> Candidates)
        -> std::shared_ptr<Prism::Contract::StrmFact>;
} // namespace Prism::Recognition
