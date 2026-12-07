/**
 * @file TopoCheck.hpp
 * @brief Mux egress 拓扑的路径屏障检查。
 */

#pragma once

#include <Prism/Protocols/Transport/Mux/Session/TopoEgress.hpp>

namespace Prism::Testing::MuxRealRoot
{
    /**
     * @brief 检查路径快照是否满足指定拓扑的转发屏障。
     * @param Arm 同步借用的拓扑方案。
     * @param Path 同步借用的路径计数快照。
     * @return 对应路径计数满足屏障时返回 true，否则返回 false。
     * @note SharedControl 要求通用读写且无探测、转交或快速路径尝试；LaneAffine 要求通用读写、一次探测、无转交和一次快速路径尝试。
     *       其他取值要求无通用读写、至少一次探测、恰好一次转交且无快速路径尝试。
     */
    [[nodiscard]] inline auto TopologyPathBarrier(const EgressTopologyArm& Arm,
        const EgressPathSnapshot& Path)
        -> bool
    {
        const bool GenericPath = Path.GenericReads > 0U && Path.GenericWrites > 0U;
        const bool DirectPath = Path.GenericReads == 0U && Path.GenericWrites == 0U;
        const bool DirectTransferred =
            Path.DirectProbeCalls >= 1U && Path.TransferNextCalls == 1U && Path.FastAttempts == 0U;
        if (Arm == EgressTopologyArm::SharedControl)
        {
            return GenericPath && Path.DirectProbeCalls == 0U && Path.TransferNextCalls == 0U &&
                Path.FastAttempts == 0U;
        }
        if (Arm == EgressTopologyArm::LaneAffine)
        {
            return GenericPath && Path.DirectProbeCalls == 1U && Path.TransferNextCalls == 0U &&
                Path.FastAttempts == 1U;
        }
        return DirectPath && DirectTransferred;
    }
} // namespace Prism::Testing::MuxRealRoot
