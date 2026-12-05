/** @file Activities.hpp @brief 快照数据报载体链的活动 owner。 */
#pragma once

#include <Prism/Contract/Io/CarrAct.hpp>
#include <Prism/Transport/IoCarrier.hpp>

#include <memory>
#include <vector>

namespace Prism::Protocols
{
    /**
     * @brief 按载体链顺序快照各层的活动句柄。
     * @param Carrier 载体链的起始层；整条链须在调用期间保持有效。
     * @return 每层 Activity 的共享指针；某层没有活动句柄时对应元素为空。
     */
    [[nodiscard]] inline auto CaptureDatagramCarrierActivities(const Prism::IoCarrier& Carrier)
        -> std::vector<std::shared_ptr<Prism::Contract::CarrAct>>
    {
        std::vector<std::shared_ptr<Prism::Contract::CarrAct>> Activities;
        for (auto* Layer = &Carrier; Layer; Layer = Layer->NextLayer())
        {
            Activities.push_back(Layer->Activity());
        }
        return Activities;
    }

} // namespace Prism::Protocols
