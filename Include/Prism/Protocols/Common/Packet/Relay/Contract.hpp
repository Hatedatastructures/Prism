/**
 * @file Contract.hpp
 * @brief 类型化包 relay 的 wire 输入与配置契约。
 */
#pragma once

#include <Prism/Contracts/Io/TransportAction.hpp>
#include <Prism/Contracts/Packet/Service.hpp>
#include <Prism/Network/Target.hpp>
#include <Prism/Network/Transport/IoTransport.hpp>
#include <Prism/Protocols/Common/Packet/Observer.hpp>

#include <cstdint>
#include <memory>
#include <vector>

namespace Prism::Protocols
{
    /**
     * @brief 按载体链顺序快照各层的活动句柄。
     * @param Carrier 载体链的起始层；整条链须在调用期间保持有效。
     * @return 每层 Activity 的共享指针；某层没有活动句柄时对应元素为空。
     */
    [[nodiscard]] inline auto CaptureDatagramTransportActivities(const Prism::IoTransport& Carrier)
        -> std::vector<std::shared_ptr<Prism::Contract::TransportAction>>
    {
        std::vector<std::shared_ptr<Prism::Contract::TransportAction>> Activities;
        for (auto* Layer = &Carrier; Layer; Layer = Layer->NextLayer())
        {
            Activities.push_back(Layer->Activity());
        }
        return Activities;
    }

    /** @brief 一个已解析包的协议目标与载荷。 */
    struct DatagramPacket final
    {
        /** @brief 包的目标地址。 */
        Prism::Network::Target Target;
        /** @brief 包载荷。 */
        std::vector<std::uint8_t> Payload;
    };

    /** @brief Relay 配置服务与会话观察 owner。 */
    struct DatagramRelayOptions final
    {
        /** @brief 包出站和解析服务。 */
        Prism::Contract::DatagramServices Services;
        /** @brief 请求与结束摘要的观察信息。 */
        DatagramObserver Observation;
    };

} // namespace Prism::Protocols
