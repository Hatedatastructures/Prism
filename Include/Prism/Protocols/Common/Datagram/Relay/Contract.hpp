/** @file Contract.hpp @brief 类型化数据报 relay 的 wire 输入与配置契约。 */
#pragma once

#include <Prism/Contract/Services/Datagram.hpp>
#include <Prism/Net/Target.hpp>
#include <Prism/Protocols/Common/Datagram/DgramObs.hpp>

#include <cstdint>
#include <vector>

namespace Prism::Protocols
{
    /** @brief 一个已解码数据报的协议目标与载荷。 */
    struct DatagramPacket final
    {
        /** @brief 数据报的目标地址。 */
        Prism::Network::Target Target;
        /** @brief 数据报载荷。 */
        std::vector<std::uint8_t> Payload;
    };

    /** @brief Relay 配置服务与会话观察 owner。 */
    struct DatagramRelayOptions final
    {
        /** @brief 数据报出站和解析服务。 */
        Prism::Contract::DatagramServices Services;
        /** @brief 请求与结束摘要的观察信息。 */
        DgramObs Observation;
    };

} // namespace Prism::Protocols
