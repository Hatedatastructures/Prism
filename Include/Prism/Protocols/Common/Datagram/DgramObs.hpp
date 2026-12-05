/** @file DgramObs.hpp @brief 数据报请求与结束的非阻塞观察。 */
#pragma once
#include <Prism/Contract/Ingress/StrmFact.hpp>
#include <Prism/Contract/Services/Datagram.hpp>
#include <Prism/Foundation/Utility/Diagnose/Facade.hpp>
#include <Prism/Net/HostText.hpp>
#include <Prism/Net/Target.hpp>
#include <cstdint>
#include <string>
#include <string_view>

namespace Prism::Protocols
{
    /** @brief 数据报会话的数量与流量摘要。 */
    struct DatagramSummary final
    {
        /** @brief 数据报数量。 */
        std::uint64_t Datagrams{0};
        /** @brief 上行字节数。 */
        std::uint64_t UpBytes{0};
        /** @brief 下行字节数。 */
        std::uint64_t DownBytes{0};
    };

    /** @brief 请求值快照；观察失败不进入协议错误处理路径。 */
    struct DgramObs final
    {
        /** @brief 请求来源及诊断追踪信息。 */
        Prism::Contract::ReqMeta Request;
        /** @brief 请求关联的身份标识。 */
        std::string Identity;
        /** @brief 用于展示的身份名称。 */
        std::string DisplayIdentity;
        /** @brief 会话协议类型。 */
        Prism::Contract::ProtocolType Protocol{Prism::Contract::ProtocolType::Unknown};
        /** @brief 请求关联的账户标识。 */
        Prism::AccountId AccountId{};

        /**
         * @brief 记录首次目标；空主机或零端口不记录。
         * @param Target 首次数据报的目标。
         */
        auto FirstTarget(const Prism::Network::Target& Target) const noexcept
            -> void;

        /**
         * @brief 记录数据报会话的结束摘要。
         * @param Summary 会话累计的数据报和流量统计。
         */
        auto Finish(DatagramSummary Summary) const noexcept
            -> void;
    };
}
