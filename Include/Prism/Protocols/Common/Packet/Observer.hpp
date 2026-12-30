/**
 * @file Observer.hpp
 * @brief 包请求与结束的非阻塞观察。
 */
#pragma once
#include <Prism/Contracts/Services/PayloadBudget.hpp>
#include <Prism/Contracts/Packet/Service.hpp>
#include <Prism/Contracts/Plane/StreamFactory.hpp>
#include <Prism/Network/HostText.hpp>
#include <Prism/Network/Target.hpp>
#include <Prism/Telemetry/Diagnostic/Logger.hpp>

#include <cstdint>
#include <string>
#include <string_view>

namespace Prism::Protocols
{
    /** @brief 包会话的数量与流量摘要。 */
    struct DatagramSummary final
    {
        /** @brief 包数量。 */
        std::uint64_t Datagrams{0};
        /** @brief 上行字节数。 */
        std::uint64_t UpBytes{0};
        /** @brief 下行字节数。 */
        std::uint64_t DownBytes{0};
    };

    /** @brief 请求值快照；观察失败不进入协议错误处理路径。 */
    struct DatagramObserver final
    {
        /** @brief 请求来源及诊断追踪信息。 */
        Prism::Contract::RequestMetadata Request;
        /** @brief 请求关联的身份标识。 */
        std::string Identity;
        /** @brief 用于展示的身份名称。 */
        std::string DisplayIdentity;
        /** @brief 会话协议类型。 */
        Prism::Contract::ProtocolType Protocol{Prism::Contract::ProtocolType::Unknown};
        /** @brief 请求关联的账户标识。 */
        Prism::AccountId AccountId{};
        /** @brief 在已认证账户下共享的传输额度。 */
        Prism::Contract::PayloadAccess Budget{};

        /**
         * @brief 记录首次目标；空主机或零端口不记录。
         * @param Target 首次包的目标。
         */
        auto FirstTarget(const Prism::Network::Target& Target) const noexcept
            -> void;

        /**
         * @brief 记录包会话的结束摘要。
         * @param Summary 会话累计的包和流量统计。
         */
        auto Finish(DatagramSummary Summary) const noexcept
            -> void;
    };
} // namespace Prism::Protocols
