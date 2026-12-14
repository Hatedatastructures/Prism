/**
 * @file AddressPolicy.hpp
 * @brief 出站 IP 地址安全策略与私有网段过滤规则。
 */
#pragma once

#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/network_v4.hpp>
#include <boost/asio/ip/network_v6.hpp>

#include <cstdint>
#include <vector>

namespace Prism::Network
{
    /** @brief 出站目标 IP 地址访问策略。 */
    enum class OutboundPolicy : std::uint8_t
    {
        /** @brief 允许全部有效地址，用于受控测试或内网场景。 */
        AllowAll,
        /** @brief 仅允许公网可路由单播地址，拦截回环、内网、链路本地与元数据网段。 */
        PublicOnly,
    };

    /**
     * @brief 判断 IP 地址是否属于公网可路由单播地址。
     * @param Address 待检查的 IPv4 或 IPv6 地址。
     * @return 非回环、非私有、非链路本地且非保留地址返回 true，否则返回 false。
     */
    [[nodiscard]] auto IsPublicAddress(const boost::asio::ip::address& Address) noexcept
        -> bool;

    /**
     * @brief 按给定出站策略判断目标 IP 地址是否允许连接或发包。
     * @param Address 待检查的目标 IP 地址。
     * @param Policy 本次出站检查采用的策略。
     * @return 策略允许时返回 true，拦截时返回 false。
     */
    [[nodiscard]] auto IsAllowedOutboundAddress(const boost::asio::ip::address& Address,
        OutboundPolicy Policy) noexcept
        -> bool;

    /**
     * @brief 根据配置开关映射出站地址策略。
     * @param AllowPrivateOutbound 是否允许出站访问内网和回环地址。
     * @return 为 true 时返回 AllowAll，否则返回 PublicOnly。
     */
    [[nodiscard]] auto ResolveOutboundPolicy(bool AllowPrivateOutbound) noexcept
        -> OutboundPolicy;

    /**
     * @brief 向 DNS 规则黑名单追加私有、回环、链路本地与保留网段。
     * @param[in,out] BlacklistV4 待追加 IPv4 拦截网段的集合。
     * @param[in,out] BlacklistV6 待追加 IPv6 拦截网段的集合。
     */
    auto PopulatePrivateBlacklists(std::vector<boost::asio::ip::network_v4>& BlacklistV4,
        std::vector<boost::asio::ip::network_v6>& BlacklistV6)
        -> void;
} // namespace Prism::Network
