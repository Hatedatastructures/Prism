/**
 * @file Types.hpp
 * @brief 简化流请求使用的地址和消息类型。
 */

#pragma once

#include <cstdint>
#include <string>

namespace Prism::Hysteria2
{

    /** @brief 地址构建中的地址类型。 */
    enum class AddressType : std::uint8_t
    {
        /** @brief IPv4 地址。 */
        Ipv4 = 0x01,
        /** @brief 域名地址。 */
        Domain = 0x02,
        /** @brief IPv6 地址。 */
        Ipv6 = 0x03,
    };

    /** @brief 构建与解析使用的目标地址。 */
    struct Address
    {
        /** @brief 地址类型。 */
        AddressType Type{AddressType::Domain};
        /** @brief 域名或 IP 地址；IPv6 可以是文本或 16 字节原始值。 */
        std::string Host;
        /** @brief 目标端口。 */
        std::uint16_t Port{0};
    };

    /** @brief 简化流请求的消息。 */
    struct Message
    {
        /** @brief 消息所承载的数据类型。 */
        enum class Kind : std::uint8_t
        {
            /** @brief TCP 数据。 */
            Tcp = 0x01,
        };

        /** @brief 消息类型。 */
        Kind Type{Kind::Tcp};
        /** @brief 目标地址。 */
        Address dst;
    };

} // namespace Prism::Hysteria2
