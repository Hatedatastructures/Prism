/**
 * @file Types.hpp
 * @brief Trojan 协议基础类型。
 * @details 包含请求头、命令和地址类型。
 * @note 参考 trojan-gfw 协议规范。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace Prism::Trojan
{

    /** @brief SHA-224 凭据的十六进制字符数。 */
    inline constexpr std::size_t CredentialLen = 56;

    /** @brief 表示 Trojan 请求的代理命令。 */
    enum class Command : std::uint8_t
    {
        /** @brief 请求建立 TCP 连接。 */
        Connect = 0x01,
        /** @brief 请求建立 UDP 关联。 */
        UdpAssociate = 0x03,
        /** @brief 请求建立多路复用连接。 */
        Mux = 0x7F,
    };

    /** @brief 表示 Trojan 地址的构建类型。 */
    enum class AddressType : std::uint8_t
    {
        /** @brief 四字节 IPv4 地址。 */
        Ipv4 = 0x01,
        /** @brief 带长度前缀的域名。 */
        Domain = 0x03,
        /** @brief 十六字节 IPv6 地址。 */
        Ipv6 = 0x04,
    };

    /** @brief 表示 Trojan 目标地址。 */
    struct Address
    {
        /** @brief 地址的构建类型。 */
        AddressType Type{AddressType::Domain};
        /** @brief IPv4 为点分文本，IPv6 可为文本或 16 个网络序字节，域名为原始字节。 */
        std::string Host;
        /** @brief 主机端口。 */
        std::uint16_t Port{0};
    };

    /** @brief 表示 Trojan 请求头的解析结果。 */
    struct RequestHeader
    {
        /** @brief 请求的代理命令。 */
        Command Cmd{Command::Connect};
        /** @brief 请求的目标地址。 */
        Address Target;
    };

} // namespace Prism::Trojan
