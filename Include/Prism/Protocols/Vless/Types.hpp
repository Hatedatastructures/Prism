/**
 * @file Types.hpp
 * @brief VLESS 协议基础类型。
 * @details 包含请求头、命令和地址类型。
 * @note 参考 Xray VLESS 规范。
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace Prism::Vless
{

    /** @brief VLESS 协议版本号。 */
    inline constexpr std::uint8_t ProtocolVersion = 0x00;

    /** @brief TCP 命令的编码值。 */
    inline constexpr std::uint8_t CmdTcp = 0x01;
    /** @brief UDP 命令的编码值。 */
    inline constexpr std::uint8_t CmdUdp = 0x02;
    /** @brief 多路复用命令的编码值。 */
    inline constexpr std::uint8_t CmdMux = 0x03;

    /** @brief 用户 UUID 的字节数。 */
    inline constexpr std::size_t UuidLen = 16;

    /** @brief 表示请求的数据传输方式。 */
    enum class Command : std::uint8_t
    {
        /** @brief TCP 流。 */
        Tcp = 0x01,
        /** @brief UDP 数据报。 */
        Udp = 0x02,
        /** @brief 多路复用连接。 */
        Mux = 0x03,
    };

    /** @brief 表示 VLESS 地址的编码类型。 */
    enum class AddressType : std::uint8_t
    {
        /** @brief 四字节 IPv4 地址。 */
        Ipv4 = 0x01,
        /** @brief 带长度前缀的域名。 */
        Domain = 0x02,
        /** @brief 十六字节 IPv6 地址。 */
        Ipv6 = 0x03,
    };

    /** @brief 表示 VLESS 目标地址。 */
    struct Address
    {
        /** @brief 地址的编码类型。 */
        AddressType Type{AddressType::Domain};
        /** @brief IPv4 为点分文本，IPv6 可为文本或 16 个网络序字节，域名为原始字节。 */
        std::string Host;
        /** @brief 主机端口。 */
        std::uint16_t Port{0};
    };

    /** @brief 表示 VLESS 请求头。 */
    struct RequestHeader
    {
        /** @brief 协议版本。 */
        std::uint8_t Version{ProtocolVersion};
        /** @brief 用户 UUID。 */
        std::array<std::uint8_t, UuidLen> Uuid{};
        /** @brief 请求头中的附加信息字节。 */
        std::vector<std::uint8_t> Addons;
        /** @brief 请求的数据传输方式。 */
        Command Cmd{Command::Tcp};
        /** @brief 流或数据报目标；解析多路复用请求时为占位地址。 */
        Address Target;
    };

} // namespace Prism::Vless
