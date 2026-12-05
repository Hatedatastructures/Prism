/**
 * @file Types.hpp
 * @brief Shadowsocks 2022 协议基础类型。
 * @details 包含地址和 wire 常量。
 * @note 参考 SIP022 规范。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace Prism::Shadowsocks2022
{

    /** @brief 客户端请求头类型字节。 */
    inline constexpr std::uint8_t HeaderTypeClient = 0x00;

    /** @brief 服务端响应头类型字节。 */
    inline constexpr std::uint8_t HeaderTypeServer = 0x01;

    /** @brief SIP022 允许的最大时间戳绝对偏差，单位为秒。 */
    inline constexpr std::uint64_t MaxTimestampSkewSeconds{30U};

    /** @brief AEAD 认证标签长度（字节）。 */
    inline constexpr std::size_t AeadTagLen = 16;

    /** @brief 请求固定头明文长度（字节）。 */
    inline constexpr std::size_t FixedHdrPlain = 11;

    /** @brief 请求固定头密文及标签长度（字节）。 */
    inline constexpr std::size_t FixedHdrSize = FixedHdrPlain + AeadTagLen;

    /** @brief 响应固定头明文长度常量（字节）。 */
    inline constexpr std::size_t RespFixedHdrPlain = 1 + 8 + 16 + 2;

    /** @brief 响应固定头密文及标签长度常量（字节）。 */
    inline constexpr std::size_t RespFixedHdrSize = RespFixedHdrPlain + AeadTagLen;

    /** @brief UDP 分离头中会话标识的长度（字节）。 */
    inline constexpr std::size_t SessionIdLen = 8;

    /** @brief UDP 分离头中包标识的长度（字节）。 */
    inline constexpr std::size_t PacketIdLen = 8;

    /** @brief 数据块载荷长度上限（字节）。 */
    inline constexpr std::uint16_t MaxChunkSize = 0xFFFF;

    /** @brief 长度块密文及标签长度（字节）。 */
    inline constexpr std::size_t LenBlockSize = 2 + AeadTagLen;

    /** @brief BLAKE3 密钥派生使用的上下文字符串。 */
    inline constexpr std::string_view KdfContext = "shadowsocks 2022 session subkey";

    /** @brief 表示 Shadowsocks 2022 地址的编码类型。 */
    enum class AddressType : std::uint8_t
    {
        /** @brief IPv4 地址。 */
        Ipv4 = 0x01,
        /** @brief 域名。 */
        Domain = 0x03,
        /** @brief IPv6 地址。 */
        Ipv6 = 0x04,
    };

    /** @brief 表示代理目标地址。 */
    struct Address
    {
        /** @brief 地址的编码类型。 */
        AddressType Type{AddressType::Domain};
        /** @brief IPv4 为点分文本，IPv6 可为文本或 16 个网络序字节，域名为原始字节。 */
        std::string Host;
        /** @brief 主机端口。 */
        std::uint16_t Port{0};
    };

} // namespace Prism::Shadowsocks2022
