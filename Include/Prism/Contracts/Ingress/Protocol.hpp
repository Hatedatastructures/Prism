/**
 * @file Protocol.hpp
 * @brief 稳定协议身份及诊断名称。
 */
#pragma once
#include <cstdint>
#include <string_view>

namespace Prism::Contract
{
    /**
     * @enum ProtocolType
     * @brief 协议类型
     */
    enum class ProtocolType : std::uint8_t
    {
        /** @brief 未知 */
        Unknown,
        /** @brief HTTP（含 CONNECT） */
        Http,
        /** @brief SOCKS5 代理协议，版本字节为 0x05。 */
        Socks5,
        /** @brief Trojan（认证凭据与命令，不使用固定魔数） */
        Trojan,
        /** @brief VLESS（二进制版本、UUID 与命令） */
        Vless,
        /** @brief Shadowsocks（2022 系） */
        Shadowsocks,
        /** @brief VMess（认证首部，不使用固定魔数） */
        Vmess,
        /** @brief Hysteria2（QUIC，不适用 TCP 探测） */
        Hysteria2,
        /** @brief TUIC（QUIC，不适用 TCP 探测） */
        Tuic,
        /** @brief TLS 握手记录，首字节为 0x16。 */
        Tls,
        /** @brief AnyTLS 的 TLS 流复用协议。 */
        AnyTls,
        /** @brief TrustTunnel 的 TLS/HTTP2 隧道协议。 */
        TrustTunnel,
    };

    /**
     * @brief 协议类型转字符串
     * @param Type 协议类型
     * @return 对应的静态字符串视图；未知值返回 "unknown"。
     */
    [[nodiscard]] inline auto ToStringView(ProtocolType Type) noexcept
        -> std::string_view
    {
        switch (Type)
        {
        case ProtocolType::Unknown:
            return "unknown";
        case ProtocolType::Http:
            return "http";
        case ProtocolType::Socks5:
            return "socks5";
        case ProtocolType::Trojan:
            return "trojan";
        case ProtocolType::Vless:
            return "vless";
        case ProtocolType::Shadowsocks:
            return "shadowsocks";
        case ProtocolType::Vmess:
            return "vmess";
        case ProtocolType::Hysteria2:
            return "hysteria2";
        case ProtocolType::Tuic:
            return "tuic";
        case ProtocolType::Tls:
            return "tls";
        case ProtocolType::AnyTls:
            return "anytls";
        case ProtocolType::TrustTunnel:
            return "trusttunnel";
        default:
            return "unknown";
        }
    }

} // namespace Prism::Contract
