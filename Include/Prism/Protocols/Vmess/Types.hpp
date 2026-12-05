/**
 * @file Types.hpp
 * @brief VMess 协议基础类型。
 * @details 包含请求、响应和密钥派生常量。
 * @note RequestHeader/ResponseHeader 中的历史字段名属于公共 codec 兼容面，保持现有名称和值。
 * @note 参考 mihomo transport/vmess/Conn.go 与 VMess wire format。
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace Prism::Vmess
{

    /** @brief VMess 协议版本号。 */
    inline constexpr std::uint8_t ProtocolVersion = 0x01;

    /** @brief AEAD 头长度常量（字节）。 */
    inline constexpr std::size_t AeadMinHeaderLen = 100;

    /** @brief 认证时间戳允许的偏差（秒）。 */
    inline constexpr std::int64_t TimeTolerance = 120;

    /** @brief 认证头时间戳长度（字节）。 */
    inline constexpr std::size_t TimestampLen = 8;

    /** @brief 认证头随机数长度（字节）。 */
    inline constexpr std::size_t AuthRandomLen = 4;

    /** @brief 认证头长度（字节，含 CRC32）。 */
    inline constexpr std::size_t AuthHeaderLen = 16;

    /** @brief 请求随机数长度（字节）。 */
    inline constexpr std::size_t RequestNonceLen = 16;

    /** @brief 请求密钥长度（字节）。 */
    inline constexpr std::size_t RequestKeyLen = 16;

    /** @brief 分块长度上限（字节）。 */
    inline constexpr std::size_t MaxChunkLen = 16384;

    /** @brief 表示请求的数据传输方式。 */
    enum class Command : std::uint8_t
    {
        /** @brief TCP 流。 */
        Tcp = 0x01,
        /** @brief UDP 数据报。 */
        Udp = 0x02,
        /** @brief 多路复用会话。 */
        Mux = 0x03,
    };

    /** @brief TCP 命令的编码值。 */
    inline constexpr std::uint8_t CmdTcp = static_cast<std::uint8_t>(Command::Tcp);
    /** @brief UDP 命令的编码值。 */
    inline constexpr std::uint8_t CmdUdp = static_cast<std::uint8_t>(Command::Udp);
    /** @brief 多路复用命令的编码值。 */
    inline constexpr std::uint8_t CmdMux = static_cast<std::uint8_t>(Command::Mux);

    /** @brief 表示请求头中的传输选项位。 */
    enum class Option : std::uint8_t
    {
        /** @brief 启用分块传输。 */
        ChunkStream = 0x01,
        /** @brief 请求连接复用。 */
        ConnectionReuse = 0x02,
        /** @brief 启用分块掩码。 */
        ChunkMasking = 0x04,
        /** @brief 启用全局填充。 */
        GlobalPadding = 0x08,
        /** @brief 启用认证长度。 */
        AuthenticatedLength = 0x10,
    };

    /** @brief 表示请求的数据加密类型。 */
    enum class Security : std::uint8_t
    {
        /** @brief AES-128-CFB 类型。 */
        Legacy = 0x01,
        /** @brief 自动选择类型。 */
        Auto = 0x02,
        /** @brief AES-128-GCM 类型。 */
        Aes128Gcm = 0x03,
        /** @brief ChaCha20-Poly1305 类型。 */
        Chacha20Poly1305 = 0x04,
        /** @brief 无加密类型。 */
        None = 0x05,
        /** @brief Zero 类型。 */
        Zero = 0x06,
    };

    /** @brief 表示 VMess 地址的编码类型。 */
    enum class AddressType : std::uint8_t
    {
        /** @brief 四字节 IPv4 地址。 */
        Ipv4 = 0x01,
        /** @brief 带长度前缀的域名。 */
        Domain = 0x02,
        /** @brief 十六字节 IPv6 地址。 */
        Ipv6 = 0x03,
    };

    /** @brief KDF 内层标记。 */
    inline constexpr std::string_view KdfInnerMarker = "VMess AEAD KDF";
    /** @brief 请求头密钥的 KDF 路径。 */
    inline constexpr std::string_view KdfHeaderKey = "VMess Header AEAD Key";
    /** @brief 请求头随机数的 KDF 路径。 */
    inline constexpr std::string_view KdfHeaderIv = "VMess Header AEAD Nonce";
    /** @brief 请求头长度密钥的 KDF 路径。 */
    inline constexpr std::string_view KdfHeaderLenKey = "VMess Header AEAD Key_Length";
    /** @brief 请求头长度随机数的 KDF 路径。 */
    inline constexpr std::string_view KdfHeaderLenIv = "VMess Header AEAD Nonce_Length";
    /** @brief 认证标识密钥的 KDF 路径。 */
    inline constexpr std::string_view KdfAuthId = "AES Auth ID Encryption";
    /** @brief 响应头长度密钥的 KDF 路径。 */
    inline constexpr std::string_view KdfRespLenKey = "AEAD Resp Header Len Key";
    /** @brief 响应头长度随机数的 KDF 路径。 */
    inline constexpr std::string_view KdfRespLenIv = "AEAD Resp Header Len IV";
    /** @brief 响应头密钥的 KDF 路径。 */
    inline constexpr std::string_view KdfRespKey = "AEAD Resp Header Key";
    /** @brief 响应头随机数的 KDF 路径。 */
    inline constexpr std::string_view KdfRespIv = "AEAD Resp Header IV";
    /** @brief 由 UUID 派生命令密钥时使用的盐。 */
    inline constexpr std::string_view UuidSalt = "c48619fe-8f02-49e0-b9e9-edf763e17e21";

    /** @brief 表示 VMess 目标地址。 */
    struct Address
    {
        /** @brief 地址的编码类型。 */
        AddressType Type{AddressType::Domain};
        /** @brief IPv4 为点分文本，IPv6 可为文本或 16 个网络序字节，域名为原始字节。 */
        std::string Host;
        /** @brief 主机端口。 */
        std::uint16_t Port{0};
    };

    /** @brief 表示加密前的 VMess 请求头。 */
    struct RequestHeader
    {
        /** @brief 协议版本。 */
        std::uint8_t Version{ProtocolVersion};
        /** @brief 请求的传输命令字节。 */
        std::uint8_t Cmd{static_cast<std::uint8_t>(Command::Tcp)};
        /** @brief 请求的传输选项位。 */
        std::uint8_t opt{0};
        /** @brief 请求的数据加密类型。 */
        Security sec{Security::Aes128Gcm};
        /** @brief 请求头中的保留字节。 */
        std::uint8_t reserved{0};
        /** @brief 请求的目标地址。 */
        Address Target;
        /** @brief 请求头结构保存的填充字节。 */
        std::vector<std::uint8_t> padding;
    };

    /** @brief 表示解密后的 VMess 响应头。 */
    struct ResponseHeader
    {
        /** @brief 响应头首字节，用于与请求记录的校验值比较。 */
        std::uint8_t Version{0x01};
        /** @brief 解密后的完整四字节响应头。 */
        std::array<std::uint8_t, 4> v{};
    };

} // namespace Prism::Vmess
