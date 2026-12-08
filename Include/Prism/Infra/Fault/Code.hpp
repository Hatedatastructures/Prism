/**
 * @file Code.hpp
 * @brief 领域错误码及其静态描述和状态检查。
 */
#pragma once

#include <array>
#include <cstdint>
#include <string_view>
#include <utility>

namespace Prism::Fault
{

    /**
     * @enum Code
     * @brief 表示成功及各类领域错误。
     * @details 零值表示成功。
     * @note Count 是内部边界值，不用于错误处理。
     */
    enum class Code : std::int32_t
    {
        /** @brief 操作成功 */
        Success = 0,
        /** @brief 通用错误 */
        GenericError = 1,
        /** @brief 解析错误 */
        ParseError = 2,
        /** @brief 到达输入末尾 */
        Eof = 3,
        /** @brief 操作将阻塞 */
        WouldBlock = 4,
        /** @brief 协议错误 */
        ProtocolError = 5,
        /** @brief 消息格式错误 */
        BadMessage = 6,
        /** @brief 无效参数 */
        InvalidArgument = 7,
        /** @brief 不支持的操作 */
        NotSupported = 8,
        /** @brief 消息过大 */
        OversizedMsg = 9,
        /** @brief I/O 错误 */
        IoError = 10,
        /** @brief 操作超时 */
        Timeout = 11,
        /** @brief 操作被取消 */
        Canceled = 12,
        /** @brief TLS 握手失败 */
        TlsHsfail = 13,
        /** @brief TLS 关闭失败 */
        TlsClosefail = 14,
        /** @brief 认证失败 */
        AuthFailed = 15,
        /** @brief DNS 解析失败 */
        DnsFailed = 16,
        /** @brief 上游服务器不可达 */
        Unreachable = 17,
        /** @brief 连接被拒绝 */
        ConnectionRefused = 18,
        /** @brief 不支持的命令 */
        UnsupportedCommand = 19,
        /** @brief 不支持的地址类型 */
        UnsupportedAddress = 20,
        /** @brief 请求被阻止 */
        Blocked = 21,
        /** @brief 网关错误 */
        BadGateway = 22,
        /** @brief 主机不可达 */
        HostNoreply = 23,
        /** @brief 连接被重置 */
        ConnectionReset = 24,
        /** @brief 网络不可达 */
        NetNoreply = 25,
        /** @brief SSL 证书加载失败 */
        Certfail = 26,
        /** @brief SSL 密钥加载失败 */
        Keyfail = 27,
        /** @brief SOCKS5 认证协商失败 */
        Socks5Authfail = 28,
        /** @brief 文件打开失败 */
        FileOpenfail = 29,
        /** @brief 配置解析失败或配置无效 */
        ConfigErr = 30,
        /** @brief 端口已被占用 */
        PortBusy = 31,
        /** @brief 证书验证失败 */
        Verifyfail = 32,
        /** @brief 连接被中止 */
        ConnectionAborted = 33,
        /** @brief 资源不可用 */
        ResourceUnavailable = 34,
        /** @brief TTL 已过期 */
        TtlExpired = 35,
        /** @brief 禁止访问 */
        Forbidden = 36,
        /** @brief IPv6 被禁用 */
        Ipv6Disabled = 37,

        /** @brief Mux 未启用 */
        MuxDisabled = 38,
        /** @brief Mux 会话错误 */
        Sessfail = 39,
        /** @brief Mux 流错误 */
        Streamfail = 40,
        /** @brief Mux 窗口超限 */
        MuxOverflow = 41,
        /** @brief Mux 协议错误 */
        Protoerr = 42,
        /** @brief Mux 连接数限制 */
        Connlimit = 43,
        /** @brief Mux 流数限制 */
        Streamcap = 44,

        /** @brief AEAD 加密/解密失败 */
        CryptoError = 45,
        /** @brief PSK 长度或 base64 无效 */
        InvalidPsk = 46,
        /** @brief 客户端时间戳超出有效窗口 */
        TimestampExpired = 47,
        /** @brief 检测到 Salt 重放或请求标识、版本冲突 */
        ReplayDetected = 48,

        /** @brief Reality 未配置 */
        Unset = 49,
        /** @brief Reality 认证失败 */
        Unauth = 50,
        /** @brief SNI 不在 server_names 中 */
        Badsni = 51,
        /** @brief X25519 密钥交换失败 */
        Kexfail = 52,
        /** @brief Reality TLS 握手失败 */
        Hsfail = 53,
        /** @brief 回退目标服务器不可达 */
        Unreach = 54,
        /** @brief 证书获取/处理失败 */
        StCertfail = 55,
        /** @brief TLS 记录解析/生成错误 */
        Recorderr = 56,
        /** @brief TLS 1.3 密钥调度错误 */
        Kdferr = 57,

        /** @brief UDP 会话已过期 */
        UdpExpired = 58,
        /** @brief UDP PacketID 重放检测 */
        PktReplay = 59,

        /** @brief ECH payload 无效 */
        Badpayload = 60,
        /** @brief ECH version 不匹配 */
        Badver = 61,
        /** @brief ECH 解密失败 */
        Decfail = 62,
        /** @brief ECH config_id 不匹配 */
        Badcfg = 63,

        /** @brief 错误码总数，仅供内部使用 */
        Count = 64
    }; // enum class Code

    /**
     * @brief 获取错误码的静态描述，不分配内存。
     * @param Value 错误码枚举值。
     * @return 静态字符串视图；未知错误码返回 "unknown"。
     * @details 支持编译期求值。
     */
    [[nodiscard]] constexpr auto Describe(const Code Value) noexcept
        -> std::string_view
    {
        using Entry = std::pair<Code, std::string_view>;
        constexpr std::array Entries{
            Entry{Code::Success, "success"},
            Entry{Code::GenericError, "generic_error"},
            Entry{Code::ParseError, "parse_error"},
            Entry{Code::Eof, "eof"},
            Entry{Code::WouldBlock, "would_block"},
            Entry{Code::ProtocolError, "protocol_error"},
            Entry{Code::BadMessage, "bad_message"},
            Entry{Code::InvalidArgument, "invalid_argument"},
            Entry{Code::NotSupported, "not_supported"},
            Entry{Code::OversizedMsg, "oversized_msg"},
            Entry{Code::IoError, "io_error"},
            Entry{Code::Timeout, "timeout"},
            Entry{Code::Canceled, "canceled"},
            Entry{Code::TlsHsfail, "tls_hsfail"},
            Entry{Code::TlsClosefail, "tls_closefail"},
            Entry{Code::AuthFailed, "auth_failed"},
            Entry{Code::DnsFailed, "dns_failed"},
            Entry{Code::Unreachable, "unreachable"},
            Entry{Code::ConnectionRefused, "connection_refused"},
            Entry{Code::UnsupportedCommand, "unsupported_command"},
            Entry{Code::UnsupportedAddress, "unsupported_address"},
            Entry{Code::Blocked, "blocked"},
            Entry{Code::BadGateway, "bad_gateway"},
            Entry{Code::HostNoreply, "host_noreply"},
            Entry{Code::ConnectionReset, "connection_reset"},
            Entry{Code::NetNoreply, "net_noreply"},
            Entry{Code::Certfail, "certfail"},
            Entry{Code::Keyfail, "keyfail"},
            Entry{Code::Socks5Authfail, "socks5_authfail"},
            Entry{Code::FileOpenfail, "file_openfail"},
            Entry{Code::ConfigErr, "config_err"},
            Entry{Code::PortBusy, "port_busy"},
            Entry{Code::Verifyfail, "verifyfail"},
            Entry{Code::ConnectionAborted, "connection_aborted"},
            Entry{Code::ResourceUnavailable, "resource_unavailable"},
            Entry{Code::TtlExpired, "ttl_expired"},
            Entry{Code::Forbidden, "forbidden"},
            Entry{Code::Ipv6Disabled, "ipv6_disabled"},
            Entry{Code::MuxDisabled, "mux_disabled"},
            Entry{Code::Sessfail, "sessfail"},
            Entry{Code::Streamfail, "streamfail"},
            Entry{Code::MuxOverflow, "mux_overflow"},
            Entry{Code::Protoerr, "protoerr"},
            Entry{Code::Connlimit, "connlimit"},
            Entry{Code::Streamcap, "streamcap"},
            Entry{Code::CryptoError, "crypto_error"},
            Entry{Code::InvalidPsk, "invalid_psk"},
            Entry{Code::TimestampExpired, "timestamp_expired"},
            Entry{Code::ReplayDetected, "replay_detected"},
            Entry{Code::Unset, "unset"},
            Entry{Code::Unauth, "unauth"},
            Entry{Code::Badsni, "badsni"},
            Entry{Code::Kexfail, "kexfail"},
            Entry{Code::Hsfail, "hsfail"},
            Entry{Code::Unreach, "unreach"},
            Entry{Code::StCertfail, "st_certfail"},
            Entry{Code::Recorderr, "recorderr"},
            Entry{Code::Kdferr, "kdferr"},
            Entry{Code::UdpExpired, "udp_expired"},
            Entry{Code::PktReplay, "pkt_replay"},
            Entry{Code::Badpayload, "badpayload"},
            Entry{Code::Badver, "badver"},
            Entry{Code::Decfail, "decfail"},
            Entry{Code::Badcfg, "badcfg"},
        };
        for (const auto& Item : Entries)
        {
            if (Item.first == Value)
            {
                return Item.second;
            }
        }
        return "unknown";
    }

    /**
     * @brief 检查错误码是否表示成功。
     * @param Value 错误码枚举值。
     * @return 值为 Success 时返回 true，否则返回 false。
     */
    [[nodiscard]] constexpr auto Succeeded(const Code Value) noexcept
        -> bool
    {
        return Value == Code::Success;
    }

    /**
     * @brief 检查错误码是否表示失败。
     * @param Value 错误码枚举值。
     * @return 值不为 Success 时返回 true，否则返回 false。
     */
    [[nodiscard]] constexpr auto Failed(const Code Value) noexcept
        -> bool
    {
        return !Succeeded(Value);
    }

} // namespace Prism::Fault
