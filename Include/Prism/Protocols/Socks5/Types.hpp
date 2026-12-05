/**
 * @file Types.hpp
 * @brief SOCKS5 协议基础类型（RFC 1928）。
 * @details 包含握手、请求和应答使用的类型。
 * @note 参考 RFC 1928。
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <vector>

#include <Prism/Account/AuthPort.hpp>
#include <Prism/Foundation/Error.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>

namespace Prism::Socks5
{

    /** @brief 记录延迟应答的协议错误、传输首因和写入进度。 */
    struct ReplyFailure final
    {
        /** @brief SOCKS5 协议错误码。 */
        Error Protocol{Error::None};
        /** @brief 传输首因与原生错误身份。 */
        Prism::Fault::Failure Transport{};
        /** @brief 写入完成时确认的应答字节数。 */
        std::size_t Bytes{0};
    };

    /**
     * @brief 表示应答操作的结果。
     * @tparam Value 操作成功时的结果类型。
     */
    template <typename Value>
    using ReplyResult = std::expected<Value, ReplyFailure>;

    /** @brief SOCKS5 协议版本。 */
    inline constexpr std::uint8_t Version = 0x05;

    /** @brief 表示握手时协商的认证方法。 */
    enum class AuthMethod : std::uint8_t
    {
        /** @brief 无需认证。 */
        NoAuth = 0x00,
        /** @brief 使用 GSSAPI。 */
        Gssapi = 0x01,
        /** @brief 使用用户名和密码。 */
        UserPass = 0x02,
        /** @brief 没有可接受的认证方法。 */
        NoAcceptable = 0xFF,
    };

    /** @brief 表示客户端请求的代理命令。 */
    enum class Command : std::uint8_t
    {
        /** @brief 请求建立流连接。 */
        Connect = 0x01,
        /** @brief 请求绑定连接。 */
        Bind = 0x02,
        /** @brief 请求建立 UDP 关联。 */
        UdpAssociate = 0x03,
    };

    /** @brief 表示请求或应答中的地址类型。 */
    enum class AddressType : std::uint8_t
    {
        /** @brief 四字节 IPv4 地址。 */
        Ipv4 = 0x01,
        /** @brief 带长度前缀的域名。 */
        Domain = 0x03,
        /** @brief 十六字节 IPv6 地址。 */
        Ipv6 = 0x04,
    };

    /** @brief 表示服务端应答的结果。 */
    enum class ReplyCode : std::uint8_t
    {
        /** @brief 请求成功。 */
        Success = 0x00,
        /** @brief 请求因一般错误失败。 */
        GeneralFailure = 0x01,
        /** @brief 规则不允许请求。 */
        NotAllowed = 0x02,
        /** @brief 网络不可达。 */
        NetworkUnreachable = 0x03,
        /** @brief 主机不可达。 */
        HostUnreachable = 0x04,
        /** @brief 连接被拒绝。 */
        ConnectionRefused = 0x05,
        /** @brief TTL 已过期。 */
        TtlExpired = 0x06,
        /** @brief 不支持请求的命令。 */
        CommandNotSupported = 0x07,
        /** @brief 不支持请求的地址类型。 */
        AddressNotSupported = 0x08,
    };

    /** @brief 表示 SOCKS5 请求或应答中的地址。 */
    struct Address
    {
        /** @brief 地址的编码类型。 */
        AddressType Type{AddressType::Domain};
        /** @brief IPv4 为点分文本，IPv6 可为文本或 16 个网络序字节，域名为原始字节。 */
        std::string Host;
        /** @brief 主机端口。 */
        std::uint16_t Port{0};
    };

    /** @brief 表示客户端的认证方法列表。 */
    struct Greeting
    {
        /** @brief 协议版本。 */
        std::uint8_t Ver{Version};
        /** @brief 客户端支持的认证方法字节。 */
        std::vector<std::uint8_t> Methods;
    };

    /** @brief 表示服务端选定的认证方法。 */
    struct MethodReply
    {
        /** @brief 协议版本。 */
        std::uint8_t Ver{Version};
        /** @brief 服务端选择的方法。 */
        AuthMethod Method{AuthMethod::NoAuth};
    };

    /** @brief 表示客户端的代理请求。 */
    struct Request
    {
        /** @brief 协议版本。 */
        std::uint8_t Ver{Version};
        /** @brief 请求的代理命令。 */
        Command Cmd{Command::Connect};
        /** @brief 协议保留字节，通常为零。 */
        std::uint8_t Rsv{0};
        /** @brief 请求的目标地址。 */
        Address Target;
    };

    /** @brief 表示服务端的代理应答。 */
    struct Reply
    {
        /** @brief 协议版本。 */
        std::uint8_t Ver{Version};
        /** @brief 服务端应答结果。 */
        ReplyCode Code{ReplyCode::Success};
        /** @brief 协议保留字节，通常为零。 */
        std::uint8_t Rsv{0};
        /** @brief 服务端报告的绑定地址。 */
        Address Bind;
    };

    /**
     * @struct ClientConfig
     * @brief SOCKS5 客户端认证配置。
     */
    struct ClientConfig
    {
        /** @brief 是否启用用户名和密码认证。 */
        bool EnableAuth = false;
        /** @brief 启用认证时使用的用户名。 */
        std::string Username;
        /** @brief 启用认证时使用的密码。 */
        std::string Password;
    };

    /**
     * @struct ServerConfig
     * @brief SOCKS5 服务端命令和认证配置。
     */
    struct ServerConfig
    {
        /** @brief 是否允许 CONNECT 命令。 */
        bool EnableTcp = true;
        /** @brief 是否允许 UDP_ASSOCIATE 命令。 */
        bool EnableUdp = true;
        /** @brief 是否启用用户名和密码认证。 */
        bool EnableAuth = false;
        /** @brief 用户名和密码认证使用的共享认证器；启用认证时必须提供。 */
        Prism::SharedAuthenticator Authenticator{};
        /** @brief 是否延迟发送成功应答，由调用方稍后发送。 */
        bool DeferConnectReply = false;
    };

} // namespace Prism::Socks5
