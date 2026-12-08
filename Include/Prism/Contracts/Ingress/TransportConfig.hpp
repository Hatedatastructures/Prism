/**
 * @file TransportConfig.hpp
 * @brief 入口载体的类型化配置模型。
 */
#pragma once

#include <cstdint>
#include <string>
#include <variant>
#include <vector>

namespace Prism::Contract
{
    /** @brief 原生 TLS 载体使用的证书配置。 */
    struct NativeTlsOptions final
    {
        /** @brief 证书文件路径。 */
        std::string CertificateFile;
        /** @brief 私钥文件路径。 */
        std::string PrivateKeyFile;
    };

    /** @brief Reality 载体的握手和认证配置。 */
    struct RealityOptions final
    {
        /** @brief 握手目标地址。 */
        std::string HandshakeTarget;
        /** @brief 允许的服务端名称。 */
        std::vector<std::string> ServerNames;
        /** @brief 私钥对应的秘密引用名称。 */
        std::string PrivateKeyRef;
        /** @brief 允许的短标识列表。 */
        std::vector<std::string> ShortIds;
    };

    /** @brief ShadowTLS 载体配置。 */
    struct ShadowTlsOptions final
    {
        /** @brief ShadowTLS 协议版本。 */
        std::uint32_t Version{3};
        /** @brief 密码对应的秘密引用名称。 */
        std::string PasswordSecretRef;
        /** @brief 握手目标地址。 */
        std::string HandshakeDest;
        /** @brief 服务端名称列表。 */
        std::vector<std::string> ServerNames;
        /** @brief 是否启用严格模式。 */
        bool StrictMode{true};
        /** @brief 握手超时，单位为毫秒。 */
        std::uint32_t HandshakeTimeoutMs{5000};
    };

    /** @brief Restls 载体配置。 */
    struct RestlsOptions final
    {
        /** @brief 服务端名称列表。 */
        std::vector<std::string> ServerNames;
        /** @brief 握手使用的主机名。 */
        std::string Host;
        /** @brief 密码对应的秘密引用名称。 */
        std::string PasswordSecretRef;
        /** @brief TLS 版本提示。 */
        std::string VersionHint;
        /** @brief Restls 脚本内容。 */
        std::string RestlsScript;
        /** @brief 握手超时，单位为毫秒。 */
        std::uint32_t HandshakeTimeoutMs{5000};
    };

    /** @brief WebSocket 载体配置。 */
    struct WebSocketOptions final
    {
        /** @brief 请求路径。 */
        std::string Path{"/"};
        /** @brief 请求主机名匹配配置。 */
        std::string Host;
    };

    /** @brief XHTTP 载体配置。 */
    struct XhttpOptions final
    {
        /** @brief 请求路径。 */
        std::string Path{"/"};
        /** @brief 请求主机名匹配配置。 */
        std::string Host;
        /** @brief XHTTP 传输模式名称。 */
        std::string Mode{"StreamOne"};
    };

    /** @brief Gun 载体配置。 */
    struct GunOptions final
    {
        /** @brief 服务端名称列表。 */
        std::vector<std::string> ServerNames;
        /** @brief Gun 模式名称。 */
        std::string Mode{"GunLite"};
        /** @brief 请求路径。 */
        std::string Path{"/GunService/Tun"};
        /** @brief 服务名称。 */
        std::string ServiceName{"GunService"};
    };

    /** @brief 各类载体的专用配置。 */
    using CarrierOptions = std::variant<NativeTlsOptions, RealityOptions, ShadowTlsOptions, RestlsOptions,
        WebSocketOptions, XhttpOptions, GunOptions>;

    /** @brief 载体识别与回落匹配配置。 */
    struct CarrierMatchOptions final
    {
        /** @brief 匹配的服务端名称列表。 */
        std::vector<std::string> ServerNames;
        /** @brief 匹配的 ALPN 列表。 */
        std::vector<std::string> Alpn;
        /** @brief 载体匹配优先级。 */
        std::int32_t Priority{0};
        /** @brief 是否允许作为回落候选。 */
        bool Fallback{false};
    };

    /** @brief 一个入口载体的身份、能力和专用选项。 */
    struct TransportConfig final
    {
        /** @brief 载体实例标识。 */
        std::string Id;
        /** @brief 载体实例名称。 */
        std::string Name;
        /** @brief 使用的内建载体名称。 */
        std::string Builtin;
        /** @brief 载体要求的能力名称。 */
        std::vector<std::string> Requires;
        /** @brief 载体的识别匹配配置。 */
        CarrierMatchOptions Match{};
        /** @brief 对应载体类型的专用选项。 */
        CarrierOptions Options{};
    };
} // namespace Prism::Contract
