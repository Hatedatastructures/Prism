/**
 * @file ProtocolConfig.hpp
 * @brief 编译前协议实例与承载绑定的唯一配置值。
 */
#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace Prism::Contract
{
    /** @brief 编译前的协议实例配置。 */
    struct ProtocolConfig final
    {
        /** @brief 协议实例标识。 */
        std::string Id;
        /** @brief 协议实例名称。 */
        std::string Name;
        /** @brief 使用的内建协议名称。 */
        std::string Builtin;
        /** @brief 协议实例要求的能力名称。 */
        std::vector<std::string> Requires;

        /** @brief QUIC 协议实例的专用配置。 */
        struct QuicOptions final
        {
            /** @brief 协议协商使用的 ALPN。 */
            std::string Alpn{"h3"};
            /** @brief TLS 服务端名称。 */
            std::string ServerName;
            /** @brief 凭据对应的秘密引用名称。 */
            std::string CredentialSecretRef;
            /** @brief 允许的最大流数量。 */
            std::uint32_t MaxStreams{64};
            /** @brief 允许的包数量上限。 */
            std::uint32_t MaxDatagrams{64};
            /** @brief 协议使用的内联 UUID。 */
            std::string Uuid;
            /** @brief 握手超时，单位为毫秒。 */
            std::uint32_t HandshakeTimeoutMs{5000};
            /** @brief 空闲超时，单位为毫秒。 */
            std::uint32_t IdleTimeoutMs{30000};
        };

        /** @brief 可选的 QUIC 专用配置。 */
        std::optional<QuicOptions> Quic;
    };

    /** @brief 协议识别使用的匹配和回落配置。 */
    struct RecognitionRouteConfiguration final
    {
        /** @brief 协议识别模式。 */
        std::string Pattern;
        /** @brief 是否作为识别回落候选。 */
        bool Fallback{false};
    };

    /** @brief 协议实例与载体的绑定配置。 */
    struct ProtocolBindingConfiguration final
    {
        /** @brief 绑定标识。 */
        std::string Id;
        /** @brief 绑定的协议实例标识。 */
        std::string ProtocolId;
        /** @brief 可选的载体实例标识。 */
        std::optional<std::string> CarrierId;
        /** @brief 是否启用 TCP 接入。 */
        bool TcpEnabled{true};
        /** @brief 是否启用 UDP 接入。 */
        bool UdpEnabled{false};
        /** @brief 绑定启用的多路复用模式。 */
        std::vector<std::string> MuxModes;
        /** @brief 识别候选优先级。 */
        std::int32_t Priority{0};
        /** @brief 协议识别配置。 */
        RecognitionRouteConfiguration Recognition{};
    };
} // namespace Prism::Contract
