/**
 * @file CarrHs.hpp
 * @brief Reality carrier 的 ServerHello wire helper。
 * @details 根据已认证的 SessionId 生成服务端握手。
 */
#pragma once

#include <Prism/Protocols/Reality/Detail/CarrRecord.hpp>
#include <Prism/Protocols/Reality/CarrTypes.hpp>

#include <openssl/rand.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <utility>

namespace Prism::Reality::Detail
{

    /**
     * @brief 以大端序追加 16 位值的低 16 位。
     * @param Output 接收编码字节的输出向量。
     * @param Value 待编码的数值。
     */
    inline auto AppendU16(Bytes& Output, const std::uint16_t Value)
        -> void
    {
        Output.push_back(static_cast<std::uint8_t>(Value >> 8));
        Output.push_back(static_cast<std::uint8_t>(Value));
    }

    /**
     * @brief 以大端序追加 24 位值的低 24 位。
     * @param Output 接收编码字节的输出向量。
     * @param Value 待编码的数值。
     */
    inline auto AppendU24(Bytes& Output, const std::size_t Value)
        -> void
    {
        Output.push_back(static_cast<std::uint8_t>(Value >> 16));
        Output.push_back(static_cast<std::uint8_t>(Value >> 8));
        Output.push_back(static_cast<std::uint8_t>(Value));
    }

    /**
     * @brief 向扩展列表追加一个 TLS 扩展。
     * @param Extensions 接收扩展的输出向量。
     * @param Type 扩展类型。
     * @param Payload 不复制的扩展载荷。
     */
    inline auto AddExtension(Bytes& Extensions, const std::uint16_t Type, const Bytes& Payload)
        -> void
    {
        AppendU16(Extensions, Type);
        AppendU16(Extensions, Payload.size());
        Extensions.insert(Extensions.end(), Payload.begin(), Payload.end());
    }

    /**
     * @brief 生成包含 TLS 1.3 X25519 key share 的 ServerHello。
     * @param SessionId 已认证的客户端 SessionId。
     * @param PublicKey 服务端临时 X25519 公钥。
     * @return 依次返回 ServerHello 握手消息和包含该消息的 TLS record。
     */
    [[nodiscard]] inline auto BuildServerHello(const std::array<std::uint8_t, SessionIdAuthLen>& SessionId,
                                               const std::array<std::uint8_t, KeyLen>& PublicKey)
        -> std::pair<Bytes, Bytes>
    {
        std::array<std::uint8_t, 32> Random{};
        RAND_bytes(Random.data(), static_cast<int>(Random.size()));
        Bytes Extensions;
        AddExtension(Extensions, 0x002b, Bytes{0x03, 0x04});
        Bytes KeyShare;
        AppendU16(KeyShare, 0x001d);
        AppendU16(KeyShare, KeyLen);
        KeyShare.insert(KeyShare.end(), PublicKey.begin(), PublicKey.end());
        AddExtension(Extensions, 0x0033, KeyShare);

        Bytes Body{0x03, 0x03};
        Body.insert(Body.end(), Random.begin(), Random.end());
        Body.push_back(static_cast<std::uint8_t>(SessionId.size()));
        Body.insert(Body.end(), SessionId.begin(), SessionId.end());
        AppendU16(Body, 0x1301);
        Body.push_back(0x00);
        AppendU16(Body, Extensions.size());
        Body.insert(Body.end(), Extensions.begin(), Extensions.end());

        Bytes Message{0x02};
        AppendU24(Message, Body.size());
        Message.insert(Message.end(), Body.begin(), Body.end());
        Bytes Record{0x16, 0x03, 0x03};
        AppendU16(Record, Message.size());
        Record.insert(Record.end(), Message.begin(), Message.end());
        return {std::move(Message), std::move(Record)};
    }

} // namespace Prism::Reality::Detail
