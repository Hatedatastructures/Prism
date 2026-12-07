/**
 * @file HelloKit.hpp
 * @brief Recognition carrier 测试使用的 TLS ClientHello 构造辅助。
 */
#pragma once

#include <Prism/Runtime/Recognition/Candidate/Pipeline.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{

    /** @brief Prism 识别层命名空间别名。 */
    namespace Core = Prism::Recognition;

    /**
     * @brief 构造带 SNI 和 ALPN 的基本 ClientHello 特征。
     * @param ServerName 按值移交的服务名。
     * @param Alpn 按值移交的 ALPN 协议列表。
     * @return 设置对应字段并按列表是否为空更新 HasAlpn 的特征。
     */
    auto MakeFeatures(std::string ServerName, std::vector<std::string> Alpn)
        -> Core::ClientHelloFeatures
    {
        Core::ClientHelloFeatures Features;
        Features.ServerName = std::move(ServerName);
        Features.AlpnProtocols = std::move(Alpn);
        Features.HasAlpn = !Features.AlpnProtocols.empty();
        return Features;
    }

    /**
     * @brief 向字节序列追加 16 位大端值。
     * @param[in,out] Data 接收两个编码字节的序列。
     * @param Value 只取其低 16 位的值。
     */
    auto AppendU16(std::vector<std::uint8_t>& Data, std::size_t Value)
        -> void
    {
        Data.push_back(static_cast<std::uint8_t>((Value >> 8) & 0xFFU));
        Data.push_back(static_cast<std::uint8_t>(Value & 0xFFU));
    }

    /**
     * @brief 向字节序列追加 24 位大端值。
     * @param[in,out] Data 接收三个编码字节的序列。
     * @param Value 只取其低 24 位的值。
     */
    auto AppendU24(std::vector<std::uint8_t>& Data, std::size_t Value)
        -> void
    {
        Data.push_back(static_cast<std::uint8_t>((Value >> 16) & 0xFFU));
        Data.push_back(static_cast<std::uint8_t>((Value >> 8) & 0xFFU));
        Data.push_back(static_cast<std::uint8_t>(Value & 0xFFU));
    }

    /**
     * @brief 构造带 SNI、ALPN 和支持版本扩展的 TLS ClientHello。
     * @param ServerName 借用并复制到 SNI 的主机名。
     * @param Alpn 借用并复制为单 ALPN 项的协议名。
     * @return 完整的 TLS 握手消息字节。
     */
    auto MakeClientHello(std::string_view ServerName, std::string_view Alpn)
        -> std::vector<std::uint8_t>
    {
        std::vector<std::uint8_t> SniName{0};
        AppendU16(SniName, ServerName.size());
        SniName.insert(SniName.end(), ServerName.begin(), ServerName.end());
        std::vector<std::uint8_t> Sni;
        AppendU16(Sni, SniName.size());
        Sni.insert(Sni.end(), SniName.begin(), SniName.end());
        std::vector<std::uint8_t> SniExtension{0x00, 0x00};
        AppendU16(SniExtension, Sni.size());
        SniExtension.insert(SniExtension.end(), Sni.begin(), Sni.end());

        std::vector<std::uint8_t> AlpnList{static_cast<std::uint8_t>(Alpn.size())};
        AlpnList.insert(AlpnList.end(), Alpn.begin(), Alpn.end());
        std::vector<std::uint8_t> AlpnPayload;
        AppendU16(AlpnPayload, AlpnList.size());
        AlpnPayload.insert(AlpnPayload.end(), AlpnList.begin(), AlpnList.end());
        std::vector<std::uint8_t> AlpnExtension{0x00, 0x10};
        AppendU16(AlpnExtension, AlpnPayload.size());
        AlpnExtension.insert(AlpnExtension.end(), AlpnPayload.begin(), AlpnPayload.end());

        std::vector<std::uint8_t> Versions{0x02, 0x03, 0x04};
        std::vector<std::uint8_t> VersionsExtension{0x00, 0x2B};
        AppendU16(VersionsExtension, Versions.size());
        VersionsExtension.insert(VersionsExtension.end(), Versions.begin(), Versions.end());
        std::vector<std::uint8_t> Extensions;
        Extensions.insert(Extensions.end(), SniExtension.begin(), SniExtension.end());
        Extensions.insert(Extensions.end(), AlpnExtension.begin(), AlpnExtension.end());
        Extensions.insert(Extensions.end(), VersionsExtension.begin(), VersionsExtension.end());

        std::vector<std::uint8_t> Body{0x03, 0x03};
        Body.insert(Body.end(), 32, 0x42);
        Body.push_back(0);
        AppendU16(Body, 2);
        Body.push_back(0x13);
        Body.push_back(0x01);
        Body.push_back(1);
        Body.push_back(0);
        AppendU16(Body, Extensions.size());
        Body.insert(Body.end(), Extensions.begin(), Extensions.end());
        std::vector<std::uint8_t> Message{0x01};
        AppendU24(Message, Body.size());
        Message.insert(Message.end(), Body.begin(), Body.end());
        return Message;
    }

    /**
     * @brief 将 TLS 握手消息封装为单条应用数据之前的握手记录。
     * @param Message 借用并复制的握手消息。
     * @return 带 TLS 记录头的拥有型字节序列。
     */
    auto MakeTlsRecord(const std::vector<std::uint8_t>& Message)
        -> std::vector<std::byte>
    {
        std::vector<std::byte> Record;
        Record.reserve(Message.size() + 5);
        Record.push_back(std::byte{0x16});
        Record.push_back(std::byte{0x03});
        Record.push_back(std::byte{0x03});
        Record.push_back(static_cast<std::byte>((Message.size() >> 8) & 0xFFU));
        Record.push_back(static_cast<std::byte>(Message.size() & 0xFFU));
        for (const auto Byte : Message)
        {
            Record.push_back(static_cast<std::byte>(Byte));
        }
        return Record;
    }
} // namespace
