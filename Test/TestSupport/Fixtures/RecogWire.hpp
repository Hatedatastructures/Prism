/**
 * @file RecogWire.hpp
 * @brief 构造协议识别测试使用的首包与测试凭据。
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <Prism/Protocols/Http1/Parser.hpp>
#include <Prism/Protocols/Socks5/Socks5.hpp>
#include <Prism/Protocols/Trojan/Trojan.hpp>
#include <Prism/Protocols/Vless/ReqCodec.hpp>
#include <TestSupport/Fixtures/VmessWire.hpp>

namespace Prism::Testing::RecognitionWire
{

    /**
     * @brief 将无符号字节序列转换为字节向量。
     * @param Input 待转换的字节序列。
     * @return 按原顺序复制的字节。
     */
    inline auto Bytes(const std::vector<std::uint8_t>& Input)
        -> std::vector<std::byte>
    {
        std::vector<std::byte> Output;
        Output.reserve(Input.size());
        for (const auto Byte : Input)
        {
            Output.push_back(static_cast<std::byte>(Byte));
        }
        return Output;
    }

    /**
     * @brief 将字符串的各字节转换为字节向量。
     * @param Input 待转换的字符串视图。
     * @return 按原顺序复制的字节。
     */
    inline auto Bytes(std::string_view Input)
        -> std::vector<std::byte>
    {
        std::vector<std::byte> Output;
        Output.reserve(Input.size());
        for (const auto Byte : Input)
        {
            Output.push_back(static_cast<std::byte>(static_cast<unsigned char>(Byte)));
        }
        return Output;
    }

    /**
     * @brief 将整数低 16 位按大端字节序追加到序列。
     * @param[in,out] Output 接收字节的序列。
     * @param Value 待编码的整数。
     */
    inline auto AppendU16(std::vector<std::uint8_t>& Output, std::size_t Value)
        -> void
    {
        Output.push_back(static_cast<std::uint8_t>((Value >> 8) & 0xFFU));
        Output.push_back(static_cast<std::uint8_t>(Value & 0xFFU));
    }

    /**
     * @brief 将整数低 24 位按大端字节序追加到序列。
     * @param[in,out] Output 接收字节的序列。
     * @param Value 待编码的整数。
     */
    inline auto AppendU24(std::vector<std::uint8_t>& Output, std::size_t Value)
        -> void
    {
        Output.push_back(static_cast<std::uint8_t>((Value >> 16) & 0xFFU));
        Output.push_back(static_cast<std::uint8_t>((Value >> 8) & 0xFFU));
        Output.push_back(static_cast<std::uint8_t>(Value & 0xFFU));
    }

    /**
     * @brief 构造包含指定服务端名称的 TLS ClientHello 测试记录。
     * @param ServerName 写入 SNI 扩展的名称。
     * @return 编码后的 TLS 记录字节。
     * @note 不校验名称或长度；超过字段容量时长度只保留低位。
     */
    inline auto MakeTlsClientHello(std::string_view ServerName)
        -> std::vector<std::byte>
    {
        std::vector<std::uint8_t> Names{0};
        AppendU16(Names, ServerName.size());
        Names.insert(Names.end(), ServerName.begin(), ServerName.end());

        std::vector<std::uint8_t> Sni;
        AppendU16(Sni, Names.size());
        Sni.insert(Sni.end(), Names.begin(), Names.end());

        std::vector<std::uint8_t> Extensions{0x00, 0x00};
        AppendU16(Extensions, Sni.size());
        Extensions.insert(Extensions.end(), Sni.begin(), Sni.end());

        std::vector<std::uint8_t> Body{0x03, 0x03};
        Body.insert(Body.end(), 32, 0x42);
        Body.push_back(0);
        AppendU16(Body, 2);
        Body.insert(Body.end(), {0x13, 0x01});
        Body.push_back(1);
        Body.push_back(0);
        AppendU16(Body, Extensions.size());
        Body.insert(Body.end(), Extensions.begin(), Extensions.end());

        std::vector<std::uint8_t> Handshake{0x01};
        AppendU24(Handshake, Body.size());
        Handshake.insert(Handshake.end(), Body.begin(), Body.end());

        std::vector<std::uint8_t> Record{0x16, 0x03, 0x03};
        AppendU16(Record, Handshake.size());
        Record.insert(Record.end(), Handshake.begin(), Handshake.end());
        return Bytes(Record);
    }

    /**
     * @brief 构造 HTTP CONNECT 测试请求并附加载荷。
     * @param Payload 追加在请求后的字节。
     * @return 请求及载荷的字节。
     */
    inline auto MakeHttp(std::string_view Payload = "")
        -> std::vector<std::byte>
    {
        auto Request = Prism::Http11::MakeConnectRequest("example.com", 443);
        Request.append(Payload);
        return Bytes(Request);
    }

    /**
     * @brief 构造 SOCKS5 问候报文。
     * @param UserPass 为 true 时提供用户名密码认证，否则提供无认证方式。
     * @return 编码后的问候报文字节。
     */
    inline auto MakeSocksGreeting(bool UserPass = false)
        -> std::vector<std::byte>
    {
        Prism::Socks5::Greeting Greeting;
        if (UserPass)
        {
            Greeting.Methods = {static_cast<std::uint8_t>(Prism::Socks5::AuthMethod::UserPass)};
        }
        else
        {
            Greeting.Methods = {static_cast<std::uint8_t>(Prism::Socks5::AuthMethod::NoAuth)};
        }
        std::vector<std::uint8_t> Wire;
        Prism::Socks5::BuildGreeting(Greeting, Wire);
        return Bytes(Wire);
    }

    /**
     * @brief 构造 VLESS 请求首包。
     * @param Uuid 用于序列化请求的用户身份。
     * @param Command 写入请求的命令。
     * @return 编码后的请求字节；输入无效时为空。
     */
    inline auto MakeVless(const std::array<std::uint8_t, 16>& Uuid,
                          std::uint8_t Command = Prism::Vless::CmdTcp)
        -> std::vector<std::byte>
    {
        Prism::Vless::RequestHeader Request;
        Request.Version = Prism::Vless::ProtocolVersion;
        Request.Uuid = Uuid;
        Request.Cmd = static_cast<Prism::Vless::Command>(Command);
        Request.Target.Type = Prism::Vless::AddressType::Domain;
        Request.Target.Host = "example.com";
        Request.Target.Port = 443;
        return Bytes(Prism::Vless::BuildRequest(Request));
    }

    /**
     * @brief 构造 Trojan 请求首包。
     * @param Password 用于派生请求凭据的密码。
     * @return 请求字节；编码失败时为空。
     */
    inline auto MakeTrojan(std::string_view Password)
        -> std::vector<std::byte>
    {
        Prism::Trojan::Address Target;
        Target.Type = Prism::Trojan::AddressType::Domain;
        Target.Host = "example.com";
        Target.Port = 443;
        return Bytes(Prism::Trojan::BuildRequest(
            Prism::Trojan::Credential(Password), Prism::Trojan::Command::Connect, Target));
    }

    /**
     * @brief 使用当前时间构造 VMess 请求首包。
     * @param Uuid 用于认证请求的用户身份。
     * @param Command 请求命令字节。
     * @return 已认证的请求字节；构造失败时为空。
     */
    inline auto MakeVmess(const std::array<std::uint8_t, 16>& Uuid,
                          const std::uint8_t Command = Prism::Vmess::CmdTcp)
        -> std::vector<std::byte>
    {
        Prism::Vmess::RequestHeader Header;
        Header.Cmd = Command;
        Header.Target = {Prism::Vmess::AddressType::Domain, "example.com", 443};
        std::array<std::uint8_t, 16> Nonce{};
        std::array<std::uint8_t, 16> Key{};
        for (std::size_t Index = 0; Index < Nonce.size(); ++Index)
        {
            Nonce[Index] = static_cast<std::uint8_t>(Index + 1);
            Key[Index] = static_cast<std::uint8_t>(0xA0 + Index);
        }
        return Bytes(Prism::Testing::VmessWire::Build(Uuid, Header, {Nonce, Key, 0x42, 0}));
    }

    /**
     * @brief 从种子生成测试用的用户身份字节。
     * @param Seed 第一个字节的值。
     * @return 从种子递增并按 8 位截断的 16 个字节。
     */
    inline auto MakeUuid(std::uint8_t Seed)
        -> std::array<std::uint8_t, 16>
    {
        std::array<std::uint8_t, 16> Uuid{};
        for (std::size_t Index = 0; Index < Uuid.size(); ++Index)
        {
            Uuid[Index] = static_cast<std::uint8_t>(Seed + Index);
        }
        return Uuid;
    }

    /**
     * @brief 从种子生成测试用的预共享密钥。
     * @param Seed 第一个字节的值。
     * @return 从种子递增并按 8 位截断的 16 个字节。
     */
    inline auto MakePsk(std::uint8_t Seed)
        -> std::array<std::uint8_t, 16>
    {
        return MakeUuid(Seed);
    }

} // namespace Prism::Testing::RecognitionWire
