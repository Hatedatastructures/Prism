/**
 * @file Ss2022Wire.hpp
 * @brief 使用生产编解码构造可控的 Shadowsocks 2022 请求。
 */
#pragma once

#include <Prism/Foundation/Utility/Crypto/Random.hpp>
#include <Prism/Protocols/Shadowsocks2022/ChunkCodec.hpp>
#include <Prism/Protocols/Shadowsocks2022/KeyDerive.hpp>
#include <Prism/Protocols/Shadowsocks2022/Parser.hpp>
#include <Prism/Protocols/Shadowsocks2022/ReqWire.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace Prism::Testing::Ss2022Wire
{
    /** @brief 控制测试请求的 salt、时间戳和填充长度。 */
    struct Options final
    {
        /** @brief 用于派生会话密钥并写入首包的 salt。 */
        std::array<std::uint8_t, 16> Salt{};
        /** @brief 写入固定头的 Unix 时间戳，单位为秒。 */
        std::uint64_t TimeSec{0};
        /** @brief 可变头中填充字节的数量。 */
        std::uint16_t PaddingLength{8};
    };

    /**
     * @brief 使用实际请求编码和 AEAD 分块构造测试首包。
     * @param Psk 握手使用的预共享密钥。
     * @param Request 目标地址和初始载荷；调用期间借用。
     * @param Settings salt、时间戳和填充长度。
     * @return 完整首包；编码或加密失败时为空。
     */
    [[nodiscard]] inline auto Build(const std::array<std::uint8_t, 16>& Psk,
                                    const Shadowsocks2022::Message& Request, const Options& Settings)
        -> std::vector<std::uint8_t>
    {
        const auto Payload = std::span(reinterpret_cast<const std::uint8_t*>(Request.InitialPayload.data()),
                                       Request.InitialPayload.size());
        const auto Variable = Shadowsocks2022::BuildVarHeader(Request.dst, Settings.PaddingLength, Payload);
        if (Variable.empty())
        {
            return {};
        }
        const auto Fixed = Shadowsocks2022::ParseFixedHeader(
            Shadowsocks2022::HeaderTypeClient, Settings.TimeSec, static_cast<std::uint16_t>(Variable.size()));
        Shadowsocks2022::ChunkCodec Codec(Shadowsocks2022::SessionKey(Psk, Settings.Salt, 16));
        const auto FixedWire = Codec.SealRaw(Fixed);
        const auto VariableWire = Codec.SealRaw(Variable);
        if (FixedWire.empty() || VariableWire.empty())
        {
            return {};
        }
        std::vector<std::uint8_t> Wire;
        Wire.reserve(Settings.Salt.size() + FixedWire.size() + VariableWire.size());
        Wire.insert(Wire.end(), Settings.Salt.begin(), Settings.Salt.end());
        Wire.insert(Wire.end(), FixedWire.begin(), FixedWire.end());
        Wire.insert(Wire.end(), VariableWire.begin(), VariableWire.end());
        return Wire;
    }

    /**
     * @brief 使用指定时间和随机 salt 构造识别测试首包。
     * @param Psk 握手使用的预共享密钥。
     * @param TimeSec 写入固定头的 Unix 时间戳，单位为秒。
     * @return 编码后的首包；构造失败时为空。
     */
    [[nodiscard]] inline auto MakeAt(const std::array<std::uint8_t, 16>& Psk, std::uint64_t TimeSec)
        -> std::vector<std::byte>
    {
        Shadowsocks2022::Message Request;
        Request.dst = {Shadowsocks2022::AddressType::Domain, "example.com", 443};
        std::array<std::uint8_t, 16> Salt{};
        if (!Crypto::FillRandom(Salt))
        {
            return {};
        }
        const auto Wire = Build(Psk, Request, {Salt, TimeSec});
        std::vector<std::byte> Output;
        Output.reserve(Wire.size());
        for (const auto Byte : Wire)
        {
            Output.push_back(static_cast<std::byte>(Byte));
        }
        return Output;
    }

    /**
     * @brief 使用当前时间构造识别测试首包。
     * @param Psk 握手使用的预共享密钥。
     * @return 编码后的首包；构造失败时为空。
     */
    [[nodiscard]] inline auto Make(const std::array<std::uint8_t, 16>& Psk)
        -> std::vector<std::byte>
    {
        const auto Now = std::chrono::duration_cast<std::chrono::seconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
        return MakeAt(Psk, static_cast<std::uint64_t>(Now));
    }
} // namespace Prism::Testing::Ss2022Wire
