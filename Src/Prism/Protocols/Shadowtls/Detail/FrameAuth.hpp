/** @file FrameAuth.hpp @brief ShadowTLS 帧认证和记录载荷转换辅助。 */
#pragma once

#include <Prism/Protocols/Shadowtls/Types.hpp>

#include <openssl/hmac.h>
#include <openssl/sha.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <string_view>

namespace Prism::Shadowtls::Detail
{
    /** @brief 借用帧 HMAC 所需的密码、服务端随机数、标签和负载。 */
    struct FrameHmacInput
    {
        /** @brief 用于计算认证码的密码。 */
        std::string_view password;
        /** @brief 长度为 32 字节的服务端随机数。 */
        std::span<const std::uint8_t> ServerRandom;
        /** @brief 表示客户端或服务端方向的标签。 */
        char tag{'C'};
        /** @brief 参与认证的载荷。 */
        std::span<const std::uint8_t> payload;
    };

    /**
     * @brief 派生流密钥（对齐 sing v3 Kdf）
     * @param Password 密码
     * @param ServerRandom 32 字节 Server random
     * @return 成功返回 SHA256(password + serverRandom)；输入无效或计算失败返回全零。
     */
    [[nodiscard]] inline auto Kdf(std::string_view Password, std::span<const std::uint8_t> ServerRandom)
        -> std::array<std::uint8_t, 32>
    {
        if (ServerRandom.size() != TlsRndSize)
        {
            return {};
        }
        SHA256_CTX Context;
        bool Ok = SHA256_Init(&Context) == 1;
        Ok = Ok && SHA256_Update(&Context, Password.data(), Password.size()) == 1;
        Ok = Ok && SHA256_Update(&Context, ServerRandom.data(), ServerRandom.size()) == 1;
        std::array<std::uint8_t, 32> Output{};
        Ok = Ok && SHA256_Final(Output.data(), &Context) == 1;
        if (!Ok)
        {
            return {};
        }
        return Output;
    }

    /**
     * @brief 字节异或（对齐 sing v3 xorSlice，用于流加密）
     * @param Data 待异或数据（原地）
     * @param Key 密钥
     */
    inline auto XorSlice(std::span<std::uint8_t> Data, std::span<const std::uint8_t> Key)
        -> void
    {
        if (Key.empty())
        {
            return;
        }
        // ShadowTLS v3 的 Kdf key 固定 32 字节（2 的幂）：模索引可化为位掩码，
        // 并按 8 字节字宽处理主体；逐字节模运算是纯浪费。
        if (Key.size() == 32U)
        {
            std::uint64_t Words[4];
            std::memcpy(Words, Key.data(), sizeof(Words));
            std::size_t Offset = 0;
            while (Offset + 8U <= Data.size())
            {
                std::uint64_t Word;
                std::memcpy(&Word, Data.data() + Offset, 8U);
                Word ^= Words[(Offset / 8U) & 3U];
                std::memcpy(Data.data() + Offset, &Word, 8U);
                Offset += 8U;
            }
            for (; Offset < Data.size(); ++Offset)
            {
                Data[Offset] ^= Key[Offset & 31U];
            }
            return;
        }
        for (std::size_t I = 0; I < Data.size(); ++I)
        {
            Data[I] ^= Key[I % Key.size()];
        }
    }

    /**
     * @brief 计算帧 HMAC（post-handshake 认证）
     * @param Input 输入
     * @return 成功返回 4 字节 HMAC；输入无效或计算失败返回全零。
     */
    [[nodiscard]] inline auto FrameHmac(const FrameHmacInput& Input)
        -> std::array<std::uint8_t, HmacSize>
    {
        constexpr auto MaxInt = static_cast<std::size_t>((std::numeric_limits<int>::max)());
        if (Input.ServerRandom.size() != TlsRndSize || Input.password.size() > MaxInt ||
            (Input.tag != TagClient && Input.tag != TagServer))
        {
            return {};
        }
        HMAC_CTX* Context = HMAC_CTX_new();
        if (!Context)
        {
            return {};
        }
        bool Ok = HMAC_Init_ex(Context, Input.password.data(), static_cast<int>(Input.password.size()),
                               EVP_sha1(), nullptr) == 1;
        Ok = Ok && HMAC_Update(Context, Input.ServerRandom.data(), Input.ServerRandom.size()) == 1;
        const auto TagByte = static_cast<std::uint8_t>(Input.tag);
        Ok = Ok && HMAC_Update(Context, &TagByte, 1) == 1;
        if (Ok && !Input.payload.empty())
        {
            Ok = HMAC_Update(Context, Input.payload.data(), Input.payload.size()) == 1;
        }
        std::array<std::uint8_t, EVP_MAX_MD_SIZE> md{};
        std::uint32_t MdLen = 0;
        Ok = Ok && HMAC_Final(Context, md.data(), &MdLen) == 1;
        HMAC_CTX_free(Context);
        if (!Ok || MdLen < HmacSize)
        {
            return {};
        }

        std::array<std::uint8_t, HmacSize> Output{};
        std::memcpy(Output.data(), md.data(), HmacSize);
        return Output;
    }

} // namespace Prism::Shadowtls::Detail
