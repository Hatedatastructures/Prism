/**
 * @file FrameAuth.hpp
 * @brief ShadowTLS 帧认证和记录载荷转换辅助。
 */
#pragma once

#include <Prism/Protocols/ShadowTls.hpp>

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

} // namespace Prism::Shadowtls::Detail
