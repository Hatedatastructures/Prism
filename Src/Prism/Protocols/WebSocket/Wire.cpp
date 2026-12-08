/**
 * @file Wire.cpp
 * @brief WebSocket 帧构建与解析实现（RFC 6455）。
 */

#include <Prism/Protocols/WebSocket/Framing.hpp>

#include <openssl/evp.h>
#include <openssl/sha.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <string_view>

#if defined(__AVX2__) || defined(__SSE2__)
#include <immintrin.h>
#endif

namespace Prism::Ws::Detail
{

    [[nodiscard]] auto ComputeAccept(std::string_view Key)
        -> std::string
    {
        std::string Combined(Key);
        Combined.append(WsGuid);
        std::array<std::uint8_t, Sha1Len> Digest{};
        SHA1(reinterpret_cast<const std::uint8_t*>(Combined.data()), Combined.size(), Digest.data());
        std::array<std::uint8_t, AcceptLen + 1> Encoded{};
        if (EVP_EncodeBlock(Encoded.data(), Digest.data(), static_cast<int>(Digest.size())) !=
            static_cast<int>(AcceptLen))
        {
            return {};
        }
        return std::string(reinterpret_cast<const char*>(Encoded.data()), AcceptLen);
    }

    [[nodiscard]] auto ParseFrameHeader(std::span<const std::byte> Input, FrameHeader& Header)
        -> bool
    {
        Header = FrameHeader{};
        if (Input.size() < 2)
        {
            return false;
        }
        const auto Head0 = static_cast<std::uint8_t>(Input[0]);
        const auto Head1 = static_cast<std::uint8_t>(Input[1]);
        Header.Fin = (Head0 & 0x80) != 0;
        Header.Opcode = static_cast<std::uint8_t>(Head0 & 0x0F);
        Header.Masked = (Head1 & 0x80) != 0;

        if ((Head0 & 0x70U) != 0 ||
            (Header.Opcode != 0x0U && Header.Opcode != 0x1U && Header.Opcode != 0x2U &&
                Header.Opcode != 0x8U && Header.Opcode != 0x9U && Header.Opcode != 0xAU))
        {
            return false;
        }

        std::size_t Offset = 2;
        std::uint64_t Len = static_cast<std::uint64_t>(Head1 & 0x7F);
        if (Len == 126)
        {
            if (Input.size() - Offset < 2)
            {
                return false;
            }
            Len = (static_cast<std::uint64_t>(static_cast<std::uint8_t>(Input[Offset])) << 8) |
                static_cast<std::uint64_t>(static_cast<std::uint8_t>(Input[Offset + 1]));
            Offset += 2;
            if (Len < 126)
            {
                return false;
            }
        }
        else if (Len == 127)
        {
            if (Input.size() - Offset < 8)
            {
                return false;
            }
            if ((static_cast<std::uint8_t>(Input[Offset]) & 0x80U) != 0)
            {
                return false;
            }
            Len = 0;
            for (std::size_t I = 0; I < 8; ++I)
            {
                Len = (Len << 8) | static_cast<std::uint64_t>(static_cast<std::uint8_t>(Input[Offset + I]));
            }
            Offset += 8;
            if (Len < 65536)
            {
                return false;
            }
        }
        if (Header.Opcode >= 0x8U && (!Header.Fin || Len > 125))
        {
            return false;
        }
        Header.PayloadLen = Len;

        if (Header.Masked)
        {
            if (Input.size() - Offset < 4)
            {
                return false;
            }
            std::memcpy(Header.MaskKey.data(), Input.data() + Offset, 4);
            Offset += 4;
        }
        Header.HeaderLen = Offset;
        return true;
    }

    namespace
    {
        /**
         * @brief 按 4-byte 周期执行宽掩码，支持独立输出和合法的原地输入。
         * @param Input 按值传入的缓冲视图、掩码视图和相位；视图仅在调用期间借用。
         * @note 先补齐掩码相位，再以 8/4 字节分组并处理尾部。
         */
        auto ApplyMaskBytes(MaskCopyInput Input) noexcept
            -> void
        {
            if (Input.Destination.size() < Input.Source.size())
            {
                return;
            }
            std::size_t Index = 0;
            const auto ApplyByte = [&](const std::size_t Position)
            {
                Input.Destination[Position] =
                    static_cast<std::byte>(static_cast<std::uint8_t>(Input.Source[Position]) ^
                        Input.Key[(Input.MaskOffset + Position) & (MaskLen - 1U)]);
            };
            while (Index < Input.Source.size() && ((Input.MaskOffset + Index) & (MaskLen - 1U)) != 0U)
            {
                ApplyByte(Index);
                ++Index;
            }

            std::uint32_t MaskWord = 0;
            std::memcpy(&MaskWord, Input.Key.data(), sizeof(MaskWord));
#if defined(__AVX2__)
            const __m256i VecMask256 = _mm256_set1_epi32(static_cast<int>(MaskWord));
            for (; Index + 32U <= Input.Source.size(); Index += 32U)
            {
                const __m256i Chunk =
                    _mm256_loadu_si256(reinterpret_cast<const __m256i*>(Input.Source.data() + Index));
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(Input.Destination.data() + Index),
                    _mm256_xor_si256(Chunk, VecMask256));
            }
#elif defined(__SSE2__)
            const __m128i VecMask128 = _mm_set1_epi32(static_cast<int>(MaskWord));
            for (; Index + 16U <= Input.Source.size(); Index += 16U)
            {
                const __m128i Chunk =
                    _mm_loadu_si128(reinterpret_cast<const __m128i*>(Input.Source.data() + Index));
                _mm_storeu_si128(reinterpret_cast<__m128i*>(Input.Destination.data() + Index),
                    _mm_xor_si128(Chunk, VecMask128));
            }
#endif
            const auto WideMask =
                static_cast<std::uint64_t>(MaskWord) | (static_cast<std::uint64_t>(MaskWord) << 32U);
            for (; Index + sizeof(std::uint64_t) <= Input.Source.size(); Index += sizeof(std::uint64_t))
            {
                std::uint64_t Word = 0;
                std::memcpy(&Word, Input.Source.data() + Index, sizeof(Word));
                Word ^= WideMask;
                std::memcpy(Input.Destination.data() + Index, &Word, sizeof(Word));
            }
            for (; Index + sizeof(std::uint32_t) <= Input.Source.size(); Index += sizeof(std::uint32_t))
            {
                std::uint32_t Word = 0;
                std::memcpy(&Word, Input.Source.data() + Index, sizeof(Word));
                Word ^= MaskWord;
                std::memcpy(Input.Destination.data() + Index, &Word, sizeof(Word));
            }
            for (; Index < Input.Source.size(); ++Index)
            {
                ApplyByte(Index);
            }
        }
    } // namespace

    auto ApplyMask(std::span<std::byte> Data, std::span<const std::uint8_t, MaskLen> Key)
        -> void
    {
        ApplyMaskBytes(MaskCopyInput{Data, Data, Key, 0});
    }

    auto ApplyMaskCopy(MaskCopyInput Input)
        -> void
    {
        ApplyMaskBytes(Input);
    }

    [[nodiscard]] auto EncodeFrame(const FrameInput& FrameValue, std::span<std::byte> Output)
        -> std::size_t
    {
        const auto Len = FrameValue.payload.size();
        const auto Op = static_cast<std::uint8_t>(FrameValue.op);
        const bool IsControl = Op >= 0x8U;
        if ((Op != 0x0U && Op != 0x1U && Op != 0x2U && Op != 0x8U && Op != 0x9U && Op != 0xAU) ||
            (IsControl && (!FrameValue.Fin || Len > 125 || (Op == 0x8U && Len == 1))))
        {
            return 0;
        }
        std::size_t HeaderLen = 2;
        if (Len >= 126 && Len <= 0xFFFF)
        {
            HeaderLen += 2;
        }
        else if (Len > 0xFFFF)
        {
            HeaderLen += 8;
        }
        if (Output.size() < HeaderLen || Len > Output.size() - HeaderLen)
        {
            return 0;
        }

        std::uint8_t FinBit;
        if (FrameValue.Fin)
        {
            FinBit = 0x80;
        }
        else
        {
            FinBit = 0x00;
        }
        const auto Head0 = Op | FinBit;
        Output[0] = static_cast<std::byte>(Head0);
        std::size_t Offset = 2;
        if (Len < 126)
        {
            Output[1] = static_cast<std::byte>(Len);
        }
        else if (Len <= 0xFFFF)
        {
            Output[1] = std::byte{126};
            Output[Offset++] = static_cast<std::byte>((Len >> 8) & 0xFF);
            Output[Offset++] = static_cast<std::byte>(Len & 0xFF);
        }
        else
        {
            Output[1] = std::byte{127};
            for (int I = 7; I >= 0; --I)
            {
                Output[Offset++] = static_cast<std::byte>((Len >> (8 * I)) & 0xFF);
            }
        }
        if (Len > 0)
        {
            std::memcpy(Output.data() + Offset, FrameValue.payload.data(), Len);
        }
        return HeaderLen + Len;
    }

} // namespace Prism::Ws::Detail
