/**
 * @file Huffman.cpp
 * @brief HTTP/2 与 HTTP/3 共用的 RFC 7541 Huffman 构建与解析实现。
 * @details 本文件拥有静态 Huffman 码表及构建解析实现。
 */

#include <Prism/Protocols/Http/V2/Huffman.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string_view>
#include <vector>

namespace Prism::HttpCompression
{
    namespace
    {

        /** @brief RFC 7541 附录 B 的 Huffman 编码表。 */
        constexpr std::array<std::uint32_t, 256> HuffmanCodes = {0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3,
            0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8, 0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea,
            0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed, 0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1,
            0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4, 0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8,
            0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8, 0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa,
            0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18, 0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
            0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb, 0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62,
            0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72,
            0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0, 0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25,
            0x26, 0x27, 0x6, 0x74, 0x75, 0x28, 0x29, 0x2a, 0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78,
            0x79, 0x7a, 0x7b, 0x7ffe, 0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8,
            0x3fffd3, 0x3fffd4, 0x3fffd5, 0x7fffd9, 0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd,
            0x7fffde, 0xffffeb, 0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1,
            0x7fffe2, 0x7fffe3, 0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7,
            0xffffef, 0x3fffda, 0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea,
            0x3fffdd, 0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1,
            0x3fffe0, 0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4,
            0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7,
            0x7ffff2, 0x3fffe8, 0x1ffffec, 0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf, 0x3ffffe5,
            0xfffff1, 0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7, 0x7ffffe2,
            0xfffff2, 0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4, 0x7ffffe5,
            0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3, 0x3fffea, 0x3fffeb,
            0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb, 0x7ffffe6, 0x3ffffec,
            0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb, 0xffffffe, 0x7ffffec, 0x7ffffed,
            0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee};

        /** @brief RFC 7541 附录 B 的 Huffman 码长表。 */
        constexpr std::array<std::uint8_t, 256> HuffmanLens = {13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28,
            28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13,
            6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7,
            7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5,
            6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20,
            22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23,
            21, 22, 23, 22, 23, 23, 24, 22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21,
            21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26,
            26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20,
            24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27,
            28, 27, 27, 27, 27, 27, 26};

        /** @brief 静态 Huffman 二叉字典树节点。 */
        struct HuffmanTrieNode final
        {
            /** @brief 左右子节点下标，-1 表示无效路径。 */
            std::array<std::int16_t, 2> Child{-1, -1};
            /** @brief 叶子节点对应的符号，内部节点为 -1。 */
            std::int16_t Symbol{-1};
        };

        /**
         * @brief 编译期构造 RFC 7541 Huffman 二叉字典树。
         * @return 包含全部 256 个符号路径的静态树表。
         */
        constexpr auto BuildHuffmanTrie()
            -> std::array<HuffmanTrieNode, 576>
        {
            std::array<HuffmanTrieNode, 576> Trie{};
            std::int16_t NextNode = 1;
            for (std::uint16_t Sym = 0; Sym < 256; ++Sym)
            {
                const auto Code = HuffmanCodes[Sym];
                const auto Len = HuffmanLens[Sym];
                std::int16_t Current = 0;
                for (std::uint8_t Shift = Len; Shift > 0; --Shift)
                {
                    const auto Bit = static_cast<std::size_t>((Code >> (Shift - 1U)) & 1U);
                    if (Trie[static_cast<std::size_t>(Current)].Child[Bit] < 0)
                    {
                        Trie[static_cast<std::size_t>(Current)].Child[Bit] = NextNode;
                        ++NextNode;
                    }
                    Current = Trie[static_cast<std::size_t>(Current)].Child[Bit];
                }
                Trie[static_cast<std::size_t>(Current)].Symbol = static_cast<std::int16_t>(Sym);
            }
            return Trie;
        }

        /** @brief 编译期静态 Huffman 二叉字典树。 */
        constexpr auto HuffmanTrie = BuildHuffmanTrie();

    } // namespace

    [[nodiscard]] auto HuffmanDecode(std::span<const std::uint8_t> Input, std::vector<std::uint8_t>& Output)
        -> bool
    {
        const auto InitialSize = Output.size();
        const auto Fail = [&]() -> bool
        {
            Output.resize(InitialSize);
            return false;
        };
        std::int16_t Node = 0;
        std::uint32_t PendingBits = 0;
        bool PendingAllOnes = true;
        for (const auto Byte : Input)
        {
            for (int BitIndex = 7; BitIndex >= 0; --BitIndex)
            {
                const auto Bit = static_cast<std::size_t>((Byte >> BitIndex) & 1U);
                ++PendingBits;
                if (Bit == 0U)
                {
                    PendingAllOnes = false;
                }
                Node = HuffmanTrie[static_cast<std::size_t>(Node)].Child[Bit];
                if (Node < 0)
                {
                    return Fail();
                }
                const auto Symbol = HuffmanTrie[static_cast<std::size_t>(Node)].Symbol;
                if (Symbol >= 0)
                {
                    Output.push_back(static_cast<std::uint8_t>(Symbol));
                    Node = 0;
                    PendingBits = 0;
                    PendingAllOnes = true;
                }
            }
        }
        if (PendingBits > 0U && (PendingBits > 7U || !PendingAllOnes))
        {
            return Fail();
        }
        return true;
    }

    [[nodiscard]] auto HuffmanDecodeTo(std::span<const std::uint8_t> Input,
        const std::span<std::uint8_t> Output, std::size_t& OutN)
        -> bool
    {
        const auto Fail = [&]() -> bool
        {
            OutN = 0;
            return false;
        };
        OutN = 0;
        std::int16_t Node = 0;
        std::uint32_t PendingBits = 0;
        bool PendingAllOnes = true;
        for (const auto Byte : Input)
        {
            for (int BitIndex = 7; BitIndex >= 0; --BitIndex)
            {
                const auto Bit = static_cast<std::size_t>((Byte >> BitIndex) & 1U);
                ++PendingBits;
                if (Bit == 0U)
                {
                    PendingAllOnes = false;
                }
                Node = HuffmanTrie[static_cast<std::size_t>(Node)].Child[Bit];
                if (Node < 0)
                {
                    return Fail();
                }
                const auto Symbol = HuffmanTrie[static_cast<std::size_t>(Node)].Symbol;
                if (Symbol >= 0)
                {
                    if (OutN >= Output.size())
                    {
                        return Fail();
                    }
                    Output[OutN++] = static_cast<std::uint8_t>(Symbol);
                    Node = 0;
                    PendingBits = 0;
                    PendingAllOnes = true;
                }
            }
        }
        if (PendingBits > 0U && (PendingBits > 7U || !PendingAllOnes))
        {
            return Fail();
        }
        return true;
    }

    [[nodiscard]] auto HuffmanEncodeTo(std::string_view Input, std::span<std::uint8_t> Output)
        -> std::size_t
    {
        std::size_t TotalBits = 0;
        for (const auto Character : Input)
        {
            const auto Length = HuffmanLens[static_cast<std::uint8_t>(Character)];
            if (Length > (std::numeric_limits<std::size_t>::max)() - TotalBits)
            {
                return 0;
            }
            TotalBits += Length;
        }
        std::size_t RequiredBytes = TotalBits / 8;
        if ((TotalBits % 8) != 0)
        {
            ++RequiredBytes;
        }
        if (RequiredBytes > Output.size())
        {
            return 0;
        }

        std::uint64_t Acc = 0;
        std::uint32_t AccBits = 0;
        std::size_t EncodedCount = 0;
        for (const auto Character : Input)
        {
            const auto Symbol = static_cast<std::uint8_t>(Character);
            const auto Length = HuffmanLens[Symbol];
            Acc = (Acc << Length) | HuffmanCodes[Symbol];
            AccBits += Length;
            // 每次累积后写出完整字节，只保留不足一字节的尾部。
            while (AccBits >= 8)
            {
                if (EncodedCount >= Output.size())
                {
                    return 0;
                }
                Output[EncodedCount++] = static_cast<std::uint8_t>(Acc >> (AccBits - 8));
                AccBits -= 8;
            }
        }
        // 尾部不足 8 位时在低位补 1，形成 EOS 前缀。
        if (AccBits > 0)
        {
            if (EncodedCount >= Output.size())
            {
                return 0;
            }
            const auto Pad = 8 - AccBits;
            Output[EncodedCount++] = static_cast<std::uint8_t>((Acc << Pad) | (0xFFU >> AccBits));
        }
        return EncodedCount;
    }

    [[nodiscard]] auto HuffmanEncode(std::string_view Input, std::vector<std::uint8_t>& Output)
        -> bool
    {
        std::uint64_t Acc = 0;
        std::uint32_t AccBits = 0;
        for (const auto Character : Input)
        {
            const auto Symbol = static_cast<std::uint8_t>(Character);
            const auto Length = HuffmanLens[Symbol];
            Acc = (Acc << Length) | HuffmanCodes[Symbol];
            AccBits += Length;
            // 每次累积后写出完整字节，只保留不足一字节的尾部。
            while (AccBits >= 8)
            {
                Output.push_back(static_cast<std::uint8_t>(Acc >> (AccBits - 8)));
                AccBits -= 8;
            }
        }
        // 尾部不足 8 位时在低位补 1，形成 EOS 前缀。
        if (AccBits > 0)
        {
            const auto OverBits = AccBits;
            const auto Pad = 8 - OverBits;
            const std::uint8_t EosPadByte = 0xFF; // EOS 0x3fffffff 的最高 8 位
            Acc = (Acc << Pad) | (EosPadByte >> OverBits);
            Output.push_back(static_cast<std::uint8_t>(Acc));
        }
        return true;
    }

} // namespace Prism::HttpCompression
