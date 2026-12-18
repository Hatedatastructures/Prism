/**
 * @file Wire.cpp
 * @brief gRPC tunnel frame varint 构建与解析实现。
 */
#include <Prism/Protocols/Gun/Wire.hpp>

#include <array>
#include <limits>
#include <vector>

namespace Prism::Gun
{

    auto EncodeVarint(const std::uint32_t Value, const std::span<std::uint8_t> Output)
        -> std::size_t
    {
        std::uint32_t Probe = Value;
        std::size_t Required = 1;
        while (Probe >= 0x80)
        {
            ++Required;
            Probe >>= 7;
        }
        if (Required > Output.size())
        {
            return 0;
        }

        std::uint32_t Remaining = Value;
        std::size_t Written = 0;
        while (Remaining >= 0x80)
        {
            Output[Written++] = static_cast<std::uint8_t>((Remaining & 0x7F) | 0x80);
            Remaining >>= 7;
        }
        Output[Written++] = static_cast<std::uint8_t>(Remaining);
        return Written;
    }

    auto DecodeVarint(const std::span<const std::uint8_t> Input, std::uint32_t& Value)
        -> std::size_t
    {
        Value = 0;
        std::uint32_t V = 0;
        for (std::size_t I = 0; I < Input.size() && I < MaxVarintLen; ++I)
        {
            const auto Byte = Input[I];
            const auto Chunk = static_cast<std::uint32_t>(Byte & 0x7F);
            if (I == MaxVarintLen - 1 && (Chunk > 0x0F || (Byte & 0x80) != 0))
            {
                return 0;
            }
            V |= Chunk << (7 * I);
            if ((Byte & 0x80) == 0)
            {
                Value = V;
                return I + 1;
            }
        }
        return 0;
    }

} // namespace Prism::Gun
