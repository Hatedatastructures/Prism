/** @file Hash.hpp @brief 测试数据的 BLAKE3 摘要工具。 */
#pragma once

#include <array>
#include <cstdint>
#include <span>

#include <blake3.h>

namespace Prism::Testing
{
    /**
     * @brief 计算测试数据的 BLAKE3 摘要。
     * @param Data 调用期间借用的数据。
     * @return 32 字节摘要。
     */
    [[nodiscard]] inline auto Blake3Hash(std::span<const std::uint8_t> Data)
        -> std::array<std::uint8_t, 32>
    {
        blake3_hasher Hasher{};
        blake3_hasher_init(&Hasher);
        blake3_hasher_update(&Hasher, Data.data(), Data.size());
        std::array<std::uint8_t, 32> Output{};
        blake3_hasher_finalize(&Hasher, Output.data(), Output.size());
        return Output;
    }
} // namespace Prism::Testing
