/**
 * @file YamuxAux.hpp
 * @brief Yamux 多流性能测试的载荷校验辅助。
 */
#pragma once

#include <algorithm>
#include <cstddef>
#include <span>

namespace Prism::Testing::MuxPerformance
{
    /**
     * @brief 检查缓冲中的每个字节是否都等于预期值。
     * @param Value 同步借用的只读缓冲。
     * @param Expected 预期字节值。
     * @return 全部相等时返回 true，否则返回 false。
     */
    [[nodiscard]] inline auto AllBytesAre(const std::span<const std::byte> Value,
        const std::byte Expected) noexcept
        -> bool
    {
        return std::all_of(Value.begin(), Value.end(),
            [Expected](const std::byte Byte) { return Byte == Expected; });
    }
} // namespace Prism::Testing::MuxPerformance
