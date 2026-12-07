/** @file ByteText.hpp @brief 测试字节载荷的只读文本视图。 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace Prism::Testing
{
    /**
     * @brief 借用无符号字节作为文本。
     * @param Data 测试持有的字节视图。
     * @return 共享原存储的文本视图，源存储须保持有效。
     */
    [[nodiscard]] inline auto AsStrView(std::span<const std::uint8_t> Data) noexcept
        -> std::string_view
    {
        return {reinterpret_cast<const char*>(Data.data()), Data.size()};
    }

    /**
     * @brief 借用 byte 字节作为文本。
     * @param Data 测试持有的字节视图。
     * @return 共享原存储的文本视图，源存储须保持有效。
     */
    [[nodiscard]] inline auto AsStrView(std::span<const std::byte> Data) noexcept
        -> std::string_view
    {
        return {reinterpret_cast<const char*>(Data.data()), Data.size()};
    }
} // namespace Prism::Testing
