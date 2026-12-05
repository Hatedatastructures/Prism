/**
 * @file HpackTable.hpp
 * @brief HPACK 静态表实现的私有访问声明。
 */
#pragma once

#include <cstddef>
#include <string_view>
#include <utility>
#include <vector>

namespace Prism::Http2::Detail
{
    /**
     * @brief 获取 HPACK 静态表。
     * @return 静态表的只读引用；表使用静态存储期。
     */
    [[nodiscard]] auto StaticTable()
        -> const std::vector<std::pair<std::string_view, std::string_view>> &;

    /**
     * @brief 查静态表索引（Name 和 Value 完全匹配）。
     * @param Name 待匹配的字段名。
     * @param Value 待匹配的字段值。
     * @return 索引（1-61）；未命中返回 0。
     */
    [[nodiscard]] auto LookupStatic(std::string_view Name, std::string_view Value)
        -> std::size_t;

    /**
     * @brief 查找静态表中最小的同名索引。
     * @param Name 待匹配的字段名。
     * @return 首个同名索引；未命中返回 0。
     */
    [[nodiscard]] auto LookupStaticName(std::string_view Name)
        -> std::size_t;
} // namespace Prism::Http2::Detail
