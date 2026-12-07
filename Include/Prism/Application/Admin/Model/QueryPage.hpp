/**
 * @file QueryPage.hpp
 * @brief 管理面列表查询的统一有界游标值。
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace Prism::Operations
{

    /** @brief 管理面列表分页请求。 */
    struct PageRequest final
    {
        /** @brief 单页返回条目的上限。 */
        static constexpr std::size_t MaxLimit = 256;

        /** @brief 查询的起始游标。 */
        std::uint64_t Cursor{0};
        /** @brief 请求的最大条目数。 */
        std::size_t Limit{50};

        /**
         * @brief 将请求条目数限制在单页上限内。
         * @return 请求条目数和 MaxLimit 中较小的值。
         */
        [[nodiscard]] auto BoundedLimit() const noexcept
            -> std::size_t
        {
            if (Limit > MaxLimit)
            {
                return MaxLimit;
            }
            return Limit;
        }
    };

    /**
     * @brief 管理面列表查询的分页结果。
     * @tparam Value 列表条目的类型。
     */
    template <typename Value>
    struct Page final
    {
        /** @brief 本页拥有的条目。 */
        std::vector<Value> Items;
        /** @brief 继续查询时使用的游标。 */
        std::uint64_t NextCursor{0};
        /** @brief 是否存在未返回的条目。 */
        bool HasMore{false};
    };

} // namespace Prism::Operations
