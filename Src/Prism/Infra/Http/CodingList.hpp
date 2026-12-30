/**
 * @file CodingList.hpp
 * @brief 请求和响应共用的 HTTP 传输构建列表。
 */
#pragma once

#include <cstddef>
#include <string_view>

namespace Prism::Http11
{
    /** @brief 同一消息按字段顺序累积的传输构建。 */
    struct CodingList final
    {
        /** @brief 在已有列表末尾解析一个 Transfer-Encoding 字段。
         * @param Value 仅在调用中借用的原始字段值。
         * @return 成功时累计构建数量和末项状态，失败时保留调用前的状态。
         */
        [[nodiscard]] auto Append(std::string_view Value) noexcept
            -> bool;

        /** @brief 当前已解析的最后一项是否为 chunked。 */
        bool FinalChunked{false};
        /** @brief 跨字段累计的构建项数。 */
        std::size_t Count{0};
    };
} // namespace Prism::Http11
