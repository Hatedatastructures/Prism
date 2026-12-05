/** @file Truncate.hpp
 * @brief 固定输出的统一 UTF-8 截断收尾与明确 marker。
 */
#pragma once
#include <cstddef>
#include <span>

namespace Prism::Text
{
    /**
     * @brief 调用者确认截断后，尽量按 UTF-8 字符边界追加截断标记。
     * @param Storage 已写入截断文本的缓冲；空间不足时覆盖为标记前缀。
     * @return 收尾后的有效字节数，包含完整标记或其前缀；空缓冲时为零。
     */
    [[nodiscard]] auto FinishTruncatedUtf8(std::span<char> Storage) noexcept
        -> std::size_t;
}
