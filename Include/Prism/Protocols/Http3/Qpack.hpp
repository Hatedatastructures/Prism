/**
 * @file Qpack.hpp
 * @brief QPACK 静态表编解码与动态表能力入口。
 * @details 当前仅支持静态表。
 * @note 解码器拒绝非零动态表插入计数的头块。
 * @note 解码器也拒绝非零 Delta Base 数值。
 */
#pragma once

#include <cstddef>

#include <Prism/Protocols/Http3/Decoder.hpp>
#include <Prism/Protocols/Http3/Encoder.hpp>

namespace Prism::Http3::Qpack
{
    /** @brief 当前配置下禁用的动态表能力。 */
    class DynamicTable final
    {
    public:
        /** @brief 当前未启用动态表。 */
        static constexpr bool Enabled = false;

        /**
         * @brief 查询动态表插入计数。
         * @return 动态表未启用，始终返回零。
         */
        [[nodiscard]] constexpr auto InsertCount() const noexcept
            -> std::size_t
        {
            return 0;
        }

        /** @brief 清空动态表；当前未启用动态表，不执行操作。 */
        constexpr auto Clear() noexcept
            -> void
        {
        }
    };
}
