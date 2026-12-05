/** @file FmtLimits.hpp
 * @brief 日志格式化的冷冻结资源政策；不缩小协议消息能力。
 */
#pragma once
#include <cstddef>
namespace Prism::Diagnose
{
    /** @brief 合法标准格式超出观察预算时明确拒绝，不静默忽略说明符。 */
    struct FmtLimits final
    {
        /** @brief 每字段最大 width。 */
        std::size_t MaximumWidth{64U * 1024U};
        /** @brief 每字段最大 precision。 */
        std::size_t MaximumPrecision{4096U};
        /** @brief 每记录解析、扫描、转义及输出的保守字节工作量额度。 */
        std::size_t WorkBytes{256U * 1024U};
        /**
         * @brief 检查格式化额度是否处于允许范围。
         * @return width 为 1 至 65536、precision 不超过 4096 且工作额度为 1 至 1048576 时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Valid() const noexcept
            -> bool
        {
            return MaximumWidth > 0U && MaximumWidth <= 64U * 1024U &&
                MaximumPrecision <= 4096U && WorkBytes > 0U && WorkBytes <= 1024U * 1024U;
        }
    };
} // namespace Prism::Diagnose
