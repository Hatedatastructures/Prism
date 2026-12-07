/**
 * @file RenderMode.hpp
 * @brief Diagnose 输出模式。
 */
#pragma once

#include <cstdint>

namespace Prism::Diagnose
{

    /**
     * @brief 选择日志消息和上下文的输出格式。
     */
    enum class RenderMode : std::uint8_t
    {
        /** @brief 上下文正文只包含固定身份前缀和消息；渲染时添加时间等元数据。 */
        CompactHuman,
        /** @brief 上下文正文还包含可见字段；渲染时添加时间等元数据。 */
        HumanWithFields,
        /** @brief 输出包含时间、级别、身份、字段和消息的 JSON 行。 */
        Structured,
    };

} // namespace Prism::Diagnose
