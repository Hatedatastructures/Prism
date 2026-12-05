/**
 * @file HeaderCap.hpp
 * @brief HTTP/3 QPACK 与 native nghttp3 共用的头字段资源额度。
 */
#pragma once
#include <cstddef>
namespace Prism::Http3::HeaderLimits
{
    /** @brief 单个头块允许的最大字节数。 */
    inline constexpr std::size_t MaxHeaderSectionBytes = 64U * 1024U;
    /** @brief 单个头块允许的最大字段数。 */
    inline constexpr std::size_t MaxHeaderFields = 128U;
    /** @brief 单个字段名称或值允许的最大字节数。 */
    inline constexpr std::size_t MaxFieldBytes = 16U * 1024U;
    /** @brief 允许同时接收的未完成头块数。 */
    inline constexpr std::size_t MaxConcurrentSections = 64U;
    /** @brief 待处理事件的数量上限。 */
    inline constexpr std::size_t MaxPendingEvents = 256U;
    /** @brief 待处理事件持有的数据字节数上限。 */
    inline constexpr std::size_t MaxPendingEventBytes = 4U * 1024U * 1024U;
} // namespace Prism::Http3::HeaderLimits
