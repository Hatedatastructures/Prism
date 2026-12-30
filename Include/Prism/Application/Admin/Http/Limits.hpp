/**
 * @file Limits.hpp
 * @brief 管理 HTTP 请求和 JSON 响应的唯一容量定义。
 */
#pragma once
#include <cstddef>

namespace Prism::Operations
{
    /** @brief 请求头的最大字节数。 */
    inline constexpr std::size_t MaxRequestHeaderBytes = 16U * 1024U;
    /** @brief 登录请求正文的最大字节数。 */
    inline constexpr std::size_t MaxLoginBodyBytes = 2U * 1024U;
    /** @brief 额度调整请求正文的最大字节数。 */
    inline constexpr std::size_t MaxAdjustmentBodyBytes = 8U * 1024U;
    /** @brief 重载请求正文的最大字节数（容纳 64 KiB 安全配置及外层 JSON 封套）。 */
    inline constexpr std::size_t MaxReloadBodyBytes = 72U * 1024U;
    /** @brief 单个请求头和正文合计的最大字节数。 */
    inline constexpr std::size_t MaxRequestBytes = MaxRequestHeaderBytes + MaxReloadBodyBytes;
    /** @brief 在途请求可共同预约的最大字节数。 */
    inline constexpr std::size_t MaxInFlightRequestBytes = MaxRequestBytes * 8U;
    /** @brief 请求行和单个头部行的最大字节数。 */
    inline constexpr std::size_t MaxRequestLineBytes = 2048U;
    /** @brief 请求头部字段数的上限。 */
    inline constexpr std::size_t MaxHeaderCount = 32U;
    /** @brief JSON 响应的默认最大字节数。 */
    inline constexpr std::size_t MaxResponseBytes = 2U * 1024U * 1024U;
} // namespace Prism::Operations
