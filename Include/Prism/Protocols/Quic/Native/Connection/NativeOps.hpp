/** @file NativeOps.hpp @brief 原生 QUIC 使用的错误转换与时钟。 */
#pragma once

#include <Prism/Foundation/Error.hpp>

#include <boost/system/error_code.hpp>
#include <ngtcp2/ngtcp2.h>

#include <chrono>
#include <system_error>

namespace Prism::Quic::Detail
{
    /**
     * @brief 转换 Prism 错误码。
     * @param ErrorCode 待转换的 Prism 错误。
     * @return 对应的标准错误码。
     */
    [[nodiscard]] inline auto ToStdError(const Prism::Error ErrorCode)
        -> std::error_code
    {
        return static_cast<std::error_code>(Prism::make_error_code(ErrorCode));
    }

    /**
     * @brief 将 Boost 错误转换为标准错误码。
     * @param ErrorCode 调用期间借用的 Boost 错误。
     * @return 无错误时返回空错误码，否则保留数值并使用标准 generic 类别。
     */
    [[nodiscard]] inline auto ToStdError(const boost::system::error_code& ErrorCode)
        -> std::error_code
    {
        if (!ErrorCode)
        {
            return {};
        }
        return {ErrorCode.value(), std::generic_category()};
    }

    /**
     * @brief 获取 ngtcp2 使用的单调时钟时间戳。
     * @return steady_clock 距其时钟纪元的纳秒计数。
     */
    [[nodiscard]] inline auto Now()
        -> ngtcp2_tstamp
    {
        return static_cast<ngtcp2_tstamp>(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
                .count());
    }
} // namespace Prism::Quic::Detail
