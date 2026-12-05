/** @file TlsLimits.hpp @brief TLS 识别使用的记录和 ClientHello 长度上限。 */
#pragma once

#include <cstddef>

namespace Prism::Recognition
{
    /** @brief TLS 记录头长度，单位为字节。 */
    inline constexpr std::size_t TlsRecordHeaderSize = 5;
    /** @brief 单条 TLS 记录载荷的字节上限。 */
    inline constexpr std::size_t MaxTlsRecordPayload = 16 * 1024;
    /** @brief ClientHello 的字节上限。 */
    inline constexpr std::size_t MaxTlsClientHelloBytes = 64 * 1024;
    /** @brief TLS 会话标识的字节上限。 */
    inline constexpr std::size_t MaxTlsSessionIdBytes = 32;
} // namespace Prism::Recognition
