/**
 * @file TlsRecord.hpp
 * @brief Reality TLS 1.3 record 的输入、明文及大小约定。
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace Prism::Reality::Detail
{
    /** @brief TLS 1.3 单条记录可承载的最大明文字节数。 */
    inline constexpr std::size_t MaxTlsContentLength = 16U * 1024U;

    /** @brief 持有解密后的 TLS 1.3 record 内容和类型。 */
    struct Tls13Plaintext final
    {
        /** @brief 解密出的内部内容类型。 */
        std::uint8_t ContentType{0};
        /** @brief 去除类型和填充后的内容。 */
        std::vector<std::uint8_t> Data;
    };

    /** @brief 借用调用方缓冲中的 TLS 1.3 明文。 */
    struct Tls13PlaintextView final
    {
        /** @brief 解密出的内部内容类型。 */
        std::uint8_t ContentType{0};
        /** @brief 去除类型和填充后的内容视图。 */
        std::span<const std::uint8_t> Data;
    };

    /** @brief 借用 TLS 1.3 record 密封所需的密钥和内容。 */
    struct Tls13RecordSealInput final
    {
        /** @brief AES-128-GCM 密钥。 */
        std::span<const std::uint8_t> Key;
        /** @brief 记录流量 IV。 */
        std::span<const std::uint8_t, 12> Iv;
        /** @brief 当前记录序列号。 */
        std::uint64_t Sequence{0};
        /** @brief 明文的内部内容类型。 */
        std::uint8_t ContentType{0};
        /** @brief 待密封的明文内容。 */
        std::span<const std::uint8_t> Data;
    };

    /** @brief 借用 TLS 1.3 record 解密所需的密钥和记录。 */
    struct Tls13RecordOpenInput final
    {
        /** @brief 完整的 TLS record。 */
        std::span<const std::uint8_t> Record;
        /** @brief AES-128-GCM 密钥。 */
        std::span<const std::uint8_t> Key;
        /** @brief 记录流量 IV。 */
        std::span<const std::uint8_t, 12> Iv;
        /** @brief 当前记录序列号。 */
        std::uint64_t Sequence{0};
    };

} // namespace Prism::Reality::Detail
