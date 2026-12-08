/**
 * @file EchHello.hpp
 * @brief ClientHello ECH 扩展检测。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace Prism::Ech::Detail
{

    /** @brief ECH 扩展类型。 */
    inline constexpr std::uint16_t EchExtensionType = 0xfe0d;

    /**
     * @brief 检查 ClientHello 是否包含 ECH 扩展。
     * @param Raw 以单个完整 TLS handshake record 开头的字节。
     * @return 找到边界完整的 ECH 扩展时为 true；未找到或此前解析失败时为 false。
     * @details 不跨 record 重组，也不解密。
     */
    [[nodiscard]] auto ContainsEchExtension(std::span<const std::byte> Raw)
        -> bool;

} // namespace Prism::Ech::Detail
