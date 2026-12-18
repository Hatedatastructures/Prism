/**
 * @file Wire.hpp
 * @brief AnyTLS 认证帧构建与解析（纯函数）。
 * @details 哈希后依次写入填充长度和填充。
 * @note 参考 AnyTLS 协议规范。
 */

#pragma once

#include <Prism/Infra/Error.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace Prism::Anytls
{

    /** @brief 认证密码哈希长度（SHA-256），以字节计。 */
    inline constexpr std::size_t PasswordHashLen = 32;

    /** @brief 认证帧填充长度字段大小，采用两字节大端构建。 */
    inline constexpr std::size_t PadLenFieldSize = 2;

    /** @brief 认证帧固定头长度，包含密码哈希和填充长度字段。 */
    inline constexpr std::size_t AuthFrameHdrlen = PasswordHashLen + PadLenFieldSize;

    /**
     * @brief 计算密码的 SHA-256 哈希。
     * @param Password 待计算的密码，调用期间保持有效。
     * @return 32 字节的密码哈希。
     * @note 不单独报告底层摘要计算失败。
     */
    [[nodiscard]] auto PasswordHash(std::string_view Password)
        -> std::array<std::uint8_t, PasswordHashLen>;

    /**
     * @brief 比较密码哈希与认证帧中的哈希。
     * @param Password 待校验的密码，调用期间保持有效。
     * @param Hash 认证帧中的密码哈希。
     * @return 哈希匹配返回 true，否则返回 false。
     * @note 使用 CRYPTO_memcmp 比较固定长度的哈希。
     */
    [[nodiscard]] auto VerifyAuth(std::string_view Password,
        const std::array<std::uint8_t, PasswordHashLen>& Hash)
        -> bool;

} // namespace Prism::Anytls
