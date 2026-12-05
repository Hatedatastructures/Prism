/**
 * @file Codec.hpp
 * @brief AnyTLS 认证帧编解码（纯函数）。
 * @details 哈希后依次写入填充长度和填充。
 * @note 参考 AnyTLS 协议规范。
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

#include <Prism/Foundation/Error.hpp>

namespace Prism::Anytls
{

    /** @brief 认证密码哈希长度（SHA-256），以字节计。 */
    inline constexpr std::size_t PasswordHashLen = 32;

    /** @brief 认证帧填充长度字段大小，采用两字节大端编码。 */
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
     * @brief 构造包含密码哈希和填充的认证帧。
     * @param Password 用于计算哈希的密码，调用期间保持有效。
     * @param PadLen 填充长度，以字节计。
     * @param[out] Output 接收完整认证帧，原有内容会被清除。
     * @return 帧构造完成时返回 Error::None。
     * @note 填充字节由索引确定，不调用随机数源。
     * @note 输出原内容先清除；容量分配异常向调用者传播。
     */
    [[nodiscard]] auto BuildAuthFrame(std::string_view Password, std::uint16_t PadLen, std::string& Output)
        -> Error;

    /**
     * @brief 解析认证帧中的密码哈希和填充长度。
     * @param Data 认证帧字节，调用期间保持有效。
     * @param[out] Hash 从完整固定头读取的 32 字节哈希。
     * @param[out] PadLen 从完整固定头读取的填充字节数。
     * @return 固定头和填充完整时返回 Error::None，否则返回 Error::BadLength。
     * @note 固定头完整但填充不足时仍会写入 Hash 和 PadLen。
     */
    [[nodiscard]] auto ParseAuthFrame(std::span<const std::uint8_t> Data,
        std::array<std::uint8_t, PasswordHashLen>& Hash, std::uint16_t& PadLen)
        -> Error;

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
