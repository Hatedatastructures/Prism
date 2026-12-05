/**
 * @file Varint.hpp
 * @brief QPACK/HPACK 前缀整数编解码辅助
 * @details 只处理前缀整数，不持有 QPACK 表或连接状态。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace Prism::Http3::Qpack::Detail
{
    /** @brief 已解码的前缀整数及其消费长度。 */
    struct DecodedInteger final
    {
        /** @brief 解码得到的整数值。 */
        std::uint64_t Value;
        /** @brief 消费的字节数。 */
        std::size_t Consumed;
    };

    /** @brief 一个 QPACK wire 整数的值、前缀位宽与控制位。 */
    struct EncodedInteger final
    {
        /** @brief 第一个字节中用于整数的位数，范围为 1 至 8。 */
        std::uint8_t PrefixBits;
        /** @brief 待编码的整数值。 */
        std::uint64_t Value;
        /** @brief 首字节的控制位，整数前缀内的位须为零。 */
        std::uint8_t PrefixPattern;
    };

    /**
     * @brief 解码前缀整数。
     * @param Input 输入字节，调用期间保持有效。
     * @param PrefixBits 整数前缀位宽，范围为 1 至 8。
     * @return 成功时返回整数和消费字节数；输入无效、截断或溢出时返回空值。
     * @note 对 PrefixBits=8，UINT64_MAX 的合法编码包含第 10 个
     *       continuation 字节，其有效位位于 shift=63。
     */
    [[nodiscard]] auto ReadVarint(std::span<const std::uint8_t> Input, std::uint8_t PrefixBits)
        -> std::optional<DecodedInteger>;

    /**
     * @brief 编码前缀整数。
     * @param[out] Output 输出缓冲；失败时可能保留本次部分写入。
     * @param Integer 待编码的完整前缀整数。
     * @return 成功时返回写入字节数；参数无效或缓冲不足时返回零。
     * @note PrefixPattern 的低 PrefixBits 位必须为 0；PrefixBits=8 时，
     *       UINT64_MAX 需要第 10 个 continuation 字节。
     */
    [[nodiscard]] auto WriteVarint(std::span<std::uint8_t> Output, EncodedInteger Integer)
        -> std::size_t;

} // namespace Prism::Http3::Qpack::Detail
