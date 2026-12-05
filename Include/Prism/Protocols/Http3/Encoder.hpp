/**
 * @file Encoder.hpp
 * @brief QPACK 头块编码接口。
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace Prism::Http3::Qpack
{
    /**
     * @brief 写入静态 QPACK 头块前缀。
     * @param[out] Output 接收编码结果的缓冲。
     * @return 成功时返回写入的字节数，缓冲不足时返回零。
     * @note 缓冲不足时不写入任何字节。
     */
    [[nodiscard]] auto EncodePrefix(std::span<std::uint8_t> Output)
        -> std::size_t;

    /**
     * @brief 编码一个 QPACK 头字段。
     * @param Name 字段名称，调用期间保持有效。
     * @param Value 字段值，调用期间保持有效。
     * @param[out] Output 接收编码结果；失败时可能保留本次部分写入。
     * @return 成功时返回写入的字节数，编码失败或缓冲不足时返回零。
     * @note 编码较长的字段时可能分配，分配异常向调用者传播。
     */
    [[nodiscard]] auto EncodeLiteral(std::string_view Name, std::string_view Value,
        std::span<std::uint8_t> Output)
        -> std::size_t;
}
