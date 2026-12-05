/**
 * @file Huffman.hpp
 * @brief HTTP/2 与 HTTP/3 共用的 RFC 7541 Huffman 编解码接口。
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace Prism::HttpCompression
{
    /**
     * @brief 解码 RFC 7541 Huffman 字节并追加输出。
     * @param Input 待解码的字节，调用期间保持有效。
     * @param[in,out] Output 接收解码结果；返回 false 时恢复原有长度。
     * @return 解码成功返回 true，编码无效返回 false。
     * @note 扩容异常会传播，输出可能已追加部分结果。
     */
    [[nodiscard]] auto HuffmanDecode(std::span<const std::uint8_t> Input,
        std::vector<std::uint8_t>& Output)
        -> bool;

    /**
     * @brief 将 Huffman 字节解码到调用方缓冲。
     * @param Input 待解码的字节，调用期间保持有效。
     * @param[out] Output 接收解码结果；失败时可能保留本次部分写入。
     * @param[out] OutN 成功时写入的字节数；失败时置零。
     * @return 解码成功返回 true，编码无效或缓冲不足返回 false。
     */
    [[nodiscard]] auto HuffmanDecodeTo(std::span<const std::uint8_t> Input,
        std::span<std::uint8_t> Output, std::size_t& OutN)
        -> bool;

    /**
     * @brief 将文本编码到调用方缓冲。
     * @param Input 待编码的字节，调用期间保持有效。
     * @param[out] Output 接收编码结果的缓冲。
     * @return 写入的字节数；空输入、缓冲不足或编码位数溢出时返回零。
     * @note 每个输入字节最多需要四个输出字节。
     */
    [[nodiscard]] auto HuffmanEncodeTo(std::string_view Input, std::span<std::uint8_t> Output)
        -> std::size_t;

    /**
     * @brief 编码 RFC 7541 Huffman 字节并追加输出。
     * @param Input 待编码的字节，调用期间保持有效。
     * @param[in,out] Output 接收编码结果，保留原有内容。
     * @return 编码完成时返回 true。
     * @note 扩容异常会传播，输出可能已追加部分结果。
     */
    [[nodiscard]] auto HuffmanEncode(std::string_view Input, std::vector<std::uint8_t>& Output)
        -> bool;
}
