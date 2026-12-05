/**
 * @file Codec.hpp
 * @brief gun 消息帧与 protobuf varint 编解码。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <Prism/Protocols/Gun/CodecTypes.hpp>

namespace Prism::Gun
{

    /**
     * @brief 编码 protobuf varint。
     * @param Value 待编码的数值。
     * @param[out] Output 接收编码字节的缓冲。
     * @return 写入字节数；缓冲不足时为零且不修改缓冲。
     */
    [[nodiscard]] auto EncodeVarint(
        std::uint32_t Value,
        std::span<std::uint8_t> Output)
        -> std::size_t;

    /**
     * @brief 解码 protobuf varint。
     * @param Input 输入数据。
     * @param[out] Value 接收解码值；失败时置零。
     * @return 消耗字节数；数据不足或编码无效时为零。
     */
    [[nodiscard]] auto DecodeVarint(
        std::span<const std::uint8_t> Input,
        std::uint32_t& Value)
        -> std::size_t;

    /** @brief 解析出的消息帧长度信息。 */
    struct FrameHeader
    {
        /** @brief 载荷字节数。 */
        std::size_t PayloadLen{0};
        /** @brief 帧头字节数，包括长度 varint。 */
        std::size_t HeaderLen{0};
    };

    /**
     * @brief 编码一个 gun 消息帧。
     * @param Payload 帧载荷。
     * @return 完整帧字节；载荷超限或长度无法编码时为空。
     */
    [[nodiscard]] auto EncodeFrame(
        std::span<const std::uint8_t> Payload)
        -> std::vector<std::uint8_t>;

    /**
     * @brief 解析并校验消息帧头。
     * @param Input 包含定长头和 varint 的输入；不要求包含完整载荷。
     * @param[out] Header 接收帧头信息；失败时清零。
     * @return 帧头解析成功且长度一致时为 true，否则为 false。
     */
    [[nodiscard]] auto ParseFrameHeader(
        std::span<const std::uint8_t> Input,
        FrameHeader& Header)
        -> bool;

} // namespace Prism::Gun
