/**
 * @file Wire.hpp
 * @brief gun 消息帧与 protobuf varint 构建与解析。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace Prism::Gun
{

    /** @brief gun 连接握手使用的路径和服务名称。 */
    struct Config final
    {
        /** @brief 握手中使用的路径；为空时不发送或校验。 */
        std::string Path;
        /** @brief 握手中使用的服务名称；为空时不发送或校验。 */
        std::string ServiceName;
    };

    /** @brief 帧头固定部分长度，以字节计。 */
    inline constexpr std::size_t HeaderFixedLen = 6;

    /** @brief 允许的最大帧载荷，以字节计。 */
    inline constexpr std::size_t MaxPayloadLen = 16 * 1024 * 1024;

    /** @brief protobuf 长度 varint 的最大字节数。 */
    inline constexpr std::size_t MaxVarintLen = 5;

} // namespace Prism::Gun

namespace Prism::Gun
{

    /**
     * @brief 构建 protobuf varint。
     * @param Value 待构建的数值。
     * @param[out] Output 接收构建字节的缓冲。
     * @return 写入字节数；缓冲不足时为零且不修改缓冲。
     */
    [[nodiscard]] auto EncodeVarint(std::uint32_t Value, std::span<std::uint8_t> Output)
        -> std::size_t;

    /**
     * @brief 解析 protobuf varint。
     * @param Input 输入数据。
     * @param[out] Value 接收解析值；失败时置零。
     * @return 消耗字节数；数据不足或构建无效时为零。
     */
    [[nodiscard]] auto DecodeVarint(std::span<const std::uint8_t> Input, std::uint32_t& Value)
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
     * @brief 构建一个 gun 消息帧。
     * @param Payload 帧载荷。
     * @return 完整帧字节；载荷超限或长度无法构建时为空。
     */
    [[nodiscard]] auto EncodeFrame(std::span<const std::uint8_t> Payload)
        -> std::vector<std::uint8_t>;

    /**
     * @brief 解析并校验消息帧头。
     * @param Input 包含定长头和 varint 的输入；不要求包含完整载荷。
     * @param[out] Header 接收帧头信息；失败时清零。
     * @return 帧头解析成功且长度一致时为 true，否则为 false。
     */
    [[nodiscard]] auto ParseFrameHeader(std::span<const std::uint8_t> Input, FrameHeader& Header)
        -> bool;

} // namespace Prism::Gun
