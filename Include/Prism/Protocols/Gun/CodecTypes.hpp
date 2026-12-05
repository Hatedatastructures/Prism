/**
 * @file CodecTypes.hpp
 * @brief gun 帧编解码与连接使用的基础类型。
 * @details 固定帧头包含压缩标志、长度和字段标记。
 * @note HeaderFixedLen、MaxPayloadLen 和 MaxVarintLen 是 Codec 的公共边界契约，
 *       保持名称和值兼容。
 * @note 参考 gun-lite 协议规范。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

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
