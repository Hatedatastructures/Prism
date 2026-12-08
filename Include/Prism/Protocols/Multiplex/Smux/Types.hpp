/**
 * @file Types.hpp
 * @brief smux wire 类型（兼容 Mihomo/xtaci/smux v1）。
 * @details 帧头为 8 字节，多字节字段使用小端序。
 * @note 字段依次为版本 1、命令 1、长度 2 和流 ID 4 字节。
 */
#pragma once

#include <cstddef>
#include <cstdint>

namespace Prism::Mux::Smux
{
    /** @brief smux 帧命令。 */
    enum class Command : std::uint8_t
    {
        /** @brief 建立流。 */
        Syn = 0,
        /** @brief 结束流。 */
        Fin = 1,
        /** @brief 传输流数据。 */
        Push = 2,
        /** @brief 空操作。 */
        Nop = 3,
    };

    /** @brief 支持的 smux 协议版本。 */
    inline constexpr std::uint8_t ProtocolVersion = 0x01;
    /** @brief 帧头长度，以字节计。 */
    inline constexpr std::size_t FrameHdrsize = 8;
    /** @brief 单帧载荷的最大字节数。 */
    inline constexpr std::size_t MaxFrameLength = 65535;

    /** @brief smux 帧头；字段名称与聚合初始化顺序属于 wire 契约。 */
    struct FrameHeader
    {
        /** @brief 协议版本。 */
        std::uint8_t version{ProtocolVersion};
        /** @brief 帧命令。 */
        Command cmd{Command::Push};
        /** @brief 帧载荷长度，以字节计。 */
        std::uint16_t length{0};
        /** @brief 帧所属的流标识。 */
        std::uint32_t StreamId{0};
    };
} // namespace Prism::Mux::Smux
