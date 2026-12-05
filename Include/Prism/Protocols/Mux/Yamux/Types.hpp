/**
 * @file Types.hpp
 * @brief yamux wire 类型（兼容 Hashicorp/yamux）。
 * @details 帧头为 12 字节定长，多字节字段使用大端序。
 */
#pragma once

#include <cstddef>
#include <cstdint>

namespace Prism::Mux::Yamux
{
    /** @brief 支持的 yamux 协议版本。 */
    inline constexpr std::uint8_t ProtocolVersion = 0x00;
    /** @brief 帧头长度，以字节计。 */
    inline constexpr std::size_t FrameHdrsize = 12;
    /** @brief 流的初始窗口大小，以字节计。 */
    inline constexpr std::uint32_t DefaultWindow = 256 * 1024;

    /** @brief yamux 帧消息类型。 */
    enum class MessageType : std::uint8_t
    {
        /** @brief 流数据帧。 */
        Data = 0x00,
        /** @brief 流窗口更新帧。 */
        WindowUpdate = 0x01,
        /** @brief 会话 ping 帧。 */
        Ping = 0x02,
        /** @brief 会话终止帧。 */
        GoAway = 0x03,
    };

    /** @brief yamux 帧标志位。 */
    enum class Flags : std::uint16_t
    {
        /** @brief 没有标志。 */
        None = 0x0000,
        /** @brief 建立流。 */
        Syn = 0x0001,
        /** @brief 确认流或 ping。 */
        Ack = 0x0002,
        /** @brief 结束流。 */
        Fin = 0x0004,
        /** @brief 重置流。 */
        Rst = 0x0008,
    };

    /**
     * @brief 计算两组帧标志的交集。
     * @param Left 第一组标志。
     * @param Right 第二组标志。
     * @return 两组标志共同设置的位。
     */
    [[nodiscard]] constexpr auto operator&(Flags Left, Flags Right) noexcept
        -> Flags
    {
        return static_cast<Flags>(static_cast<std::uint16_t>(Left) &
                                  static_cast<std::uint16_t>(Right));
    }

    /**
     * @brief 检查是否包含指定标志位。
     * @param FlagsValue 待检查的标志。
     * @param FlagValue 要匹配的标志位。
     * @return 至少一个指定位存在时返回 true，否则返回 false。
     */
    [[nodiscard]] constexpr auto HasFlag(Flags FlagsValue, Flags FlagValue) noexcept
        -> bool
    {
        return (FlagsValue & FlagValue) != Flags::None;
    }

    /** @brief yamux GoAway 终止原因码。 */
    enum class AwayCode : std::uint32_t
    {
        /** @brief 因协议错误终止会话。 */
        ProtocolError = 1,
    };

    /** @brief yamux 帧头；字段名称与聚合初始化顺序属于 wire 契约。 */
    struct FrameHeader
    {
        /** @brief 协议版本。 */
        std::uint8_t version{ProtocolVersion};
        /** @brief 帧消息类型。 */
        MessageType Type{MessageType::Data};
        /** @brief 帧标志位。 */
        Flags flag{Flags::None};
        /** @brief 流标识；零表示会话级帧。 */
        std::uint32_t StreamId{0};
        /** @brief 帧类型对应的长度、窗口增量、ping 标识或终止原因。 */
        std::uint32_t length{0};

        /**
         * @brief 检查帧是否使用会话级流标识。
         * @return 流标识为零时返回 true，否则返回 false。
         */
        [[nodiscard]] auto IsSession() const noexcept
            -> bool
        {
            return StreamId == 0;
        }
    };
}
