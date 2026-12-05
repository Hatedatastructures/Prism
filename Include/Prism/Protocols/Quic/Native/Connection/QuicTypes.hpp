/** @file QuicTypes.hpp @brief 原生 QUIC 解码、数据报写入和循环推进结果。 */
#pragma once

#include <Prism/Protocols/Quic/Native/Connection/QuicPacket.hpp>

#include <cstddef>
#include <cstdint>

namespace Prism::Quic::Detail
{
    /** @brief 区分原生 QUIC 连接的客户端与服务端角色。 */
    enum class NativeRole : std::uint8_t
    {
        /** @brief 客户端连接角色。 */
        Client,
        /** @brief 服务端连接角色。 */
        Server,
    };

    /** @brief 接收包解码后决定继续或关闭的结果。 */
    enum class DecodeResult : std::uint8_t
    {
        /** @brief 接收路径接受该包并继续处理。 */
        Accepted,
        /** @brief 忽略该包，不将该结果视为致命解码错误。 */
        Ignored,
        /** @brief 解码或处理发生致命错误，接收路径需要关闭。 */
        Fatal,
    };

    /** @brief 数据报快速提交路径的尝试结果。 */
    enum class FastDatagramWrite : std::uint8_t
    {
        /** @brief 快速路径暂不可用，调用方可进入等待路径。 */
        Unavailable,
        /** @brief 数据报已被提交到连接发送路径。 */
        Accepted,
        /** @brief 快速提交失败，错误写入输出参数。 */
        Failed,
    };

    /** @brief 流 FIN 包提交时的推进结果。 */
    enum class FinPacketAttempt : std::uint8_t
    {
        /** @brief FIN 已被接纳并提交到发送队列。 */
        Submitted,
        /** @brief 流控阻塞，须等待可用额度。 */
        FlowBlocked,
        /** @brief 尚未提交 FIN，稍后需要重试。 */
        Retry,
    };

    /** @brief 连接追踪的接收、发送和定时循环种类。 */
    enum class LoopKind : std::uint8_t
    {
        /** @brief 从连接使用的 socket 接收数据包。 */
        Receive,
        /** @brief 从外部接收入口的队列处理数据包。 */
        IngressReceive,
        /** @brief 推进连接计时器和待处理的协议工作。 */
        Pump,
        /** @brief 发送连接已排队的数据包。 */
        Send,
        /** @brief 读取并推进连接接纳的数据报发送队列。 */
        DatagramWrite,
    };

    /** @brief 原生连接出站队列和等待操作的固定容量。 */
    struct QuicLimits final
    {
        /** @brief 与 ngtcp2 最大发送 UDP 载荷一致；接收侧仍接受完整 UDP 数据报。 */
        static constexpr std::size_t MaxTxPacketBytes{QuicPacket::MaxBytes};
        /** @brief 有序出站队列可同时占用的数据包槽位数。 */
        static constexpr std::size_t MaxOutboundDataPackets{64U};
        /** @brief 有序出站队列可同时占用的控制包槽位数。 */
        static constexpr std::size_t MaxOutboundControlPackets{8U};
        /** @brief 数据报发送可同时占用的回执许可数。 */
        static constexpr std::size_t MaxOutboundReceipts{64U};
        /** @brief 各类写入、流控与发送排空等待通道的单项容量上限。 */
        static constexpr std::size_t MaxPendingWriteWaiters{64U};
        /** @brief 数据报回执等待操作允许登记的最大等待者数。 */
        static constexpr std::size_t MaxPendingReceiptWaiters{64U};
    };
} // namespace Prism::Quic::Detail
