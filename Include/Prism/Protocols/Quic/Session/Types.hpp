/** @file Types.hpp @brief 原生 QUIC 解析、包写入和循环推进结果。 */
#pragma once

#include <boost/asio/ip/udp.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace Prism::Quic::Detail
{
    struct DatagramSendControl;

    /** @brief 保存一个待发送 QUIC 包、目标地址和可选包回执。 */
    struct QuicPacket final
    {
        /** @brief 单个出站 UDP 载荷的最大字节数。 */
        static constexpr std::size_t MaxBytes{1472U};

        /** @brief 构建后等待发送的 QUIC 包字节（仅前 Length 字节有效，免去预约时 1472B 清零）。 */
        std::array<std::byte, MaxBytes> Data;
        /** @brief Data 中有效字节数；零表示尚未提交的预约。 */
        std::size_t Length{0};
        /** @brief 本包发送到的 UDP 对端。 */
        boost::asio::ip::udp::endpoint Peer;
        /** @brief 包发送完成时通知的控制节点。 */
        std::weak_ptr<DatagramSendControl> Receipt;
        /** @brief 本包是否占用控制包槽位。 */
        bool Control{false};
    };

    /**
     * @class DgramInbox
     * @brief 在所属执行器上串行访问的 FIFO 包队列。
     * @details 超出数量或字节预算时丢弃新包。
     */
    class DgramInbox final
    {
    public:
        /**
         * @struct Limits
         * @brief 单连接 Native 暂存队列预算。
         */
        struct Limits
        {
            /** @brief 待处理包的最大数量。 */
            std::size_t MaxDatagrams{256};
            /** @brief 待处理载荷的最大字节数。 */
            std::size_t MaxBytes{512U * 1024U};
        };

        /** @brief 使用默认预算创建空队列。 */
        DgramInbox();

        /**
         * @brief 使用指定预算创建空队列。
         * @param LimitsValue 包数量与载荷字节预算。
         */
        explicit DgramInbox(Limits LimitsValue);

        /**
         * @brief 复制并尝试加入一个完整包。
         * @param Data 借用的包载荷，调用期间保持有效。
         * @return 成功入队返回 true；超出预算或分配失败时丢弃新包并返回 false。
         * @note 成功入队的空载荷也占用一个包名额。
         */
        [[nodiscard]] auto Enqueue(std::span<const std::byte> Data) noexcept
            -> bool;

        /**
         * @brief 移交队首包。
         * @return 队列非空时返回拥有载荷的缓冲区；队列为空时返回 std::nullopt。
         */
        [[nodiscard]] auto Dequeue()
            -> std::optional<std::vector<std::byte>>;

        /**
         * @brief 尝试回收已消费的包存储。
         * @param Datagram 可移动的载荷缓冲区；缓存未满时清空并尝试移入，已满时保持原值。
         */
        auto Recycle(std::vector<std::byte>&& Datagram) noexcept
            -> void;

        /**
         * @brief 查询待处理包数量。
         * @return 当前队列中的包数。
         */
        [[nodiscard]] auto PendingCount() const noexcept
            -> std::size_t
        {
            return Datagrams_.size();
        }

        /**
         * @brief 查询待处理载荷大小。
         * @return 当前队列中的载荷字节总数。
         */
        [[nodiscard]] auto PendingBytes() const noexcept
            -> std::size_t
        {
            return PendingBytes_;
        }

        /**
         * @brief 查询丢弃的包数量。
         * @return 因预算或分配失败丢弃的累计数量；达到 uint64 上限后保持不变。
         */
        [[nodiscard]] auto DroppedCount() const noexcept
            -> std::uint64_t
        {
            return DroppedCount_;
        }

    private:
        /** @brief 饱和累加一次丢弃计数。 */
        auto CountDrop() noexcept
            -> void;

        /** @brief 队列使用的容量预算。 */
        Limits Limits_;
        /** @brief 按到达顺序持有待处理包。 */
        std::deque<std::vector<std::byte>> Datagrams_;
        /** @brief 可供后续入队复用的缓冲区。 */
        std::vector<std::vector<std::byte>> Recycled_;
        /** @brief 队列内待处理载荷的字节总数。 */
        std::size_t PendingBytes_{0};
        /** @brief 饱和累计的丢弃包数。 */
        std::uint64_t DroppedCount_{0};
    };
} // namespace Prism::Quic::Detail

namespace Prism::Quic::Detail
{
    /** @brief 区分原生 QUIC 连接的客户端与服务端角色。 */
    enum class EndpointRole : std::uint8_t
    {
        /** @brief 客户端连接角色。 */
        Client,
        /** @brief 服务端连接角色。 */
        Server,
    };

    /** @brief 接收包解析后决定继续或关闭的结果。 */
    enum class DecodeResult : std::uint8_t
    {
        /** @brief 接收路径接受该包并继续处理。 */
        Accepted,
        /** @brief 忽略该包，不将该结果视为致命解析错误。 */
        Ignored,
        /** @brief 解析或处理发生致命错误，接收路径需要关闭。 */
        Fatal,
    };

    /** @brief 包快速提交路径的尝试结果。 */
    enum class FastDatagramWrite : std::uint8_t
    {
        /** @brief 快速路径暂不可用，调用方可进入等待路径。 */
        Unavailable,
        /** @brief 包已被提交到连接发送路径。 */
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
        /** @brief 读取并推进连接接纳的包发送队列。 */
        DatagramWrite,
    };

    /** @brief 原生连接出站队列和等待操作的固定容量。 */
    struct QuicLimits final
    {
        /** @brief 与 ngtcp2 最大发送 UDP 载荷一致；接收侧仍接受完整 UDP 包。 */
        static constexpr std::size_t MaxTxPacketBytes{QuicPacket::MaxBytes};
        /** @brief 有序出站队列可同时占用的数据包槽位数。 */
        static constexpr std::size_t MaxOutboundDataPackets{256U};
        /** @brief 有序出站队列可同时占用的控制包槽位数。 */
        static constexpr std::size_t MaxOutboundControlPackets{32U};
        /** @brief 包发送可同时占用的回执许可数。 */
        static constexpr std::size_t MaxOutboundReceipts{256U};
        /** @brief 各类写入、流控与发送排空等待通道的单项容量上限。 */
        static constexpr std::size_t MaxPendingWriteWaiters{256U};
        /** @brief 包回执等待操作允许登记的最大等待者数。 */
        static constexpr std::size_t MaxPendingReceiptWaiters{256U};
    };
} // namespace Prism::Quic::Detail
