/**
 * @file DgramInbox.hpp
 * @brief 原生 QUIC 的有界数据报接收队列。
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <span>
#include <vector>

namespace Prism::Quic::Detail
{

    /**
     * @class DgramInbox
     * @brief 在所属执行器上串行访问的 FIFO 数据报队列。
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
            /** @brief 待处理数据报的最大数量。 */
            std::size_t MaxDatagrams{64};
            /** @brief 待处理载荷的最大字节数。 */
            std::size_t MaxBytes{64U * 1024U};
        };

        /** @brief 使用默认预算创建空队列。 */
        DgramInbox();

        /**
         * @brief 使用指定预算创建空队列。
         * @param LimitsValue 数据报数量与载荷字节预算。
         */
        explicit DgramInbox(Limits LimitsValue);

        /**
         * @brief 复制并尝试加入一个完整数据报。
         * @param Data 借用的数据报载荷，调用期间保持有效。
         * @return 成功入队返回 true；超出预算或分配失败时丢弃新包并返回 false。
         * @note 成功入队的空载荷也占用一个数据报名额。
         */
        [[nodiscard]] auto Enqueue(std::span<const std::byte> Data) noexcept
            -> bool;

        /**
         * @brief 移交队首数据报。
         * @return 队列非空时返回拥有载荷的缓冲区；队列为空时返回 std::nullopt。
         */
        [[nodiscard]] auto Dequeue()
            -> std::optional<std::vector<std::byte>>;

        /**
         * @brief 尝试回收已消费的数据报存储。
         * @param Datagram 可移动的载荷缓冲区；缓存未满时清空并尝试移入，已满时保持原值。
         */
        auto Recycle(std::vector<std::byte>&& Datagram) noexcept
            -> void;

        /**
         * @brief 查询待处理数据报数量。
         * @return 当前队列中的数据报数。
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
         * @brief 查询丢弃的数据报数量。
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
        /** @brief 按到达顺序持有待处理数据报。 */
        std::deque<std::vector<std::byte>> Datagrams_;
        /** @brief 可供后续入队复用的缓冲区。 */
        std::vector<std::vector<std::byte>> Recycled_;
        /** @brief 队列内待处理载荷的字节总数。 */
        std::size_t PendingBytes_{0};
        /** @brief 饱和累计的丢弃数据报数。 */
        std::uint64_t DroppedCount_{0};
    };

} // namespace Prism::Quic::Detail
