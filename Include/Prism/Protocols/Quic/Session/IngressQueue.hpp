/**
 * @file IngressQueue.hpp
 * @brief 原生 QUIC 外部入口的单生产者/单消费者有界 UDP 包队列。
 */

#pragma once

#include <boost/asio/ip/udp.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

namespace Prism::Quic::Detail
{
    /** @brief listener producer 移交给 native executor 的完整 UDP 包所有权。 */
    struct OwnedIngressPacket final
    {
        /** @brief 接收包时记录的对端地址。 */
        boost::asio::ip::udp::endpoint Peer;
        /** @brief 移交给消费者的 UDP 包字节。 */
        std::vector<std::byte> Payload;
    };

    /** @brief 单生产者/单消费者 UDP ingress 队列，同时限制包数与字节数。 */
    class PacketIngressQueue final
    {
    public:
        /** @brief 最多保留的包数。 */
        static constexpr std::size_t Capacity{512U};
        /** @brief 最多保留的载荷字节数。 */
        static constexpr std::size_t ByteLimit{2048U * 1024U};

        /**
         * @brief 从唯一生产者复制并提交一个 UDP 包。
         * @param Peer 包的对端地址。
         * @param Payload 同步借用的包内容。
         * @return 入队返回 true；封止、空包或超出容量限制时返回 false。
         */
        [[nodiscard]] auto Push(const boost::asio::ip::udp::endpoint& Peer,
            std::span<const std::byte> Payload)
            -> bool
        {
            if (!Accepting_.load(std::memory_order_acquire) || Payload.empty() || Payload.size() > ByteLimit)
                return false;
            const auto Head = Head_.load(std::memory_order_relaxed);
            const auto Tail = Tail_.load(std::memory_order_acquire);
            if (Head - Tail >= Capacity)
                return false;
            const auto Queued = Bytes_.load(std::memory_order_acquire);
            if (Queued > ByteLimit || Payload.size() > ByteLimit - Queued)
                return false;
            if (!Slots_)
                Slots_ = std::make_unique<std::array<OwnedIngressPacket, Capacity>>();
            StoreSlot((*Slots_)[static_cast<std::size_t>(Head % Capacity)], Peer, Payload);
            Bytes_.fetch_add(Payload.size(), std::memory_order_release);
            Head_.store(Head + 1U, std::memory_order_release);
            return true;
        }

        /**
         * @brief 从唯一生产者批量提交前缀包并单次发布进度。
         * @tparam PacketT 含 Payload 与 Peer 成员的包视图类型。
         * @param Packets 同步借用的包视图切片。
         * @return 成功入队的前缀包数。
         */
        template <typename PacketT>
        [[nodiscard]] auto PushBatch(const std::span<const PacketT> Packets)
            -> std::size_t
        {
            if (Packets.empty() || !Accepting_.load(std::memory_order_acquire))
                return 0U;
            const auto Head = Head_.load(std::memory_order_relaxed);
            const auto Tail = Tail_.load(std::memory_order_acquire);
            if (Head - Tail >= Capacity)
                return 0U;
            const auto MaxCount =
                (std::min)(Packets.size(), static_cast<std::size_t>(Capacity - (Head - Tail)));
            const auto Queued = Bytes_.load(std::memory_order_acquire);
            if (Queued > ByteLimit)
                return 0U;
            const auto Budget = ByteLimit - Queued;
            if (!Slots_)
                Slots_ = std::make_unique<std::array<OwnedIngressPacket, Capacity>>();
            std::size_t Count = 0U;
            std::size_t AddedBytes = 0U;
            for (; Count < MaxCount; ++Count)
            {
                const auto& Item = Packets[Count];
                if (Item.Payload.empty() || Item.Payload.size() > Budget - AddedBytes)
                    break;
                StoreSlot((*Slots_)[static_cast<std::size_t>((Head + Count) % Capacity)], Item.Peer,
                    Item.Payload);
                AddedBytes += Item.Payload.size();
            }
            if (Count != 0U)
            {
                Bytes_.fetch_add(AddedBytes, std::memory_order_release);
                Head_.store(Head + Count, std::memory_order_release);
            }
            return Count;
        }

        /**
         * @brief 从唯一消费者取出一个包并交换复用的载荷缓冲。
         * @param[in,out] Value 接收移出的包并归还旧缓冲容量供后续槽位复用；队列为空时不改变。
         * @return 取到包返回 true，队列为空时返回 false。
         */
        [[nodiscard]] auto Pop(OwnedIngressPacket& Value) noexcept
            -> bool
        {
            const auto Tail = Tail_.load(std::memory_order_relaxed);
            if (Tail == Head_.load(std::memory_order_acquire))
                return false;
            auto& Slot = (*Slots_)[static_cast<std::size_t>(Tail % Capacity)];
            const auto Size = Slot.Payload.size();
            Value.Peer = Slot.Peer;
            Value.Payload.swap(Slot.Payload);
            Slot.Payload.clear();
            Tail_.store(Tail + 1U, std::memory_order_release);
            Bytes_.fetch_sub(Size, std::memory_order_acq_rel);
            return true;
        }

        /** @brief 停止接纳新包；已进入 Push 的生产者仍可能完成提交。 */
        auto Seal() noexcept
            -> void
        {
            Accepting_.store(false, std::memory_order_release);
        }

        /** @brief 由消费者移除当前队列中残留的包。 */
        auto Clear() noexcept
            -> void
        {
            OwnedIngressPacket Value;
            while (Pop(Value))
            {
            }
        }

        /**
         * @brief 查询队列包数快照。
         * @return 观察到的包数。
         */
        [[nodiscard]] auto Size() const noexcept
            -> std::size_t
        {
            const auto Tail = Tail_.load(std::memory_order_acquire);
            const auto Head = Head_.load(std::memory_order_acquire);
            return static_cast<std::size_t>(Head - Tail);
        }

        /**
         * @brief 查询队列载荷大小快照。
         * @return 观察到的字节数。
         */
        [[nodiscard]] auto Bytes() const noexcept
            -> std::size_t
        {
            return Bytes_.load(std::memory_order_acquire);
        }

    private:
        /** @brief 复制单个包载荷到指定槽位，超大空闲缓冲时自动收缩。 */
        static auto StoreSlot(OwnedIngressPacket& Slot, const boost::asio::ip::udp::endpoint& Peer,
            const std::span<const std::byte> Payload)
            -> void
        {
            Slot.Peer = Peer;
            if (Slot.Payload.capacity() > 4096U && Payload.size() <= 2048U)
            {
                std::vector<std::byte> Compact;
                Compact.reserve(2048U);
                Slot.Payload.swap(Compact);
            }
            Slot.Payload.assign(Payload.begin(), Payload.end());
        }

        /** @brief 生产者和消费者共享的按需分配槽位数组；客户端模式零占用。 */
        std::unique_ptr<std::array<OwnedIngressPacket, Capacity>> Slots_;
        /** @brief 生产者已发布的下一个写入序号（独立缓存行消除 SPSC 伪共享）。 */
        alignas(64) std::atomic<std::uint64_t> Head_{0};
        /** @brief 消费者已释放的下一个读取序号（独立缓存行消除 SPSC 伪共享）。 */
        alignas(64) std::atomic<std::uint64_t> Tail_{0};
        /** @brief 已入队载荷的字节数快照（独立缓存行消除 SPSC 伪共享）。 */
        alignas(64) std::atomic<std::size_t> Bytes_{0};
        /** @brief 是否继续接纳新的生产者提交。 */
        alignas(64) std::atomic<bool> Accepting_{true};
    };
} // namespace Prism::Quic::Detail
