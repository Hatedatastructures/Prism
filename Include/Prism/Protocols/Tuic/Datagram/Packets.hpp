/**
 * @file Packets.hpp
 * @brief TUIC 数据报分片构造与有界重组。
 */
#pragma once

#include <Prism/Protocols/Tuic/Codec.hpp>

#include <boost/container/small_vector.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace Prism::Tuic::Detail
{
    /** @brief 启用帧长限制时的数据报帧大小上限。 */
    inline constexpr std::size_t MaxDatagramFrameSize{1200};
    /** @brief 编码目标地址的最大字节数。 */
    inline constexpr std::size_t MaxAddressWireSize{1U + 1U + 0xFFU + 2U};
    /** @brief 发送计划允许的 UDP 载荷上限。 */
    inline constexpr std::size_t MaxUdpPayloadSize{65507};
    /** @brief wire 长度字段允许的载荷字节数上限。 */
    inline constexpr std::size_t MaxWirePayloadSize{65535};
    /** @brief 同时保留的未完成数据报数量上限。 */
    inline constexpr std::size_t MaxPendingUdpPackets{64};
    /** @brief 所有未完成数据报合计载荷字节数上限。 */
    inline constexpr std::size_t MaxPendingUdpBytes{1024U * 1024U};
    /** @brief 收到新分片时用于淘汰闲置条目的时长阈值。 */
    inline constexpr std::chrono::seconds UdpFragmentLifetime{3};
    /** @brief 数据报帧固定头部的字节数。 */
    inline constexpr std::size_t PacketHeaderSize{2U + 8U};

    /** @brief 一次 TUIC packet 的分片计划；发送协程拥有本次地址与 wire 缓冲。 */
    struct DatagramFragmentPlan final
    {
        /** @brief 计划发送的分片总数。 */
        std::uint8_t FragTotal{1};
        /** @brief 首分片的载荷字节数上限。 */
        std::size_t FirstPayloadSize{MaxUdpPayloadSize};
        /** @brief 计划中后续分片的载荷字节数上限。 */
        std::size_t LaterPayloadSize{MaxUdpPayloadSize};
    };

    /** @brief 一次 TUIC packet 分片计划的输入。 */
    struct DatagramBuildRequest final
    {
        /** @brief UDP 关联标识。 */
        std::uint16_t AssocId{0};
        /** @brief packet 标识。 */
        std::uint16_t PacketId{0};
        /** @brief 借用的目标地址。 */
        const Address& Destination;
        /** @brief 待发送载荷的字节数。 */
        std::size_t PayloadSize{0};
        /** @brief 是否按 QUIC 数据报的帧长上限分片。 */
        bool LimitFrameSize{false};
    };

    /**
     * @brief 编码目标地址并生成分片计划。
     * @tparam Alloc 地址缓冲的分配器类型。
     * @param Request 载荷大小、目标及是否限制帧长；调用期间借用目标地址。
     * @param[in,out] AddressWire 接收编码后的地址；失败时可能已被清空或写入。
     * @return 成功返回计划；载荷或地址无效时返回错误。
     */
    template <typename Alloc>
    [[nodiscard]] inline auto BuildDatagramPlan(
        const DatagramBuildRequest& Request,
        std::vector<std::uint8_t, Alloc>& AddressWire)
        -> std::expected<DatagramFragmentPlan, Error>
    {
        if (Request.PayloadSize > MaxUdpPayloadSize)
        {
            return std::unexpected(Error::BadLength);
        }
        AddressWire.clear();
        if (!EncodeAddress(Request.Destination, AddressWire))
        {
            return std::unexpected(Error::BadAddress);
        }
        const auto FirstHeaderSize = PacketHeaderSize + AddressWire.size();
        if (!Request.LimitFrameSize)
        {
            return DatagramFragmentPlan{};
        }
        if (FirstHeaderSize >= MaxDatagramFrameSize)
        {
            return std::unexpected(Error::BadAddress);
        }
        const auto FirstPayloadSize = MaxDatagramFrameSize - FirstHeaderSize;
        if (Request.PayloadSize <= FirstPayloadSize)
        {
            return DatagramFragmentPlan{1, FirstPayloadSize, FirstPayloadSize};
        }
        const auto FragmentZeroPayloadSize = FirstPayloadSize;
        const auto LaterHeaderSize = PacketHeaderSize + 1U;
        const auto LaterPayloadSize = MaxDatagramFrameSize - LaterHeaderSize;
        if (FragmentZeroPayloadSize == 0U || LaterPayloadSize == 0U ||
            Request.PayloadSize <= FragmentZeroPayloadSize)
        {
            return std::unexpected(Error::BadLength);
        }
        const auto Remaining = Request.PayloadSize - FragmentZeroPayloadSize;
        const auto LaterCount = (Remaining + LaterPayloadSize - 1U) / LaterPayloadSize;
        if (LaterCount + 1U > 0xFFU)
        {
            return std::unexpected(Error::BadLength);
        }
        return DatagramFragmentPlan{
            static_cast<std::uint8_t>(LaterCount + 1U),
            FragmentZeroPayloadSize,
            LaterPayloadSize};
    }

    /** @brief 按关联和包序号有界重组 TUIC 数据报分片。 */
    class DatagramReassembler final
    {
        /** @brief 区分待重组数据报的关联和扩展包序号。 */
        struct Key final
        {
            /** @brief 数据报所属的关联标识。 */
            std::uint16_t AssocId{0};
            /** @brief 考虑 packet ID 回绕后的序号。 */
            std::uint64_t PacketSequence{0};
            /**
             * @brief 比较关联标识与扩展包序号。
             * @param 1 待比较的另一重组键。
             * @return 两个字段均相等时返回 true，否则返回 false。
             */
            [[nodiscard]] auto operator==(const Key&) const noexcept
                -> bool = default;
        };

        /** @brief 计算待重组数据报键的哈希。 */
        struct KeyHash final
        {
            /**
             * @brief 计算关联标识和扩展包序号的组合哈希。
             * @param Value 待计算的重组键。
             * @return 供哈希容器使用的散列值。
             */
            [[nodiscard]] auto operator()(const Key& Value) const noexcept
                -> std::size_t;
        };

        /** @brief 分片存活期间将 16 位 packet ID 扩展到单调序号空间。 */
        struct SequenceState final
        {
            /** @brief 最近一次向前推进的 16 位包标识。 */
            std::uint16_t LatestPacketId{0};
            /** @brief 与最近包标识对应的扩展序号。 */
            std::uint64_t LatestSequence{0};
        };

        /** @brief 在按到达顺序存放的载荷中标识一个非空分片。 */
        struct FragmentSlot final
        {
            /** @brief 分片在累积载荷中的起始字节偏移。 */
            std::uint16_t Offset{0};
            /** @brief 分片字节数；零表示尚未收到。 */
            std::uint16_t Length{0};
        };

        /** @brief 保存一个未完成数据报的分片和重组进度。 */
        struct PendingPacket final
        {
            /** @brief 该数据报声明的分片总数。 */
            std::uint8_t FragTotal{0};
            /** @brief 首分片携带的目标地址，尚未收到时为空。 */
            std::optional<Address> Destination;
            /** @brief 按分片序号索引的载荷位置。 */
            boost::container::small_vector<FragmentSlot, 4> Fragments;
            /** @brief 按到达顺序累积的分片载荷。 */
            DatagramPayload Payload;
            /** @brief 已收到的不重复分片数。 */
            std::size_t ReceivedCount{0};
            /** @brief 已保存的载荷字节数。 */
            std::size_t PayloadSize{0};
            /** @brief 最近接收分片或有效重复分片的时间。 */
            std::chrono::steady_clock::time_point LastSeen{};
            /** @brief 已收到的分片是否一直按序到达。 */
            bool Ordered{true};
        };

        /** @brief 按关联和扩展包序号索引的未完成数据报。 */
        using PendingMap = std::unordered_map<Key, PendingPacket, KeyHash>;

    public:
        /**
         * @brief 接受一个已解析分片并尝试重组。
         * @param Fragment 要接收的分片。
         * @return 完成时返回拥有型 packet，尚未完成时返回空值，无效或超限时返回错误。
         */
        [[nodiscard]] auto Accept(Message Fragment)
            -> std::expected<std::optional<Message>, Error>;

    private:
        /**
         * @brief 校验分片编号、地址和载荷长度。
         * @param Fragment 调用期间借用的分片。
         * @return 有效时返回 None；格式错误或长度超限时返回对应错误。
         */
        [[nodiscard]] static auto Validate(const Message& Fragment) noexcept
            -> Error;

        /**
         * @brief 检查单片包是否可绕过重组状态。
         * @param Fragment 已校验的分片。
         * @return 单片且没有待重组或序号状态时为 true，否则为 false。
         */
        [[nodiscard]] auto CanPassSingle(const Message& Fragment) const noexcept
            -> bool;

        /**
         * @brief 按半序空间展开 packet ID。
         * @param AssocId 数据报关联标识。
         * @param PacketId 收到的 16 位包标识。
         * @param Track 不存在关联序号状态时是否创建。
         * @return 推算的扩展序号；无法向后展开时使用原包标识。
         */
        [[nodiscard]] auto ExtendPacketId(
            const std::uint16_t AssocId,
            const std::uint16_t PacketId,
            const bool Track)
            -> std::uint64_t;

        /** @brief 移除没有待重组数据报的关联序号状态。 */
        auto PruneSequences()
            -> void;

        /**
         * @brief 为分片创建待重组条目，容量已满时先淘汰最旧条目。
         * @param Identity 数据报的关联和扩展序号。
         * @param Fragment 初始化条目所需的分片。
         * @param Now 当前接收时间。
         * @return 数据报条目的迭代器。
         */
        [[nodiscard]] auto Create(
            const Key& Identity,
            const Message& Fragment,
            const std::chrono::steady_clock::time_point Now)
            -> PendingMap::iterator;

        /**
         * @brief 保存分片并在收齐时组装数据报。
         * @param Entry 待更新的条目；完成或部分失败路径会将其移除。
         * @param Fragment 已校验的分片。
         * @param Now 当前接收时间。
         * @return 收齐时返回拥有型消息，未收齐时为空，格式或容量错误时返回错误。
         */
        [[nodiscard]] auto Add(
            PendingMap::iterator Entry,
            const Message& Fragment,
            const std::chrono::steady_clock::time_point Now)
            -> std::expected<std::optional<Message>, Error>;

        /**
         * @brief 检查新增载荷是否符合单包和重组器字节上限。
         * @param Packet 当前待重组数据报。
         * @param PayloadSize 待添加的载荷字节数。
         * @return 两项上限均未超出时为 true，否则为 false。
         */
        [[nodiscard]] auto CanStore(
            const PendingPacket& Packet,
            const std::size_t PayloadSize) const noexcept
            -> bool;

        /**
         * @brief 比较两个目标地址的类型、主机和端口。
         * @param Left 左侧地址。
         * @param Right 右侧地址。
         * @return 三个字段均相同时为 true，否则为 false。
         */
        [[nodiscard]] static auto SameAddress(
            const Address& Left,
            const Address& Right) noexcept
            -> bool;

        /**
         * @brief 移除超过保留时长的条目并清理闲置序号状态。
         * @param Now 当前时间。
         */
        auto Expire(const std::chrono::steady_clock::time_point Now)
            -> void;

        /** @brief 移除最后接收时间最早的条目；没有条目时不操作。 */
        auto EvictOldest()
            -> void;

        /**
         * @brief 组装完整消息并移除其待重组条目。
         * @param Entry 已收齐且带目标地址的条目。
         * @return 按分片序号合并并拥有载荷的消息。
         */
        [[nodiscard]] auto Assemble(PendingMap::iterator Entry)
            -> Message;

        /**
         * @brief 移除条目并扣除其载荷字节数。
         * @param Entry 待移除的有效条目。
         */
        auto Remove(PendingMap::iterator Entry)
            -> void;

        /** @brief 按包键保存的未完成数据报。 */
        PendingMap Pending_;
        /** @brief 与待重组数据报关联的包序号状态。 */
        std::unordered_map<std::uint16_t, SequenceState> Sequences_;
        /** @brief 当前全部待重组数据报占用的载荷字节数。 */
        std::size_t PendingBytes_{0};
    };
} // namespace Prism::Tuic::Detail
