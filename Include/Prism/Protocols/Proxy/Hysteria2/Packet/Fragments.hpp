/**
 * @file Fragments.hpp
 * @brief Hysteria2 UDP QUIC datagram 分片与有界重组。
 */
#pragma once

#include <Prism/Infra/Error.hpp>

#include <boost/container/small_vector.hpp>
#include <boost/unordered/unordered_flat_map.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace Prism::Hysteria2::Detail
{
    /** @brief 单个构建包的安全载荷上限，兼容 1280 MTU 路径。 */
    inline constexpr std::size_t MaxDatagramFrameSize{1152};
    /** @brief 重组后 UDP 载荷的最大字节数。 */
    inline constexpr std::size_t MaxUdpPayloadSize{65507};
    /** @brief 同时保留的待重组包数量上限。 */
    inline constexpr std::size_t MaxPendingUdpPackets{64};
    /** @brief 待重组分片载荷的总字节数上限。 */
    inline constexpr std::size_t MaxPendingUdpBytes{1024U * 1024U};
    /** @brief 待重组包未更新时的存活期。 */
    inline constexpr std::chrono::seconds UdpFragmentLifetime{3};

    /** @brief 引用单个 QUIC UDPMessage 的已解析字段；Address/Payload 借用输入帧。 */
    struct ReferenceUdpFragmentView final
    {
        /** @brief 关联的包会话标识。 */
        std::uint32_t SessionId{0};
        /** @brief 待重组数据包的标识。 */
        std::uint16_t PacketId{0};
        /** @brief 当前分片的从零开始的序号。 */
        std::uint8_t FragmentId{0};
        /** @brief 数据包的分片总数。 */
        std::uint8_t FragmentCount{0};
        /** @brief 借用输入帧中的地址。 */
        std::string_view Address;
        /** @brief 借用输入帧中的分片载荷。 */
        std::span<const std::uint8_t> Payload;
    };

    /** @brief 单个 QUIC UDPMessage 的构造输入；Address/Payload 借用至构帧返回。 */
    struct ReferenceUdpBuildInput final
    {
        /** @brief 关联的包会话标识。 */
        std::uint32_t SessionId{0};
        /** @brief 待构造数据包的标识。 */
        std::uint16_t PacketId{0};
        /** @brief 当前分片的从零开始的序号。 */
        std::uint8_t FragmentId{0};
        /** @brief 数据包的分片总数。 */
        std::uint8_t FragmentCount{1};
        /** @brief 调用期间借用的地址。 */
        std::string_view Address;
        /** @brief 调用期间借用的分片载荷。 */
        std::span<const std::uint8_t> Payload;
    };

    /** @brief 已完整重组的拥有型 Hysteria2 UDP 包。 */
    struct ReferenceUdpPacket final
    {
        /** @brief 关联的包会话标识。 */
        std::uint32_t SessionId{0};
        /** @brief 已重组数据包的标识。 */
        std::uint16_t PacketId{0};
        /** @brief 拥有的地址。 */
        std::string Address;
        /** @brief 按分片顺序拼接的拥有型载荷。 */
        std::vector<std::uint8_t> Payload;
    };

    /**
     * @brief 计算 QUIC 可变长整数的构建长度。
     * @param Value 待构建的整数。
     * @return 构建字节数；值超出 62 位时返回 0。
     */
    [[nodiscard]] auto VarintSize(const std::uint64_t Value) noexcept
        -> std::size_t;

    /**
     * @brief 追加 QUIC 可变长整数。
     * @tparam Output 支持追加字节的输出容器类型。
     * @param[in,out] Data 保留已有内容并接收构建字节的容器。
     * @param Value 待构建的整数，须不超过 62 位。
     */
    template <class Output>
    inline auto AppendVarint(Output& Data, const std::uint64_t Value)
        -> void
    {
        if (Value <= 63U)
        {
            Data.push_back(static_cast<std::uint8_t>(Value));
            return;
        }
        if (Value <= 16383U)
        {
            Data.push_back(static_cast<std::uint8_t>((Value >> 8U) | 0x40U));
            Data.push_back(static_cast<std::uint8_t>(Value));
            return;
        }
        if (Value <= 1073741823U)
        {
            Data.push_back(static_cast<std::uint8_t>((Value >> 24U) | 0x80U));
            Data.push_back(static_cast<std::uint8_t>(Value >> 16U));
            Data.push_back(static_cast<std::uint8_t>(Value >> 8U));
            Data.push_back(static_cast<std::uint8_t>(Value));
            return;
        }
        for (std::size_t Index = 0; Index < 8U; ++Index)
        {
            const auto Shift = static_cast<unsigned>((7U - Index) * 8U);
            if (Index == 0U)
            {
                Data.push_back(static_cast<std::uint8_t>((Value >> Shift) | 0xC0U));
            }
            else
            {
                Data.push_back(static_cast<std::uint8_t>((Value >> Shift) | 0U));
            }
        }
    }

    /**
     * @brief 从指定偏移读取 QUIC 可变长整数。
     * @param Data 输入缓冲。
     * @param[in,out] Offset 读取起点；成功时推进到构建末尾，失败时不变。
     * @param[out] Value 成功时接收解析值，失败时不变。
     * @return 输入包含完整构建时返回 true，否则返回 false。
     */
    [[nodiscard]] auto ReadVarint(const std::span<const std::uint8_t> Data, std::size_t& Offset,
        std::uint64_t& Value) noexcept
        -> bool;

    /**
     * @brief 计算固定 QUIC 包上限内能容纳的最大 UDP 分片载荷。
     * @param AddressSize 构建地址长度。
     * @return 地址长度无效或帧头无法容纳时返回空值，否则返回载荷字节数。
     */
    [[nodiscard]] auto MaxReferenceUdpFragmentPayload(const std::size_t AddressSize) noexcept
        -> std::optional<std::size_t>;

    /**
     * @brief 解析一个 QUIC 包分片。
     * @param Data 输入帧；使用返回视图期间须保持其缓冲有效。
     * @return 成功返回借用输入的分片视图，失败返回解析错误。
     */
    [[nodiscard]] auto ParseReferenceUdpFragment(std::span<const std::uint8_t> Data)
        -> std::expected<ReferenceUdpFragmentView, Error>;

    /**
     * @brief 将输出缓冲复用为受包上限约束的单个 wire 帧。
     * @tparam Output 支持清空、扩容和追加字节的输出容器类型。
     * @param Input 构帧参数；地址和载荷在调用期间保持有效。
     * @param[out] Wire 输出缓冲，调用时先清空，不能与借用的地址或载荷重叠。
     * @return 参数有效且帧大小不超限时返回 true，否则返回 false。
     */
    template <class Output>
    [[nodiscard]] inline auto BuildReferenceUdpFragment(const ReferenceUdpBuildInput& Input, Output& Wire)
        -> bool
    {
        Wire.clear();
        if (Input.Address.empty() || Input.Address.size() > 2048U ||
            (Input.Payload.empty() && Input.FragmentCount != 1U) || Input.FragmentCount == 0U ||
            Input.FragmentId >= Input.FragmentCount)
        {
            return false;
        }
        const auto Maximum = MaxReferenceUdpFragmentPayload(Input.Address.size());
        if (!Maximum || Input.Payload.size() > *Maximum)
            return false;
        Wire.reserve(8U + VarintSize(Input.Address.size()) + Input.Address.size() + Input.Payload.size());
        Wire.push_back(static_cast<std::uint8_t>(Input.SessionId >> 24U));
        Wire.push_back(static_cast<std::uint8_t>(Input.SessionId >> 16U));
        Wire.push_back(static_cast<std::uint8_t>(Input.SessionId >> 8U));
        Wire.push_back(static_cast<std::uint8_t>(Input.SessionId));
        Wire.push_back(static_cast<std::uint8_t>(Input.PacketId >> 8U));
        Wire.push_back(static_cast<std::uint8_t>(Input.PacketId));
        Wire.push_back(Input.FragmentId);
        Wire.push_back(Input.FragmentCount);
        AppendVarint(Wire, Input.Address.size());
        Wire.insert(Wire.end(), Input.Address.begin(), Input.Address.end());
        Wire.insert(Wire.end(), Input.Payload.begin(), Input.Payload.end());
        return Wire.size() <= MaxDatagramFrameSize;
    }

    /** @brief 单 datagram session 的有界 Hysteria2 UDP 分片状态。 */
    class ReferenceUdpFragmentReassembler final
    {
        /** @brief 待重组包的会话与包标识。 */
        struct Key final
        {
            /** @brief 包会话标识。 */
            std::uint32_t SessionId{0};
            /** @brief 会话内的数据包标识。 */
            std::uint16_t PacketId{0};
            /**
             * @brief 比较两个待重组包标识。
             * @param 1 待比较的标识。
             * @return 会话和包标识均相等时为 true，否则为 false。
             */
            [[nodiscard]] auto operator==(const Key&) const noexcept -> bool = default;
        };

        /** @brief 计算待重组包标识的哈希。 */
        struct KeyHash final
        {
            /**
             * @brief 计算标识的哈希值。
             * @param Value 待计算的标识。
             * @return 由会话和包标识得到的哈希值。
             */
            [[nodiscard]] auto operator()(const Key& Value) const noexcept
                -> std::size_t;
        };

        /** @brief 在按到达顺序存放的载荷中标识一个非空分片。 */
        struct FragmentSlot final
        {
            /** @brief 分片在累积载荷中的起始字节偏移。 */
            std::uint16_t Offset{0};
            /** @brief 分片字节数；零表示尚未收到。 */
            std::uint16_t Length{0};
        };

        /** @brief 保存一个尚未收齐的数据包。 */
        struct PendingPacket final
        {
            /** @brief 该包所有分片共用的地址。 */
            std::string Address;
            /** @brief 按序号索引的分片位置。 */
            boost::container::small_vector<FragmentSlot, 4> Fragments;
            /** @brief 按到达顺序累积的分片载荷。 */
            std::vector<std::uint8_t> Payload;
            /** @brief 已收到的分片数。 */
            std::size_t ReceivedCount{0};
            /** @brief 已保存的载荷字节数。 */
            std::size_t PayloadSize{0};
            /** @brief 上次接受新分片或相同重复分片的时刻。 */
            std::chrono::steady_clock::time_point LastSeen{};
            /** @brief 已收到的分片是否一直按序到达。 */
            bool Ordered{true};
        };

        /** @brief 按会话与包标识索引待重组包。 */
        using PendingMap = boost::unordered_flat_map<Key, PendingPacket, KeyHash>;

    public:
        /**
         * @brief 查询是否保留待重组分片；本查询不清理过期状态。
         * @return 有待重组包时为 true，否则为 false。
         */
        [[nodiscard]] auto HasPending() const noexcept
            -> bool
        {
            return !Pending_.empty();
        }

        /**
         * @brief 接受借用片段并按 Session/Packet/Fragment ID 重组。
         * @param Fragment 借用视图，调用期间保持有效；所需地址和载荷在返回前复制。
         * @return 空 optional 表示尚未完成或收到相同的重复分片；有值时返回拥有型包。
         *         错误表示片段无效、冲突或超过限制；已登记包发生冲突时会被丢弃。
         * @details 多片或存在待重组包时清理过期状态。
         * @note 调用方须在同一执行域串行使用。
         */
        [[nodiscard]] auto Accept(const ReferenceUdpFragmentView& Fragment)
            -> std::expected<std::optional<ReferenceUdpPacket>, Error>;

    private:
        /**
         * @brief 检查分片字段是否满足重组前提。
         * @param Fragment 待检查的借用视图。
         * @return 字段有效时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto Valid(const ReferenceUdpFragmentView& Fragment) noexcept
            -> bool;

        /**
         * @brief 将单片包复制为拥有型数据包。
         * @param Fragment 调用期间借用的分片。
         * @return 包含复制后地址和载荷的数据包。
         */
        [[nodiscard]] static auto Complete(const ReferenceUdpFragmentView& Fragment)
            -> ReferenceUdpPacket;

        /**
         * @brief 移除超过存活期的待重组包并更新字节计数。
         * @param Now 用于判断过期的时刻。
         */
        auto Expire(const std::chrono::steady_clock::time_point Now)
            -> void;

        /** @brief 移除最久未更新的待重组包；队列为空时不操作。 */
        auto EvictOldest()
            -> void;

        /**
         * @brief 为新的分片组建立待重组条目。
         * @param Identity 会话和数据包的组合标识。
         * @param Fragment 提供地址和分片数的借用视图。
         * @param Now 条目的初始更新时间。
         * @return 指向对应条目的迭代器；达到包数上限时先淘汰最旧条目。
         */
        [[nodiscard]] auto Create(const Key& Identity, const ReferenceUdpFragmentView& Fragment,
            const std::chrono::steady_clock::time_point Now)
            -> PendingMap::iterator;

        /**
         * @brief 接受一个分片并尝试组装数据包。
         * @param Entry 待重组条目；完成、冲突或超限时会被移除。
         * @param Fragment 调用期间借用的分片。
         * @param Now 条目的更新时间。
         * @return 未完成时返回空值，完成时返回拥有型包；冲突或超限时返回错误。
         */
        [[nodiscard]] auto Add(PendingMap::iterator Entry, const ReferenceUdpFragmentView& Fragment,
            const std::chrono::steady_clock::time_point Now)
            -> std::expected<std::optional<ReferenceUdpPacket>, Error>;

        /**
         * @brief 检查增加的载荷是否同时满足包和总量上限。
         * @param CurrentSize 当前包已保存的载荷字节数。
         * @param NewSize 新分片的载荷字节数。
         * @return 两个上限均允许时返回 true，否则返回 false。
         */
        [[nodiscard]] auto CanStore(const std::size_t CurrentSize, const std::size_t NewSize) const noexcept
            -> bool;

        /**
         * @brief 比较已保存和新到分片的载荷。
         * @param Stored 已保存的载荷视图。
         * @param Incoming 调用期间借用的新载荷。
         * @return 长度和字节均相同时返回 true，否则返回 false。
         */
        [[nodiscard]] static auto SamePayload(const std::span<const std::uint8_t> Stored,
            const std::span<const std::uint8_t> Incoming) noexcept
            -> bool;

        /**
         * @brief 按分片序号组装数据包并移除待重组条目。
         * @param Entry 已收齐分片的条目；成功后迭代器失效。
         * @return 组装后的拥有型数据包。
         */
        [[nodiscard]] auto Assemble(PendingMap::iterator Entry)
            -> ReferenceUdpPacket;

        /**
         * @brief 移除待重组包并扣除其载荷字节数。
         * @param Entry 要移除的条目；调用后迭代器失效。
         */
        auto Remove(PendingMap::iterator Entry)
            -> void;

        /** @brief 按会话和包标识保存的待重组分片。 */
        PendingMap Pending_;
        /** @brief 所有待重组包当前保存的载荷总字节数。 */
        std::size_t PendingBytes_{0};
    };
} // namespace Prism::Hysteria2::Detail
