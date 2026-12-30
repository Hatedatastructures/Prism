/**
 * @file QuicInitial.hpp
 * @brief RFC 9001 / RFC 9369 QUIC Initial 首包零分配解密与 SNI/ALPN 提取。
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace Prism::Boundary
{
    /** @brief QUIC Initial 零分配提取的 ALPN 上限。 */
    inline constexpr std::size_t MaxQuicInitialAlpns = 8;

    /** @brief QUIC Initial 零分配提取的 SNI 最大字节数。 */
    inline constexpr std::size_t MaxQuicInitialSniBytes = 255;

    /** @brief QUIC Initial 零分配提取的 ALPN 文本缓冲字节上限。 */
    inline constexpr std::size_t MaxQuicInitialAlpnBufferBytes = 256;

    /**
     * @struct QuicInitialHello
     * @brief 从 QUIC v1/v2 Initial 首包 CRYPTO 帧提取的自包含 TLS ClientHello 路由字段。
     * @details 零堆分配，视图指向内部固定缓冲。
     */
    struct QuicInitialHello final
    {
        /** @brief 解析得到的 QUIC 版本号（v1 为 0x00000001，v2 为 0x6b3343cf）。 */
        std::uint32_t Version{0};
        /** @brief SNI 文本固定缓冲。 */
        std::array<char, MaxQuicInitialSniBytes> SniBuffer{};
        /** @brief 有效 SNI 字节数。 */
        std::uint16_t SniLength{0};
        /** @brief ALPN 文本连续固定缓冲。 */
        std::array<char, MaxQuicInitialAlpnBufferBytes> AlpnBuffer{};
        /** @brief 每条 ALPN 在 AlpnBuffer 中的起始偏移。 */
        std::array<std::uint16_t, MaxQuicInitialAlpns> AlpnOffsets{};
        /** @brief 每条 ALPN 的字节长度。 */
        std::array<std::uint8_t, MaxQuicInitialAlpns> AlpnLengths{};
        /** @brief 实际提取到的 ALPN 数量。 */
        std::uint8_t AlpnCount{0};
        /** @brief 已解析的 CRYPTO 字节是否覆盖完整 ClientHello 握手消息。 */
        bool Complete{false};

        /**
         * @brief 获取提取到的 SNI 视图。
         * @return SNI 视图；未携带时为空，生命周期不超过本对象。
         */
        [[nodiscard]] auto ServerName() const noexcept
            -> std::string_view
        {
            return std::string_view(SniBuffer.data(), SniLength);
        }

        /**
         * @brief 获取指定下标的 ALPN 视图。
         * @param Index 从零开始的下标。
         * @return 对应 ALPN 视图；越界时为空，生命周期不超过本对象。
         */
        [[nodiscard]] auto AlpnAt(const std::size_t Index) const noexcept
            -> std::string_view
        {
            if (Index >= AlpnCount)
            {
                return {};
            }
            return std::string_view(AlpnBuffer.data() + AlpnOffsets[Index], AlpnLengths[Index]);
        }
    };

    /**
     * @brief 零分配解密 QUIC v1/v2 Initial 首包并提取内嵌 ClientHello 的 SNI 与 ALPN。
     * @param Packet 调用期间借用的完整 UDP 载荷。
     * @param[out] Output 提取成功时写入版本、SNI 与 ALPN 列表。
     * @return 成功解密并解析 ClientHello 返回 true，否则返回 false。
     */
    [[nodiscard]] auto ExtractQuicInitialHello(std::span<const std::byte> Packet,
        QuicInitialHello& Output) noexcept
        -> bool;

    /**
     * @class QuicInitialAssembler
     * @brief 有界零堆分配的 QUIC Initial 多包 CRYPTO 重组器。
     * @details 支持乱序与后量子分片重组。
     */
    class QuicInitialAssembler final
    {
    public:
        /** @brief 单连接重组 CRYPTO 缓冲容量上限。 */
        static constexpr std::size_t Capacity = 8192U;
        /** @brief 最多跟踪的非连续区间数。 */
        static constexpr std::size_t MaxRanges = 16U;

        /**
         * @brief 解密一条 QUIC v1/v2 Initial 包并将其中 CRYPTO 帧合并至重组缓冲。
         * @param Packet 调用期间借用的完整 UDP 载荷。
         * @return 成功解密并提取到至少一个 CRYPTO 帧时返回 true，否则返回 false。
         */
        [[nodiscard]] auto Feed(std::span<const std::byte> Packet) noexcept
            -> bool;

        /**
         * @brief 尝试从当前已连续覆盖的 CRYPTO 前缀解析 ClientHello 路由字段。
         * @param[out] Output 解析成功时写入版本、SNI 与 ALPN 列表。
         * @return 已解析出 ClientHello 且包含 SNI 或完整消息时返回 true。
         */
        [[nodiscard]] auto TryParseHello(QuicInitialHello& Output) const noexcept
            -> bool;

    private:
        /** @brief 已写入的半开字节区间。 */
        struct Range final
        {
            std::uint16_t Begin{0};
            std::uint16_t End{0};
        };

        /** @brief 记录一段 CRYPTO 字节覆盖并推进连续前缀长度。 */
        auto RecordRange(std::size_t Begin, std::size_t End) noexcept
            -> void;

        /** @brief 首个合法 Initial 包的 QUIC 版本号。 */
        std::uint32_t Version_{0};
        /** @brief 固定容量 CRYPTO 重组缓冲（仅在 ContiguousLen_ 范围内有效，免去构造清零）。 */
        std::array<std::uint8_t, Capacity> Buffer_;
        /** @brief 已合并的非重叠写入区间。 */
        std::array<Range, MaxRanges> Ranges_{};
        /** @brief 有效区间数量。 */
        std::size_t RangeCount_{0};
        /** @brief 从偏移 0 开始已连续覆盖的字节数。 */
        std::size_t ContiguousLen_{0};
    };

} // namespace Prism::Boundary
