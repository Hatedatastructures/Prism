/**
 * @file Codec.hpp
 * @brief HPACK 整数、字符串和头字段编解码。
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <Prism/Protocols/Http2/Types.hpp>

namespace Prism::Http2::Detail
{

    /** @brief HPACK 整数的 wire prefix/value 边界。 */
    struct HpackInteger final
    {
        /** @brief 待编码的整数。 */
        std::uint64_t Value{0};
        /** @brief 首字节用于整数的位数，范围为 1 至 8。 */
        std::uint8_t PrefixBits{0};
        /** @brief 首字节中整数前缀之外的标记位。 */
        std::uint8_t FirstByte{0};
    };

    /**
     * @brief 按 RFC 7541 Prefix N 位编码整数。
     * @param Input 值、前缀位宽和首字节 wire 标记；位宽须为 1 至 8，标记不得占用前缀位。
     * @param[in,out] Output 接收追加编码字节的缓冲区。
     */
    auto EncodeInt(const HpackInteger &Input, std::vector<std::byte> &Output)
        -> void;

    /**
     * @brief 解码整数（Prefix N 位）
     * @param Data 输入缓冲区
     * @param PrefixBits 前缀位数
     * @param[in,out] Offset 解析偏移；失败时也可能前进。
     * @return 整数值；输入不足、前缀位数无效或数值溢出时为空。
     */
    [[nodiscard]] auto DecodeInt(
        std::span<const std::byte> Data,
        std::uint8_t PrefixBits,
        std::size_t &Offset)
        -> std::optional<std::uint64_t>;

    /**
     * @brief 编码字符串（plain，Huffman 标记位 = 0）
     * @param Text 字符串
     * @param Output 输出缓冲区
     */
    auto EncodeString(
        std::string_view Text,
        std::vector<std::byte> &Output)
        -> void;

    /**
     * @brief 解码字符串
     * @param Data 输入缓冲区
     * @param[in,out] Offset 解析偏移；失败时也可能前进。
     * @return 解码字符串；失败返回 std::nullopt
     */
    [[nodiscard]] auto DecodeString(
        std::span<const std::byte> Data,
        std::size_t &Offset)
        -> std::optional<std::string>;

    /**
     * @brief 将头字段编码为 HPACK 块。
     * @details 只查静态表，字面量使用增量索引。
     */
    class HpackEncoder
    {
    public:
        /**
         * @brief 编码头列表为 HPACK 块
         * @param Headers 头列表
         * @return HPACK 编码字节
         */
        [[nodiscard]] auto Encode(const HeaderList &Headers)
            -> std::vector<std::byte>;

    private:
        /**
         * @brief 将一个头字段编码并追加到输出缓冲。
         * @param Name 调用期间借用的头字段名称。
         * @param Value 调用期间借用的头字段值。
         * @param[in,out] Output 接收追加编码字节的缓冲。
         */
        auto EncodeHeader(
            std::string_view Name,
            std::string_view Value,
            std::vector<std::byte> &Output)
            -> void;
    };

    /**
     * @brief HPACK 解码器（静态表 + 动态表）
     */
    class HpackDecoder
    {
    public:
        /**
         * @brief 解码 HPACK 块
         * @param Data HPACK 字节
         * @return 头列表；解析失败返回空值，此时动态表可能已更新。
         */
        [[nodiscard]] auto Decode(std::span<const std::byte> Data)
            -> std::optional<HeaderList>;

    private:
        /** @brief 动态表允许的最大容量，单位为字节。 */
        static constexpr std::size_t DynCapacity = 4096;
        /** @brief 每个 HPACK 动态表条目计入的固定开销，单位为字节。 */
        static constexpr std::size_t EntryOverhead = 32;

        /**
         * @brief 解析索引头字段（RFC 7541 §6.1）。
         * @param Data 当前 HPACK 块
         * @param Offset 当前读取位置，由整数解析推进
         * @return 静态表或动态表中的头字段；索引无效时返回空值
         */
        [[nodiscard]] auto DecodeIndexed(
            std::span<const std::byte> Data,
            std::size_t &Offset)
            -> std::optional<Header>;

        /**
         * @brief 解码并应用动态表大小更新（RFC 7541 §6.3）。
         * @param Data 当前 HPACK 块
         * @param Offset 当前读取位置
         * @return 成功消费更新指令并完成驱逐时为 true，输入无效时为 false。
         */
        [[nodiscard]] auto ApplyTableSizeUpdate(
            std::span<const std::byte> Data,
            std::size_t &Offset)
            -> bool;

        /**
         * @brief 解析三种字面量头字段的共同 name/value 阶段。
         * @param Data 当前 HPACK 块
         * @param Offset 当前读取位置
         * @param PrefixBits name 索引前缀位数（增量索引为 6，其余为 4）
         * @return 解析后的头字段；索引或字符串不完整时返回空值
         */
        [[nodiscard]] auto DecodeLiteral(
            std::span<const std::byte> Data,
            std::size_t &Offset,
            std::uint8_t PrefixBits)
            -> std::optional<Header>;

        /** @brief 动态表条目，最新条目位于开头。 */
        std::vector<Header> Dynamic_;
        /** @brief 动态表当前占用字节数，含每个条目的固定开销。 */
        std::size_t DynUsed_{0};
        /** @brief 当前允许的动态表容量，单位为字节。 */
        std::size_t DynamicCapacity_{DynCapacity};

        /**
         * @brief 计算头字段在动态表中的占用。
         * @param Field 要计算的头字段。
         * @return 名称、值和固定开销之和，单位为字节。
         */
        [[nodiscard]] static auto EntrySizeOf(const Header &Field)
            -> std::size_t
        {
            return Field.Name.size() + Field.Value.size() + EntryOverhead;
        }

        /**
         * @brief 插入动态表（§6.2.1 增量索引）：最新条目置于头部，
         *        插入前从尾部（最旧）驱逐直至不超容量；单条超容量则清空
         * @param Field 要插入的头字段。
         */
        auto InsertDynamic(const Header &Field)
            -> void;

        /**
         * @brief 按新容量上限驱逐最旧条目（§6.3 大小更新指令）
         * @param NewCapacity 驱逐后允许的最大占用，单位为字节。
         */
        auto EvictDynamic(std::size_t NewCapacity)
            -> void;

        /**
         * @brief 按索引查表（静态 1-61 + 动态 62+）
         * @param Index 索引
         * @return 头；越界返回 std::nullopt
         */
        [[nodiscard]] auto LookupIndex(std::size_t Index)
            -> std::optional<Header>;
    };

} // namespace Prism::Http2::Detail
