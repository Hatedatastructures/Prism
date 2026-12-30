/**
 * @file Record.hpp
 * @brief DNS 完整报文中的有界 header、question 和记录游标。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Dns/Detail/Message/Name.hpp>
#include <Prism/Network/Dns/Message/QueryKey.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <utility>

namespace Prism::Network::Dns::Detail
{
    /** @brief 同步读取的 header 值；各 section 数量只用于当前完整报文。 */
    struct ResponseHeader final
    {
        /** @brief 报文头中的事务标识。 */
        std::uint16_t Id{0};
        /** @brief 报文头中的原始标志位。 */
        std::uint16_t Flags{0};
        /** @brief question 段的条目数。 */
        std::uint16_t Questions{0};
        /** @brief answer 段的记录数。 */
        std::uint16_t Answers{0};
        /** @brief authority 段的记录数。 */
        std::uint16_t Authority{0};
        /** @brief additional 段的记录数。 */
        std::uint16_t Additional{0};
    };

    /**
     * @brief 读取固定报文头并检查完整报文大小。
     * @param Data 调用期间借用的完整 DNS 报文。
     * @return 12 至 65535 字节时返回头部字段；大小无效返回 ProtocolError。
     */
    [[nodiscard]] auto ReadHeader(const std::span<const std::uint8_t> Data) noexcept
        -> std::expected<ResponseHeader, Fault::Failure>;

    /** @brief 解压后的完整问题值；名称拥有字节，不保存原始输入借用。 */
    struct QuestionView final
    {
        /** @brief 拥有的解压问题名称。 */
        DecodedName Name;
        /** @brief 查询类型的原始数值。 */
        std::uint16_t Type{0};
        /** @brief 查询类别的原始数值。 */
        std::uint16_t Class{0};
    };

    /**
     * @brief 从报文游标读取问题名称、类型和类别。
     * @param Cursor 调用期间借用并推进的游标；失败时可能已部分推进。
     * @return 成功返回拥有名称的问题值；名称或字段无效时返回失败。
     */
    [[nodiscard]] auto ReadQuestion(NameCursor& Cursor) noexcept
        -> std::expected<QuestionView, Fault::Failure>;

    /** @brief 同步记录视图；Name 为拥有值，Rdata 只借用当前完整报文。 */
    struct RecordView final
    {
        /** @brief 拥有的解压记录名称。 */
        DecodedName Name;
        /** @brief 资源记录类型的原始数值。 */
        std::uint16_t Type{0};
        /** @brief 资源记录类别的原始数值。 */
        std::uint16_t Class{0};
        /** @brief 资源记录生存时间，单位为秒。 */
        std::uint32_t Ttl{0};
        /** @brief 名称在完整报文中的起始字节偏移。 */
        std::size_t NameOffset{0};
        /** @brief RDATA 在完整报文中的起始字节偏移。 */
        std::size_t RdataOffset{0};
        /** @brief 借用的 RDATA 字节，使用期间须保留原报文。 */
        std::span<const std::uint8_t> Rdata;
    };

    /**
     * @brief 从报文游标有界读取一条资源记录。
     * @param Cursor 调用期间借用并推进的游标；失败时可能已部分推进。
     * @return 成功返回拥有名称及借用 RDATA 的记录；字段或长度无效时返回失败。
     * @note RDATA 借用不得超出原报文的有效期。
     */
    [[nodiscard]] auto ReadRecord(NameCursor& Cursor) noexcept
        -> std::expected<RecordView, Fault::Failure>;

    /**
     * @brief 从 CNAME RDATA 读取恰好一个完整名称，可回指原报文。
     * @param Record 调用期间借用的记录；其 RDATA 和偏移须来自 Data。
     * @param Data 调用期间借用的完整原报文。
     * @return 成功返回拥有型名称；名称无效、为空或未恰好占满 RDATA 时返回失败。
     */
    [[nodiscard]] auto ReadCname(const RecordView& Record, const std::span<const std::uint8_t> Data) noexcept
        -> std::expected<DecodedName, Fault::Failure>;
} // namespace Prism::Network::Dns::Detail
