/** @file Scan.hpp @brief DNS 记录扫描、TTL 观察与池地址提交的唯一实现。 */
#pragma once

#include <Prism/Net/Dns/AnswerSet.hpp>
#include <Prism/Net/Dns/Detail/Record.hpp>
#include <Prism/Net/Dns/Detail/AliasIndex.hpp>
#include <algorithm>
#include <expected>
#include <optional>

namespace Prism::Network::Dns::Detail
{
    /** @brief 地址及 CNAME 只从 answer 发布，其他 section 仅参与结构和 TTL 观察。 */
    enum class RecordSection : std::uint8_t
    {
        /** @brief 应答段，可发布地址和 CNAME 索引。 */
        Answer,
        /** @brief 权威段，只用于结构与 TTL 观察。 */
        Authority,
        /** @brief 附加段，可包含 OPT，不发布地址。 */
        Additional
    };

    /** @brief 扫描 owner；Cursor 借用当前调用输入，Result 拥有所有发布地址。 */
    struct AnswerScanState final
    {
        /** @brief 借用完整报文并记录当前位置的游标。 */
        NameCursor Cursor;
        /** @brief 本次查询需要收集的记录类型。 */
        QType Type;
        /** @brief 借用的地址与别名溢出存储字节池。 */
        Memory::BytePool& Pool;
        /** @brief 拥有已观察报文事实和已收集地址的结果。 */
        AnswerSet Result;
        /** @brief 普通记录要求匹配的 DNS 类别。 */
        std::uint16_t RequiredClass;
        /** @brief 记录 answer 段 CNAME 偏移的索引。 */
        AliasIndex Aliases;
        /** @brief 是否已经遇到 OPT 伪记录。 */
        bool HasOpt{false};
    };

    /**
     * @brief 从 A 或 AAAA 记录数据构造地址值。
     * @param Record 调用期间借用的资源记录及其 RDATA。
     * @return 类型和字节数匹配时返回地址副本，否则返回空值。
     */
    [[nodiscard]] inline auto AddressOf(const RecordView& Record) noexcept
        -> std::optional<boost::asio::ip::address>
    {
        if (Record.Type == static_cast<std::uint16_t>(QType::A) && Record.Rdata.size() == 4)
        {
            boost::asio::ip::address_v4::bytes_type Bytes{};
            std::copy(Record.Rdata.begin(), Record.Rdata.end(), Bytes.begin());
            return boost::asio::ip::address_v4(Bytes);
        }
        if (Record.Type == static_cast<std::uint16_t>(QType::Aaaa) && Record.Rdata.size() == 16)
        {
            boost::asio::ip::address_v6::bytes_type Bytes{};
            std::copy(Record.Rdata.begin(), Record.Rdata.end(), Bytes.begin());
            return boost::asio::ip::address_v6(Bytes);
        }
        return std::nullopt;
    }

    /**
     * @brief 合并非 OPT 记录的最小 TTL；零值仍表示存在的 TTL。
     * @param Result 借用并更新 TTL 存在性及最小值的应答。
     * @param Record 调用期间借用的记录；OPT 不参与 TTL 观察。
     */
    inline auto ObserveTtl(AnswerSet& Result, const RecordView& Record) noexcept
        -> void
    {
        if (Record.Type == static_cast<std::uint16_t>(QType::Opt))
            return;
        if (!Result.HasTtl || Record.Ttl < Result.MinTtl)
            Result.MinTtl = Record.Ttl;
        Result.HasTtl = true;
    }

    /**
     * @brief 同步扫描一个记录段，校验格式并观察 TTL 和别名。
     * @param State 借用并更新的扫描状态；失败时游标或结果可能已部分推进。
     * @param Count 该段要读取的记录数。
     * @param Section 记录所属段，用于限制 OPT 和 CNAME 的处理。
     * @return 成功表示该段扫描结束；记录无效或索引资源不足时返回错误。
     */
    [[nodiscard]] inline auto ScanSection(AnswerScanState& State, const std::uint16_t Count,
                                          const RecordSection Section)
        -> std::expected<void, Fault::Failure>
    {
        for (std::uint16_t Index = 0; Index < Count; ++Index)
        {
            const auto Record = ReadRecord(State.Cursor);
            if (!Record)
                return std::unexpected(Record.error());
            if (Record->Type == static_cast<std::uint16_t>(QType::Opt))
            {
                if (Section != RecordSection::Additional || Record->Name.Size != 0 || State.HasOpt)
                    return std::unexpected(Fault::Failure{Fault::Code::ProtocolError, {}});
                State.Result.Rcode =
                    static_cast<std::uint16_t>(State.Result.Rcode | ((Record->Ttl >> 24) << 4));
                State.HasOpt = true;
            }
            if (Record->Type != static_cast<std::uint16_t>(QType::Opt) &&
                Record->Class != State.RequiredClass)
                return std::unexpected(Fault::Failure{Fault::Code::ProtocolError, {}});
            ObserveTtl(State.Result, *Record);
            if (Section == RecordSection::Answer &&
                Record->Type == static_cast<std::uint16_t>(QType::Cname))
            {
                const auto Target = ReadCname(*Record, State.Cursor.Data);
                if (!Target)
                    return std::unexpected(Target.error());
                const AliasEntry Entry{static_cast<std::uint16_t>(Record->NameOffset),
                                       static_cast<std::uint16_t>(Record->RdataOffset),
                                       static_cast<std::uint16_t>(Record->Rdata.size())};
                const auto Indexed = State.Aliases.TryAppend(Entry, State.Pool);
                if (!Indexed)
                    return Indexed;
            }
            if ((Record->Type == static_cast<std::uint16_t>(QType::A) && Record->Rdata.size() != 4) ||
                (Record->Type == static_cast<std::uint16_t>(QType::Aaaa) && Record->Rdata.size() != 16))
                return std::unexpected(Fault::Failure{Fault::Code::ProtocolError, {}});
        }
        return {};
    }

    /**
     * @brief 按 answer、authority、additional 顺序扫描记录。
     * @param State 借用并更新的扫描状态；正式生产调用前须已校验当前问题。
     * @param Header 调用期间借用的各段记录数量。
     * @return 成功表示三段扫描结束；任一段失败返回其错误。
     * @note 失败时状态可能已部分推进，地址关联由后续步骤完成。
     */
    [[nodiscard]] inline auto ScanRecords(AnswerScanState& State, const ResponseHeader& Header)
        -> std::expected<void, Fault::Failure>
    {
        auto Scanned = ScanSection(State, Header.Answers, RecordSection::Answer);
        if (!Scanned)
            return Scanned;
        Scanned = ScanSection(State, Header.Authority, RecordSection::Authority);
        if (!Scanned)
            return Scanned;
        return ScanSection(State, Header.Additional, RecordSection::Additional);
    }

    /**
     * @brief 从报文头写入 ID、截断标志和基础响应码。
     * @param Result 借用并更新的应答结果。
     * @param Header 调用期间借用的报文头。
     * @note OPT 扩展响应码在后续扫描时合并。
     */
    inline auto SetHeader(AnswerSet& Result, const ResponseHeader& Header) noexcept
        -> void
    {
        Result.Id = Header.Id;
        Result.Truncated = (Header.Flags & 0x0200u) != 0;
        Result.Rcode = static_cast<std::uint16_t>(Header.Flags & 0x0Fu);
    }

}
