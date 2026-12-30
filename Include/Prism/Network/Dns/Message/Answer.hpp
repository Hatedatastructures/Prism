/**
 * @file Answer.hpp
 * @brief DNS 完整拥有的应答事实、扫描请求与校验关联接口。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/Dns/Message/AddrList.hpp>
#include <Prism/Network/Dns/Message/QueryKey.hpp>

#include <cstdint>
#include <expected>
#include <span>

namespace Prism::Network::Dns
{
    /** @brief 结果独占地址块；TTL 存在性与真实零秒独立，ID 不证明应答关联。 */
    struct AnswerSet final
    {
        /** @brief 应答报文中的 DNS 标识；单凭此值不能证明应答关联。 */
        std::uint16_t Id{0};
        /** @brief 应答是否设置截断标志。 */
        bool Truncated{false};
        /** @brief 应答的 DNS 响应码。 */
        std::uint16_t Rcode{0};
        /** @brief 是否已取得可用的 TTL；零秒 TTL 也算存在。 */
        bool HasTtl{false};
        /** @brief 已取得的最小 TTL，单位为秒；HasTtl 为 false 时不作为结果使用。 */
        std::uint32_t MinTtl{0};
        /** @brief 应答中提取的自有地址列表。 */
        AddrList Ips;
    };

    /** @brief 正式生产应答输入；同步借用真实 query 身份和池，输出独占实际字节。 */
    struct CheckedAnswerRequest final
    {
        /** @brief 本次应答检查期间借用的查询身份。 */
        const QueryKey& Query;
        /** @brief 调用期间借用的字节池；输出地址列表持有其溢出块租约。 */
        Memory::BytePool& Pool;
    };

    /**
     * @brief TTL 合并包含零秒；只有两份结果都没有 TTL 时才保持缺失。
     * @param[in,out] Target 接收较小 TTL 和存在标记的应答；Source 没有 TTL 时保持不变。
     * @param Source 提供待合并 TTL 的应答。
     */
    auto MergeTtl(AnswerSet& Target, const AnswerSet& Source) noexcept
        -> void;

    /**
     * @brief 校验生产应答属于完整当前问题，并只发布 query/CNAME 可达的地址。
     * @param Data 当前接收 owner 借用的完整 wire，同步返回后即可归还。
     * @param Request 当前 query 拥有身份和真实池；输入借用仅持续至返回。
     * @return 成功返回拥有型应答，保留 ID、TC、RCODE 和 TTL 存在性；问题、记录或池资源失败返回错误。
     * @note 截断应答校验问题后提前返回供 TCP 回退；负应答可作为成功的空地址结果。
     * @note 解析错误以 Failure 表达，不抛异常或生成动态文本。
     */
    [[nodiscard]] auto CheckAnswers(std::span<const std::uint8_t> Data, CheckedAnswerRequest Request)
        -> std::expected<AnswerSet, Fault::Failure>;
} // namespace Prism::Network::Dns
