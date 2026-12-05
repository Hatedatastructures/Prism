/** @file Answer.hpp @brief DNS 应答扫描与查询关联接口。 */
#pragma once

#include <Prism/Net/Dns/AnswerSet.hpp>
#include <Prism/Foundation/Fault/Failure.hpp>

#include <cstdint>
#include <expected>
#include <span>

namespace Prism::Network::Dns
{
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
