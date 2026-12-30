/**
 * @file QueryKey.hpp
 * @brief DNS 当前问题的拥有型身份与有界 wire 构造。
 */
#pragma once

#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/DomainName.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <utility>

namespace Prism::Network::Dns
{
    /** @brief 外部 wire 的规定编号；未知类型可按原始十六位值保留。 */
    enum class QType : std::uint16_t
    {
        /** @brief IPv4 地址记录。 */
        A = 1,
        /** @brief 权威名称服务器记录。 */
        Ns = 2,
        /** @brief 规范名称别名记录。 */
        Cname = 5,
        /** @brief 区域起始授权信息记录。 */
        Soa = 6,
        /** @brief 邮件交换服务器记录。 */
        Mx = 15,
        /** @brief 文本记录。 */
        Txt = 16,
        /** @brief IPv6 地址记录。 */
        Aaaa = 28,
        /** @brief EDNS 扩展选项伪记录。 */
        Opt = 41
    };

    /** @brief 当前 query 的协议参数；Id 必须由真实上游 owner 的在途预约取得。 */
    struct QueryParameters final
    {
        /** @brief 由上游在途预约提供的 DNS 报文 ID。 */
        std::uint16_t Id{0};
        /** @brief 查询类型。 */
        QType Type{QType::A};
        /** @brief DNS 查询类；标准查询使用 IN。 */
        std::uint16_t Class{1};
        /** @brief DNS 操作码；标准查询使用零。 */
        std::uint8_t Opcode{0};
    };

    /**
     * @brief 拥有规范化完整问题名、ID、type、class 和 opcode 的不可借用输入事实。
     * @details 查询 owner 持有此值至所有 I/O 退栈。
     * @note 本值不拥有 socket、executor 或取消节点；ID 退休由 QueryIdReservation 负责。
     */
    struct QueryKey final
    {
        /** @brief 拥有的规范化问题名。 */
        DomainName Name;
        /** @brief 查询 ID、类型、类与操作码。 */
        QueryParameters Parameters;

        /**
         * @brief 接收问题名和协议参数。
         * @param Domain 按值接管的问题名。
         * @param Params 查询协议参数。
         */
        QueryKey(DomainName Domain, const QueryParameters Params) noexcept
            : Name(std::move(Domain)), Parameters(Params)
        {
        }

        /**
         * @brief 把标准递归 query 写入调用者已有容量，不分配或部分发布报文。
         * @param Output 同步借用的可写缓冲区，容量至少为域名文本长度加 18 字节。
         * @return 非 IN/标准查询为 InvalidArgument，容量不足为 ResourceUnavailable；成功返回实际长度。
         */
        [[nodiscard]] auto Encode(const std::span<std::uint8_t> Output) const noexcept
            -> std::expected<std::size_t, Fault::Failure>;
    };
} // namespace Prism::Network::Dns
