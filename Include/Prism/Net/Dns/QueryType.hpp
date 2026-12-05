/** @file QueryType.hpp @brief DNS wire 查询与资源记录类型的唯一枚举。 */
#pragma once
#include <cstdint>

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
}
