/** @file Target.hpp @brief 协议私有 wire 地址到唯一正式网络目标的单次转换。 */
#pragma once
#include <Prism/Foundation/Fault/Failure.hpp>
#include <Prism/Protocols/Shadowsocks2022/Types.hpp>
#include <Prism/Net/Target.hpp>

#include <expected>

namespace Prism::Shadowsocks2022::Detail
{
    /**
     * @brief 将 Shadowsocks 2022 地址转换为网络目标。
     * @param Input 借用的地址；IPv4 为点分文本，IPv6 为 16 个网络序字节。
     * @return 成功返回拥有地址和端口的转发目标，类型或内容无效时返回错误。
     */
    [[nodiscard]] auto ToNetworkTarget(const Address& Input)
        -> std::expected<Prism::Network::Target, Prism::Fault::Failure>;
} // namespace Prism::Shadowsocks2022::Detail
