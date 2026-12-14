/**
 * @file Network.hpp
 * @brief Application 冷路径网络与 DNS 配置装配。
 */

#pragma once

#include <Prism/Application/Configuration/Model/Document.hpp>
#include <Prism/Contracts/Packet/Service.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
#include <Prism/Network/AddressPolicy.hpp>
#include <Prism/Network/Dialer/Stream.hpp>
#include <Prism/Network/Dns/Config.hpp>
#include <Prism/Network/Dns/Resolver.hpp>
#include <Prism/Network/Target.hpp>

#include <boost/asio/awaitable.hpp>
#include <boost/asio/ip/udp.hpp>

#include <expected>
#include <memory>

namespace Prism::Application::Assembly
{

    namespace Net = boost::asio;

    /**
     * @brief 按应用代次配置创建会话拨号函数。
     * @param Executor 执行拨号的执行器。
     * @param Configured 借用的已校验配置，包含至少一个 TCP 入口。
     * @param Resolver 拨号函数共享持有的域名解析器。
     * @return 返回执行出站 IP 策略并报告拨号结果的异步函数。
     */
    [[nodiscard]] auto MakeSessionDial(Net::any_io_executor Executor,
        const Configuration::PrismConfig& Configured, std::shared_ptr<Prism::Network::Dns::Resolver> Resolver)
        -> Prism::Network::DialStreamFn;

    /**
     * @brief 将应用 DNS 配置转换为解析器配置。
     * @param Configured 同步借用的超时及服务器配置。
     * @param AllowPrivateOutbound 是否允许保留私有和回环解析结果。
     * @param EnableIpv6 是否启用 IPv6 解析与 AAAA 查询。
     * @return 包含上游、超时、地址策略与地址族开关的配置，多上游采用首个含地址的有效响应。
     */
    [[nodiscard]] auto MakeDnsConfig(const Prism::Application::Configuration::DnsConfiguration& Configured,
        bool AllowPrivateOutbound = true, bool EnableIpv6 = false)
        -> Prism::Network::Dns::Config;

    /**
     * @brief 将 UDP 目标解析为一个端点，字面地址不经过 DNS。
     * @param DnsResolver 协程按值持有的域名解析器；字面地址可为空。
     * @param Request 按值持有的目标地址和端口。
     * @param Policy 出站目标 IP 地址访问策略。
     * @return 等待解析结束后返回端点；目标无效返回参数错误，禁止访问返回 Forbidden。
     */
    [[nodiscard]] auto ResolveUdpTarget(std::shared_ptr<Prism::Network::Dns::Resolver> DnsResolver,
        Prism::Network::Target Request,
        Prism::Network::OutboundPolicy Policy = Prism::Network::OutboundPolicy::AllowAll)
        -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>>;

} // namespace Prism::Application::Assembly
