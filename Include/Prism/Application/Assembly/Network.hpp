/**
 * @file Network.hpp
 * @brief Application 冷路径网络与 DNS 配置装配。
 */

#pragma once

#include <Prism/Application/Configuration/Model/Document.hpp>
#include <Prism/Contracts/Packet/Service.hpp>
#include <Prism/Infra/Fault/Failure.hpp>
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
     * @brief 将应用 DNS 配置转换为解析器配置。
     * @param Configured 同步借用的超时及服务器配置。
     * @return 包含按顺序解析的服务器和超时值的配置；此装配禁用 IPv6 解析。
     */
    [[nodiscard]] auto MakeDnsConfig(const Prism::Application::Configuration::DnsConfiguration& Configured)
        -> Prism::Network::Dns::Config;

    /**
     * @brief 将 UDP 目标解析为一个端点，字面地址不经过 DNS。
     * @param DnsResolver 协程按值持有的域名解析器；字面地址可为空。
     * @param Request 按值持有的目标地址和端口。
     * @return 等待解析结束后返回端点；目标无效返回参数错误，解析器缺失或空结果返回 DnsFailed。
     * @details 域名解析成功时使用第一个地址。
     * @note 域名查询转入解析器的串行执行域；已捕获的取消按解析器结果交付。
     * @note 解析器交付的其他失败保留原值；未捕获的调度异常沿协程传播。
     */
    [[nodiscard]] auto ResolveUdpTarget(std::shared_ptr<Prism::Network::Dns::Resolver> DnsResolver,
        Prism::Network::Target Request)
        -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>>;

} // namespace Prism::Application::Assembly
