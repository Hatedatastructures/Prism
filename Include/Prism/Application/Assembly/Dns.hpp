/**
 * @file Dns.hpp
 * @brief Prism 应用 DNS 配置装配。
 */

#pragma once

#include <Prism/Application/Configuration/PrismCfg.hpp>
#include <Prism/Net/Dns/Config.hpp>

namespace Prism::Application::Assembly
{

    /**
     * @brief 将应用 DNS 配置转换为解析器配置。
     * @param Configured 同步借用的超时及服务器配置。
     * @return 包含按顺序解析的服务器和超时值的配置；此装配禁用 IPv6 解析。
     */
    [[nodiscard]] auto MakeDnsConfig(const Prism::Application::Configuration::DnsConfiguration& Configured)
        -> Prism::Network::Dns::Config;

} // namespace Prism::Application::Assembly
