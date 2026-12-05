/** @file Dns.cpp @brief Prism 应用 DNS 配置装配实现。 */
#include <Prism/Application/Assembly/Dns.hpp>

namespace Prism::Application::Assembly
{

    auto MakeDnsConfig(const Prism::Application::Configuration::DnsConfiguration& Configured)
        -> Prism::Network::Dns::Config
    {
        Prism::Network::Dns::Config Result;
        Result.TimeoutMs = Configured.Timeout;
        Result.DisableIpv6 = true;
        Result.NegativeOnTimeout = false;
        Result.NegativeTtl = std::chrono::seconds{0};
        Result.TtlMin = 60;
        Result.TtlMax = 3600;
        Result.MaxWaitersPerFlight = 256;
        for (const auto& Server : Configured.Servers)
        {
            Result.Servers.push_back(Prism::Network::Dns::ParseServer(Server));
        }
        return Result;
    }

} // namespace Prism::Application::Assembly
