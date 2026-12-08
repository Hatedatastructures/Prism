/** @file Network.cpp @brief Application 冷路径网络与 DNS 配置装配实现。 */
#include <Prism/Application/Assembly/Network.hpp>

#include <boost/asio/ip/address.hpp>

#include <utility>
#include <variant>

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

    auto ResolveUdpTarget(std::shared_ptr<Prism::Network::Dns::Resolver> DnsResolver,
        Prism::Network::Target Request)
        -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>>
    {
        if (Request.Host.Empty() || Request.Port == 0U)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        if (const auto Literal = Prism::Network::IpAddress(Request.Host))
        {
            co_return Net::ip::udp::endpoint(*Literal, Request.Port);
        }
        if (!DnsResolver)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::DnsFailed});
        }
        const auto* Domain = std::get_if<Prism::Network::DomainName>(&Request.Host.Get());
        if (Domain == nullptr)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        const auto Addresses = co_await DnsResolver->AsyncResolve(Domain->View());
        if (!Addresses)
        {
            co_return std::unexpected(Addresses.error());
        }
        if (Addresses->Empty())
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::DnsFailed});
        }
        co_return Net::ip::udp::endpoint((*Addresses)[0], Request.Port);
    }

} // namespace Prism::Application::Assembly
