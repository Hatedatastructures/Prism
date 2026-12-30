/**
 * @file Network.cpp
 * @brief Application 冷路径网络与 DNS 配置装配实现。
 */
#include <Prism/Application/Assembly/Network.hpp>
#include <Prism/Network/Dialer/Dialer.hpp>

#include <boost/asio/ip/address.hpp>

#include <chrono>
#include <utility>
#include <variant>

namespace Prism::Application::Assembly
{
    auto MakeSessionDial(Net::any_io_executor Executor, const Configuration::PrismConfig& Configured,
        std::shared_ptr<Prism::Network::Dns::Resolver> Resolver)
        -> Prism::Network::DialStreamFn
    {
        const auto& Runtime = Configured.Runtime;
        auto Dialer = std::make_shared<Prism::Network::Dialer::Dialer>(std::move(Executor),
            Prism::Network::Dialer::DialOptions{
                .Timeout = std::chrono::milliseconds(Configured.Listeners.Tcp.front().Timeout),
                .EnableIpv6 = Runtime.EnableIpv6,
                .Resolver = std::move(Resolver),
                .Outbound = Prism::Network::ResolveOutboundPolicy(Runtime.AllowPrivateOutbound)});
        return [Dialer = std::move(Dialer)](const Prism::Network::Target& Target)
                   -> Net::awaitable<std::expected<Prism::Network::DialStream, Prism::Fault::Failure>>
        {
            auto Socket = co_await Dialer->Connect(Target);
            if (!Socket)
                co_return std::unexpected(Socket.error());
            co_return Prism::Network::DialStream{std::move(*Socket)};
        };
    }

    auto MakeDnsConfig(const Prism::Application::Configuration::DnsConfiguration& Configured,
        const bool AllowPrivateOutbound, const bool EnableIpv6)
        -> Prism::Network::Dns::Config
    {
        Prism::Network::Dns::Config Result;
        Result.TimeoutMs = Configured.Timeout;
        Result.QueryMode = Prism::Network::Dns::Mode::First;
        Result.DisableIpv6 = !EnableIpv6;
        Result.NegativeOnTimeout = false;
        Result.NegativeTtl = std::chrono::seconds{5};
        Result.TtlMin = 60;
        Result.TtlMax = 3600;
        Result.MaxWaitersPerFlight = 256;
        if (!AllowPrivateOutbound)
        {
            Result.BlockNonPublic = true;
            Prism::Network::PopulatePrivateBlacklists(Result.BlacklistV4, Result.BlacklistV6);
        }
        for (const auto& Server : Configured.Servers)
        {
            Result.Servers.push_back(Prism::Network::Dns::ParseServer(Server));
        }
        return Result;
    }

    auto ResolveUdpTarget(std::shared_ptr<Prism::Network::Dns::Resolver> DnsResolver,
        Prism::Network::Target Request, const Prism::Network::OutboundPolicy Policy)
        -> Net::awaitable<std::expected<Net::ip::udp::endpoint, Prism::Fault::Failure>>
    {
        if (Request.Host.Empty() || Request.Port == 0U)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::InvalidArgument});
        }
        if (const auto Literal = Prism::Network::IpAddress(Request.Host))
        {
            if (!Prism::Network::IsAllowedOutboundAddress(*Literal, Policy))
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Forbidden});
            }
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
            if (Policy != Prism::Network::OutboundPolicy::AllowAll &&
                Addresses.error().Code == Prism::Fault::Code::Blocked)
            {
                co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Forbidden});
            }
            co_return std::unexpected(Addresses.error());
        }
        if (Addresses->Empty())
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::DnsFailed});
        }
        std::size_t BlockedCount = 0;
        for (const auto& Address : *Addresses)
        {
            if (!Prism::Network::IsAllowedOutboundAddress(Address, Policy))
            {
                ++BlockedCount;
                continue;
            }
            co_return Net::ip::udp::endpoint(Address, Request.Port);
        }
        if (BlockedCount > 0U)
        {
            co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::Forbidden});
        }
        co_return std::unexpected(Prism::Fault::Failure{Prism::Fault::Code::DnsFailed});
    }

} // namespace Prism::Application::Assembly
