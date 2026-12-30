/**
 * @file QueryExec.cpp
 * @brief DNS 上游端点解析 owner 的非模板实现。
 */
#include <Prism/Network/Dns/Detail/Resolve/QueryExec.hpp>

namespace Prism::Network::Dns::Detail
{
    auto EndpointResolver::Resolve(const std::string_view Host, const std::uint16_t Port,
        boost::system::error_code& Error)
        -> Net::awaitable<Net::ip::tcp::endpoint>
    {
        constexpr auto EndpointCacheTtl = std::chrono::seconds(300);
        const auto CacheKey = std::string(Host) + ':' + std::to_string(Port);
        const auto Now = std::chrono::steady_clock::now();
        if (const auto It = EndpointCache_.find(CacheKey); It != EndpointCache_.end())
        {
            if (Now < It->second.ExpiresAt)
            {
                co_return It->second.Endpoint;
            }
            EndpointCache_.erase(It);
        }

        Net::ip::tcp::resolver ResolverObject(Ex_);
        auto Results = co_await ResolverObject.async_resolve(std::string(Host), std::to_string(Port),
            Net::redirect_error(Net::use_awaitable, Error));
        if (Error || Results.begin() == Results.end())
        {
            co_return Net::ip::tcp::endpoint{};
        }

        const auto EndpointValue = Results.begin()->endpoint();
        EndpointCache_.insert_or_assign(CacheKey,
            CachedEndpoint{EndpointValue, std::chrono::steady_clock::now() + EndpointCacheTtl});
        co_return EndpointValue;
    }

    auto EndpointResolver::Evict(const std::string_view Host, const std::uint16_t Port)
        -> void
    {
        EndpointCache_.erase(std::string(Host) + ':' + std::to_string(Port));
    }

    auto QueryExec::GetSslContext(const Server& ServerConfig)
        -> std::shared_ptr<Ssl::context>
    {
        std::string Key = ServerConfig.Hostname + '|';
        if (ServerConfig.SkipCertCheck)
        {
            Key += '0';
        }
        else
        {
            Key += '1';
        }
        if (const auto It = SslCtxs_.find(Key); It != SslCtxs_.end())
        {
            return It->second;
        }

        auto Context = std::make_shared<Ssl::context>(Ssl::context::tls_client);
        SSL_CTX_set_session_cache_mode(Context->native_handle(), SSL_SESS_CACHE_CLIENT);
        if (!ServerConfig.SkipCertCheck)
        {
            Context->set_default_verify_paths();
            Context->set_verify_mode(Ssl::verify_peer);
        }
        else
        {
            Context->set_verify_mode(Ssl::verify_none);
        }
        return SslCtxs_.emplace(Key, std::move(Context)).first->second;
    }
} // namespace Prism::Network::Dns::Detail
