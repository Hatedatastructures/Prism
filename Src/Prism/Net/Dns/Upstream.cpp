/** @file Upstream.cpp @brief 多上游 DNS 门面的非模板实现。 */
#include <Prism/Net/Dns/Upstream.hpp>
#include <Prism/Net/Dns/Detail/UpReq.hpp>
#include <Prism/Net/Dns/Detail/UpState.hpp>

namespace Prism::Network::Dns::Detail
{
    UpState::UpState(Net::any_io_executor Executor, UpstreamOptions Options)
        : Ex_(std::move(Executor)), Servers_(std::move(Options.Servers)), Mode_(Options.QueryMode),
          Query_(Ex_, QueryOpts{Options.MaxConnsPerServer, Options.MaxIdleConnsPerPool,
                                Options.DefaultTimeout})
    {
    }

    auto UpState::SetServers(const std::vector<Server>& Servers)
        -> void
    {
        Servers_ = Servers;
    }

    auto UpState::SetMode(const Mode QueryMode)
        -> void
    {
        Mode_ = QueryMode;
    }

    auto UpState::SetTimeout(const std::chrono::milliseconds Timeout)
        -> void
    {
        Query_.SetTimeout(Timeout);
    }

    auto UpState::ServerCount() const
        -> std::size_t
    {
        return Servers_.size();
    }

    auto UpState::IdleConnCount() const
        -> std::size_t
    {
        return Query_.IdleConnCount();
    }

    auto UpState::ClearIdleConns()
        -> std::size_t
    {
        return Query_.ClearIdleConns();
    }
}

namespace Prism::Network::Dns
{
    Upstream::Upstream(Net::any_io_executor Executor, UpstreamOptions Options)
        : State_(std::make_shared<Detail::UpState>(std::move(Executor), std::move(Options)))
    {
    }

    Upstream::~Upstream() = default;

    auto Upstream::SetServers(const std::vector<Server>& Servers)
        -> void
    {
        State_->SetServers(Servers);
    }

    auto Upstream::SetMode(const Mode QueryMode)
        -> void
    {
        State_->SetMode(QueryMode);
    }

    auto Upstream::SetTimeout(const std::chrono::milliseconds Timeout)
        -> void
    {
        State_->SetTimeout(Timeout);
    }

    auto Upstream::ServerCount() const
        -> std::size_t
    {
        return State_->ServerCount();
    }

    auto Upstream::IdleConnCount() const
        -> std::size_t
    {
        return State_->IdleConnCount();
    }

    auto Upstream::ClearIdleConns()
        -> std::size_t
    {
        return State_->ClearIdleConns();
    }

    auto Upstream::Resolve(const std::string_view Domain, const QType QueryType)
        -> Net::awaitable<QueryResult>
    {
        return Detail::UpState::ResolveOwned(
            State_, Detail::UpReq{std::string(Domain), QueryType, weak_from_this().lock()});
    }
}
