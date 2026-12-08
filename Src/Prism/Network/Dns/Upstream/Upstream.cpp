/** @file Upstream.cpp @brief 多上游 DNS 门面的非模板实现。 */
#include <Prism/Network/Dns/Detail/Message/Wire.hpp>
#include <Prism/Network/Dns/Detail/Upstream/State.hpp>
#include <Prism/Network/Dns/Upstream/Upstream.hpp>

#include <boost/system/errc.hpp>

namespace Prism::Network::Dns::Detail
{
    auto MakeTcpFrame(const std::span<const std::uint8_t> Wire)
        -> EcResult<std::vector<std::uint8_t>>
    {
        if (Wire.size() > MaxFrameBytes)
        {
            return std::unexpected(boost::system::errc::make_error_code(boost::system::errc::message_size));
        }
        std::vector<std::uint8_t> Frame;
        Frame.reserve(Wire.size() + 2);
        Frame.push_back(static_cast<std::uint8_t>(Wire.size() >> 8));
        Frame.push_back(static_cast<std::uint8_t>(Wire.size() & 0xFF));
        Frame.insert(Frame.end(), Wire.begin(), Wire.end());
        return Frame;
    }

    UpstreamState::UpstreamState(Net::any_io_executor Executor, UpstreamOptions Options)
        : Ex_(std::move(Executor)), Servers_(std::move(Options.Servers)), Mode_(Options.QueryMode),
          Query_(Ex_,
              QueryOpts{Options.MaxConnsPerServer, Options.MaxIdleConnsPerPool, Options.DefaultTimeout})
    {
    }

    auto UpstreamState::SetServers(const std::vector<Server>& Servers)
        -> void
    {
        Servers_ = Servers;
    }

    auto UpstreamState::SetMode(const Mode QueryMode)
        -> void
    {
        Mode_ = QueryMode;
    }

    auto UpstreamState::SetTimeout(const std::chrono::milliseconds Timeout)
        -> void
    {
        Query_.SetTimeout(Timeout);
    }

    auto UpstreamState::ServerCount() const
        -> std::size_t
    {
        return Servers_.size();
    }

    auto UpstreamState::IdleConnCount() const
        -> std::size_t
    {
        return Query_.IdleConnCount();
    }

    auto UpstreamState::ClearIdleConns()
        -> std::size_t
    {
        return Query_.ClearIdleConns();
    }
} // namespace Prism::Network::Dns::Detail

namespace Prism::Network::Dns
{
    Upstream::Upstream(Net::any_io_executor Executor, UpstreamOptions Options)
        : State_(std::make_shared<Detail::UpstreamState>(std::move(Executor), std::move(Options)))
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
        return Detail::UpstreamState::ResolveOwned(State_,
            Detail::UpstreamRequest{std::string(Domain), QueryType, weak_from_this().lock()});
    }
} // namespace Prism::Network::Dns
