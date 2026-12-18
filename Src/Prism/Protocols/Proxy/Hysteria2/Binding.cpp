/**
 * @file Binding.cpp
 * @brief Hysteria2 配置准备与 QUIC provider 生命周期。
 */
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Binding.hpp>
#include <Prism/Protocols/Proxy/Hysteria2/Detail/QuicSession.hpp>

#include <boost/asio/strand.hpp>

#include <string>
#include <utility>

namespace Prism::Hysteria2
{

    [[nodiscard]] auto Prepare(Prism::Protocols::QuicInput Input, BindingServices Services)
        -> std::expected<Prepared, Prism::Contract::ProviderFailure>
    {
        auto Valid = Prism::Protocols::ValidateQuic(Input, Services.Network);
        if (!Valid)
        {
            return std::unexpected(Valid.error());
        }
        if (!Services.Http3)
        {
            return std::unexpected(Prism::Contract::ProviderFailure{
                Prism::Contract::ProviderError::MissingHttp3, Input.Instance, "Quic.Http3"});
        }
        auto Record = Prism::Protocols::ValidateQuicAuthentication(Input, Services.Authentication);
        if (!Record)
        {
            return std::unexpected(Record.error());
        }
        return Prepared(std::move(Input), std::move(Services), std::move(*Record));
    }

    Binding::Binding(Prepared Value)
        : Prepared_(std::make_shared<const Prepared>(std::move(Value))),
          Lifetime_(std::make_shared<Prism::Protocols::QuicState>(
              Prepared_.load()->Services.Network.Listener.Executor))
    {
    }

    Binding::~Binding()
    {
        Close();
        Lifetime_->HoldPending();
    }

    [[nodiscard]] auto Binding::Create(Prism::Contract::QuicAcceptRequest Request)
        -> std::expected<Prism::Contract::QuicConnectionLease, Prism::Contract::ProviderFailure>
    {
        return Prism::Protocols::CreateQuicBindingSession<QuicSession>(Prepared_, Lifetime_,
            std::move(Request));
    }

    auto Binding::Close() noexcept
        -> void
    {
        Lifetime_->Close();
    }

    [[nodiscard]] auto Binding::RouteHints() const
        -> Prism::Contract::QuicRouteHints
    {
        return Prism::Protocols::QuicRouteHintsOf(Prepared_);
    }

    [[nodiscard]] auto Binding::IsRetired() const noexcept
        -> bool
    {
        return Lifetime_->IsRetired() && !Prepared_.load(std::memory_order_acquire);
    }

    [[nodiscard]] auto Binding::Drain()
        -> boost::asio::awaitable<std::expected<void, Prism::Fault::Failure>>
    {
        co_return co_await Prism::Protocols::DrainQuicBinding(Prepared_, Lifetime_);
    }

    [[nodiscard]] auto Bind(Prepared Value, std::stop_token Stop)
        -> std::expected<std::shared_ptr<Binding>, Prism::Contract::ProviderFailure>
    {
        return Prism::Protocols::BindQuicProvider<Binding>(std::move(Value), Stop, Prepare);
    }

} // namespace Prism::Hysteria2
