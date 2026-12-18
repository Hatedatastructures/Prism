/**
 * @file Binding.cpp
 * @brief TUIC 配置准备与 QUIC provider 生命周期。
 */
#include <Prism/Infra/Executor/Strand.hpp>
#include <Prism/Protocols/Common/Provider/UuidPicker.hpp>
#include <Prism/Protocols/Proxy/Tuic/Binding.hpp>
#include <Prism/Protocols/Proxy/Tuic/Detail/QuicSession.hpp>

#include <boost/asio/strand.hpp>
#include <openssl/ssl.h>

#include <cstddef>
#include <string>
#include <utility>

namespace Prism::Tuic
{
    [[nodiscard]] auto Prepare(Prism::Protocols::QuicInput Input, BindingServices Services)
        -> std::expected<Prepared, Prism::Contract::ProviderFailure>
    {
        auto Valid = Prism::Protocols::ValidateQuic(Input, Services.Network);
        if (!Valid)
        {
            return std::unexpected(Valid.error());
        }
        const auto MaximumVersion =
            SSL_CTX_get_max_proto_version(Services.Network.Listener.Tls->native_handle());
        if (MaximumVersion != 0 && MaximumVersion < TLS1_3_VERSION)
        {
            return std::unexpected(Prism::Contract::ProviderFailure{
                Prism::Contract::ProviderError::MissingExporter, Input.Instance, "Quic.Tls.Exporter"});
        }
        auto Uuid = Prism::Protocols::Common::ParseUuid(Input.Config.Uuid);
        if (!Uuid)
        {
            return std::unexpected(Prism::Contract::ProviderFailure{
                Prism::Contract::ProviderError::InvalidConfiguration, Input.Instance, "Quic.Uuid"});
        }
        auto Record = Prism::Protocols::ValidateQuicAuthentication(Input, Services.Authentication);
        if (!Record)
        {
            return std::unexpected(Record.error());
        }
        Prepared Result(std::move(Input), std::move(Services), std::move(*Record));
        Result.Uuid = *Uuid;
        return Result;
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

} // namespace Prism::Tuic
