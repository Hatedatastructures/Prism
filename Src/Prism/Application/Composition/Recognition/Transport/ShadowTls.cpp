/**
 * @file ShadowTls.cpp
 * @brief ShadowTLS 传输 配置适配实现。
 */

#include <Prism/Application/Composition/Recognition/Detail/TransportRunner.hpp>
#include <Prism/Application/Composition/Recognition/Transport/ShadowTls.hpp>
#include <Prism/Infra/Text/Ascii.hpp>
#include <Prism/Network/Transport/Reliable.hpp>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace Prism::Composition::Recognition
{
    [[nodiscard]] auto RunShadowtlsServerAccept(std::shared_ptr<Prism::Shadowtls::ServerSession> Session,
        Prism::Shadowtls::ServerConfig Config, Core::CarrierAcceptInput Input)
        -> Net::awaitable<Core::TransportAcceptResult>
    {
        auto ServerResult = co_await Session->Run(std::move(Input.Inbound), Config);
        Core::TransportAcceptResult Result;
        Result.Metadata.Carrier = "shadowtls";
        if (!ServerResult)
        {
            Result.Code = ServerResult.error().Code;
            Result.NativeError = ServerResult.error().Native;
            co_return Result;
        }
        Result.Transport = std::move(*ServerResult);
        co_return Result;
    }

    [[nodiscard]] auto MakeShadowtlsServerAccept(Prism::Shadowtls::ServerOptions Options,
        Prism::Shadowtls::ServerConfig Config)
        -> CarrierAcceptFn
    {
        auto Session = std::make_shared<Prism::Shadowtls::ServerSession>(std::move(Options));
        return [Session, Config = std::move(Config)](
                   Core::CarrierAcceptInput Input) -> Net::awaitable<Core::TransportAcceptResult>
        { return RunShadowtlsServerAccept(Session, Config, std::move(Input)); };
    }

    namespace detail
    {

        auto ShadowtlsDialTarget::Run(Request Value)
            -> boost::asio::awaitable<Prism::Shadowtls::Result<Prism::SharedIoTransport>>
        {
            auto Dialed = co_await Value.Dial(Value.Target);
            if (!Dialed)
            {
                co_return std::unexpected(Prism::Shadowtls::FailureFromFault(Dialed.error()));
            }
            if (auto* Carrier = std::get_if<Prism::SharedIoTransport>(&*Dialed))
            {
                if (!*Carrier)
                    co_return std::unexpected(Prism::Shadowtls::FailureFromError(Prism::Error::NotOpen));
                co_return std::move(*Carrier);
            }
            auto& Socket = std::get<boost::asio::ip::tcp::socket>(*Dialed);
            co_return Prism::SharedIoTransport{
                std::make_shared<Prism::Transport::Reliable>(std::move(Socket))};
        }

        auto ShadowtlsDialTarget::operator()(const std::span<const std::uint8_t>) const
            -> boost::asio::awaitable<Prism::Shadowtls::Result<Prism::SharedIoTransport>>
        {
            return Run(Request{Dial, Target});
        }

    } // namespace detail

    auto MakeConfiguredShadowtlsServerAccept(ShadowtlsCarrierOptions Options)
        -> std::expected<CarrierAcceptFn, ShadowtlsCarrierBuildError>
    {
        if (Options.Password.empty())
        {
            return std::unexpected(ShadowtlsCarrierBuildError::MissingPassword);
        }
        if (!Options.Dial)
        {
            return std::unexpected(ShadowtlsCarrierBuildError::MissingDial);
        }
        const auto Destination = Prism::Text::ParseHostPort(Options.HandshakeDest);
        if (!Destination)
        {
            return std::unexpected(ShadowtlsCarrierBuildError::InvalidDestination);
        }

        auto Dial = std::move(Options.Dial);
        auto Host = Prism::Network::ParseHost(Destination->Host);
        if (!Host)
            return std::unexpected(ShadowtlsCarrierBuildError::InvalidDestination);
        Prism::Network::Target Target{std::move(*Host), Destination->Port};
        Prism::Shadowtls::ServerOptions RelayOptions;
        RelayOptions.DialTarget = detail::ShadowtlsDialTarget{std::move(Dial), std::move(Target)};

        return CarrierAcceptFn(MakeShadowtlsServerAccept(std::move(RelayOptions),
            Prism::Shadowtls::ServerConfig{std::move(Options.Password)}));
    }

} // namespace Prism::Composition::Recognition
